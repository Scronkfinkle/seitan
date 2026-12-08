package server

import (
	"net/http"
	"sync/atomic"
	"time"
)

// Stats are relay-wide aggregates for the operator: counts only, never room
// ids, client addresses or anything else about a particular room or person.
// Counters are cumulative since the process started (rooms are in memory, so
// a restart resets everything anyway).
type Stats struct {
	Time          time.Time `json:"time"`
	Version       string    `json:"version"`
	UptimeSeconds int64     `json:"uptime_seconds"`

	// Right now.
	Rooms        int `json:"rooms"`         // open rooms
	ActiveRooms  int `json:"active_rooms"`  // open rooms with a message in the last ActiveWindow
	EmptyRooms   int `json:"empty_rooms"`   // open rooms with no messages yet
	ClosedRooms  int `json:"closed_rooms"`  // closed but remembered until expiry (tombstones, or read-only with --keep-closed)
	Messages     int `json:"messages"`      // messages held across open rooms
	Bytes        int `json:"bytes"`         // ciphertext held across open rooms
	Invites      int `json:"invites"`       // invite records (used ones included)
	OpenReads    int `json:"open_reads"`    // in-flight reads and long-polls (roughly: connected clients)
	HostedGrants int `json:"hosted_grants"` // browser agents with hosted-MCP access to a room
	HostedSess   int `json:"hosted_sessions"`
	Replays      int `json:"replays"`

	// Since start.
	RoomsCreated    int64 `json:"rooms_created"`
	RoomsClosed     int64 `json:"rooms_closed"`
	RoomsExpired    int64 `json:"rooms_expired"`
	MessagesPosted  int64 `json:"messages_posted"`
	BytesPosted     int64 `json:"bytes_posted"`
	InvitesCreated  int64 `json:"invites_created"`
	InvitesRedeemed int64 `json:"invites_redeemed"`
	RateLimited     int64 `json:"rate_limited"` // 429 responses
	Overloaded      int64 `json:"overloaded"`   // 503 responses (relay-wide caps)
	StorageFull     int64 `json:"storage_full"` // 507 responses (room or relay storage caps)
}

// ActiveWindow is how recent a message must be for a room to count as active.
const ActiveWindow = 15 * time.Minute

type storeCounts struct {
	roomsCreated, roomsClosed, roomsExpired int64
	messagesPosted, bytesPosted             int64
	invitesCreated, invitesRedeemed         int64
}

// Rejections, counted where error responses are written. Package-level
// because httpErr is a plain function; one relay runs per process.
var rateLimited, overloaded, storageFull atomic.Int64

func countRejection(status int) {
	switch status {
	case http.StatusTooManyRequests:
		rateLimited.Add(1)
	case http.StatusServiceUnavailable:
		overloaded.Add(1)
	case http.StatusInsufficientStorage:
		storageFull.Add(1)
	}
}

// fillStats adds the store's figures to st. It walks every room, which is
// cheap at the relay's room cap and meant for occasional calls.
func (s *Store) fillStats(st *Stats) {
	s.mu.Lock()
	defer s.mu.Unlock()
	now := s.now()
	for id, r := range s.rooms {
		if _, ok := s.liveLocked(id); !ok {
			continue
		}
		if r.closed {
			st.ClosedRooms++
			continue
		}
		st.Rooms++
		st.Messages += len(r.messages)
		if len(r.messages) == 0 {
			st.EmptyRooms++
		} else if now.Sub(r.lastPost) < ActiveWindow {
			st.ActiveRooms++
		}
	}
	for id := range s.closed {
		if _, ok := s.tombstoneLocked(id); ok {
			st.ClosedRooms++
		}
	}
	st.Bytes = s.totalBytes
	st.Invites = len(s.invites)
	c := s.counts
	st.RoomsCreated, st.RoomsClosed, st.RoomsExpired = c.roomsCreated, c.roomsClosed, c.roomsExpired
	st.MessagesPosted, st.BytesPosted = c.messagesPosted, c.bytesPosted
	st.InvitesCreated, st.InvitesRedeemed = c.invitesCreated, c.invitesRedeemed
}

// Stats snapshots the relay's aggregate counters.
func (s *Server) Stats() Stats {
	now := time.Now()
	st := Stats{Time: now.UTC().Truncate(time.Second), Version: s.opts.Version, UptimeSeconds: int64(now.Sub(s.started).Seconds())}
	s.store.fillStats(&st)
	st.OpenReads = int(s.allLists.Load())
	st.HostedGrants = s.remote.Grants()
	st.HostedSess = s.remote.Sessions()
	st.Replays = s.replays.Len()
	st.RateLimited, st.Overloaded, st.StorageFull = rateLimited.Load(), overloaded.Load(), storageFull.Load()
	return st
}

// StatsHandler serves Stats as JSON. Mount it only on a private listener
// (see seitan serve --stats-addr), never on the public mux.
func (s *Server) StatsHandler() http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet {
			httpErr(w, http.StatusMethodNotAllowed, "GET only")
			return
		}
		writeJSON(w, http.StatusOK, s.Stats())
	})
}
