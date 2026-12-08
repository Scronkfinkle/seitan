package server

import (
	"crypto/subtle"
	"errors"
	"sync"
	"time"

	"seitan.chat/internal/protocol"
)

// Rooms live only in memory. That is deliberate: a restart wipes everything,
// and nothing is ever written to disk.

var (
	ErrNotFound  = errors.New("room not found")
	ErrExists    = errors.New("room already exists")
	ErrForbidden = errors.New("bad access token")
	ErrFull      = errors.New("capacity exceeded")
	// ErrClosed is returned, only to holders of the right token, for a room
	// that a participant closed before it expired.
	ErrClosed = protocol.ErrRoomClosed
	// ErrNoExpiryDisabled rejects TTLNever on servers without AllowNoExpiry.
	ErrNoExpiryDisabled = errors.New("this server does not allow rooms without expiry")
)

type Limits struct {
	MaxRooms           int
	MaxMessagesPerRoom int
	MaxRoomBytes       int
	MaxTotalBytes      int
	DefaultTTL         time.Duration
	MaxTTL             time.Duration

	// AllowNoExpiry lets clients create rooms that never expire
	// (ttl_seconds = protocol.TTLNever). Off on the public relay.
	AllowNoExpiry bool
	// KeepClosed makes closing a room read-only instead of deleting it: the
	// history stays readable until the room expires (forever with no expiry)
	// and new posts are refused. Off on the public relay.
	KeepClosed bool
}

var DefaultLimits = Limits{
	MaxRooms:           10_000,
	MaxMessagesPerRoom: 5_000,
	MaxRoomBytes:       32 << 20,
	MaxTotalBytes:      1 << 30,
	DefaultTTL:         24 * time.Hour,
	MaxTTL:             7 * 24 * time.Hour,
}

type room struct {
	tokenHash string
	expiresAt time.Time // zero = never expires
	messages  []protocol.StoredMessage
	bytes     int
	closed    bool // only with Limits.KeepClosed
	// notify is closed (and replaced) whenever a message arrives or the room
	// is closed or goes away, waking every long-poller.
	notify chan struct{}
}

// tombstone remembers a deleted room until its original expiry so other
// participants learn it was closed (not expired or mistyped) and the id
// can't be recreated. It holds no messages and doesn't count toward limits.
type tombstone struct {
	tokenHash string
	closedAt  time.Time
	expiresAt time.Time // zero = never expires
}

type Store struct {
	mu         sync.Mutex
	rooms      map[string]*room
	closed     map[string]tombstone
	totalBytes int
	limits     Limits
	now        func() time.Time
}

func NewStore(l Limits) *Store {
	return &Store{rooms: map[string]*room{}, closed: map[string]tombstone{}, limits: l, now: time.Now}
}

func (s *Store) Limits() Limits { return s.limits }

// expired reports whether a deadline has passed; the zero time never expires.
func (s *Store) expired(at time.Time) bool {
	return !at.IsZero() && !s.now().Before(at)
}

// Create makes a room. ttl == 0 uses the default, ttl < 0 means never expire
// (only if AllowNoExpiry), and positive values are capped at MaxTTL.
func (s *Store) Create(id, tokenHash string, ttl time.Duration) (protocol.RoomInfo, error) {
	var expiresAt time.Time
	switch {
	case ttl < 0:
		if !s.limits.AllowNoExpiry {
			return protocol.RoomInfo{}, ErrNoExpiryDisabled
		}
	case ttl == 0:
		ttl = s.limits.DefaultTTL
		fallthrough
	default:
		expiresAt = s.now().Add(min(ttl, s.limits.MaxTTL)).UTC()
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if _, ok := s.liveLocked(id); ok {
		return protocol.RoomInfo{}, ErrExists
	}
	if _, ok := s.tombstoneLocked(id); ok {
		return protocol.RoomInfo{}, ErrExists
	}
	if len(s.rooms) >= s.limits.MaxRooms {
		return protocol.RoomInfo{}, ErrFull
	}
	s.rooms[id] = &room{tokenHash: tokenHash, expiresAt: expiresAt, notify: make(chan struct{})}
	return protocol.RoomInfo{ID: id, ExpiresAt: expiresAt, NeverExpires: expiresAt.IsZero()}, nil
}

// authLocked returns the room if it exists, is live, and the token matches.
// For a deleted room it returns ErrClosed only if the token matches; a wrong
// token gets the same answer as for a room that never existed. Rooms kept
// readable after closing are returned normally with r.closed set.
func (s *Store) authLocked(id, token string) (*room, error) {
	r, ok := s.liveLocked(id)
	if !ok {
		if t, ok := s.tombstoneLocked(id); ok && tokenMatches(t.tokenHash, token) {
			return nil, ErrClosed
		}
		return nil, ErrNotFound
	}
	if !tokenMatches(r.tokenHash, token) {
		return nil, ErrForbidden
	}
	return r, nil
}

func tokenMatches(hash, token string) bool {
	return subtle.ConstantTimeCompare([]byte(hash), []byte(protocol.HashToken(token))) == 1
}

func (s *Store) tombstoneLocked(id string) (tombstone, bool) {
	t, ok := s.closed[id]
	if !ok {
		return tombstone{}, false
	}
	if s.expired(t.expiresAt) {
		delete(s.closed, id)
		return tombstone{}, false
	}
	return t, true
}

func (s *Store) liveLocked(id string) (*room, bool) {
	r, ok := s.rooms[id]
	if !ok {
		return nil, false
	}
	if s.expired(r.expiresAt) {
		s.deleteLocked(id, r)
		return nil, false
	}
	return r, true
}

func (s *Store) deleteLocked(id string, r *room) {
	s.totalBytes -= r.bytes
	delete(s.rooms, id)
	close(r.notify)
}

func (s *Store) Post(id, token, ct string) (int64, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	r, err := s.authLocked(id, token)
	if err != nil {
		return 0, err
	}
	if r.closed {
		return 0, ErrClosed
	}
	n := len(ct)
	if len(r.messages) >= s.limits.MaxMessagesPerRoom || r.bytes+n > s.limits.MaxRoomBytes || s.totalBytes+n > s.limits.MaxTotalBytes {
		return 0, ErrFull
	}
	seq := int64(len(r.messages) + 1)
	r.messages = append(r.messages, protocol.StoredMessage{Seq: seq, Ciphertext: ct, ReceivedAt: s.now().UTC()})
	r.bytes += n
	s.totalBytes += n
	s.wakeLocked(r)
	return seq, nil
}

func (s *Store) wakeLocked(r *room) {
	close(r.notify)
	r.notify = make(chan struct{})
}

// List returns messages with seq > after. If there are none and wait > 0, it
// blocks until one arrives, the room closes or disappears, wait elapses, or
// done fires.
//
// For a room kept readable after closing (KeepClosed), remaining history is
// returned with Closed set; once the caller has caught up, it gets ErrClosed,
// exactly like a deleted room, so clients need no special case.
func (s *Store) List(id, token string, after int64, wait time.Duration, done <-chan struct{}) (protocol.ListResponse, error) {
	var timeout <-chan time.Time
	if wait > 0 {
		t := time.NewTimer(wait)
		defer t.Stop()
		timeout = t.C
	}
	for {
		s.mu.Lock()
		r, err := s.authLocked(id, token)
		if err != nil {
			s.mu.Unlock()
			return protocol.ListResponse{}, err
		}
		after = max(after, 0)
		msgs := []protocol.StoredMessage{}
		if after < int64(len(r.messages)) {
			msgs = append(msgs, r.messages[after:]...)
		}
		closed := r.closed // read under the lock; Delete may flip it concurrently
		resp := protocol.ListResponse{Messages: msgs, ExpiresAt: r.expiresAt, NeverExpires: r.expiresAt.IsZero(), Closed: closed}
		notify := r.notify
		s.mu.Unlock()

		if closed && len(msgs) == 0 {
			return protocol.ListResponse{}, ErrClosed
		}
		if len(msgs) > 0 || wait <= 0 {
			return resp, nil
		}
		select {
		case <-notify: // new message, or room closed/gone; loop to find out which
		case <-timeout:
			return resp, nil
		case <-done:
			return resp, errors.New("client gone")
		}
	}
}

// Delete closes a room. By default the room and its messages are deleted and
// a tombstone is left; with KeepClosed the room becomes read-only instead.
func (s *Store) Delete(id, token string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	r, err := s.authLocked(id, token)
	if err != nil {
		return err
	}
	if r.closed {
		return ErrClosed
	}
	if s.limits.KeepClosed {
		r.closed = true
		s.wakeLocked(r)
		return nil
	}
	s.deleteLocked(id, r)
	s.closed[id] = tombstone{tokenHash: r.tokenHash, closedAt: s.now().UTC(), expiresAt: r.expiresAt}
	return nil
}

// Sweep drops expired rooms and tombstones. Run periodically.
func (s *Store) Sweep() {
	s.mu.Lock()
	defer s.mu.Unlock()
	for id := range s.rooms {
		s.liveLocked(id)
	}
	for id := range s.closed {
		s.tombstoneLocked(id)
	}
}
