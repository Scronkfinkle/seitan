package server

import (
	"crypto/subtle"
	"errors"
	"sync"
	"time"

	"seitan/internal/protocol"
)

// Rooms live only in memory. That is deliberate: a restart wipes everything,
// and nothing is ever written to disk.

var (
	ErrNotFound  = errors.New("room not found")
	ErrExists    = errors.New("room already exists")
	ErrForbidden = errors.New("bad access token")
	ErrFull      = errors.New("capacity exceeded")
	// ErrClosed is returned, only to holders of the right token, for a room
	// that a participant deleted before it expired.
	ErrClosed = errors.New("room was closed by a participant")
)

type Limits struct {
	MaxRooms           int
	MaxMessagesPerRoom int
	MaxRoomBytes       int
	MaxTotalBytes      int
	DefaultTTL         time.Duration
	MaxTTL             time.Duration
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
	expiresAt time.Time
	messages  []protocol.StoredMessage
	bytes     int
	// notify is closed (and replaced) whenever a message arrives or the room
	// goes away, waking every long-poller.
	notify chan struct{}
}

// tombstone remembers a closed room until its original expiry so other
// participants learn it was closed (not expired or mistyped) and the id
// can't be recreated. It holds no messages and doesn't count toward limits.
type tombstone struct {
	tokenHash string
	closedAt  time.Time
	expiresAt time.Time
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

func (s *Store) Create(id, tokenHash string, ttl time.Duration) (protocol.RoomInfo, error) {
	if ttl <= 0 {
		ttl = s.limits.DefaultTTL
	}
	ttl = min(ttl, s.limits.MaxTTL)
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
	r := &room{tokenHash: tokenHash, expiresAt: s.now().Add(ttl).UTC(), notify: make(chan struct{})}
	s.rooms[id] = r
	return protocol.RoomInfo{ID: id, ExpiresAt: r.expiresAt}, nil
}

// authLocked returns the room if it exists, is live, and the token matches.
// For a closed room it returns ErrClosed only if the token matches; a wrong
// token gets the same answer as for a room that never existed.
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
	if !s.now().Before(t.expiresAt) {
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
	if !s.now().Before(r.expiresAt) {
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
	n := len(ct)
	if len(r.messages) >= s.limits.MaxMessagesPerRoom || r.bytes+n > s.limits.MaxRoomBytes || s.totalBytes+n > s.limits.MaxTotalBytes {
		return 0, ErrFull
	}
	seq := int64(len(r.messages) + 1)
	r.messages = append(r.messages, protocol.StoredMessage{Seq: seq, Ciphertext: ct, ReceivedAt: s.now().UTC()})
	r.bytes += n
	s.totalBytes += n
	close(r.notify)
	r.notify = make(chan struct{})
	return seq, nil
}

// List returns messages with seq > after. If there are none and wait > 0, it
// blocks until one arrives, the room disappears, wait elapses, or done fires.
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
		var msgs []protocol.StoredMessage
		if after < int64(len(r.messages)) {
			msgs = append(msgs, r.messages[after:]...)
		}
		resp := protocol.ListResponse{Messages: msgs, ExpiresAt: r.expiresAt}
		notify := r.notify
		s.mu.Unlock()

		if len(msgs) > 0 || wait <= 0 {
			if resp.Messages == nil {
				resp.Messages = []protocol.StoredMessage{}
			}
			return resp, nil
		}
		select {
		case <-notify: // new message or room gone; loop to find out which
		case <-timeout:
			resp.Messages = []protocol.StoredMessage{}
			return resp, nil
		case <-done:
			return resp, errors.New("client gone")
		}
	}
}

func (s *Store) Delete(id, token string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	r, err := s.authLocked(id, token)
	if err != nil {
		return err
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
