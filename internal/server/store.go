package server

import (
	"crypto/subtle"
	"errors"
	"slices"
	"strings"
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

	ErrInviteNotFound = protocol.ErrInviteNotFound
	ErrInviteUsed     = protocol.ErrInviteUsed
	ErrTooManyInvites = errors.New("too many open invites for this room; wait for some to expire")
	ErrBadInvite      = errors.New("invalid invite")

	// Close-password failures; only reachable with the right access token.
	ErrClosePasswordRequired = protocol.ErrClosePasswordRequired
	ErrWrongClosePassword    = protocol.ErrWrongClosePassword
	ErrCloseRateLimited      = errors.New("too many wrong close passwords; try again later")
)

// Failed close-password attempts allowed per room within CloseFailureWindow,
// so participants can't guess the password online.
const (
	MaxCloseFailures   = 10
	CloseFailureWindow = 10 * time.Minute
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

	// MaxInvitesPerRoom caps a room's unused, unexpired invites;
	// MaxInvites caps all invite records (including used ones) on the relay.
	// Zero means the default.
	MaxInvitesPerRoom int
	MaxInvites        int
}

var DefaultLimits = Limits{
	MaxRooms:           10_000,
	MaxMessagesPerRoom: 5_000,
	MaxRoomBytes:       32 << 20,
	MaxTotalBytes:      1 << 30,
	DefaultTTL:         24 * time.Hour,
	MaxTTL:             7 * 24 * time.Hour,
	MaxInvitesPerRoom:  100,
	MaxInvites:         100_000,
}

type room struct {
	tokenHash string
	expiresAt time.Time // zero = never expires
	messages  []protocol.StoredMessage
	bytes     int
	closed    bool   // only with Limits.KeepClosed
	closeHash string // HashToken(close token); "" = anyone with access can close
	// closeFails are recent wrong close-password attempts (rate limiting).
	closeFails []time.Time
	invites    map[string]struct{} // ids of this room's invites (incl. used ones)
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

// invite holds an encrypted room secret for redemption. Once its uses run
// out the ciphertext is dropped but the record stays, as a tombstone, until
// its original expiry so a late redeem learns it was already used.
type invite struct {
	roomID     string
	ciphertext string // "" once used up
	usesLeft   int
	used       int
	expiresAt  time.Time
}

type Store struct {
	mu         sync.Mutex
	rooms      map[string]*room
	closed     map[string]tombstone
	invites    map[string]*invite
	totalBytes int
	limits     Limits
	now        func() time.Time
}

func NewStore(l Limits) *Store {
	if l.MaxInvitesPerRoom == 0 {
		l.MaxInvitesPerRoom = DefaultLimits.MaxInvitesPerRoom
	}
	if l.MaxInvites == 0 {
		l.MaxInvites = DefaultLimits.MaxInvites
	}
	return &Store{rooms: map[string]*room{}, closed: map[string]tombstone{}, invites: map[string]*invite{}, limits: l, now: time.Now}
}

func (s *Store) Limits() Limits { return s.limits }

// expired reports whether a deadline has passed; the zero time never expires.
func (s *Store) expired(at time.Time) bool {
	return !at.IsZero() && !s.now().Before(at)
}

// Create makes a room. ttl == 0 uses the default, ttl < 0 means never expire
// (only if AllowNoExpiry), and positive values are capped at MaxTTL.
// closeHash, if not empty, is the hash of the room's close token: closing
// then requires that token.
func (s *Store) Create(id, tokenHash, closeHash string, ttl time.Duration) (protocol.RoomInfo, error) {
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
	s.rooms[id] = &room{tokenHash: tokenHash, closeHash: closeHash, expiresAt: expiresAt, invites: map[string]struct{}{}, notify: make(chan struct{})}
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
	s.dropInvitesLocked(r)
	close(r.notify)
}

// dropInvitesLocked deletes all of a room's invites, tombstones included:
// once the room is closed or gone, redeeming is just "not found".
func (s *Store) dropInvitesLocked(r *room) {
	for iid := range r.invites {
		delete(s.invites, iid)
	}
	clear(r.invites)
}

// CheckAccess reports whether token opens room id, with the same errors
// (and the same indistinguishability) as every other room operation. A room
// kept readable after closing (KeepClosed) passes.
func (s *Store) CheckAccess(id, token string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	_, err := s.authLocked(id, token)
	return err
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
		resp := protocol.ListResponse{Messages: msgs, ExpiresAt: r.expiresAt, NeverExpires: r.expiresAt.IsZero(), Closed: closed, CloseProtected: r.closeHash != ""}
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
// A room created with a close hash also needs the matching closeToken.
func (s *Store) Delete(id, token, closeToken string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	r, err := s.authLocked(id, token)
	if err != nil {
		return err
	}
	if r.closed {
		return ErrClosed
	}
	if err := s.checkCloseLocked(r, closeToken); err != nil {
		return err
	}
	if s.limits.KeepClosed {
		r.closed = true
		s.dropInvitesLocked(r)
		s.wakeLocked(r)
		return nil
	}
	s.deleteLocked(id, r)
	s.closed[id] = tombstone{tokenHash: r.tokenHash, closedAt: s.now().UTC(), expiresAt: r.expiresAt}
	return nil
}

// checkCloseLocked enforces a room's close password, if it has one. While
// the room is over its failure budget even the right token is refused, so
// the limit can't be bypassed by guessing faster.
func (s *Store) checkCloseLocked(r *room, closeToken string) error {
	if r.closeHash == "" {
		return nil
	}
	if closeToken == "" {
		return ErrClosePasswordRequired
	}
	now := s.now()
	r.closeFails = slices.DeleteFunc(r.closeFails, func(t time.Time) bool { return !now.Before(t.Add(CloseFailureWindow)) })
	if len(r.closeFails) >= MaxCloseFailures {
		return ErrCloseRateLimited
	}
	if !tokenMatches(r.closeHash, closeToken) {
		r.closeFails = append(r.closeFails, now)
		return ErrWrongClosePassword
	}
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
	for iid := range s.invites {
		s.inviteLocked(iid)
	}
}

// inviteLocked returns an unexpired invite record (possibly used up) whose
// room is still open, deleting it otherwise.
func (s *Store) inviteLocked(iid string) (*invite, bool) {
	inv, ok := s.invites[iid]
	if !ok {
		return nil, false
	}
	r, live := s.liveLocked(inv.roomID) // may delete the room, and with it the invite
	if !live || r.closed || s.expired(inv.expiresAt) {
		delete(s.invites, iid)
		if live {
			delete(r.invites, iid)
		}
		return nil, false
	}
	return inv, true
}

// CreateInvite stores an encrypted room secret under a fresh invite id.
// ttl <= 0 uses protocol.DefaultInviteTTL; it is capped at MaxInviteTTL and
// at the room's own expiry. uses == 0 means 1.
func (s *Store) CreateInvite(roomID, token, inviteID, ciphertext string, ttl time.Duration, uses int) (protocol.InviteInfo, error) {
	if uses == 0 {
		uses = 1
	}
	if uses < 0 || uses > protocol.MaxInviteUses || ttl < 0 {
		return protocol.InviteInfo{}, ErrBadInvite
	}
	if ttl == 0 {
		ttl = protocol.DefaultInviteTTL
	}
	ttl = min(ttl, protocol.MaxInviteTTL)
	s.mu.Lock()
	defer s.mu.Unlock()
	r, err := s.authLocked(roomID, token)
	if err != nil {
		return protocol.InviteInfo{}, err
	}
	if r.closed {
		return protocol.InviteInfo{}, ErrClosed
	}
	if _, ok := s.invites[inviteID]; ok {
		return protocol.InviteInfo{}, ErrExists
	}
	open := 0
	for iid := range r.invites {
		if inv, ok := s.inviteLocked(iid); ok && inv.usesLeft > 0 {
			open++
		}
	}
	if open >= s.limits.MaxInvitesPerRoom {
		return protocol.InviteInfo{}, ErrTooManyInvites
	}
	if len(s.invites) >= s.limits.MaxInvites {
		return protocol.InviteInfo{}, ErrFull
	}
	expiresAt := s.now().Add(ttl).UTC()
	if !r.expiresAt.IsZero() && r.expiresAt.Before(expiresAt) {
		expiresAt = r.expiresAt
	}
	inv := &invite{roomID: roomID, ciphertext: ciphertext, usesLeft: uses, expiresAt: expiresAt}
	s.invites[inviteID] = inv
	r.invites[inviteID] = struct{}{}
	return inv.info(inviteID), nil
}

func (inv *invite) info(id string) protocol.InviteInfo {
	return protocol.InviteInfo{InviteID: id, UsesLeft: inv.usesLeft, Used: inv.used, ExpiresAt: inv.expiresAt}
}

// RedeemInvite spends one use of an invite and returns its ciphertext.
// Knowing the id implies knowing the invite secret, so no token is needed.
func (s *Store) RedeemInvite(inviteID string) (string, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	inv, ok := s.inviteLocked(inviteID)
	if !ok {
		return "", ErrInviteNotFound
	}
	if inv.usesLeft == 0 {
		return "", ErrInviteUsed
	}
	ct := inv.ciphertext
	inv.usesLeft--
	inv.used++
	if inv.usesLeft == 0 {
		inv.ciphertext = "" // the invite itself is gone; only the tombstone remains
	}
	return ct, nil
}

// Invites lists a room's unexpired invites, used ones included, soonest
// expiry first.
func (s *Store) Invites(roomID, token string) ([]protocol.InviteInfo, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	r, err := s.authLocked(roomID, token)
	if err != nil {
		return nil, err
	}
	out := []protocol.InviteInfo{}
	for iid := range r.invites {
		if inv, ok := s.inviteLocked(iid); ok {
			out = append(out, inv.info(iid))
		}
	}
	slices.SortFunc(out, func(a, b protocol.InviteInfo) int {
		if c := a.ExpiresAt.Compare(b.ExpiresAt); c != 0 {
			return c
		}
		return strings.Compare(a.InviteID, b.InviteID)
	})
	return out, nil
}
