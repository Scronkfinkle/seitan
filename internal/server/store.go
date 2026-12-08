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
	ErrCloseRateLimited      = errors.New("too many wrong close passwords from your network; try again later")

	// ErrTooManyWaiters: the room already has MaxWaitersPerRoom long-polls.
	ErrTooManyWaiters = errors.New("too many clients waiting on this room; try again shortly")
)

// List responses are capped; clients page with after = the last seq.
const (
	MaxListMessages = protocol.MaxListMessages
	MaxListBytes    = protocol.MaxListBytes
)

// Close-password guessing limits. Failures are counted per (room, client
// network) so one participant can't lock the password holder out:
//
//   - Each client gets CloseFreeFailures wrong tries, then is locked out of
//     closing for CloseLockoutBase, doubling with every further failure up to
//     CloseLockoutMax. While locked out even the right token is refused
//     (otherwise the lockout wouldn't slow guessing), but only for that client.
//   - A client's record is forgotten CloseFailForget after its last failure
//     once any lockout has run out.
//   - Room-wide, CloseFailCeiling failures within CloseCeilingWindow mean the
//     room is under distributed guessing: from then on there are no free tries,
//     so every new client is locked out at its first wrong guess. The right
//     token from a client without its own lockout still works.
//   - At most CloseFailClients clients are tracked per room. Past that, new
//     clients share one record (so a swarm can't evict its own lockouts by
//     churning addresses); only then can others affect the holder.
const (
	CloseFreeFailures  = 5
	CloseLockoutBase   = time.Minute
	CloseLockoutMax    = 24 * time.Hour
	CloseFailForget    = 24 * time.Hour
	CloseFailCeiling   = 50
	CloseCeilingWindow = time.Hour
	CloseFailClients   = 256
)

// closeOverflow is the shared record for clients beyond CloseFailClients.
const closeOverflow = "\x00overflow"

type Limits struct {
	MaxRooms           int
	MaxMessagesPerRoom int
	MaxRoomBytes       int
	// MaxTotalBytes caps all rooms' ciphertext together. Rooms live in
	// memory, and Go's heap can reach about twice the live data, so keep it
	// well under the process's memory budget (and set GOMEMLIMIT).
	MaxTotalBytes int
	DefaultTTL    time.Duration
	MaxTTL        time.Duration
	// MaxWaitersPerRoom caps simultaneous long-polls blocked on one room
	// (every post wakes them all). Zero means the default.
	MaxWaitersPerRoom int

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
	MaxTotalBytes:      512 << 20,
	DefaultTTL:         8 * time.Hour,
	MaxTTL:             8 * time.Hour,
	MaxWaitersPerRoom:  100,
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
	// closeFails are the room's recent wrong close-password attempts (at most
	// CloseFailCeiling); closeClients tracks them per client network.
	closeFails   []time.Time
	closeClients map[string]*closeFail
	invites      map[string]struct{} // ids of this room's invites (incl. used ones)
	// notify is closed (and replaced) whenever a message arrives or the room
	// is closed or goes away, waking every long-poller.
	notify chan struct{}
	// waiters counts long-polls currently blocked on notify.
	waiters int
	// lastPost is when the latest message arrived (zero: none yet).
	lastPost time.Time
}

// closeFail is one client's close-password failure record in one room.
type closeFail struct {
	fails int
	last  time.Time // latest failure
	until time.Time // locked out before this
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
	counts     storeCounts // cumulative since start, for Stats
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
	if l.MaxWaitersPerRoom == 0 {
		l.MaxWaitersPerRoom = DefaultLimits.MaxWaitersPerRoom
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
	s.counts.roomsCreated++
	s.rooms[id] = &room{tokenHash: tokenHash, closeHash: closeHash, expiresAt: expiresAt, invites: map[string]struct{}{}, notify: make(chan struct{})}
	return protocol.RoomInfo{ID: id, ExpiresAt: expiresAt, NeverExpires: expiresAt.IsZero()}, nil
}

// authLocked returns the room if it exists, is live, and the token matches.
// For a deleted room it returns ErrClosed only if the token matches; a wrong
// token gets the same answer as for a room that never existed. Rooms kept
// readable after closing are returned normally with r.closed set.
//
// The token is hashed up front, whether or not the room exists, so response
// time doesn't reveal which room ids are live.
func (s *Store) authLocked(id, token string) (*room, error) {
	h := protocol.HashToken(token)
	r, ok := s.liveLocked(id)
	if !ok {
		if t, ok := s.tombstoneLocked(id); ok && hashMatches(t.tokenHash, h) {
			return nil, ErrClosed
		}
		return nil, ErrNotFound
	}
	if !hashMatches(r.tokenHash, h) {
		return nil, ErrForbidden
	}
	return r, nil
}

func tokenMatches(hash, token string) bool { return hashMatches(hash, protocol.HashToken(token)) }

func hashMatches(a, b string) bool { return subtle.ConstantTimeCompare([]byte(a), []byte(b)) == 1 }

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
		s.counts.roomsExpired++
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
	r.lastPost = s.now()
	s.totalBytes += n
	s.counts.messagesPosted++
	s.counts.bytesPosted += int64(n)
	s.wakeLocked(r)
	return seq, nil
}

func (s *Store) wakeLocked(r *room) {
	close(r.notify)
	r.notify = make(chan struct{})
}

// List returns messages with seq > after: at most MaxListMessages of them,
// and past the first, no more than MaxListBytes of ciphertext. More is set
// when it stopped early; callers wanting everything ask again with after =
// the last seq. If there are no messages and wait > 0, it blocks until one
// arrives, the room closes or disappears, wait elapses, or done fires.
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
		msgs, more := page(r.messages, max(after, 0))
		closed := r.closed // read under the lock; Delete may flip it concurrently
		resp := protocol.ListResponse{Messages: msgs, ExpiresAt: r.expiresAt, NeverExpires: r.expiresAt.IsZero(), Closed: closed, CloseProtected: r.closeHash != "", More: more}
		if closed && len(msgs) == 0 {
			s.mu.Unlock()
			return protocol.ListResponse{}, ErrClosed
		}
		if len(msgs) > 0 || wait <= 0 {
			s.mu.Unlock()
			return resp, nil
		}
		if r.waiters >= s.limits.MaxWaitersPerRoom {
			s.mu.Unlock()
			return protocol.ListResponse{}, ErrTooManyWaiters
		}
		r.waiters++
		notify := r.notify
		s.mu.Unlock()

		var stop error
		select {
		case <-notify: // new message, or room closed/gone; loop to find out which
		case <-timeout:
			stop = errTimeout
		case <-done:
			stop = errors.New("client gone")
		}
		s.mu.Lock()
		r.waiters--
		s.mu.Unlock()
		if stop == errTimeout {
			return resp, nil
		}
		if stop != nil {
			return resp, stop
		}
	}
}

var errTimeout = errors.New("timeout")

// page copies one list response's worth of messages after seq `after`.
func page(all []protocol.StoredMessage, after int64) ([]protocol.StoredMessage, bool) {
	if after >= int64(len(all)) {
		return []protocol.StoredMessage{}, false
	}
	rest := all[after:]
	n, size := 0, 0
	for n < len(rest) && n < MaxListMessages {
		size += len(rest[n].Ciphertext)
		if n > 0 && size > MaxListBytes {
			break
		}
		n++
	}
	return slices.Clone(rest[:n]), n < len(rest)
}

// Delete closes a room. By default the room and its messages are deleted and
// a tombstone is left; with KeepClosed the room becomes read-only instead.
// A room created with a close hash also needs the matching closeToken.
// Wrong close tokens are rate limited per client (see CloseFreeFailures);
// Delete counts them all as one anonymous client, DeleteFrom by caller.
func (s *Store) Delete(id, token, closeToken string) error {
	return s.DeleteFrom(id, token, closeToken, "")
}

// DeleteFrom is Delete for a caller identified by client (a rate-limit key
// such as ratelimit.ClientIP).
func (s *Store) DeleteFrom(id, token, closeToken, client string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	r, err := s.authLocked(id, token)
	if err != nil {
		return err
	}
	if r.closed {
		return ErrClosed
	}
	if err := s.checkCloseLocked(r, closeToken, client); err != nil {
		return err
	}
	s.counts.roomsClosed++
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

// checkCloseLocked enforces a room's close password, if it has one, with the
// per-client backoff described at CloseFreeFailures. While a client is
// locked out even its right token is refused, so the limit can't be bypassed
// by guessing faster; other clients are unaffected.
func (s *Store) checkCloseLocked(r *room, closeToken, client string) error {
	if r.closeHash == "" {
		return nil
	}
	if closeToken == "" {
		return ErrClosePasswordRequired
	}
	now := s.now()
	r.closeFails = slices.DeleteFunc(r.closeFails, func(t time.Time) bool { return !now.Before(t.Add(CloseCeilingWindow)) })
	for k, c := range r.closeClients {
		if !now.Before(c.until) && !now.Before(c.last.Add(CloseFailForget)) {
			delete(r.closeClients, k)
		}
	}
	c := r.closeClients[client]
	if c == nil && len(r.closeClients) >= CloseFailClients {
		client = closeOverflow
		c = r.closeClients[client]
	}
	if c != nil && now.Before(c.until) {
		return ErrCloseRateLimited
	}
	if tokenMatches(r.closeHash, closeToken) {
		return nil
	}

	r.closeFails = append(r.closeFails, now)
	if len(r.closeFails) > CloseFailCeiling {
		r.closeFails = slices.Delete(r.closeFails, 0, len(r.closeFails)-CloseFailCeiling)
	}
	if c == nil {
		if r.closeClients == nil {
			r.closeClients = map[string]*closeFail{}
		}
		c = &closeFail{}
		r.closeClients[client] = c
	}
	c.fails++
	c.last = now
	free := CloseFreeFailures
	if len(r.closeFails) >= CloseFailCeiling {
		free = 0 // distributed guessing: no free tries for anyone
	}
	if over := c.fails - free; over > 0 {
		lock := CloseLockoutMax
		if over <= 20 {
			lock = min(CloseLockoutBase<<(over-1), CloseLockoutMax)
		}
		c.until = now.Add(lock)
	}
	return ErrWrongClosePassword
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
	s.counts.invitesCreated++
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
	s.counts.invitesRedeemed++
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
