package server

import (
	"errors"
	"fmt"
	"testing"
	"time"

	"seitan.chat/internal/protocol"
)

func newRoom(t *testing.T, s *Store, ttl time.Duration) (id, tok string, info protocol.RoomInfo, err error) {
	t.Helper()
	sec, _ := protocol.NewSecret()
	tok = sec.AccessToken()
	info, err = s.Create(sec.RoomID(), protocol.HashToken(tok), "", ttl)
	return sec.RoomID(), tok, info, err
}

// clock lets tests move the store's time forward without sleeping.
func clock(s *Store) func(time.Duration) {
	now := time.Now()
	s.now = func() time.Time { return now }
	return func(d time.Duration) { now = now.Add(d) }
}

func protectedStoreRoom(t *testing.T, s *Store) (id, tok, right string) {
	t.Helper()
	sec, _ := protocol.NewSecret()
	id, tok = sec.RoomID(), sec.AccessToken()
	right = protocol.CloseToken("pw", id)
	if _, err := s.Create(id, protocol.HashToken(tok), protocol.HashToken(right), 7*24*time.Hour); err != nil {
		t.Fatal(err)
	}
	return id, tok, right
}

// Close-password failures back off exponentially per client, and a locked
// out client doesn't affect anyone else.
func TestCloseBackoffPerClient(t *testing.T) {
	s := NewStore(DefaultLimits)
	advance := clock(s)
	id, tok, right := protectedStoreRoom(t, s)
	for i := range CloseFreeFailures {
		if err := s.DeleteFrom(id, tok, "guess", "mallory"); !errors.Is(err, ErrWrongClosePassword) {
			t.Fatalf("free guess %d: %v", i, err)
		}
	}
	// The next failure locks mallory out for CloseLockoutBase, then 2x, 4x...
	lock := CloseLockoutBase
	for range 4 {
		if err := s.DeleteFrom(id, tok, "guess", "mallory"); !errors.Is(err, ErrWrongClosePassword) {
			t.Fatalf("guess: %v", err)
		}
		if err := s.DeleteFrom(id, tok, right, "mallory"); !errors.Is(err, ErrCloseRateLimited) {
			t.Fatalf("locked out, right token: %v", err)
		}
		advance(lock - time.Second)
		if err := s.DeleteFrom(id, tok, "guess", "mallory"); !errors.Is(err, ErrCloseRateLimited) {
			t.Fatalf("still locked out after %v: %v", lock-time.Second, err)
		}
		advance(time.Second)
		lock *= 2
	}
	// Meanwhile the holder, from elsewhere, is unaffected.
	if err := s.DeleteFrom(id, tok, right, "holder"); err != nil {
		t.Fatalf("holder: %v", err)
	}
}

// Many clients guessing (more than CloseFailCeiling failures within an hour)
// lose their free tries, but the right token from a client without its own
// lockout still closes the room.
func TestCloseCeilingKeepsRightTokenWorking(t *testing.T) {
	s := NewStore(DefaultLimits)
	clock(s)
	id, tok, right := protectedStoreRoom(t, s)
	if err := s.DeleteFrom(id, tok, "typo", "holder"); !errors.Is(err, ErrWrongClosePassword) {
		t.Fatal(err)
	}
	for i := range CloseFailCeiling {
		s.DeleteFrom(id, tok, "guess", fmt.Sprint("bot", i))
	}
	if err := s.DeleteFrom(id, tok, "guess", "fresh"); !errors.Is(err, ErrWrongClosePassword) {
		t.Fatalf("fresh guess: %v", err)
	}
	if err := s.DeleteFrom(id, tok, "guess", "fresh"); !errors.Is(err, ErrCloseRateLimited) {
		t.Fatalf("no free tries under attack: %v", err)
	}
	// The holder had typed it wrong once before; still allowed.
	if err := s.DeleteFrom(id, tok, right, "holder"); err != nil {
		t.Fatalf("holder under attack: %v", err)
	}
}

// A swarm of clients beyond CloseFailClients shares one record, so churning
// addresses can't evict their own lockouts.
func TestCloseClientsOverflow(t *testing.T) {
	l := DefaultLimits
	l.MaxTTL = 7 * 24 * time.Hour // outlive the forget window below
	s := NewStore(l)
	advance := clock(s)
	id, tok, right := protectedStoreRoom(t, s)
	for i := range CloseFailClients {
		s.DeleteFrom(id, tok, "guess", fmt.Sprint("bot", i))
		advance(time.Second)
	}
	s.DeleteFrom(id, tok, "guess", "extra-1") // ceiling reached: overflow record locks at once
	if err := s.DeleteFrom(id, tok, "guess", "extra-2"); !errors.Is(err, ErrCloseRateLimited) {
		t.Fatalf("overflow client: %v", err)
	}
	// A tracked client keeps its own record.
	if err := s.DeleteFrom(id, tok, right, fmt.Sprint("bot", CloseFailClients-1)); !errors.Is(err, ErrCloseRateLimited) {
		t.Fatalf("tracked locked client: %v", err)
	}
	// Records are forgotten once idle long enough.
	advance(CloseFailForget + CloseLockoutMax)
	if err := s.DeleteFrom(id, tok, right, "holder"); err != nil {
		t.Fatalf("after forgetting: %v", err)
	}
}

func TestNoExpiryOffByDefault(t *testing.T) {
	s := NewStore(DefaultLimits)
	if _, _, _, err := newRoom(t, s, -1); !errors.Is(err, ErrNoExpiryDisabled) {
		t.Fatalf("never-expiring room allowed by default: %v", err)
	}
	// Positive TTLs are still capped at MaxTTL.
	advance := clock(s)
	id, tok, _, err := newRoom(t, s, 365*24*time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	advance(DefaultLimits.MaxTTL + time.Second)
	if _, err := s.Post(id, tok, "x"); !errors.Is(err, ErrNotFound) {
		t.Fatalf("TTL not capped: %v", err)
	}
}

func TestNoExpiryWhenAllowed(t *testing.T) {
	l := DefaultLimits
	l.AllowNoExpiry = true
	s := NewStore(l)
	advance := clock(s)
	id, tok, info, err := newRoom(t, s, -1)
	if err != nil || !info.NeverExpires || !info.ExpiresAt.IsZero() {
		t.Fatalf("create: %+v %v", info, err)
	}
	advance(10 * 365 * 24 * time.Hour)
	s.Sweep()
	if _, err := s.Post(id, tok, "still here"); err != nil {
		t.Fatalf("never-expiring room expired: %v", err)
	}
	resp, err := s.List(id, tok, 0, 0, nil)
	if err != nil || !resp.NeverExpires || len(resp.Messages) != 1 {
		t.Fatalf("list: %+v %v", resp, err)
	}
	// Closing (default mode) leaves a tombstone that also never lapses.
	if err := s.Delete(id, tok, ""); err != nil {
		t.Fatal(err)
	}
	advance(10 * 365 * 24 * time.Hour)
	s.Sweep()
	if _, err := s.List(id, tok, 0, 0, nil); !errors.Is(err, ErrClosed) {
		t.Fatalf("tombstone of never-expiring room: %v", err)
	}
}

func TestKeepClosedOffByDefault(t *testing.T) {
	s := NewStore(DefaultLimits)
	id, tok, _, _ := newRoom(t, s, time.Hour)
	s.Post(id, tok, "m1")
	if err := s.Delete(id, tok, ""); err != nil {
		t.Fatal(err)
	}
	if _, err := s.List(id, tok, 0, 0, nil); !errors.Is(err, ErrClosed) {
		t.Fatalf("history readable after close without KeepClosed: %v", err)
	}
	if s.totalBytes != 0 {
		t.Fatalf("messages not freed on close: %d bytes", s.totalBytes)
	}
}

func TestKeepClosed(t *testing.T) {
	l := DefaultLimits
	l.KeepClosed = true
	s := NewStore(l)
	advance := clock(s)
	id, tok, _, _ := newRoom(t, s, time.Hour)
	s.Post(id, tok, "m1")
	s.Post(id, tok, "m2")

	// A waiter that has read everything is woken by the close and told so.
	errc := make(chan error, 1)
	go func() {
		_, err := s.List(id, tok, 2, 10*time.Second, nil)
		errc <- err
	}()
	time.Sleep(50 * time.Millisecond)
	if err := s.Delete(id, tok, ""); err != nil {
		t.Fatal(err)
	}
	select {
	case err := <-errc:
		if !errors.Is(err, ErrClosed) {
			t.Fatalf("waiter got %v", err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("waiter not woken by close")
	}

	// History stays readable, flagged closed; caught-up readers get ErrClosed.
	resp, err := s.List(id, tok, 0, 0, nil)
	if err != nil || !resp.Closed || len(resp.Messages) != 2 {
		t.Fatalf("history after close: %+v %v", resp, err)
	}
	if _, err := s.List(id, tok, 2, 0, nil); !errors.Is(err, ErrClosed) {
		t.Fatalf("caught-up reader: %v", err)
	}
	if _, err := s.Post(id, tok, "m3"); !errors.Is(err, ErrClosed) {
		t.Fatalf("post to closed room: %v", err)
	}
	if err := s.Delete(id, tok, ""); !errors.Is(err, ErrClosed) {
		t.Fatalf("second close: %v", err)
	}
	// Wrong token still can't tell the room exists.
	other, _ := protocol.NewSecret()
	if _, err := s.List(id, other.AccessToken(), 0, 0, nil); !errors.Is(err, ErrForbidden) {
		t.Fatalf("wrong token: %v", err)
	}
	// The closed room is still dropped at its expiry.
	advance(time.Hour + time.Second)
	s.Sweep()
	if _, err := s.List(id, tok, 0, 0, nil); !errors.Is(err, ErrNotFound) {
		t.Fatalf("closed room outlived its expiry: %v", err)
	}
}
