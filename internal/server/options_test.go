package server

import (
	"errors"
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

// Failed close-password attempts are forgotten after CloseFailureWindow.
func TestCloseFailureWindow(t *testing.T) {
	s := NewStore(DefaultLimits)
	advance := clock(s)
	sec, _ := protocol.NewSecret()
	id, tok := sec.RoomID(), sec.AccessToken()
	right := protocol.CloseToken("pw", id)
	if _, err := s.Create(id, protocol.HashToken(tok), protocol.HashToken(right), time.Hour); err != nil {
		t.Fatal(err)
	}
	for range MaxCloseFailures {
		if err := s.Delete(id, tok, "guess"); !errors.Is(err, ErrWrongClosePassword) {
			t.Fatalf("guess: %v", err)
		}
		advance(time.Second)
	}
	if err := s.Delete(id, tok, right); !errors.Is(err, ErrCloseRateLimited) {
		t.Fatalf("over budget: %v", err)
	}
	advance(CloseFailureWindow - 5*time.Second) // the first few failures age out
	if err := s.Delete(id, tok, "guess"); !errors.Is(err, ErrWrongClosePassword) {
		t.Fatalf("after window: %v", err)
	}
	if err := s.Delete(id, tok, right); err != nil {
		t.Fatalf("right token after window: %v", err)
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
