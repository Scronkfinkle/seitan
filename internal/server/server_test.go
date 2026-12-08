package server_test

import (
	"context"
	"errors"
	"net/http/httptest"
	"testing"
	"time"

	"seitan.chat/internal/client"
	"seitan.chat/internal/protocol"
	"seitan.chat/internal/server"
)

func setup(t *testing.T, l server.Limits) (*httptest.Server, func(name string) *client.Conn, protocol.Secret) {
	t.Helper()
	s, err := server.New(server.Options{Limits: l})
	if err != nil {
		t.Fatal(err)
	}
	ts := httptest.NewServer(s.Handler())
	t.Cleanup(ts.Close)
	secret, _ := protocol.NewSecret()
	mk := func(name string) *client.Conn {
		return &client.Conn{Server: ts.URL, Secret: secret, Name: name, SenderID: protocol.NewSenderID(), HTTP: ts.Client()}
	}
	if _, err := mk("creator").Create(context.Background(), time.Hour, ""); err != nil {
		t.Fatal(err)
	}
	return ts, mk, secret
}

func TestConversation(t *testing.T) {
	ctx := context.Background()
	_, mk, _ := setup(t, server.DefaultLimits)
	alice, bob := mk("alice"), mk("bob")

	// Bob waits; Alice posts; Bob wakes with Alice's message.
	type result struct {
		msgs []client.Message
		err  error
	}
	done := make(chan result)
	go func() {
		msgs, _, err := bob.WaitOthers(ctx, 0, 10*time.Second)
		done <- result{msgs, err}
	}()
	time.Sleep(100 * time.Millisecond)
	if _, err := alice.Post(ctx, "hello bob"); err != nil {
		t.Fatal(err)
	}
	select {
	case r := <-done:
		if r.err != nil || len(r.msgs) != 1 || r.msgs[0].Body != "hello bob" || r.msgs[0].From != "alice" || r.msgs[0].Mine {
			t.Fatalf("bob got %+v, %v", r.msgs, r.err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("long poll did not wake")
	}

	// Alice's own message doesn't satisfy her wait.
	start := time.Now()
	msgs, cursor, err := alice.WaitOthers(ctx, 0, 2*time.Second)
	if err != nil || len(client.Others(msgs)) != 0 || cursor != 1 || time.Since(start) < time.Second {
		t.Fatalf("alice wait: %+v cursor=%d err=%v", msgs, cursor, err)
	}
}

func TestWrongKeyLooksLikeMissingRoom(t *testing.T) {
	ts, _, secret := setup(t, server.DefaultLimits)
	other, _ := protocol.NewSecret()
	// Right room id, wrong token: must be indistinguishable from a missing room.
	impostor := &client.Conn{Server: ts.URL, Secret: other, HTTP: ts.Client()}
	if _, _, err := impostor.List(context.Background(), 0, 0); !errors.Is(err, client.ErrGone) {
		t.Fatalf("got %v", err)
	}
	_ = secret
}

func TestCloseWakesWaitersAndDeletes(t *testing.T) {
	ctx := context.Background()
	ts, mk, _ := setup(t, server.DefaultLimits)
	a, b := mk("a"), mk("b")
	errc := make(chan error)
	go func() {
		_, _, err := b.WaitOthers(ctx, 0, 10*time.Second)
		errc <- err
	}()
	time.Sleep(100 * time.Millisecond)
	if err := a.Close(ctx, ""); err != nil {
		t.Fatal(err)
	}
	select {
	case err := <-errc:
		if !errors.Is(err, client.ErrClosed) {
			t.Fatalf("waiter got %v, want ErrClosed", err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("waiter not woken by close")
	}
	// Other participants (and the closer) learn it was closed: 410.
	if _, err := a.Post(ctx, "x"); !errors.Is(err, client.ErrClosed) {
		t.Fatalf("post after close: %v", err)
	}
	if _, _, err := b.List(ctx, 0, 0); !errors.Is(err, client.ErrClosed) {
		t.Fatalf("list after close: %v", err)
	}
	if err := b.Close(ctx, ""); !errors.Is(err, client.ErrClosed) {
		t.Fatalf("second close: %v", err)
	}
	// A wrong token still can't tell the room ever existed: 404.
	other, _ := protocol.NewSecret()
	impostor := &client.Conn{Server: ts.URL, Secret: other, HTTP: ts.Client()}
	if _, _, err := impostor.List(ctx, 0, 0); !errors.Is(err, client.ErrGone) {
		t.Fatalf("wrong token after close: %v", err)
	}
	// The closed id can't be recreated.
	if _, err := a.Create(ctx, time.Hour, ""); err == nil {
		t.Fatal("recreated a closed room")
	}
}

func TestTombstoneWrongTokenAndExpiry(t *testing.T) {
	st := server.NewStore(server.DefaultLimits)
	secret, _ := protocol.NewSecret()
	id, tok := secret.RoomID(), secret.AccessToken()
	if _, err := st.Create(id, protocol.HashToken(tok), "", 80*time.Millisecond); err != nil {
		t.Fatal(err)
	}
	if err := st.Delete(id, tok, ""); err != nil {
		t.Fatal(err)
	}
	if _, err := st.Post(id, tok, "ct"); !errors.Is(err, server.ErrClosed) {
		t.Fatalf("right token after close: %v", err)
	}
	// Wrong token on a closed room: same as a missing room, never ErrClosed.
	if _, err := st.Post(id, "wrong", "ct"); !errors.Is(err, server.ErrNotFound) {
		t.Fatalf("wrong token after close: %v", err)
	}
	if _, err := st.Create(id, protocol.HashToken(tok), "", time.Hour); !errors.Is(err, server.ErrExists) {
		t.Fatalf("recreate closed room: %v", err)
	}
	// After the room's original expiry the tombstone is swept.
	time.Sleep(100 * time.Millisecond)
	st.Sweep()
	if _, err := st.Post(id, tok, "ct"); !errors.Is(err, server.ErrNotFound) {
		t.Fatalf("after tombstone expiry: %v", err)
	}
}

func TestHSTS(t *testing.T) {
	ts, _, _ := setup(t, server.DefaultLimits)
	res, err := ts.Client().Get(ts.URL + "/healthz")
	if err != nil {
		t.Fatal(err)
	}
	res.Body.Close()
	if got := res.Header.Get("Strict-Transport-Security"); got != "max-age=31536000" {
		t.Fatalf("HSTS = %q", got)
	}
}

func TestLimitsAndDuplicateCreate(t *testing.T) {
	ctx := context.Background()
	l := server.DefaultLimits
	l.MaxMessagesPerRoom = 2
	_, mk, _ := setup(t, l)
	c := mk("c")
	if _, err := c.Create(ctx, time.Hour, ""); err == nil {
		t.Fatal("duplicate create succeeded")
	}
	c.Post(ctx, "1")
	c.Post(ctx, "2")
	if _, err := c.Post(ctx, "3"); err == nil {
		t.Fatal("message limit not enforced")
	}
}

func TestExpiry(t *testing.T) {
	st := server.NewStore(server.DefaultLimits)
	secret, _ := protocol.NewSecret()
	tok := secret.AccessToken()
	if _, err := st.Create(secret.RoomID(), protocol.HashToken(tok), "", 50*time.Millisecond); err != nil {
		t.Fatal(err)
	}
	if _, err := st.Post(secret.RoomID(), tok, "ct"); err != nil {
		t.Fatal(err)
	}
	time.Sleep(80 * time.Millisecond)
	if _, err := st.Post(secret.RoomID(), tok, "ct"); !errors.Is(err, server.ErrNotFound) {
		t.Fatalf("expired room still accepts posts: %v", err)
	}
}
