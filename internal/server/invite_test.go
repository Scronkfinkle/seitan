package server_test

import (
	"context"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"seitan.chat/internal/client"
	"seitan.chat/internal/protocol"
	"seitan.chat/internal/server"
)

func redeem(t *testing.T, ts *httptest.Server, link string) (protocol.Secret, error) {
	t.Helper()
	srv, k, err := protocol.ParseInviteLink(link)
	if err != nil {
		t.Fatal(err)
	}
	if srv != ts.URL {
		t.Fatalf("invite server %q, want %q", srv, ts.URL)
	}
	return client.Redeem(context.Background(), ts.Client(), srv, k)
}

func TestInviteRedeemAndTombstone(t *testing.T) {
	ctx := context.Background()
	ts, mk, secret := setup(t, server.DefaultLimits)
	alice := mk("alice")

	link, info, err := alice.CreateInvite(ctx, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	if info.UsesLeft != 1 || info.Used != 0 {
		t.Fatalf("defaults: %+v", info)
	}
	if d := time.Until(info.ExpiresAt); d < 14*time.Minute || d > 15*time.Minute {
		t.Fatalf("default ttl: expires in %s", d)
	}
	got, err := redeem(t, ts, link)
	if err != nil || got != secret {
		t.Fatalf("redeem: %v (secret match %v)", err, got == secret)
	}
	// Second redeem: 410 with a clear message, until the invite's expiry.
	if _, err := redeem(t, ts, link); !errors.Is(err, protocol.ErrInviteUsed) {
		t.Fatalf("second redeem: %v", err)
	}
	// Status shows it used.
	invs, err := alice.Invites(ctx)
	if err != nil || len(invs) != 1 || invs[0].UsesLeft != 0 || invs[0].Used != 1 || invs[0].InviteID != info.InviteID {
		t.Fatalf("status: %+v %v", invs, err)
	}
	// Unknown invite: 404.
	k, _ := protocol.NewInvite()
	if _, err := redeem(t, ts, protocol.InviteLink(ts.URL, k)); !errors.Is(err, protocol.ErrInviteNotFound) {
		t.Fatalf("unknown invite: %v", err)
	}
	// Raw HTTP: the exact status codes and messages.
	res, err := ts.Client().Post(ts.URL+"/api/invites/"+info.InviteID+"/redeem", "", nil)
	if err != nil {
		t.Fatal(err)
	}
	body, _ := io.ReadAll(res.Body)
	res.Body.Close()
	if res.StatusCode != http.StatusGone || !strings.Contains(string(body), `"invite was already used"`) {
		t.Fatalf("raw redeem: %d %s", res.StatusCode, body)
	}
	// Listing needs the room's token.
	other, _ := protocol.NewSecret()
	impostor := &client.Conn{Server: ts.URL, Secret: secret, HTTP: ts.Client()}
	impostor.Secret = other
	if _, err := impostor.Invites(ctx); !errors.Is(err, client.ErrGone) {
		t.Fatalf("list with wrong room: %v", err)
	}
}

func TestInviteMultiUse(t *testing.T) {
	ctx := context.Background()
	ts, mk, secret := setup(t, server.DefaultLimits)
	link, info, err := mk("a").CreateInvite(ctx, time.Hour, 3)
	if err != nil || info.UsesLeft != 3 {
		t.Fatalf("%+v %v", info, err)
	}
	for i := range 3 {
		if s, err := redeem(t, ts, link); err != nil || s != secret {
			t.Fatalf("redeem %d: %v", i, err)
		}
	}
	if _, err := redeem(t, ts, link); !errors.Is(err, protocol.ErrInviteUsed) {
		t.Fatalf("4th redeem: %v", err)
	}
}

func TestInviteConcurrentRedeem(t *testing.T) {
	ts, mk, _ := setup(t, server.DefaultLimits)
	link, _, err := mk("a").CreateInvite(context.Background(), 0, 1)
	if err != nil {
		t.Fatal(err)
	}
	const n = 40
	var wg sync.WaitGroup
	var mu sync.Mutex
	wins, used := 0, 0
	for range n {
		wg.Add(1)
		go func() {
			defer wg.Done()
			_, err := redeem(t, ts, link)
			mu.Lock()
			defer mu.Unlock()
			switch {
			case err == nil:
				wins++
			case errors.Is(err, protocol.ErrInviteUsed):
				used++
			default:
				t.Errorf("redeem: %v", err)
			}
		}()
	}
	wg.Wait()
	if wins != 1 || used != n-1 {
		t.Fatalf("wins=%d used=%d", wins, used)
	}
}

func TestInviteExpiry(t *testing.T) {
	st := server.NewStore(server.DefaultLimits)
	secret, _ := protocol.NewSecret()
	id, tok := secret.RoomID(), secret.AccessToken()
	if _, err := st.Create(id, protocol.HashToken(tok), "", time.Hour); err != nil {
		t.Fatal(err)
	}
	k, _ := protocol.NewInvite()
	if _, err := st.CreateInvite(id, tok, k.ID(), "ct", 50*time.Millisecond, 1); err != nil {
		t.Fatal(err)
	}
	k2, _ := protocol.NewInvite()
	if _, err := st.CreateInvite(id, tok, k2.ID(), "ct", 50*time.Millisecond, 1); err != nil {
		t.Fatal(err)
	}
	if _, err := st.RedeemInvite(k2.ID()); err != nil {
		t.Fatal(err)
	}
	time.Sleep(80 * time.Millisecond)
	// Both the unused invite and the used one's tombstone are gone.
	if _, err := st.RedeemInvite(k.ID()); !errors.Is(err, server.ErrInviteNotFound) {
		t.Fatalf("expired invite: %v", err)
	}
	if _, err := st.RedeemInvite(k2.ID()); !errors.Is(err, server.ErrInviteNotFound) {
		t.Fatalf("expired tombstone: %v", err)
	}
	st.Sweep()
	if invs, err := st.Invites(id, tok); err != nil || len(invs) != 0 {
		t.Fatalf("after expiry: %+v %v", invs, err)
	}
}

func TestInviteCappedAtRoomExpiryAndLimits(t *testing.T) {
	st := server.NewStore(server.Limits{
		MaxRooms: 10, MaxMessagesPerRoom: 10, MaxRoomBytes: 1 << 20, MaxTotalBytes: 1 << 20,
		DefaultTTL: time.Hour, MaxTTL: time.Hour, MaxInvitesPerRoom: 2,
	})
	secret, _ := protocol.NewSecret()
	id, tok := secret.RoomID(), secret.AccessToken()
	room, err := st.Create(id, protocol.HashToken(tok), "", 10*time.Minute)
	if err != nil {
		t.Fatal(err)
	}
	newID := func() string { k, _ := protocol.NewInvite(); return k.ID() }
	// 24h cap, then capped again at the room's expiry.
	info, err := st.CreateInvite(id, tok, newID(), "ct", 48*time.Hour, 1)
	if err != nil || !info.ExpiresAt.Equal(room.ExpiresAt) {
		t.Fatalf("invite expiry %v, room %v, err %v", info.ExpiresAt, room.ExpiresAt, err)
	}
	for _, uses := range []int{-1, protocol.MaxInviteUses + 1} {
		if _, err := st.CreateInvite(id, tok, newID(), "ct", 0, uses); !errors.Is(err, server.ErrBadInvite) {
			t.Fatalf("uses=%d: %v", uses, err)
		}
	}
	// Per-room cap counts open invites only.
	used := newID()
	if _, err := st.CreateInvite(id, tok, used, "ct", 0, 1); err != nil {
		t.Fatal(err)
	}
	if _, err := st.CreateInvite(id, tok, newID(), "ct", 0, 1); !errors.Is(err, server.ErrTooManyInvites) {
		t.Fatalf("over cap: %v", err)
	}
	st.RedeemInvite(used)
	if _, err := st.CreateInvite(id, tok, newID(), "ct", 0, 1); err != nil {
		t.Fatalf("after one was used: %v", err)
	}
	// Wrong token.
	if _, err := st.CreateInvite(id, "wrong", newID(), "ct", 0, 1); !errors.Is(err, server.ErrForbidden) {
		t.Fatalf("wrong token: %v", err)
	}
	// Never-expiring rooms: just the 24h cap.
	l := server.DefaultLimits
	l.AllowNoExpiry = true
	st2 := server.NewStore(l)
	if _, err := st2.Create(id, protocol.HashToken(tok), "", -1); err != nil {
		t.Fatal(err)
	}
	info, err = st2.CreateInvite(id, tok, newID(), "ct", 48*time.Hour, 1)
	if d := time.Until(info.ExpiresAt); err != nil || d < 23*time.Hour || d > 24*time.Hour {
		t.Fatalf("never-expiring room invite: %s %v", d, err)
	}
}

func TestCloseDeletesInvites(t *testing.T) {
	for _, keep := range []bool{false, true} {
		l := server.DefaultLimits
		l.KeepClosed = keep
		ctx := context.Background()
		ts, mk, _ := setup(t, l)
		a := mk("a")
		link, _, err := a.CreateInvite(ctx, 0, 1)
		if err != nil {
			t.Fatal(err)
		}
		usedLink, _, _ := a.CreateInvite(ctx, 0, 1)
		redeem(t, ts, usedLink)
		if err := a.Close(ctx, ""); err != nil {
			t.Fatal(err)
		}
		if _, err := redeem(t, ts, link); !errors.Is(err, protocol.ErrInviteNotFound) {
			t.Fatalf("keep=%v: redeem after close: %v", keep, err)
		}
		if _, err := redeem(t, ts, usedLink); !errors.Is(err, protocol.ErrInviteNotFound) {
			t.Fatalf("keep=%v: used invite after close: %v", keep, err)
		}
		if _, _, err := a.CreateInvite(ctx, 0, 1); !errors.Is(err, client.ErrClosed) {
			t.Fatalf("keep=%v: create on closed room: %v", keep, err)
		}
	}
}

func TestRoomExpiryDeletesInvites(t *testing.T) {
	st := server.NewStore(server.DefaultLimits)
	secret, _ := protocol.NewSecret()
	id, tok := secret.RoomID(), secret.AccessToken()
	if _, err := st.Create(id, protocol.HashToken(tok), "", 50*time.Millisecond); err != nil {
		t.Fatal(err)
	}
	k, _ := protocol.NewInvite()
	if _, err := st.CreateInvite(id, tok, k.ID(), "ct", time.Hour, 1); err != nil {
		t.Fatal(err)
	}
	time.Sleep(80 * time.Millisecond)
	st.Sweep()
	if _, err := st.RedeemInvite(k.ID()); !errors.Is(err, server.ErrInviteNotFound) {
		t.Fatalf("redeem after room expiry: %v", err)
	}
}

func TestInviteHTTPValidationAndRateLimit(t *testing.T) {
	s, err := server.New(server.Options{Limits: server.DefaultLimits, InvitesPerHour: 2})
	if err != nil {
		t.Fatal(err)
	}
	ts := httptest.NewServer(s.Handler())
	t.Cleanup(ts.Close)
	ctx := context.Background()
	secret, _ := protocol.NewSecret()
	c := &client.Conn{Server: ts.URL, Secret: secret, HTTP: ts.Client()}
	if _, err := c.Create(ctx, time.Hour, ""); err != nil {
		t.Fatal(err)
	}
	post := func(body string) int {
		req, _ := http.NewRequest("POST", ts.URL+"/api/rooms/"+secret.RoomID()+"/invites", strings.NewReader(body))
		req.Header.Set("Authorization", "Bearer "+secret.AccessToken())
		res, err := ts.Client().Do(req)
		if err != nil {
			t.Fatal(err)
		}
		res.Body.Close()
		return res.StatusCode
	}
	k, _ := protocol.NewInvite()
	if code := post(`{"invite_id":"` + k.ID() + `","ciphertext":"short"}`); code != http.StatusBadRequest {
		t.Fatalf("bad ciphertext: %d", code)
	}
	payload, _ := k.Seal(secret)
	if code := post(`{"invite_id":"` + k.ID() + `","ciphertext":"` + payload + `","uses":51}`); code != http.StatusBadRequest {
		t.Fatalf("too many uses: %d", code)
	}
	for i := range 2 {
		if _, _, err := c.CreateInvite(ctx, 0, 1); err != nil {
			t.Fatalf("create %d: %v", i, err)
		}
	}
	if _, _, err := c.CreateInvite(ctx, 0, 1); err == nil || !strings.Contains(err.Error(), "too many invites") {
		t.Fatalf("rate limit: %v", err)
	}
	// The invite page is served at /i with the usual headers.
	res, err := ts.Client().Get(ts.URL + "/i")
	if err != nil {
		t.Fatal(err)
	}
	body, _ := io.ReadAll(res.Body)
	res.Body.Close()
	if res.StatusCode != 200 || !strings.Contains(string(body), "/static/invite.js") || !strings.Contains(res.Header.Get("Content-Security-Policy"), "script-src 'self'") {
		t.Fatalf("/i: %d %q", res.StatusCode, res.Header.Get("Content-Security-Policy"))
	}
}
