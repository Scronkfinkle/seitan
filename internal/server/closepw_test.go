package server_test

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"seitan.chat/internal/client"
	"seitan.chat/internal/protocol"
	"seitan.chat/internal/server"
)

const closePW = "hunter2 🔒"

// protectedRoom starts a relay with a close-password room and an
// unprotected one.
func protectedRoom(t *testing.T, l server.Limits) (ts *httptest.Server, protected, open *client.Conn) {
	t.Helper()
	s, err := server.New(server.Options{Limits: l})
	if err != nil {
		t.Fatal(err)
	}
	ts = httptest.NewServer(s.Handler())
	t.Cleanup(ts.Close)
	mk := func(pw string) *client.Conn {
		sec, _ := protocol.NewSecret()
		c := &client.Conn{Server: ts.URL, Secret: sec, Name: "x", SenderID: protocol.NewSenderID(), HTTP: ts.Client()}
		if _, err := c.Create(context.Background(), time.Hour, pw); err != nil {
			t.Fatal(err)
		}
		return c
	}
	return ts, mk(closePW), mk("")
}

// rawDelete sends DELETE /api/rooms/{id} and returns the status and error text.
func rawDelete(t *testing.T, ts *httptest.Server, id, access, closeToken string) (int, string) {
	t.Helper()
	req, _ := http.NewRequest("DELETE", ts.URL+"/api/rooms/"+id, nil)
	req.Header.Set("Authorization", "Bearer "+access)
	if closeToken != "" {
		req.Header.Set(protocol.CloseTokenHeader, closeToken)
	}
	res, err := ts.Client().Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer res.Body.Close()
	var e struct{ Error string }
	json.NewDecoder(res.Body).Decode(&e)
	return res.StatusCode, e.Error
}

func rawList(t *testing.T, ts *httptest.Server, c *client.Conn) (int, protocol.ListResponse, string) {
	t.Helper()
	req, _ := http.NewRequest("GET", ts.URL+"/api/rooms/"+c.Secret.RoomID()+"/messages?after=0&wait=0", nil)
	req.Header.Set("Authorization", "Bearer "+c.Secret.AccessToken())
	res, err := ts.Client().Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer res.Body.Close()
	var raw map[string]any
	var lr protocol.ListResponse
	var buf bytes.Buffer
	buf.ReadFrom(res.Body)
	json.Unmarshal(buf.Bytes(), &raw)
	json.Unmarshal(buf.Bytes(), &lr)
	if _, ok := raw["close_protected"]; !ok && res.StatusCode == 200 {
		t.Fatalf("close_protected missing from list response: %s", buf.String())
	}
	return res.StatusCode, lr, buf.String()
}

func TestCreateCloseHashValidation(t *testing.T) {
	ts, _, _ := protectedRoom(t, server.DefaultLimits)
	sec, _ := protocol.NewSecret()
	post := func(body string) int {
		res, err := ts.Client().Post(ts.URL+"/api/rooms/"+sec.RoomID(), "application/json", bytes.NewBufferString(body))
		if err != nil {
			t.Fatal(err)
		}
		res.Body.Close()
		return res.StatusCode
	}
	th := protocol.HashToken(sec.AccessToken())
	for _, bad := range []string{"short", "ABCDEF" + th[6:], th + "00", "zz" + th[2:]} {
		if code := post(`{"token_hash":"` + th + `","ttl_seconds":3600,"close_hash":"` + bad + `"}`); code != http.StatusBadRequest {
			t.Errorf("close_hash %q: status %d, want 400", bad, code)
		}
	}
	ch := protocol.HashToken(protocol.CloseToken("pw", sec.RoomID()))
	if code := post(`{"token_hash":"` + th + `","ttl_seconds":3600,"close_hash":"` + ch + `"}`); code != http.StatusCreated {
		t.Fatalf("valid close_hash: status %d", code)
	}
}

func TestCloseProtectedFlag(t *testing.T) {
	ts, protected, open := protectedRoom(t, server.DefaultLimits)
	if code, lr, body := rawList(t, ts, protected); code != 200 || !lr.CloseProtected {
		t.Fatalf("protected room list: %d %s", code, body)
	}
	if code, lr, body := rawList(t, ts, open); code != 200 || lr.CloseProtected {
		t.Fatalf("open room list: %d %s", code, body)
	}
}

func TestCloseWithPassword(t *testing.T) {
	ctx := context.Background()
	ts, protected, open := protectedRoom(t, server.DefaultLimits)
	id, access := protected.Secret.RoomID(), protected.Secret.AccessToken()
	right := protocol.CloseToken(closePW, id)
	other, _ := protocol.NewSecret()

	// Missing or wrong close token: 403 with a specific message.
	if code, msg := rawDelete(t, ts, id, access, ""); code != 403 || msg != "this room has a close password" {
		t.Fatalf("no close token: %d %q", code, msg)
	}
	if code, msg := rawDelete(t, ts, id, access, protocol.CloseToken("wrong", id)); code != 403 || msg != "wrong close password" {
		t.Fatalf("wrong close token: %d %q", code, msg)
	}
	// Wrong access token stays a plain 404, with or without the right close token.
	for _, ct := range []string{"", right} {
		if code, _ := rawDelete(t, ts, id, other.AccessToken(), ct); code != 404 {
			t.Fatalf("wrong access token (close token %q): %d", ct, code)
		}
	}
	// The client maps the 403s to typed errors.
	if err := protected.Close(ctx, ""); !errors.Is(err, client.ErrClosePasswordRequired) {
		t.Fatalf("client close without password: %v", err)
	}
	if err := protected.Close(ctx, "nope"); !errors.Is(err, client.ErrWrongClosePassword) {
		t.Fatalf("client close with wrong password: %v", err)
	}
	// Room still works after the failed attempts.
	if _, err := protected.Post(ctx, "still here"); err != nil {
		t.Fatal(err)
	}
	if code, msg := rawDelete(t, ts, id, access, right); code != http.StatusNoContent {
		t.Fatalf("right close token: %d %q", code, msg)
	}
	if _, _, err := protected.List(ctx, 0, 0); !errors.Is(err, client.ErrClosed) {
		t.Fatalf("after close: %v", err)
	}

	// An unprotected room closes without a token, and ignores one if sent.
	if err := open.Close(ctx, "anything"); err != nil {
		t.Fatalf("open room close: %v", err)
	}
}

func TestCloseWithPasswordClient(t *testing.T) {
	_, protected, _ := protectedRoom(t, server.DefaultLimits)
	if err := protected.Close(context.Background(), closePW); err != nil {
		t.Fatal(err)
	}
}

func TestCloseFailuresRateLimited(t *testing.T) {
	ts, protected, _ := protectedRoom(t, server.DefaultLimits)
	id, access := protected.Secret.RoomID(), protected.Secret.AccessToken()
	// Requests without a token aren't guesses and don't count.
	for range 3 {
		if code, _ := rawDelete(t, ts, id, access, ""); code != 403 {
			t.Fatalf("no token: %d", code)
		}
	}
	for i := range server.CloseFreeFailures + 1 {
		if code, _ := rawDelete(t, ts, id, access, protocol.CloseToken("guess", id)); code != 403 {
			t.Fatalf("guess %d: %d", i, code)
		}
	}
	// Locked out: refused even with the right password, so guessing gains nothing.
	if code, msg := rawDelete(t, ts, id, access, protocol.CloseToken(closePW, id)); code != http.StatusTooManyRequests || msg == "" {
		t.Fatalf("after %d failures: %d %q", server.CloseFreeFailures+1, code, msg)
	}
	// A wrong access token still gets 404, not 429.
	other, _ := protocol.NewSecret()
	if code, _ := rawDelete(t, ts, id, other.AccessToken(), "x"); code != 404 {
		t.Fatalf("wrong access token while limited: %d", code)
	}
}

// One participant guessing wrong locks out only their own network: the
// password holder, elsewhere, still closes the room. Clients are told apart
// by X-Forwarded-For (trusted: the test connects from loopback).
func TestCloseLockoutIsPerClient(t *testing.T) {
	s, err := server.New(server.Options{Limits: server.DefaultLimits, TrustProxy: true})
	if err != nil {
		t.Fatal(err)
	}
	ts := httptest.NewServer(s.Handler())
	t.Cleanup(ts.Close)
	sec, _ := protocol.NewSecret()
	c := &client.Conn{Server: ts.URL, Secret: sec, HTTP: ts.Client()}
	if _, err := c.Create(context.Background(), time.Hour, closePW); err != nil {
		t.Fatal(err)
	}
	id := sec.RoomID()
	del := func(from, pw string) int {
		req, _ := http.NewRequest("DELETE", ts.URL+"/api/rooms/"+id, nil)
		req.Header.Set("Authorization", "Bearer "+sec.AccessToken())
		req.Header.Set(protocol.CloseTokenHeader, protocol.CloseToken(pw, id))
		req.Header.Set("X-Forwarded-For", from)
		res, err := ts.Client().Do(req)
		if err != nil {
			t.Fatal(err)
		}
		res.Body.Close()
		return res.StatusCode
	}
	for range 20 {
		del("198.51.100.7", "guess")
	}
	if code := del("198.51.100.7", closePW); code != http.StatusTooManyRequests {
		t.Fatalf("attacker's right password while locked out: %d", code)
	}
	// Another host in the attacker's IPv6 /64 is the same client...
	for range 20 {
		del("2001:db8:1:2::1", "guess")
	}
	if code := del("2001:db8:1:2::ffff", closePW); code != http.StatusTooManyRequests {
		t.Fatalf("same /64: %d", code)
	}
	// ...but the holder elsewhere is not affected.
	if code := del("203.0.113.9", closePW); code != http.StatusNoContent {
		t.Fatalf("holder's right password: %d", code)
	}
}

func TestCloseWithPasswordKeepClosed(t *testing.T) {
	ctx := context.Background()
	l := server.DefaultLimits
	l.KeepClosed = true
	ts, protected, _ := protectedRoom(t, l)
	id, access := protected.Secret.RoomID(), protected.Secret.AccessToken()
	protected.Post(ctx, "history")
	if code, _ := rawDelete(t, ts, id, access, ""); code != 403 {
		t.Fatalf("keep-closed, no token: %d", code)
	}
	if code, _ := rawDelete(t, ts, id, access, protocol.CloseToken("wrong", id)); code != 403 {
		t.Fatalf("keep-closed, wrong token: %d", code)
	}
	if code, _, body := rawList(t, ts, protected); code != 200 || body == "" {
		t.Fatalf("room should still be open: %d", code)
	}
	if code, _ := rawDelete(t, ts, id, access, protocol.CloseToken(closePW, id)); code != http.StatusNoContent {
		t.Fatalf("keep-closed, right token: %d", code)
	}
	code, lr, body := rawList(t, ts, protected)
	if code != 200 || !lr.Closed || !lr.CloseProtected || len(lr.Messages) != 1 {
		t.Fatalf("history after protected close: %d %s", code, body)
	}
	if code, _ := rawDelete(t, ts, id, access, protocol.CloseToken(closePW, id)); code != http.StatusGone {
		t.Fatalf("second close: %d", code)
	}
}
