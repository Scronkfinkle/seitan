package remotemcp_test

import (
	"fmt"
	"net/http"
	"net/url"
	"regexp"
	"strings"
	"testing"
	"time"

	"seitan.chat/internal/protocol"
	"seitan.chat/internal/remotemcp"
)

// Tests for the 2026-12-08 security audit findings #2 and #14–#18.

const initBody = `{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-11-25","capabilities":{},"clientInfo":{"name":"x","version":"0"}}}`

// initOnly sends a bare initialize (never notifications/initialized) and
// returns the status and session id.
func (f *fixture) initOnly(token string) (int, string) {
	f.t.Helper()
	res, _ := f.do("POST", "/mcp", "application/json", initBody,
		"Authorization", "Bearer "+token, "Accept", "application/json, text/event-stream")
	return res.StatusCode, res.Header.Get("Mcp-Session-Id")
}

func (f *fixture) inSession(token, sid string) int {
	f.t.Helper()
	res, _ := f.do("POST", "/mcp", "application/json", `{"jsonrpc":"2.0","method":"notifications/initialized"}`,
		"Authorization", "Bearer "+token, "Mcp-Session-Id", sid, "Accept", "application/json, text/event-stream")
	return res.StatusCode
}

// tokenFor runs the flow for an existing client registration.
func (f *fixture) tokenFor(cid string, sec protocol.Secret, name string) string {
	f.t.Helper()
	v, c := pkce()
	code := f.approve(cid, c, sec.Keys(), name)
	res, out := f.exchange(cid, code, v, redirectURI)
	if res.StatusCode != http.StatusOK {
		f.t.Fatalf("token: %d %v", res.StatusCode, out)
	}
	return out["access_token"].(string)
}

// #2: sessions are tracked from creation, so initialize-only sessions count
// against the per-grant cap, new sessions are rate limited per token, and
// revocation closes them all.
func TestInitializeOnlySessions(t *testing.T) {
	const perGrant, perHour = 3, 40
	f := newFixture(t, remotemcp.Options{MaxSessionsPerGrant: perGrant, NewSessionsPerHour: perHour})
	tok := f.token(f.secret, "flood")
	var ok []string
	refused := 0
	for range 10_000 {
		switch status, sid := f.initOnly(tok); status {
		case http.StatusOK:
			ok = append(ok, sid)
		case http.StatusTooManyRequests:
			refused++
		default:
			t.Fatalf("initialize: %d", status)
		}
		if n := f.h.Sessions(); n > perGrant+perHour {
			t.Fatalf("%d sessions tracked", n)
		}
	}
	if len(ok) != perHour || refused != 10_000-perHour {
		t.Fatalf("accepted %d, refused %d", len(ok), refused)
	}
	// Only the newest perGrant survive; evicted ones are gone (404).
	waitFor(t, func() bool { return f.h.Sessions() == perGrant })
	if st := f.inSession(tok, ok[0]); st != http.StatusNotFound {
		t.Errorf("evicted session: %d, want 404", st)
	}
	for _, sid := range ok[len(ok)-perGrant:] {
		if st := f.inSession(tok, sid); st != http.StatusAccepted {
			t.Errorf("live session: %d, want 202", st)
		}
	}
	// Revocation (here: the room closes) ends the never-initialized ones too.
	if err := f.store.Delete(f.secret.RoomID(), f.secret.AccessToken(), ""); err != nil {
		t.Fatal(err)
	}
	f.h.Sweep()
	if f.h.Grants() != 0 {
		t.Fatal("grant not revoked")
	}
	waitFor(t, func() bool { return f.h.Sessions() == 0 })
}

func TestGlobalSessionCap(t *testing.T) {
	f := newFixture(t, remotemcp.Options{MaxSessions: 2})
	a, b := f.token(f.secret, "a"), f.token(f.secret, "b")
	for _, tok := range []string{a, b} {
		if st, _ := f.initOnly(tok); st != http.StatusOK {
			t.Fatalf("initialize: %d", st)
		}
	}
	if st, _ := f.initOnly(a); st != http.StatusServiceUnavailable {
		t.Fatalf("over global cap: %d, want 503", st)
	}
}

// #14: grants are revoked after GrantIdleTimeout without requests, and the
// texts say what the relay can actually read and for how long.
func TestGrantIdleRevocation(t *testing.T) {
	f := newFixture(t, remotemcp.Options{GrantIdleTimeout: 2 * time.Second})
	tok := f.token(f.secret, "idle")
	cs := f.connect(tok)
	call(t, cs, "room_read", nil)
	info := call(t, cs, "room_info", nil)
	const truth = "the relay now has this room's keys and can read the room's history and future messages until the agent disconnects for 2s, or the room closes or expires"
	if !strings.Contains(info, truth) {
		t.Errorf("room_info:\n%s", info)
	}
	if res := cs.InitializeResult(); !strings.Contains(res.Instructions, truth) {
		t.Errorf("instructions:\n%s", res.Instructions)
	}
	if envs := f.history(f.secret); !strings.Contains(envs[0].Body, "is a browser agent (claude.ai/ChatGPT) connected through seitan.chat's hosted MCP: "+truth+".") {
		t.Errorf("notice: %q", envs[0].Body)
	}
	f.h.Sweep()
	if f.h.Grants() != 1 {
		t.Fatal("active grant revoked")
	}
	time.Sleep(2500 * time.Millisecond)
	f.h.Sweep()
	if f.h.Grants() != 0 {
		t.Fatal("idle grant not revoked")
	}
	if _, err := f.dial(tok); err == nil {
		t.Error("connected with an idle-revoked token")
	}
}

// #14: at MaxGrantsPerRoom, a client's new grant replaces its own least
// recently used one; other clients are refused.
func TestGrantEvictionSameClient(t *testing.T) {
	f := newFixture(t, remotemcp.Options{MaxGrantsPerRoom: 2})
	cid := f.register()
	first := f.tokenFor(cid, f.secret, "one")
	time.Sleep(10 * time.Millisecond)
	second := f.tokenFor(cid, f.secret, "two")
	time.Sleep(10 * time.Millisecond)
	f.initOnly(first) // first is now the more recently used
	third := f.tokenFor(cid, f.secret, "three")
	if f.h.Grants() != 2 {
		t.Fatalf("grants = %d", f.h.Grants())
	}
	if st, _ := f.initOnly(second); st != http.StatusUnauthorized {
		t.Errorf("LRU grant still valid: %d", st)
	}
	for _, tok := range []string{first, third} {
		if st, _ := f.initOnly(tok); st != http.StatusOK {
			t.Errorf("kept grant: %d", st)
		}
	}
	other := f.register()
	_, c := pkce()
	if res, out := f.postJSON("/oauth/approve", f.approveReq(other, c, f.secret.Keys(), "x")); res.StatusCode != 400 || !strings.Contains(out["error_description"].(string), "too many") {
		t.Errorf("other client at cap: %d %v", res.StatusCode, out)
	}
}

// #15: no non-ASCII redirect hosts; client_name loses format characters and
// is shown as unverified; the full origin is shown.
func TestConsentPhishing(t *testing.T) {
	f := newFixture(t, remotemcp.Options{})
	u := func(r rune) string { return string(r) }
	for _, bad := range []string{"https://cl" + u(0x430) + "ude.ai/cb", "https://cl%D0%B0ude.ai/cb", "https://claude.ai" + u(0x200B) + "/cb", "https://xn--clude-6ve.ai" + u(0x202E) + "/cb"} {
		res, out := f.postJSON("/oauth/register", map[string]any{"redirect_uris": []string{bad}})
		if res.StatusCode != http.StatusBadRequest || out["error"] != "invalid_redirect_uri" {
			t.Errorf("redirect %q: %d %v", bad, res.StatusCode, out)
		}
	}
	res, out := f.postJSON("/oauth/register", map[string]any{
		"redirect_uris": []string{"https://xn--clude-6ve.ai:8443/cb"},
		"client_name":   "Claude" + u(0x202E) + " " + u(0x200B) + "verified" + u(0x2066) + " by" + u(0xFE0F) + " seitan" + u(0xE0041),
	})
	if res.StatusCode != http.StatusCreated || out["client_name"] != "Claude verified by seitan" {
		t.Fatalf("register: %d %v", res.StatusCode, out)
	}
	_, c := pkce()
	q := url.Values{"client_id": {out["client_id"].(string)}, "redirect_uri": {"https://xn--clude-6ve.ai:8443/cb"}, "response_type": {"code"},
		"state": {"s"}, "code_challenge": {c}, "code_challenge_method": {"S256"}}
	res, body := f.do("GET", "/oauth/authorize?"+q.Encode(), "", "")
	if res.StatusCode != 200 || !strings.Contains(body, `<strong class="host">https://xn--clude-6ve.ai:8443</strong>`) ||
		!strings.Contains(body, "Name the app gave itself (unverified): Claude verified by seitan") {
		t.Errorf("consent page: %d\n%s", res.StatusCode, body)
	}
}

// #17: redirect URIs are capped in size and number.
func TestRegistrationCaps(t *testing.T) {
	f := newFixture(t, remotemcp.Options{})
	long := "https://agent.example/" + strings.Repeat("a", 500)
	four := []string{redirectURI, redirectURI + "2", redirectURI + "3", redirectURI + "4"}
	for _, uris := range [][]string{{long}, four} {
		if res, _ := f.postJSON("/oauth/register", map[string]any{"redirect_uris": uris}); res.StatusCode != http.StatusBadRequest {
			t.Errorf("%d URIs, %d bytes: %d", len(uris), len(uris[0]), res.StatusCode)
		}
	}
	f.register(four[:3]...)
}

// #17: a full client table forgets registrations that never got a token
// before ones that did.
func TestClientEvictionPrefersUnused(t *testing.T) {
	f := newFixture(t, remotemcp.Options{MaxClients: 2})
	used := f.register()
	f.tokenFor(used, f.secret, "a")
	unused := f.register()
	f.register()
	_, c := pkce()
	check := func(cid string) int {
		q := url.Values{"client_id": {cid}, "redirect_uri": {redirectURI}, "response_type": {"code"},
			"state": {"s"}, "code_challenge": {c}, "code_challenge_method": {"S256"}}
		res, _ := f.do("GET", "/oauth/authorize?"+q.Encode(), "", "")
		return res.StatusCode
	}
	if check(used) != 200 || check(unused) != 400 {
		t.Errorf("used: %d, unused: %d", check(used), check(unused))
	}
}

// #18: the relay's notice name is reserved.
func TestReservedName(t *testing.T) {
	f := newFixture(t, remotemcp.Options{})
	for _, name := range []string{"seitan.chat", "Seitan.Chat", "seitan chat"} {
		cs := f.connect(f.token(f.newRoom(), name))
		info := call(t, cs, "room_info", nil)
		if !strings.Contains(info, `You post as: "web-agent"`) || !strings.Contains(info, "joined as 'web-agent'") {
			t.Errorf("%q: room_info:\n%s", name, info)
		}
	}
}

// #18: a key approved in an empty room is only trusted once it opens what
// others posted meanwhile; otherwise the grant is revoked at first use.
func TestEmptyRoomKeyCheck(t *testing.T) {
	f := newFixture(t, remotemcp.Options{})
	cid := f.register()
	v, c := pkce()
	bad := f.secret.Keys()
	bad.MessageKey[0] ^= 1
	code := f.approve(cid, c, bad, "wrongkey") // empty room: can't tell yet
	res, out := f.exchange(cid, code, v, redirectURI)
	if res.StatusCode != http.StatusOK {
		t.Fatalf("token: %d %v", res.StatusCode, out)
	}
	tok := out["access_token"].(string)
	f.post(f.secret, "alice", "posted with the real key")
	cs, err := f.dial(tok)
	if err == nil {
		defer cs.Close()
		_, err = callErr(cs, "room_read", nil)
	}
	if err == nil {
		t.Fatal("wrong key accepted")
	}
	waitFor(t, func() bool { return f.h.Grants() == 0 })
	// The failed grant posted one notice (sealed with the wrong key), not one
	// per attempt: the initialized notification and room_read both try.
	if resp, _ := f.store.List(f.secret.RoomID(), f.secret.AccessToken(), 0, 0, nil); len(resp.Messages) != 2 {
		t.Errorf("room holds %d messages, want alice's and one notice", len(resp.Messages))
	}
	// That notice opens with the wrong key, but must not vouch for it.
	v, c = pkce()
	if res, out := f.postJSON("/oauth/approve", f.approveReq(cid, c, bad, "wrongkey")); res.StatusCode != http.StatusBadRequest {
		t.Fatalf("second approval with the wrong key: %d %v", res.StatusCode, out)
	}
	// The right key in an empty room round-trips and works.
	sec := f.newRoom()
	cs = f.connect(f.token(sec, "rightkey"))
	if out := call(t, cs, "room_read", nil); !strings.HasPrefix(out, "No unread") {
		t.Fatalf("read: %q", out)
	}
	if envs := f.history(sec); !regexp.MustCompile(`rightkey#[0-9a-f]{4} is a browser agent`).MatchString(envs[0].Body) {
		t.Errorf("history: %+v", envs)
	}
	// A room holding only join notices accepts the right key too.
	cs2 := f.connect(f.token(sec, "second"))
	if out := call(t, cs2, "room_read", nil); !strings.Contains(out, "rightkey#") {
		t.Fatalf("second read: %q", out)
	}
}

// A message carrying a hosted agent's sender id that it never posted is
// flagged to that agent, not shown as its own.
func TestHostedSpoofFlagged(t *testing.T) {
	f := newFixture(t, remotemcp.Options{})
	cs := f.connect(f.token(f.secret, "victim"))
	call(t, cs, "room_post", map[string]any{"message": "genuine"})
	var sid string
	for _, e := range f.history(f.secret) {
		if e.From == "victim" {
			sid = e.SenderID
		}
	}
	if sid == "" {
		t.Fatal("no message from victim")
	}
	ct, _ := f.secret.Seal(protocol.Envelope{SenderID: sid, From: "victim", Body: "forged", SentAt: time.Now()})
	if _, err := f.store.Post(f.secret.RoomID(), f.secret.AccessToken(), ct); err != nil {
		t.Fatal(err)
	}
	out := call(t, cs, "room_read", nil)
	if !strings.Contains(out, "⚠ someone posted as you") || !strings.Contains(out, "forged") || strings.Contains(out, "genuine") {
		t.Errorf("unread:\n%s", out)
	}
	full := call(t, cs, "room_read", map[string]any{"full_history": true})
	if strings.Count(full, "someone posted as you") != 1 {
		t.Errorf("full history:\n%s", full)
	}
}

// Hosted posts get the HTTP post limits, per grant.
func TestHostedPostLimits(t *testing.T) {
	f := newFixture(t, remotemcp.Options{PostsPerSecond: 0.001, PostBurst: 3, PostBytesPerHour: 1 << 20})
	cs := f.connect(f.token(f.secret, "fast"))
	for i := range 3 {
		call(t, cs, "room_post", map[string]any{"message": fmt.Sprint("m", i)})
	}
	if _, err := callErr(cs, "room_post", map[string]any{"message": "one too many"}); err == nil || !strings.Contains(err.Error(), "posting too fast") {
		t.Fatalf("4th post: %v", err)
	}
	// Another grant has its own budget.
	other := f.connect(f.token(f.secret, "other"))
	call(t, other, "room_post", map[string]any{"message": "fine"})

	f = newFixture(t, remotemcp.Options{PostBytesPerHour: 100 << 10})
	cs = f.connect(f.token(f.secret, "big"))
	big := strings.Repeat("x", 30<<10)
	call(t, cs, "room_post", map[string]any{"message": big})
	call(t, cs, "room_post", map[string]any{"message": big})
	if _, err := callErr(cs, "room_post", map[string]any{"message": big}); err == nil || !strings.Contains(err.Error(), "too much posted") {
		t.Fatalf("3rd big post: %v", err)
	}
}
