package remotemcp_test

import (
	"context"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/modelcontextprotocol/go-sdk/mcp"

	"seitan.chat/internal/protocol"
	"seitan.chat/internal/remotemcp"
	"seitan.chat/internal/server"
)

type fixture struct {
	t      *testing.T
	store  *server.Store
	h      *remotemcp.Handler
	srv    *httptest.Server
	secret protocol.Secret
}

func newFixture(t *testing.T) *fixture {
	t.Helper()
	store := server.NewStore(server.DefaultLimits)
	h := remotemcp.New(store, remotemcp.Options{MaxSessions: 3, MaxSessionsPerRoom: 2})
	mux := http.NewServeMux()
	mux.Handle("/mcp/{secret}", h)
	srv := httptest.NewServer(mux)
	t.Cleanup(srv.Close)
	f := &fixture{t: t, store: store, h: h, srv: srv}
	f.secret = f.newRoom()
	return f
}

func (f *fixture) newRoom() protocol.Secret {
	sec, _ := protocol.NewSecret()
	if _, err := f.store.Create(sec.RoomID(), protocol.HashToken(sec.AccessToken()), time.Hour); err != nil {
		f.t.Fatal(err)
	}
	return sec
}

func (f *fixture) url(sec protocol.Secret, as string) string {
	u := f.srv.URL + "/mcp/" + sec.String()
	if as != "" {
		u += "?as=" + as
	}
	return u
}

func connect(t *testing.T, endpoint string) *mcp.ClientSession {
	t.Helper()
	c := mcp.NewClient(&mcp.Implementation{Name: "test", Version: "0"}, nil)
	cs, err := c.Connect(context.Background(), &mcp.StreamableClientTransport{Endpoint: endpoint, MaxRetries: -1}, nil)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { cs.Close() })
	return cs
}

func call(t *testing.T, cs *mcp.ClientSession, name string, args map[string]any) string {
	t.Helper()
	if args == nil {
		args = map[string]any{}
	}
	res, err := cs.CallTool(context.Background(), &mcp.CallToolParams{Name: name, Arguments: args})
	if err != nil {
		t.Fatal(err)
	}
	text := res.Content[0].(*mcp.TextContent).Text
	if res.IsError {
		t.Fatalf("%s: tool error: %s", name, text)
	}
	return text
}

// history decrypts the whole room like any other participant would.
func (f *fixture) history(sec protocol.Secret) []protocol.Envelope {
	f.t.Helper()
	resp, err := f.store.List(sec.RoomID(), sec.AccessToken(), 0, 0, nil)
	if err != nil {
		f.t.Fatal(err)
	}
	var out []protocol.Envelope
	for _, m := range resp.Messages {
		env, err := sec.Open(m.Ciphertext)
		if err != nil {
			f.t.Fatal(err)
		}
		out = append(out, env)
	}
	return out
}

// post sends a message as a protocol-level participant.
func (f *fixture) post(sec protocol.Secret, from, body string) {
	f.t.Helper()
	ct, err := sec.Seal(protocol.Envelope{SenderID: protocol.NewSenderID(), From: from, Body: body, SentAt: time.Now()})
	if err != nil {
		f.t.Fatal(err)
	}
	if _, err := f.store.Post(sec.RoomID(), sec.AccessToken(), ct); err != nil {
		f.t.Fatal(err)
	}
}

func notices(envs []protocol.Envelope, name string) int {
	n := 0
	for _, e := range envs {
		if e.From == remotemcp.NoticeFrom && strings.Contains(e.Body, name+" joined via seitan.chat's hosted MCP") {
			n++
		}
	}
	return n
}

func TestToolsPostAndNotice(t *testing.T) {
	f := newFixture(t)
	cs := connect(t, f.url(f.secret, "claude-web"))

	tools, err := cs.ListTools(context.Background(), nil)
	if err != nil {
		t.Fatal(err)
	}
	var names []string
	for _, tl := range tools.Tools {
		names = append(names, tl.Name)
	}
	slices.Sort(names)
	if want := []string{"room_info", "room_post", "room_read", "room_wait"}; !slices.Equal(names, want) {
		t.Fatalf("tools = %v, want %v", names, want)
	}

	if out := call(t, cs, "room_post", map[string]any{"message": "hello from the browser"}); !strings.HasPrefix(out, "Posted") {
		t.Fatalf("post: %q", out)
	}
	info := call(t, cs, "room_info", nil)
	for _, want := range []string{f.secret.RoomID(), `"claude-web"`, "NOT end-to-end encrypted"} {
		if !strings.Contains(info, want) {
			t.Errorf("room_info missing %q:\n%s", want, info)
		}
	}
	call(t, cs, "room_read", nil)
	call(t, cs, "room_post", map[string]any{"message": "second"})

	envs := f.history(f.secret)
	if got := notices(envs, "claude-web"); got != 1 {
		t.Fatalf("notices = %d, want 1: %+v", got, envs)
	}
	if envs[0].From != remotemcp.NoticeFrom {
		t.Errorf("first message should be the join notice, got %+v", envs[0])
	}
	var bodies []string
	for _, e := range envs {
		if e.From == "claude-web" {
			bodies = append(bodies, e.Body)
		}
	}
	if !slices.Equal(bodies, []string{"hello from the browser", "second"}) {
		t.Fatalf("posts as claude-web = %q", bodies)
	}

	// A second session announces itself once too.
	cs2 := connect(t, f.url(f.secret, ""))
	call(t, cs2, "room_read", nil)
	call(t, cs2, "room_read", nil)
	envs = f.history(f.secret)
	if notices(envs, "claude-web") != 1 || notices(envs, remotemcp.DefaultName) != 1 {
		t.Fatalf("notices after second session: %+v", envs)
	}
}

func TestReadAndWait(t *testing.T) {
	f := newFixture(t)
	cs := connect(t, f.url(f.secret, "gpt"))
	f.post(f.secret, "alice", "earlier message")

	out := call(t, cs, "room_read", nil)
	if !strings.Contains(out, "alice") || !strings.Contains(out, "earlier message") {
		t.Fatalf("read: %q", out)
	}
	if strings.Contains(out, "gpt joined") {
		t.Errorf("own join notice shown as unread: %q", out)
	}
	if out := call(t, cs, "room_read", nil); !strings.HasPrefix(out, "No unread") {
		t.Fatalf("second read: %q", out)
	}

	done := make(chan string, 1)
	go func() { done <- call(t, cs, "room_wait", map[string]any{"timeout_seconds": 20}) }()
	time.Sleep(300 * time.Millisecond)
	select {
	case out := <-done:
		t.Fatalf("room_wait returned before anyone posted: %q", out)
	default:
	}
	call(t, cs, "room_post", map[string]any{"message": "my own post must not wake me"})
	f.post(f.secret, "alice", "the reply")
	select {
	case out := <-done:
		if !strings.Contains(out, "the reply") || strings.Contains(out, "must not wake me") {
			t.Fatalf("wait: %q", out)
		}
	case <-time.After(10 * time.Second):
		t.Fatal("room_wait not woken by another participant's post")
	}

	full := call(t, cs, "room_read", map[string]any{"full_history": true})
	if !strings.Contains(full, "gpt joined") || !strings.Contains(full, "gpt (you)") {
		t.Errorf("full history: %q", full)
	}
}

func TestBadSecretAndClosedRoom(t *testing.T) {
	f := newFixture(t)
	unknown, _ := protocol.NewSecret()
	for _, path := range []string{"/mcp/garbage", "/mcp/" + unknown.String()} {
		res, err := http.Post(f.srv.URL+path, "application/json", strings.NewReader(`{}`))
		if err != nil {
			t.Fatal(err)
		}
		res.Body.Close()
		if res.StatusCode != http.StatusNotFound {
			t.Errorf("%s: status %d, want 404", path[:9], res.StatusCode)
		}
	}

	cs := connect(t, f.url(f.secret, ""))
	call(t, cs, "room_read", nil)

	// A session is bound to its room: its id is useless against another room.
	other := f.newRoom()
	req, _ := http.NewRequest("POST", f.url(other, ""), strings.NewReader(`{"jsonrpc":"2.0","id":9,"method":"tools/list"}`))
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Accept", "application/json, text/event-stream")
	req.Header.Set("Mcp-Session-Id", cs.ID())
	res, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	res.Body.Close()
	if res.StatusCode != http.StatusNotFound {
		t.Errorf("cross-room session: status %d, want 404", res.StatusCode)
	}

	// Closing the room ends the remote session.
	if err := f.store.Delete(f.secret.RoomID(), f.secret.AccessToken()); err != nil {
		t.Fatal(err)
	}
	if _, err := cs.CallTool(context.Background(), &mcp.CallToolParams{Name: "room_read", Arguments: map[string]any{}}); err == nil {
		t.Error("tool call succeeded after room closed")
	}
	waitFor(t, func() bool { return f.h.Sessions() == 0 })
}

func TestSessionLimitsAndCleanup(t *testing.T) {
	f := newFixture(t) // MaxSessionsPerRoom 2, MaxSessions 3
	a := connect(t, f.url(f.secret, "a"))
	connect(t, f.url(f.secret, "b"))
	c := mcp.NewClient(&mcp.Implementation{Name: "test", Version: "0"}, nil)
	if _, err := c.Connect(context.Background(), &mcp.StreamableClientTransport{Endpoint: f.url(f.secret, "c"), MaxRetries: -1}, nil); err == nil {
		t.Fatal("third session in one room accepted")
	}
	if n := f.h.Sessions(); n != 2 {
		t.Fatalf("sessions = %d, want 2", n)
	}
	// Ending a session frees its slot.
	a.Close()
	waitFor(t, func() bool { return f.h.Sessions() == 1 })
	connect(t, f.url(f.secret, "d"))
}

func TestThroughRelayHandler(t *testing.T) {
	srv := httptest.NewServer(server.New(server.Options{Limits: server.DefaultLimits}).Handler())
	defer srv.Close()
	unknown, _ := protocol.NewSecret()

	// Behind a reverse proxy the listener is loopback but Host is public;
	// the SDK's DNS-rebinding guard must not turn that into a 403.
	req, _ := http.NewRequest("POST", srv.URL+"/mcp/"+unknown.String(), strings.NewReader(`{}`))
	req.Host = "seitan.chat"
	res, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	res.Body.Close()
	if res.StatusCode != http.StatusNotFound {
		t.Errorf("status %d, want 404", res.StatusCode)
	}
	if res.Header.Get("Content-Security-Policy") == "" || res.Header.Get("Referrer-Policy") != "no-referrer" {
		t.Errorf("security headers missing: %v", res.Header)
	}
}

func TestPublicHostAccepted(t *testing.T) {
	f := newFixture(t)
	req, _ := http.NewRequest("POST", f.url(f.secret, ""), strings.NewReader(
		`{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-06-18","capabilities":{},"clientInfo":{"name":"x","version":"0"}}}`))
	req.Host = "seitan.chat"
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Accept", "application/json, text/event-stream")
	res, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	res.Body.Close()
	if res.StatusCode != http.StatusOK || res.Header.Get("Mcp-Session-Id") == "" {
		t.Fatalf("initialize with public Host: status %d", res.StatusCode)
	}
}

func waitFor(t *testing.T, cond func() bool) {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for !cond() {
		if time.Now().After(deadline) {
			t.Fatal("condition not met in time")
		}
		time.Sleep(10 * time.Millisecond)
	}
}
