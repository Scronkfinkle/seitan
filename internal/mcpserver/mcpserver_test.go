package mcpserver_test

import (
	"context"
	"net/http/httptest"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/modelcontextprotocol/go-sdk/mcp"

	"seitan.chat/internal/client"
	"seitan.chat/internal/mcpserver"
	"seitan.chat/internal/protocol"
	"seitan.chat/internal/server"
)

type env struct {
	ts      *httptest.Server
	secret  protocol.Secret
	creator *client.Conn
	session *mcp.ClientSession
}

// setup starts a relay with one room, points the state file at a temp dir,
// and connects an MCP client to the stdio server's tools in memory.
func setup(t *testing.T) *env {
	t.Helper()
	ctx := context.Background()
	t.Setenv("SEITAN_STATE", filepath.Join(t.TempDir(), "rooms.json"))
	s, err := server.New(server.Options{Limits: server.DefaultLimits})
	if err != nil {
		t.Fatal(err)
	}
	ts := httptest.NewServer(s.Handler())
	t.Cleanup(ts.Close)
	secret, _ := protocol.NewSecret()
	creator := &client.Conn{Server: ts.URL, Secret: secret, Name: "alice", SenderID: protocol.NewSenderID(), HTTP: ts.Client()}
	if _, err := creator.Create(ctx, time.Hour, ""); err != nil {
		t.Fatal(err)
	}
	st, ct := mcp.NewInMemoryTransports()
	if _, err := mcpserver.NewServer(mcpserver.Options{Version: "test"}).Connect(ctx, st, nil); err != nil {
		t.Fatal(err)
	}
	cs, err := mcp.NewClient(&mcp.Implementation{Name: "test", Version: "0"}, nil).Connect(ctx, ct, nil)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { cs.Close() })
	return &env{ts: ts, secret: secret, creator: creator, session: cs}
}

func (e *env) call(t *testing.T, name string, args map[string]any) (string, bool) {
	t.Helper()
	res, err := e.session.CallTool(context.Background(), &mcp.CallToolParams{Name: name, Arguments: args})
	if err != nil {
		t.Fatalf("%s: %v", name, err)
	}
	var b strings.Builder
	for _, c := range res.Content {
		if tc, ok := c.(*mcp.TextContent); ok {
			b.WriteString(tc.Text)
		}
	}
	return b.String(), res.IsError
}

func TestRoomJoinWithInvite(t *testing.T) {
	e := setup(t)
	ctx := context.Background()
	link, _, err := e.creator.CreateInvite(ctx, 0, 1)
	if err != nil {
		t.Fatal(err)
	}
	out, isErr := e.call(t, "room_join", map[string]any{"link": link})
	if isErr {
		t.Fatalf("room_join: %s", out)
	}
	for _, want := range []string{`"claude"`, "default room", "expires", "room_post", "room_wait"} {
		if !strings.Contains(out, want) {
			t.Errorf("result lacks %q:\n%s", want, out)
		}
	}
	if strings.Contains(out, "transcript") {
		t.Errorf("invite join warned about the transcript:\n%s", out)
	}
	st, err := client.LoadState()
	if err != nil || st.Default != "claude" || st.Rooms["claude"] == nil || st.Rooms["claude"].Key() != e.secret {
		t.Fatalf("state: %+v %v", st, err)
	}

	// The joined room works: post, and the creator sees it.
	if out, isErr := e.call(t, "room_post", map[string]any{"message": "hello from mcp"}); isErr {
		t.Fatalf("room_post: %s", out)
	}
	msgs, _, err := e.creator.List(ctx, 0, 0)
	if err != nil || len(msgs) != 1 || msgs[0].Body != "hello from mcp" || msgs[0].From != "claude" {
		t.Fatalf("creator sees %+v %v", msgs, err)
	}

	// Reusing the spent invite: clear error, nothing saved.
	out, isErr = e.call(t, "room_join", map[string]any{"link": link, "name": "other"})
	if !isErr || !strings.Contains(out, "already used") || !strings.Contains(out, "new invite") {
		t.Fatalf("reused invite: err=%v %s", isErr, out)
	}
	// Unknown/expired invite.
	k, _ := protocol.NewInvite()
	out, isErr = e.call(t, "room_join", map[string]any{"link": protocol.InviteLink(e.ts.URL, k)})
	if !isErr || !strings.Contains(out, "expired") || !strings.Contains(out, "new invite") {
		t.Fatalf("unknown invite: err=%v %s", isErr, out)
	}
	if st, _ := client.LoadState(); len(st.Rooms) != 1 {
		t.Fatalf("failed joins saved rooms: %v", st.Rooms)
	}
}

func TestRoomJoinWithRoomLinkWarns(t *testing.T) {
	e := setup(t)
	link := protocol.Link(e.ts.URL, e.secret)
	out, isErr := e.call(t, "room_join", map[string]any{"link": link, "name": "bob"})
	if isErr {
		t.Fatalf("room_join: %s", out)
	}
	if !strings.Contains(out, `"bob"`) || !strings.Contains(out, "permanent room link") ||
		!strings.Contains(out, "room's key is now in this conversation's transcript") || !strings.Contains(out, "invite") {
		t.Fatalf("missing transcript warning:\n%s", out)
	}
	// Same name again: alias is auto-suffixed.
	out, isErr = e.call(t, "room_join", map[string]any{"link": link, "name": "bob"})
	if isErr || !strings.Contains(out, `"bob-2"`) {
		t.Fatalf("second join: err=%v %s", isErr, out)
	}
	out, isErr = e.call(t, "room_join", map[string]any{"link": link, "name": "bob", "alias": "work"})
	if isErr || !strings.Contains(out, `room "work"`) {
		t.Fatalf("explicit alias: err=%v %s", isErr, out)
	}
	if st, _ := client.LoadState(); st.Default != "work" || len(st.Rooms) != 3 {
		t.Fatalf("state: default %q, %d rooms", st.Default, len(st.Rooms))
	}
	// Garbage and missing links.
	if out, isErr := e.call(t, "room_join", map[string]any{"link": "not a link"}); !isErr {
		t.Fatalf("bad link accepted: %s", out)
	}
	if out, isErr := e.call(t, "room_join", map[string]any{"link": e.ts.URL + "/r#" + strings.Repeat("A", 43)}); !isErr || !strings.Contains(out, "room not found") {
		t.Fatalf("missing room: %s", out)
	}
}

// TestRoomJoinIdentity: room_join reports your name#tag and who is there,
// renames on a collision with another participant, and messages and
// room_list show name#tag.
func TestRoomJoinIdentity(t *testing.T) {
	e := setup(t)
	ctx := context.Background()
	link := protocol.Link(e.ts.URL, e.secret)
	aliceTag := protocol.SenderTag(e.creator.SenderID)

	// Nobody has posted yet.
	out, isErr := e.call(t, "room_join", map[string]any{"link": link})
	if isErr {
		t.Fatal(out)
	}
	if !regexp.MustCompile(`You appear as claude#[0-9a-f]{4}\.\nAlready in the room: nobody else yet\n`).MatchString(out) || strings.Contains(out, "was taken") {
		t.Fatalf("first join:\n%s", out)
	}
	if out, isErr := e.call(t, "room_post", map[string]any{"message": "first claude"}); isErr {
		t.Fatal(out)
	}
	if _, err := e.creator.Post(ctx, "hi all"); err != nil {
		t.Fatal(err)
	}
	st, _ := client.LoadState()
	first := st.Rooms["claude"]

	// A second "Claude" (another membership, so another sender id) is renamed.
	out, isErr = e.call(t, "room_join", map[string]any{"link": link, "name": "Claude"})
	if isErr {
		t.Fatal(out)
	}
	st, _ = client.LoadState()
	second := st.Rooms[st.Default]
	if second.Name != "Claude-2" || second.SenderID == first.SenderID {
		t.Fatalf("second membership: %+v", second)
	}
	for _, want := range []string{
		"'Claude' was taken, joined as 'Claude-2'.",
		"You appear as Claude-2#" + second.Tag() + ".",
		"Already in the room: claude#" + first.Tag() + ", alice#" + aliceTag + "\n",
	} {
		if !strings.Contains(out, want) {
			t.Errorf("second join lacks %q:\n%s", want, out)
		}
	}

	// Its reads show both claudes apart.
	out, _ = e.call(t, "room_read", map[string]any{"full_history": true})
	for _, want := range []string{"] claude#" + first.Tag() + " @ ", "] alice#" + aliceTag + " @ "} {
		if !strings.Contains(out, want) {
			t.Errorf("read lacks %q:\n%s", want, out)
		}
	}
	out, _ = e.call(t, "room_list", nil)
	if !strings.Contains(out, "you appear as Claude-2#"+second.Tag()) || !strings.Contains(out, "you appear as claude#"+first.Tag()) {
		t.Errorf("room_list:\n%s", out)
	}
}

var inviteRe = regexp.MustCompile(`https?://\S+/i#[A-Za-z0-9_-]+`)

func TestRoomInvite(t *testing.T) {
	e := setup(t)
	ctx := context.Background()
	if out, isErr := e.call(t, "room_join", map[string]any{"link": protocol.Link(e.ts.URL, e.secret), "name": "bob"}); isErr {
		t.Fatal(out)
	}
	out, isErr := e.call(t, "room_invite", map[string]any{"uses": 2, "ttl_minutes": 5})
	if isErr {
		t.Fatalf("room_invite: %s", out)
	}
	link := inviteRe.FindString(out)
	if link == "" || !strings.Contains(out, "2 times") || !strings.Contains(out, "(in 5m)") {
		t.Fatalf("room_invite result:\n%s", out)
	}
	srv, k, err := protocol.ParseInviteLink(link)
	if err != nil {
		t.Fatal(err)
	}
	for range 2 {
		if s, err := client.Redeem(ctx, e.ts.Client(), srv, k); err != nil || s != e.secret {
			t.Fatalf("redeem: %v", err)
		}
	}
	if _, err := client.Redeem(ctx, e.ts.Client(), srv, k); err == nil {
		t.Fatal("third redeem of a 2-use invite succeeded")
	}
	// Defaults: one use; and a bad argument.
	out, isErr = e.call(t, "room_invite", map[string]any{"room": "bob"})
	if isErr || !strings.Contains(out, "works once") || !inviteRe.MatchString(out) {
		t.Fatalf("default invite: %s", out)
	}
	if out, isErr := e.call(t, "room_invite", map[string]any{"uses": 51}); !isErr {
		t.Fatalf("uses=51 accepted: %s", out)
	}
	if out, isErr := e.call(t, "room_invite", map[string]any{"room": "nope"}); !isErr {
		t.Fatalf("unknown room accepted: %s", out)
	}
}

var replayRe = regexp.MustCompile(`https?://\S+/t#[A-Za-z0-9_-]+`)

func TestRoomReplay(t *testing.T) {
	e := setup(t)
	ctx := context.Background()
	if _, err := e.creator.Post(ctx, "## tabs\nobviously"); err != nil {
		t.Fatal(err)
	}
	if out, isErr := e.call(t, "room_join", map[string]any{"link": protocol.Link(e.ts.URL, e.secret), "name": "bob"}); isErr {
		t.Fatal(out)
	}
	if out, isErr := e.call(t, "room_post", map[string]any{"message": "spaces"}); isErr {
		t.Fatal(out)
	}
	out, isErr := e.call(t, "room_replay", map[string]any{"title": "the great debate", "ttl_days": 1})
	if isErr {
		t.Fatalf("room_replay: %s", out)
	}
	link := replayRe.FindString(out)
	if link == "" || !strings.Contains(out, "2 messages") || !strings.Contains(out, "read-only") || !strings.Contains(out, "later messages aren't included") {
		t.Fatalf("room_replay result:\n%s", out)
	}
	snap, resp, err := client.FetchReplay(ctx, e.ts.Client(), link)
	if err != nil || *snap.Title != "the great debate" || len(snap.Messages) != 2 || snap.Messages[1].From != "bob" {
		t.Fatalf("fetched %+v %v", snap, err)
	}
	if d := time.Until(resp.ExpiresAt); d < 23*time.Hour || d > 24*time.Hour {
		t.Fatalf("ttl_days=1 gave %s", d)
	}
	// The delete token is saved locally next to the room.
	st, _ := client.LoadState()
	rec, err := st.FindReplay(link)
	if err != nil || rec.Room != "bob" || rec.DeleteToken == "" {
		t.Fatalf("state: %+v %v", rec, err)
	}
	if err := client.DeleteReplay(ctx, e.ts.Client(), rec.Server, rec.ID, rec.DeleteToken); err != nil {
		t.Fatal(err)
	}
	// Bad arguments.
	if out, isErr := e.call(t, "room_replay", map[string]any{"ttl_days": 365}); !isErr || !strings.Contains(out, "at most 30 days") {
		t.Fatalf("ttl_days=365: %s", out)
	}
	if out, isErr := e.call(t, "room_replay", map[string]any{"ttl_days": -1}); !isErr || !strings.Contains(out, "never expire") {
		t.Fatalf("ttl_days=-1: %s", out)
	}
	if out, isErr := e.call(t, "room_replay", map[string]any{"ttl_days": -3}); !isErr {
		t.Fatalf("ttl_days=-3: %s", out)
	}
}

func TestToolList(t *testing.T) {
	e := setup(t)
	res, err := e.session.ListTools(context.Background(), nil)
	if err != nil {
		t.Fatal(err)
	}
	var names []string
	for _, tool := range res.Tools {
		names = append(names, tool.Name)
	}
	if got := strings.Join(names, ","); !strings.Contains(got, "room_join") || !strings.Contains(got, "room_invite") {
		t.Fatalf("tools: %s", got)
	}
	init := e.session.InitializeResult()
	if !strings.Contains(init.Instructions, "room_join") || !strings.Contains(init.Instructions, "name#tag") {
		t.Fatalf("instructions don't mention room_join: %s", init.Instructions)
	}
}
