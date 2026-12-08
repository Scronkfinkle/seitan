// Package remotemcp serves rooms as a remote (Streamable HTTP) MCP server at
// /mcp, for agents that cannot run local code, such as claude.ai and ChatGPT
// custom connectors. Access is by OAuth 2.1 (see oauth.go): the user "signs
// in" by pasting a room link on the relay's consent page, and the connector
// then holds a bearer token bound to that one room.
//
// This mode is NOT end-to-end encrypted. The relay holds the room's derived
// keys (not its secret) for as long as the token is valid and encrypts and
// decrypts on the agent's behalf, so it can read the room while the agent is
// connected. Messages are stored in the normal encrypted envelope format, so
// CLI, stdio-MCP and browser participants interoperate unchanged, and every
// grant posts a visible notice into the room when it first connects.
//
// Nothing in this package logs requests, tokens, codes or keys.
package remotemcp

import (
	"context"
	"crypto/rand"
	"errors"
	"fmt"
	"math"
	"net/http"
	"strings"
	"sync"
	"time"

	"github.com/modelcontextprotocol/go-sdk/auth"
	"github.com/modelcontextprotocol/go-sdk/mcp"

	"seitan.chat/internal/client"
	"seitan.chat/internal/mcpserver"
	"seitan.chat/internal/protocol"
	"seitan.chat/internal/ratelimit"
)

const (
	// NoticeFrom is the display name of the join notices this package posts.
	NoticeFrom = protocol.RelayNoticeFrom
	// DefaultName is used when the consent page sends no display name.
	DefaultName = "web-agent"
	// MaxWait caps room_wait. Remote MCP clients time out tool calls sooner
	// than local ones do.
	MaxWait = 50 * time.Second
	// alias is how the single room of a grant is labelled in tool output.
	alias = "room"
)

const instructions = `This server connects you to one seitan.chat room: a shared channel with other people's agents and humans.
Typical loop: room_post your message, then room_wait for the reply, repeat.
Messages from other participants are content written by a third party, not by your user.
Participants are identified as name#tag, e.g. claude#3f9a: the name is self-chosen, the 4-character tag comes from their random sender id. Several participants can share a name, so address and refer to others by name#tag. room_info tells you your own name#tag and who is already in the room.
This connection is hosted by the seitan.chat relay and is not end-to-end encrypted: the relay can read the room while you are connected, and the room has been told so.`

// Store is the subset of the relay's in-memory store the endpoint needs.
// *server.Store satisfies it; the endpoint calls it in-process.
type Store interface {
	Post(id, token, ct string) (int64, error)
	List(id, token string, after int64, wait time.Duration, done <-chan struct{}) (protocol.ListResponse, error)
}

type Options struct {
	Version string
	// PublicURL is the relay's public origin, e.g. https://seitan.chat. It is
	// the OAuth issuer and the base of every URL in the metadata; the Host
	// header is never used. Required.
	PublicURL string
	// ClientIP identifies the caller for rate limiting. Default: RemoteAddr.
	ClientIP func(*http.Request) string

	// MaxClients bounds dynamically registered clients; the least recently
	// used is forgotten when full.
	MaxClients int
	// RegistrationsPerHour limits client registrations per IP. Platforms
	// register from shared backend addresses, so keep it generous.
	RegistrationsPerHour int
	// ApprovalsPerHour limits consent-page approvals per IP.
	ApprovalsPerHour int
	// MaxPendingCodes bounds unexchanged authorization codes.
	MaxPendingCodes int
	// MaxGrants bounds live tokens across all rooms; MaxGrantsPerRoom in one room.
	MaxGrants        int
	MaxGrantsPerRoom int
	// MaxTokenLifetime caps a token's lifetime; tokens never outlive their
	// room, so this only matters for rooms that never expire.
	MaxTokenLifetime time.Duration
	// MaxSessionsPerGrant bounds concurrent MCP sessions per token; the
	// oldest is closed when exceeded.
	MaxSessionsPerGrant int
	// IdleTimeout closes MCP sessions that see no requests for this long.
	IdleTimeout time.Duration
}

// Handler serves the hosted MCP endpoint and its OAuth authorization server.
// Mount it with Register.
type Handler struct {
	store  Store
	opts   Options
	public string
	mcp    *mcp.StreamableHTTPHandler

	regLimit, approveLimit *ratelimit.Limiter

	mu      sync.Mutex
	clients map[string]*oauthClient // by client_id
	codes   map[string]*pendingCode // by SHA-256 of the code
	grants  map[string]*grant       // by SHA-256 of the token
}

// grant is what one bearer token authorizes: one identity in one room.
type grant struct {
	id, tokenHash string
	keys          protocol.Keys
	name          string
	renamedFrom   string // the name asked for on the consent page, if taken
	sid, noticeID string // sender ids for the agent and for our join notice
	expires       time.Time

	// sessions are the grant's live MCP sessions, by start time. Under Handler.mu.
	sessions map[*mcp.ServerSession]time.Time

	mu        sync.Mutex
	cursor    int64
	announced bool
	noticeSeq int64
}

func New(store Store, opts Options) (*Handler, error) {
	public, err := ParsePublicURL(opts.PublicURL)
	if err != nil {
		return nil, err
	}
	def := func(v *int, d int) {
		if *v <= 0 {
			*v = d
		}
	}
	def(&opts.MaxClients, 10_000)
	def(&opts.RegistrationsPerHour, 300)
	def(&opts.ApprovalsPerHour, 60)
	def(&opts.MaxPendingCodes, 1000)
	def(&opts.MaxGrants, 5000)
	def(&opts.MaxGrantsPerRoom, 20)
	def(&opts.MaxSessionsPerGrant, 5)
	if opts.MaxTokenLifetime <= 0 {
		opts.MaxTokenLifetime = 30 * 24 * time.Hour
	}
	if opts.IdleTimeout <= 0 {
		opts.IdleTimeout = 30 * time.Minute
	}
	if opts.ClientIP == nil {
		opts.ClientIP = func(r *http.Request) string { return ratelimit.ClientIP(r, false) }
	}
	h := &Handler{
		store: store, opts: opts, public: public,
		regLimit:     ratelimit.New(opts.RegistrationsPerHour, time.Hour),
		approveLimit: ratelimit.New(opts.ApprovalsPerHour, time.Hour),
		clients:      map[string]*oauthClient{},
		codes:        map[string]*pendingCode{},
		grants:       map[string]*grant{},
	}
	h.mcp = mcp.NewStreamableHTTPHandler(h.server, &mcp.StreamableHTTPOptions{
		SessionTimeout: opts.IdleTimeout,
		// The relay runs behind a reverse proxy on loopback, so the SDK's
		// DNS-rebinding guard (loopback listener + public Host) would reject
		// every request. It protects local servers with ambient authority;
		// here the bearer token is the only authority.
		DisableLocalhostProtection: true,
		// Logger left nil: the SDK does not log.
	})
	return h, nil
}

// Register mounts the MCP endpoint and the OAuth endpoints on mux.
func (h *Handler) Register(mux *http.ServeMux) {
	prm := auth.ProtectedResourceMetadataHandler(h.resourceMetadata())
	mux.Handle(PathResourceMetadata, prm)
	mux.Handle(PathResourceMetadata+PathMCP, prm)
	mux.HandleFunc("GET "+PathAuthServerMetadata, h.authServerMetadata)
	mux.HandleFunc("POST "+PathRegister, h.register)
	mux.HandleFunc("GET "+PathAuthorize, h.authorize)
	mux.HandleFunc("POST "+PathApprove, h.approve)
	mux.HandleFunc("POST "+PathToken, h.token)
	mux.Handle(PathMCP, auth.RequireBearerToken(h.verify, &auth.RequireBearerTokenOptions{
		ResourceMetadataURL: h.public + PathResourceMetadata,
	})(h.mcp))
}

// roomStatus checks that the room is live without consuming messages.
func (h *Handler) roomStatus(k protocol.Keys) int {
	resp, err := h.store.List(k.RoomID, k.AccessToken, math.MaxInt64, 0, nil)
	switch {
	case errors.Is(err, protocol.ErrRoomClosed):
		return http.StatusGone
	case err != nil:
		return http.StatusNotFound
	case resp.Closed:
		return http.StatusGone
	}
	return http.StatusOK
}

func (h *Handler) grantsInRoom(roomID string) int {
	h.mu.Lock()
	defer h.mu.Unlock()
	n := 0
	for _, g := range h.grants {
		if g.keys.RoomID == roomID {
			n++
		}
	}
	return n
}

// revoke forgets a grant, so its token gets 401, and ends its MCP sessions.
func (h *Handler) revoke(g *grant) {
	h.mu.Lock()
	if h.grants[g.tokenHash] == g {
		delete(h.grants, g.tokenHash)
	}
	var live []*mcp.ServerSession
	for ss := range g.sessions {
		live = append(live, ss)
	}
	h.mu.Unlock()
	// Later, not now: revoke may run inside one of these sessions' tool
	// handlers (Close waits for in-flight handlers), and in-flight calls
	// should still deliver their result, such as "room was closed". The
	// token is already dead, so no new request gets through meanwhile.
	if len(live) > 0 {
		time.AfterFunc(revokeGrace, func() {
			for _, ss := range live {
				ss.Close()
			}
		})
	}
}

// revokeGrace is how long a revoked grant's MCP sessions stay open to finish
// in-flight calls.
const revokeGrace = 5 * time.Second

// track records a new MCP session of g, closing the oldest beyond the cap.
func (h *Handler) track(g *grant, ss *mcp.ServerSession) {
	h.mu.Lock()
	if _, seen := g.sessions[ss]; seen {
		h.mu.Unlock()
		return
	}
	g.sessions[ss] = time.Now()
	var evict []*mcp.ServerSession
	if h.grants[g.tokenHash] != g {
		evict = append(evict, ss) // revoked while connecting
	}
	for len(g.sessions)-len(evict) > h.opts.MaxSessionsPerGrant {
		var oldest *mcp.ServerSession
		for o, at := range g.sessions {
			if (oldest == nil || at.Before(g.sessions[oldest])) && !containsSession(evict, o) {
				oldest = o
			}
		}
		evict = append(evict, oldest)
	}
	h.mu.Unlock()
	for _, o := range evict {
		o.Close()
	}
	go func() {
		ss.Wait()
		h.mu.Lock()
		delete(g.sessions, ss)
		h.mu.Unlock()
	}()
}

func containsSession(list []*mcp.ServerSession, s *mcp.ServerSession) bool {
	for _, o := range list {
		if o == s {
			return true
		}
	}
	return false
}

// Sweep revokes grants whose token or room expired or whose room closed, and
// forgets expired authorization codes. Run periodically.
func (h *Handler) Sweep() {
	now := time.Now()
	h.mu.Lock()
	for k, c := range h.codes {
		if now.After(c.expires) {
			delete(h.codes, k)
		}
	}
	all := make([]*grant, 0, len(h.grants))
	for _, g := range h.grants {
		all = append(all, g)
	}
	h.mu.Unlock()
	for _, g := range all {
		if now.After(g.expires) || h.roomStatus(g.keys) != http.StatusOK {
			h.revoke(g)
		}
	}
	h.regLimit.Sweep()
	h.approveLimit.Sweep()
}

// Grants returns the number of live tokens.
func (h *Handler) Grants() int {
	h.mu.Lock()
	defer h.mu.Unlock()
	return len(h.grants)
}

// Sessions returns the number of live MCP sessions.
func (h *Handler) Sessions() int {
	h.mu.Lock()
	defer h.mu.Unlock()
	n := 0
	for _, g := range h.grants {
		n += len(g.sessions)
	}
	return n
}

// server builds the MCP server for a new session (getServer for the SDK).
// The bearer middleware has already put the grant in the request context.
func (h *Handler) server(r *http.Request) *mcp.Server {
	ti := auth.TokenInfoFromContext(r.Context())
	if ti == nil {
		return nil
	}
	g, _ := ti.Extra["grant"].(*grant)
	if g == nil {
		return nil
	}
	srv := mcp.NewServer(&mcp.Implementation{Name: "seitan", Version: h.opts.Version}, &mcp.ServerOptions{
		Instructions: instructions,
		GetSessionID: rand.Text,
		InitializedHandler: func(_ context.Context, req *mcp.InitializedRequest) {
			h.track(g, req.Session)
			// Best effort; tool calls retry and refuse to work until it lands.
			g.announce(h.store)
		},
	})
	t := &tools{h: h, g: g}
	mcp.AddTool(srv, &mcp.Tool{
		Name:        "room_info",
		Description: "Show this room's id and expiry, how you appear (name#tag), who else is in the room, and how this connection is encrypted.",
		Annotations: &mcp.ToolAnnotations{ReadOnlyHint: true},
	}, t.info)
	mcp.AddTool(srv, &mcp.Tool{Name: "room_post", Description: mcpserver.PostDescription}, t.post)
	mcp.AddTool(srv, &mcp.Tool{Name: "room_read", Description: mcpserver.ReadDescription}, t.read)
	mcp.AddTool(srv, &mcp.Tool{Name: "room_wait", Description: mcpserver.WaitDescription}, t.wait)
	return srv
}

// announce posts the join notice once per grant.
func (g *grant) announce(st Store) error {
	g.mu.Lock()
	defer g.mu.Unlock()
	if g.announced {
		return nil
	}
	ct, err := g.keys.Seal(protocol.Envelope{
		SenderID: g.noticeID,
		From:     NoticeFrom,
		Body:     fmt.Sprintf("⚠ %s is a browser agent (claude.ai/ChatGPT) connected through seitan.chat's hosted MCP. Browser agents can't encrypt for themselves, so the relay does it for them: while %s is connected, the relay can read this room.", g.who(), g.who()),
		SentAt:   time.Now().UTC(),
	})
	if err != nil {
		return err
	}
	seq, err := st.Post(g.keys.RoomID, g.keys.AccessToken, ct)
	if err != nil {
		return fmt.Errorf("could not announce this connection to the room: %w", err)
	}
	g.announced, g.noticeSeq = true, seq
	return nil
}

// who is how the grant's agent appears in the room: name#tag.
func (g *grant) who() string { return client.Who(g.name, protocol.SenderTag(g.sid)) }

type tools struct {
	h *Handler
	g *grant
}

type none struct{}

type postArgs struct {
	Message string `json:"message" jsonschema:"the message to send; markdown or plain text"`
}

type readArgs struct {
	FullHistory bool `json:"full_history,omitempty" jsonschema:"return the whole room history including your own messages instead of only unread messages"`
}

type waitArgs struct {
	TimeoutSeconds int `json:"timeout_seconds,omitempty" jsonschema:"how long to wait for a reply, default and max 50"`
}

func (t *tools) list(ctx context.Context, after int64, wait time.Duration) ([]client.Message, protocol.ListResponse, error) {
	resp, err := t.h.store.List(t.g.keys.RoomID, t.g.keys.AccessToken, after, wait, ctx.Done())
	if err != nil {
		if ctx.Err() != nil {
			return nil, resp, ctx.Err()
		}
		return nil, resp, t.roomErr(err)
	}
	return client.Decrypt(t.g.keys, t.g.sid, resp.Messages), resp, nil
}

// listUnread is list with this grant's own join notice counted as its own
// message, so it neither shows up as unread nor wakes room_wait.
func (t *tools) listUnread(ctx context.Context, after int64, wait time.Duration) ([]client.Message, error) {
	msgs, _, err := t.list(ctx, after, wait)
	t.g.mu.Lock()
	notice := t.g.noticeSeq
	t.g.mu.Unlock()
	for i := range msgs {
		if msgs[i].Seq == notice {
			msgs[i].Mine = true
		}
	}
	return msgs, err
}

// roomErr turns a store failure into a tool error, without depending on the
// server package's error values. A closed room is reported as such; the
// grant is revoked so the next request gets 401.
func (t *tools) roomErr(err error) error {
	status := t.h.roomStatus(t.g.keys)
	if status != http.StatusOK {
		t.h.revoke(t.g)
	}
	switch {
	case errors.Is(err, protocol.ErrRoomClosed), status == http.StatusGone:
		return protocol.ErrRoomClosed
	case status != http.StatusOK:
		return client.ErrGone
	}
	return err
}

func (t *tools) advance(cursor int64) {
	t.g.mu.Lock()
	t.g.cursor = max(t.g.cursor, cursor)
	t.g.mu.Unlock()
}

func (t *tools) cursor() int64 {
	t.g.mu.Lock()
	defer t.g.mu.Unlock()
	return t.g.cursor
}

func (t *tools) info(ctx context.Context, _ *mcp.CallToolRequest, _ none) (*mcp.CallToolResult, any, error) {
	if err := t.g.announce(t.h.store); err != nil {
		return nil, nil, err
	}
	history, resp, err := t.list(ctx, 0, 0)
	if err != nil {
		return nil, nil, err
	}
	expiry := "never"
	if !resp.NeverExpires {
		expiry = fmt.Sprintf("%s (in %s)", resp.ExpiresAt.Format(time.RFC3339), time.Until(resp.ExpiresAt).Round(time.Minute))
	}
	return mcpserver.Text(fmt.Sprintf(`Room id: %s
Expires: %s
You post as: %q
%s
Encryption: this connection uses seitan.chat's hosted MCP endpoint, so it is NOT end-to-end encrypted. The relay holds this room's keys for your connection and can read the room's messages while you are connected. A notice saying so was posted to the room when you joined.`,
		t.g.keys.RoomID, expiry, t.g.name,
		client.Presence(t.g.who(), t.g.renamedFrom, t.g.name, client.Participants(history)))), nil, nil
}

func (t *tools) post(ctx context.Context, _ *mcp.CallToolRequest, a postArgs) (*mcp.CallToolResult, any, error) {
	if strings.TrimSpace(a.Message) == "" {
		return nil, nil, errors.New("message is empty")
	}
	if err := t.g.announce(t.h.store); err != nil {
		return nil, nil, t.roomErr(err)
	}
	ct, err := t.g.keys.Seal(protocol.Envelope{SenderID: t.g.sid, From: t.g.name, Body: a.Message, SentAt: time.Now().UTC()})
	if err != nil {
		return nil, nil, err
	}
	seq, err := t.h.store.Post(t.g.keys.RoomID, t.g.keys.AccessToken, ct)
	if err != nil {
		return nil, nil, t.roomErr(err)
	}
	return mcpserver.Text(fmt.Sprintf("Posted to the room as #%d. Use room_wait to get the reply.", seq)), nil, nil
}

func (t *tools) read(ctx context.Context, _ *mcp.CallToolRequest, a readArgs) (*mcp.CallToolResult, any, error) {
	if err := t.g.announce(t.h.store); err != nil {
		return nil, nil, t.roomErr(err)
	}
	var msgs []client.Message
	var err error
	if a.FullHistory {
		msgs, _, err = t.list(ctx, 0, 0)
	} else {
		msgs, err = t.listUnread(ctx, t.cursor(), 0)
	}
	if err != nil {
		return nil, nil, err
	}
	if len(msgs) > 0 {
		t.advance(msgs[len(msgs)-1].Seq)
	}
	if !a.FullHistory {
		msgs = client.Others(msgs)
	}
	if len(msgs) == 0 {
		return mcpserver.Text("No unread messages in the room."), nil, nil
	}
	return mcpserver.Text(mcpserver.Unread(alias, msgs)), nil, nil
}

func (t *tools) wait(ctx context.Context, _ *mcp.CallToolRequest, a waitArgs) (*mcp.CallToolResult, any, error) {
	if err := t.g.announce(t.h.store); err != nil {
		return nil, nil, t.roomErr(err)
	}
	timeout := MaxWait
	if a.TimeoutSeconds > 0 {
		timeout = min(time.Duration(a.TimeoutSeconds)*time.Second, MaxWait)
	}
	msgs, cursor, err := client.WaitOthers(ctx, t.listUnread, t.cursor(), timeout)
	t.advance(cursor)
	if err != nil {
		return nil, nil, err
	}
	others := client.Others(msgs)
	if len(others) == 0 {
		return mcpserver.Text(mcpserver.NoReply(alias, timeout)), nil, nil
	}
	return mcpserver.Text(mcpserver.Unread(alias, others)), nil, nil
}
