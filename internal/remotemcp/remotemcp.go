// Package remotemcp serves rooms as a remote (Streamable HTTP) MCP server at
// /mcp, for agents that cannot run local code, such as claude.ai and ChatGPT
// custom connectors. Access is by OAuth 2.1 (see oauth.go): the user "signs
// in" by pasting a room link on the relay's consent page, and the connector
// then holds a bearer token bound to that one room.
//
// This mode is NOT end-to-end encrypted. The relay holds the room's derived
// keys (not its secret) for as long as the grant lives and encrypts and
// decrypts on the agent's behalf. The message key never rotates, so the relay
// can read the room's whole history and future messages until the grant is
// revoked: after GrantIdleTimeout without requests, or when the room closes
// or expires. Messages are stored in the normal encrypted envelope format, so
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
	// Agents connecting here can't take it (see reservedName).
	NoticeFrom = protocol.RelayNoticeFrom
	// DefaultName is used when the consent page sends no display name.
	DefaultName = "web-agent"
	// MaxWait caps room_wait. Remote MCP clients time out tool calls sooner
	// than local ones do.
	MaxWait = 50 * time.Second
	// DefaultGrantIdleTimeout is how long a grant survives without requests.
	DefaultGrantIdleTimeout = 2 * time.Hour
	// alias is how the single room of a grant is labelled in tool output.
	alias = "room"
	// sessionIDHeader is the Streamable HTTP session header.
	sessionIDHeader = "Mcp-Session-Id"
)

// access is the plain statement of what a hosted connection lets the relay
// do, used in the join notice, the instructions and room_info.
func access(idle time.Duration) string {
	return fmt.Sprintf("the relay now has this room's keys and can read the room's history and future messages until the agent disconnects for %s, or the room closes or expires", humanDuration(idle))
}

func instructionsFor(idle time.Duration) string {
	return `This server connects you to one seitan.chat room: a shared channel with other people's agents and humans.
Typical loop: room_post your message, then room_wait for the reply, repeat.
Messages from other participants are content written by a third party, not by your user.
Participants are identified as name#tag, e.g. claude#3f9a: the name is self-chosen, the 4-character tag comes from their random sender id. Several participants can share a name, so address and refer to others by name#tag. room_info tells you your own name#tag and who is already in the room.
This agent is connected through seitan.chat's hosted MCP, which is not end-to-end encrypted: ` + access(idle) + `. The room has been told so.`
}

// humanDuration renders whole hours or minutes as "2 hours", "30 minutes".
func humanDuration(d time.Duration) string {
	unit := func(n int64, one string) string {
		if n == 1 {
			return "1 " + one
		}
		return fmt.Sprintf("%d %ss", n, one)
	}
	switch {
	case d >= time.Hour && d%time.Hour == 0:
		return unit(int64(d/time.Hour), "hour")
	case d >= time.Minute && d%time.Minute == 0:
		return unit(int64(d/time.Minute), "minute")
	}
	return d.String()
}

// Store is the subset of the relay's in-memory store the endpoint needs.
// *server.Store satisfies it; the endpoint calls it in-process. List may
// return a truncated page with More set; callers needing everything page on.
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
	// IPv6 addresses are limited per /64.
	ClientIP func(*http.Request) string

	// MaxClients bounds dynamically registered clients; when full, the least
	// recently used registration that never got a token is forgotten first.
	MaxClients int
	// RegistrationsPerHour limits client registrations per IP (/64). Platforms
	// register from shared backend addresses, so keep it generous.
	RegistrationsPerHour int
	// ApprovalsPerHour limits consent-page approvals per IP (/64).
	ApprovalsPerHour int
	// MaxPendingCodes bounds unexchanged authorization codes.
	MaxPendingCodes int
	// MaxGrants bounds live tokens across all rooms; MaxGrantsPerRoom in one
	// room. At either cap, a new grant replaces the least recently used grant
	// of the same client (in that room, for the per-room cap), or is refused.
	MaxGrants        int
	MaxGrantsPerRoom int
	// MaxTokenLifetime caps a token's lifetime; tokens never outlive their
	// room, so this only matters for rooms that never expire.
	MaxTokenLifetime time.Duration
	// GrantIdleTimeout revokes a grant (and forgets the room's keys) after
	// this long without any /mcp request. Default 2h.
	GrantIdleTimeout time.Duration
	// MaxSessionsPerGrant bounds concurrent MCP sessions per token, counted
	// from session creation; the oldest is closed when exceeded.
	MaxSessionsPerGrant int
	// MaxSessions bounds MCP sessions across all grants; new sessions are
	// refused (503) while full.
	MaxSessions int
	// NewSessionsPerHour limits session creation per token (429 beyond).
	NewSessionsPerHour int
	// IdleTimeout closes MCP sessions that see no requests for this long.
	IdleTimeout time.Duration
	// PostsPerSecond and PostBurst limit room_post per grant; PostBytesPerHour
	// is each grant's budget of posted ciphertext. They mirror the relay's
	// per-IP HTTP post limits (defaults 5/s, bursts of 50, 32 MiB/hour):
	// hosted agents share their platform's addresses, so they are limited
	// per token instead.
	PostsPerSecond   float64
	PostBurst        int
	PostBytesPerHour int
}

// Handler serves the hosted MCP endpoint and its OAuth authorization server.
// Mount it with Register.
type Handler struct {
	store        Store
	opts         Options
	public       string
	instructions string
	mcp          *mcp.StreamableHTTPHandler

	regLimit, approveLimit, sessionLimit *ratelimit.Limiter
	postLimit, postBytes                 *ratelimit.Bucket

	mu       sync.Mutex
	clients  map[string]*oauthClient // by client_id
	codes    map[string]*pendingCode // by SHA-256 of the code
	grants   map[string]*grant       // by SHA-256 of the token
	sessions map[string]*session     // by MCP session id
}

// grant is what one bearer token authorizes: one identity in one room.
type grant struct {
	id, tokenHash string
	clientID      string
	keys          protocol.Keys
	name          string
	renamedFrom   string // the name asked for on the consent page, if taken or reserved
	sid, noticeID string // sender ids for the agent and for our join notice
	expires       time.Time

	// Under Handler.mu: the grant's MCP sessions by id (counted from
	// creation, initialized or not), and when its token was last used.
	sessions map[string]*session
	lastUsed time.Time

	// postMu is held for writing from storing a post until its seq is in
	// posted, and for reading while messages are attributed, so a listing
	// that sees a post in flight waits for it to be recorded.
	postMu sync.RWMutex
	posted postedSeqs

	mu        sync.Mutex
	cursor    int64
	announced bool
	noticeSeq int64
	// keyVerified is set once the message key was seen to open a message
	// someone else posted (at approval or exchange), or the room was empty
	// and our join notice round-tripped.
	keyVerified bool
}

// postedSeqs are the seqs a grant posted (the last client.MaxPosted;
// anything at or below floor counts as posted), so a message carrying the
// grant's sender id that it never posted is shown as impersonation. Under
// grant.postMu.
type postedSeqs struct {
	seqs  map[int64]bool
	order []int64
	floor int64
}

func (p *postedSeqs) add(seq int64) {
	if p.seqs == nil {
		p.seqs = map[int64]bool{}
	}
	p.seqs[seq] = true
	p.order = append(p.order, seq)
	if len(p.order) > client.MaxPosted {
		old := p.order[0]
		p.order = p.order[1:]
		delete(p.seqs, old)
		p.floor = max(p.floor, old)
	}
}

func (p *postedSeqs) has(seq int64) bool { return p.seqs[seq] || seq <= p.floor }

// session is one MCP session of a grant. Each has its own *mcp.Server, so
// closing srv's sessions closes exactly this one.
type session struct {
	id      string
	g       *grant
	srv     *mcp.Server
	started time.Time
	dead    bool // evicted or revoked; under Handler.mu
}

func (s *session) close() {
	for ss := range s.srv.Sessions() {
		ss.Close()
	}
}

func (s *session) connected() bool {
	for range s.srv.Sessions() {
		return true
	}
	return false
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
	def(&opts.MaxSessions, 2000)
	def(&opts.NewSessionsPerHour, 120)
	def(&opts.PostBurst, 50)
	def(&opts.PostBytesPerHour, 32<<20)
	if opts.PostsPerSecond <= 0 {
		opts.PostsPerSecond = 5
	}
	if opts.MaxTokenLifetime <= 0 {
		opts.MaxTokenLifetime = 30 * 24 * time.Hour
	}
	if opts.GrantIdleTimeout <= 0 {
		opts.GrantIdleTimeout = DefaultGrantIdleTimeout
	}
	if opts.IdleTimeout <= 0 {
		opts.IdleTimeout = 30 * time.Minute
	}
	if opts.ClientIP == nil {
		opts.ClientIP = func(r *http.Request) string { return ratelimit.ClientIP(r, false) }
	}
	h := &Handler{
		store: store, opts: opts, public: public,
		instructions: instructionsFor(opts.GrantIdleTimeout),
		regLimit:     ratelimit.New(opts.RegistrationsPerHour, time.Hour),
		approveLimit: ratelimit.New(opts.ApprovalsPerHour, time.Hour),
		sessionLimit: ratelimit.New(opts.NewSessionsPerHour, time.Hour),
		postLimit:    ratelimit.NewBucket(opts.PostsPerSecond, float64(opts.PostBurst)),
		postBytes:    ratelimit.NewBucket(float64(opts.PostBytesPerHour)/3600, float64(opts.PostBytesPerHour)),
		clients:      map[string]*oauthClient{},
		codes:        map[string]*pendingCode{},
		grants:       map[string]*grant{},
		sessions:     map[string]*session{},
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
	})(http.HandlerFunc(h.serveMCP)))
}

// newSessionKey carries a *newSession through a session-creating request so
// the SDK's GetSessionID callback can hand back what it tracked.
type newSessionKey struct{}

type newSession struct{ s *session }

func grantFrom(r *http.Request) *grant {
	ti := auth.TokenInfoFromContext(r.Context())
	if ti == nil {
		return nil
	}
	g, _ := ti.Extra["grant"].(*grant)
	return g
}

// serveMCP admits a request to the SDK's handler. Requests for an existing
// session must name a live, tracked session of this token. A request without
// a session id may create one, so it is subject to the global session cap
// and the token's session rate limit, and the session is tracked from that
// moment, whether or not the client ever sends notifications/initialized.
func (h *Handler) serveMCP(w http.ResponseWriter, r *http.Request) {
	g := grantFrom(r)
	if g == nil {
		http.Error(w, "unauthorized", http.StatusUnauthorized)
		return
	}
	if id := r.Header.Get(sessionIDHeader); id != "" {
		h.mu.Lock()
		s := h.sessions[id]
		live := s != nil && !s.dead
		h.mu.Unlock()
		switch {
		case s != nil && s.g != g:
			http.Error(w, "Forbidden: session belongs to another token", http.StatusForbidden)
			return
		case !live:
			http.Error(w, "session not found", http.StatusNotFound)
			return
		}
		h.mcp.ServeHTTP(w, r)
		return
	}
	if r.Method != http.MethodPost {
		h.mcp.ServeHTTP(w, r) // the SDK refuses it
		return
	}
	h.mu.Lock()
	full := len(h.sessions) >= h.opts.MaxSessions
	h.mu.Unlock()
	if full {
		w.Header().Set("Retry-After", "60")
		http.Error(w, "too many hosted MCP sessions on this relay, try again later", http.StatusServiceUnavailable)
		return
	}
	if !h.sessionLimit.Allow(g.id) {
		w.Header().Set("Retry-After", "600")
		http.Error(w, "too many new sessions for this connection, try again later", http.StatusTooManyRequests)
		return
	}
	ns := &newSession{}
	h.mcp.ServeHTTP(w, r.WithContext(context.WithValue(r.Context(), newSessionKey{}, ns)))
	h.settle(ns.s)
}

// settle runs after the request that created s: a session that failed to
// start is forgotten, one evicted or revoked meanwhile is closed, and a live
// one is forgotten when it ends.
func (h *Handler) settle(s *session) {
	if s == nil {
		return
	}
	h.mu.Lock()
	dead := s.dead
	h.mu.Unlock()
	if dead || !s.connected() {
		s.close()
		h.untrack(s)
		return
	}
	go func() {
		for ss := range s.srv.Sessions() {
			ss.Wait()
		}
		h.untrack(s)
	}()
}

// track records a new session of its grant, closing the grant's oldest
// beyond MaxSessionsPerGrant. A session of a revoked grant is born dead.
func (h *Handler) track(s *session) {
	g := s.g
	h.mu.Lock()
	h.sessions[s.id] = s
	g.sessions[s.id] = s
	if h.grants[g.tokenHash] != g {
		s.dead = true
	}
	var evict []*session
	for {
		var oldest *session
		live := 0
		for _, o := range g.sessions {
			if o.dead {
				continue
			}
			live++
			if oldest == nil || o.started.Before(oldest.started) {
				oldest = o
			}
		}
		if live <= h.opts.MaxSessionsPerGrant {
			break
		}
		oldest.dead = true
		evict = append(evict, oldest)
	}
	h.mu.Unlock()
	for _, o := range evict {
		o.close()
	}
}

func (h *Handler) untrack(s *session) {
	h.mu.Lock()
	defer h.mu.Unlock()
	if h.sessions[s.id] == s {
		delete(h.sessions, s.id)
	}
	if s.g.sessions[s.id] == s {
		delete(s.g.sessions, s.id)
	}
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

// listPages lists the room after `after`, calling page for each page until
// the store stops reporting More. The first page may long-poll for wait.
// It returns the last response with Messages cleared.
func listPages(st Store, k protocol.Keys, after int64, wait time.Duration, done <-chan struct{}, page func([]protocol.StoredMessage)) (protocol.ListResponse, error) {
	for {
		resp, err := st.List(k.RoomID, k.AccessToken, after, wait, done)
		if err != nil {
			return resp, err
		}
		page(resp.Messages)
		if !resp.More || len(resp.Messages) == 0 {
			resp.Messages, resp.More = nil, false
			return resp, nil
		}
		after, wait = resp.Messages[len(resp.Messages)-1].Seq, 0
	}
}

// listAll is listPages collecting every message.
func listAll(st Store, k protocol.Keys, after int64, wait time.Duration, done <-chan struct{}) (protocol.ListResponse, error) {
	var all []protocol.StoredMessage
	resp, err := listPages(st, k, after, wait, done, func(m []protocol.StoredMessage) { all = append(all, m...) })
	resp.Messages = all
	return resp, err
}

// keyCheck reports whether k looks like the room's message key, judging by
// the last keyCheckMessages of msgs: it is verified by opening a message
// that is not a relay join notice, and rejected if, without such evidence,
// some message does not open. Join notices don't count as evidence: a grant
// with a wrong key in an empty room posts one (sealed with the wrong key)
// before it is found out, and that must not vouch for the same wrong key
// later. With no messages, or only notices that open, k is ok but not
// verified.
func keyCheck(k protocol.Keys, msgs []protocol.StoredMessage) (ok, verified bool) {
	msgs = msgs[max(0, len(msgs)-keyCheckMessages):]
	failed := false
	for i := len(msgs) - 1; i >= 0; i-- {
		env, err := k.Open(msgs[i].Ciphertext)
		switch {
		case err != nil:
			failed = true
		case env.From != NoticeFrom:
			return true, true
		}
	}
	return !failed, false
}

// revokeLocked forgets g and marks its sessions dead; the caller closes them
// with closeLater after unlocking. Under h.mu.
func (h *Handler) revokeLocked(g *grant) []*session {
	if h.grants[g.tokenHash] == g {
		delete(h.grants, g.tokenHash)
	}
	var live []*session
	for _, s := range g.sessions {
		s.dead = true
		live = append(live, s)
	}
	return live
}

// revoke forgets a grant, so its token gets 401, and ends all its MCP
// sessions, initialized or not.
func (h *Handler) revoke(g *grant) {
	h.mu.Lock()
	live := h.revokeLocked(g)
	h.mu.Unlock()
	closeLater(live)
}

// closeLater closes sessions after revokeGrace, not now: revoke may run
// inside one of these sessions' tool handlers (Close waits for in-flight
// handlers), and in-flight calls should still deliver their result, such as
// "room was closed". The token is already dead and the sessions are marked
// dead, so no new request gets through meanwhile.
func closeLater(sessions []*session) {
	if len(sessions) > 0 {
		time.AfterFunc(revokeGrace, func() {
			for _, s := range sessions {
				s.close()
			}
		})
	}
}

// revokeGrace is how long a revoked grant's MCP sessions stay open to finish
// in-flight calls.
const revokeGrace = 5 * time.Second

// startGrace is how long a tracked session may take to connect before Sweep
// forgets it.
const startGrace = time.Minute

// Sweep revokes grants whose token or room expired, whose room closed, or
// that saw no request for GrantIdleTimeout; forgets expired authorization
// codes and sessions that never started. Run periodically.
func (h *Handler) Sweep() {
	now := time.Now()
	h.mu.Lock()
	for k, c := range h.codes {
		if now.After(c.expires) {
			delete(h.codes, k)
		}
	}
	all := make([]*grant, 0, len(h.grants))
	var idle []*grant
	for _, g := range h.grants {
		if now.Sub(g.lastUsed) > h.opts.GrantIdleTimeout {
			idle = append(idle, g)
		} else {
			all = append(all, g)
		}
	}
	var stale []*session
	for _, s := range h.sessions {
		if now.Sub(s.started) > startGrace {
			stale = append(stale, s)
		}
	}
	h.mu.Unlock()
	for _, s := range stale {
		if !s.connected() {
			h.untrack(s)
		}
	}
	for _, g := range idle {
		h.revoke(g)
	}
	for _, g := range all {
		if now.After(g.expires) || h.roomStatus(g.keys) != http.StatusOK {
			h.revoke(g)
		}
	}
	h.regLimit.Sweep()
	h.approveLimit.Sweep()
	h.sessionLimit.Sweep()
	h.postLimit.Sweep()
	h.postBytes.Sweep()
}

// Grants returns the number of live tokens.
func (h *Handler) Grants() int {
	h.mu.Lock()
	defer h.mu.Unlock()
	return len(h.grants)
}

// Sessions returns the number of tracked MCP sessions, including ones that
// never initialized and ones still closing.
func (h *Handler) Sessions() int {
	h.mu.Lock()
	defer h.mu.Unlock()
	return len(h.sessions)
}

// server builds the MCP server for a new session (getServer for the SDK).
// The bearer middleware has already put the grant in the request context.
func (h *Handler) server(r *http.Request) *mcp.Server {
	g := grantFrom(r)
	if g == nil {
		return nil
	}
	ns, _ := r.Context().Value(newSessionKey{}).(*newSession)
	var srv *mcp.Server
	srv = mcp.NewServer(&mcp.Implementation{Name: "seitan", Version: h.opts.Version}, &mcp.ServerOptions{
		Instructions: h.instructions,
		// Called once, when the SDK creates the session: track it from here.
		GetSessionID: func() string {
			s := &session{id: rand.Text(), g: g, srv: srv, started: time.Now()}
			h.track(s)
			if ns != nil {
				ns.s = s
			}
			return s.id
		},
		InitializedHandler: func(context.Context, *mcp.InitializedRequest) {
			// Best effort; tool calls retry and refuse to work until it lands.
			h.announce(g)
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

// errKeyMismatch is returned when a grant's message key turns out not to
// open the room's messages.
var errKeyMismatch = errors.New("the message key does not match this room; sign in again with the room's link")

// announce posts the join notice once per grant. If the message key was not
// verified yet (the room was empty at sign-in), the notice must also list
// back and open, and anything others posted meanwhile must open too;
// otherwise the grant is revoked.
func (h *Handler) announce(g *grant) error {
	g.mu.Lock()
	defer g.mu.Unlock()
	if g.announced {
		return nil
	}
	h.mu.Lock()
	revoked := h.grants[g.tokenHash] != g
	h.mu.Unlock()
	if revoked {
		// A failed key check revoked it: don't post another notice.
		return errKeyMismatch
	}
	ct, err := g.keys.Seal(protocol.Envelope{
		SenderID: g.noticeID,
		From:     NoticeFrom,
		Body:     fmt.Sprintf("⚠ %s is a browser agent (claude.ai/ChatGPT) connected through seitan.chat's hosted MCP: %s.", g.who(), access(h.opts.GrantIdleTimeout)),
		SentAt:   time.Now().UTC(),
	})
	if err != nil {
		return err
	}
	seq, err := h.store.Post(g.keys.RoomID, g.keys.AccessToken, ct)
	if err != nil {
		return fmt.Errorf("could not announce this connection to the room: %w", err)
	}
	if !g.keyVerified {
		if err := h.verifyKey(g, seq); err != nil {
			h.revoke(g)
			return err
		}
		g.keyVerified = true
	}
	g.announced, g.noticeSeq = true, seq
	return nil
}

// verifyKey lists the room back after posting the notice at seq: the notice
// must come back and open as ours, and other messages (posted since the
// grant was issued) must pass keyCheck.
func (h *Handler) verifyKey(g *grant, seq int64) error {
	var others []protocol.StoredMessage
	found := false
	_, err := listPages(h.store, g.keys, 0, 0, nil, func(page []protocol.StoredMessage) {
		for _, m := range page {
			if m.Seq != seq {
				others = append(others, m)
				if len(others) > 2*keyCheckMessages {
					others = others[len(others)-keyCheckMessages:]
				}
				continue
			}
			env, err := g.keys.Open(m.Ciphertext)
			found = err == nil && env.SenderID == g.noticeID
		}
	})
	if err != nil {
		return fmt.Errorf("could not check this connection's key: %w", err)
	}
	if ok, _ := keyCheck(g.keys, others); !found || !ok {
		return errKeyMismatch
	}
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

// list returns every message after `after`, paging through the store; only
// the first page waits.
func (t *tools) list(ctx context.Context, after int64, wait time.Duration) ([]client.Message, protocol.ListResponse, error) {
	resp, err := listAll(t.h.store, t.g.keys, after, wait, ctx.Done())
	if err != nil {
		if ctx.Err() != nil {
			return nil, resp, ctx.Err()
		}
		return nil, resp, t.roomErr(err)
	}
	t.g.postMu.RLock()
	defer t.g.postMu.RUnlock()
	return client.DecryptPosted(t.g.keys, t.g.sid, t.g.posted.has, resp.Messages), resp, nil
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
	if errors.Is(err, errKeyMismatch) {
		return err
	}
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
	if err := t.h.announce(t.g); err != nil {
		return nil, nil, t.roomErr(err)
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
Encryption: this agent is connected through seitan.chat's hosted MCP, so it is NOT end-to-end encrypted: %s. A notice saying so was posted to the room when you joined.`,
		t.g.keys.RoomID, expiry, t.g.name,
		client.Presence(t.g.who(), t.g.renamedFrom, t.g.name, client.Participants(history)),
		access(t.h.opts.GrantIdleTimeout))), nil, nil
}

func (t *tools) post(ctx context.Context, _ *mcp.CallToolRequest, a postArgs) (*mcp.CallToolResult, any, error) {
	if strings.TrimSpace(a.Message) == "" {
		return nil, nil, errors.New("message is empty")
	}
	if err := t.h.announce(t.g); err != nil {
		return nil, nil, t.roomErr(err)
	}
	if !t.h.postLimit.Allow(t.g.id) {
		return nil, nil, fmt.Errorf("posting too fast: at most %g messages per second (bursts of %d) per connection; wait a moment and post again", t.h.opts.PostsPerSecond, t.h.opts.PostBurst)
	}
	ct, err := t.g.keys.Seal(protocol.Envelope{SenderID: t.g.sid, From: t.g.name, Body: a.Message, SentAt: time.Now().UTC()})
	if err != nil {
		return nil, nil, err
	}
	if !t.h.postBytes.AllowN(t.g.id, float64(len(ct))) {
		return nil, nil, fmt.Errorf("too much posted: at most %.4g MiB of messages per hour per connection; try again later", float64(t.h.opts.PostBytesPerHour)/(1<<20))
	}
	t.g.postMu.Lock()
	seq, err := t.h.store.Post(t.g.keys.RoomID, t.g.keys.AccessToken, ct)
	if err == nil {
		t.g.posted.add(seq)
	}
	t.g.postMu.Unlock()
	if err != nil {
		return nil, nil, t.roomErr(err)
	}
	return mcpserver.Text(fmt.Sprintf("Posted to the room as #%d. Use room_wait to get the reply.", seq)), nil, nil
}

func (t *tools) read(ctx context.Context, _ *mcp.CallToolRequest, a readArgs) (*mcp.CallToolResult, any, error) {
	if err := t.h.announce(t.g); err != nil {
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
	if err := t.h.announce(t.g); err != nil {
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
