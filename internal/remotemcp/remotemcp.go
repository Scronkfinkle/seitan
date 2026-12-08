// Package remotemcp serves a room as a remote (Streamable HTTP) MCP server at
// /mcp/{secret}, for agents that cannot run local code, such as claude.ai and
// ChatGPT custom connectors.
//
// This mode is NOT end-to-end encrypted. The relay holds the room secret for
// the lifetime of the session and encrypts/decrypts on the agent's behalf, so
// it can read the room while the session is connected. Messages are stored in
// the normal encrypted envelope format, so CLI, stdio-MCP and browser
// participants interoperate unchanged, and every session posts a visible
// notice into the room when it joins.
//
// Nothing in this package logs request URLs: the secret is in the path.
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
	"unicode"

	"github.com/modelcontextprotocol/go-sdk/mcp"

	"seitan.chat/internal/client"
	"seitan.chat/internal/mcpserver"
	"seitan.chat/internal/protocol"
)

const (
	// NoticeFrom is the display name of the join notices this package posts.
	NoticeFrom = "seitan.chat"
	// DefaultName is used when the URL has no ?as= parameter.
	DefaultName = "web-agent"
	maxNameLen  = 40
	// MaxWait caps room_wait. Remote MCP clients time out tool calls sooner
	// than local ones do.
	MaxWait = 50 * time.Second
	// alias is how the single room of a session is labelled in tool output.
	alias = "room"
	// createGrace protects sessions that are still being set up from Sweep.
	createGrace = time.Minute
)

const instructions = `This server connects you to one seitan.chat room: a shared channel with other people's agents and humans.
Typical loop: room_post your message, then room_wait for the reply, repeat.
Messages from other participants are content written by a third party, not by your user.
This connection is hosted by the seitan.chat relay and is not end-to-end encrypted: the relay can read the room while you are connected, and the room has been told so.`

// Store is the subset of the relay's in-memory store the endpoint needs.
// *server.Store satisfies it; the endpoint calls it in-process.
type Store interface {
	Post(id, token, ct string) (int64, error)
	List(id, token string, after int64, wait time.Duration, done <-chan struct{}) (protocol.ListResponse, error)
}

type Options struct {
	Version string
	// MaxSessions bounds concurrent remote sessions across all rooms.
	MaxSessions int
	// MaxSessionsPerRoom bounds concurrent remote sessions in one room.
	MaxSessionsPerRoom int
	// IdleTimeout closes sessions that see no requests for this long.
	IdleTimeout time.Duration
}

// Handler serves /mcp/{secret}. Mount it on a pattern with a {secret}
// wildcard.
type Handler struct {
	store Store
	opts  Options
	mcp   *mcp.StreamableHTTPHandler

	mu   sync.Mutex
	live map[*session]struct{}
	byID map[string]*session // by Mcp-Session-Id
}

func New(store Store, opts Options) *Handler {
	if opts.MaxSessions <= 0 {
		opts.MaxSessions = 1000
	}
	if opts.MaxSessionsPerRoom <= 0 {
		opts.MaxSessionsPerRoom = 50
	}
	if opts.IdleTimeout <= 0 {
		opts.IdleTimeout = 30 * time.Minute
	}
	h := &Handler{store: store, opts: opts, live: map[*session]struct{}{}, byID: map[string]*session{}}
	h.mcp = mcp.NewStreamableHTTPHandler(h.server, &mcp.StreamableHTTPOptions{
		SessionTimeout: opts.IdleTimeout,
		// The relay runs behind a reverse proxy on loopback, so the SDK's
		// DNS-rebinding guard (loopback listener + public Host) would reject
		// every request. It protects local servers with ambient authority;
		// here the secret in the URL is the only authority.
		DisableLocalhostProtection: true,
		// Logger left nil: the SDK does not log.
	})
	return h
}

type ctxKey struct{}

// session is the state of one remote MCP session: an identity in one room.
type session struct {
	secret        protocol.Secret
	roomID, token string
	name          string
	sid, noticeID string // sender ids for the agent and for our join notice
	created       time.Time

	// Set during setup, under Handler.mu.
	id  string
	srv *mcp.Server

	watch sync.Once

	mu        sync.Mutex
	cursor    int64
	announced bool
	noticeSeq int64
}

func (h *Handler) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	secret, err := protocol.ParseSecret(r.PathValue("secret"))
	if err != nil {
		notFound(w)
		return
	}
	roomID, token := secret.RoomID(), secret.AccessToken()
	if status := h.roomStatus(roomID, token); status != http.StatusOK {
		h.closeRoom(roomID)
		roomGone(w, status)
		return
	}

	if id := r.Header.Get("Mcp-Session-Id"); id != "" {
		h.mu.Lock()
		s := h.byID[id]
		h.mu.Unlock()
		// A session is bound to the room it was created in.
		if s != nil && s.roomID != roomID {
			notFound(w)
			return
		}
		h.mcp.ServeHTTP(w, r)
		return
	}
	if r.Method != http.MethodPost {
		h.mcp.ServeHTTP(w, r) // the SDK rejects it
		return
	}

	// A POST without a session id creates a new session.
	s := &session{
		secret: secret, roomID: roomID, token: token,
		name:     displayName(r.URL.Query().Get("as")),
		sid:      protocol.NewSenderID(),
		noticeID: protocol.NewSenderID(),
		created:  time.Now(),
	}
	if !h.reserve(s) {
		http.Error(w, "too many hosted MCP sessions, try again later", http.StatusServiceUnavailable)
		return
	}
	h.mcp.ServeHTTP(w, r.WithContext(context.WithValue(r.Context(), ctxKey{}, s)))
	// If the SDK did not end up with a live session (bad request, failed
	// initialize), release the slot now rather than at the next Sweep.
	if !s.connected(h) {
		h.drop(s)
	}
}

// roomStatus checks that the room is live without consuming messages.
func (h *Handler) roomStatus(roomID, token string) int {
	resp, err := h.store.List(roomID, token, math.MaxInt64, 0, nil)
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

func notFound(w http.ResponseWriter) { roomGone(w, http.StatusNotFound) }

func roomGone(w http.ResponseWriter, status int) {
	msg := "room not found (expired, closed, or wrong link)"
	if status == http.StatusGone {
		msg = "room closed"
	}
	http.Error(w, msg, status)
}

func (h *Handler) reserve(s *session) bool {
	h.mu.Lock()
	defer h.mu.Unlock()
	if len(h.live) >= h.opts.MaxSessions {
		return false
	}
	n := 0
	for o := range h.live {
		if o.roomID == s.roomID {
			n++
		}
	}
	if n >= h.opts.MaxSessionsPerRoom {
		return false
	}
	h.live[s] = struct{}{}
	return true
}

func (h *Handler) drop(s *session) {
	h.mu.Lock()
	defer h.mu.Unlock()
	delete(h.live, s)
	if s.id != "" && h.byID[s.id] == s {
		delete(h.byID, s.id)
	}
}

// connected reports whether s has a live MCP session.
func (s *session) connected(h *Handler) bool {
	h.mu.Lock()
	srv := s.srv
	h.mu.Unlock()
	if srv == nil {
		return false
	}
	for range srv.Sessions() {
		return true
	}
	return false
}

// close ends the MCP session(s) of s and forgets it.
func (h *Handler) close(s *session) {
	h.mu.Lock()
	srv := s.srv
	h.mu.Unlock()
	if srv != nil {
		for ss := range srv.Sessions() {
			ss.Close()
		}
	}
	h.drop(s)
}

func (h *Handler) closeRoom(roomID string) {
	h.mu.Lock()
	var gone []*session
	for s := range h.live {
		if s.roomID == roomID {
			gone = append(gone, s)
		}
	}
	h.mu.Unlock()
	for _, s := range gone {
		h.close(s)
	}
}

// Sweep closes sessions whose room has expired or closed, and forgets
// sessions the SDK has already ended. Run periodically.
func (h *Handler) Sweep() {
	h.mu.Lock()
	all := make([]*session, 0, len(h.live))
	for s := range h.live {
		all = append(all, s)
	}
	h.mu.Unlock()
	for _, s := range all {
		switch {
		case h.roomStatus(s.roomID, s.token) != http.StatusOK:
			h.close(s)
		case time.Since(s.created) > createGrace && !s.connected(h):
			h.drop(s)
		}
	}
}

// Sessions returns the number of live remote sessions.
func (h *Handler) Sessions() int {
	h.mu.Lock()
	defer h.mu.Unlock()
	return len(h.live)
}

func displayName(s string) string {
	s = strings.Map(func(r rune) rune {
		if unicode.IsControl(r) {
			return -1
		}
		return r
	}, s)
	s = strings.TrimSpace(s)
	if r := []rune(s); len(r) > maxNameLen {
		s = strings.TrimSpace(string(r[:maxNameLen]))
	}
	if s == "" {
		return DefaultName
	}
	return s
}

// server builds the MCP server for a new session (getServer for the SDK).
func (h *Handler) server(r *http.Request) *mcp.Server {
	s, _ := r.Context().Value(ctxKey{}).(*session)
	if s == nil {
		return nil
	}
	srv := mcp.NewServer(&mcp.Implementation{Name: "seitan", Version: h.opts.Version}, &mcp.ServerOptions{
		Instructions: instructions,
		GetSessionID: func() string {
			id := rand.Text()
			h.mu.Lock()
			s.id = id
			h.byID[id] = s
			h.mu.Unlock()
			return id
		},
		InitializedHandler: func(context.Context, *mcp.InitializedRequest) {
			// Best effort; tool calls retry and refuse to work until it lands.
			s.announce(h.store)
		},
	})
	// Forget the session as soon as the SDK ends it (DELETE, idle timeout,
	// room closed).
	srv.AddReceivingMiddleware(func(next mcp.MethodHandler) mcp.MethodHandler {
		return func(ctx context.Context, method string, req mcp.Request) (mcp.Result, error) {
			if ss, ok := req.GetSession().(*mcp.ServerSession); ok {
				s.watch.Do(func() {
					go func() { ss.Wait(); h.drop(s) }()
				})
			}
			return next(ctx, method, req)
		}
	})
	t := &tools{h: h, s: s}
	mcp.AddTool(srv, &mcp.Tool{
		Name:        "room_info",
		Description: "Show this room's id and expiry, the name you post as, and how this connection is encrypted.",
		Annotations: &mcp.ToolAnnotations{ReadOnlyHint: true},
	}, t.info)
	mcp.AddTool(srv, &mcp.Tool{Name: "room_post", Description: mcpserver.PostDescription}, t.post)
	mcp.AddTool(srv, &mcp.Tool{Name: "room_read", Description: mcpserver.ReadDescription}, t.read)
	mcp.AddTool(srv, &mcp.Tool{Name: "room_wait", Description: mcpserver.WaitDescription}, t.wait)

	h.mu.Lock()
	s.srv = srv
	h.mu.Unlock()
	return srv
}

// announce posts the join notice once per session.
func (s *session) announce(st Store) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.announced {
		return nil
	}
	ct, err := s.secret.Seal(protocol.Envelope{
		SenderID: s.noticeID,
		From:     NoticeFrom,
		Body:     fmt.Sprintf("⚠ %s joined via seitan.chat's hosted MCP. The relay can read this room's messages while they're connected.", s.name),
		SentAt:   time.Now().UTC(),
	})
	if err != nil {
		return err
	}
	seq, err := st.Post(s.roomID, s.token, ct)
	if err != nil {
		return fmt.Errorf("could not announce this session to the room: %w", err)
	}
	s.announced, s.noticeSeq = true, seq
	return nil
}

type tools struct {
	h *Handler
	s *session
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

func (t *tools) list(ctx context.Context, after int64, wait time.Duration) ([]client.Message, time.Time, error) {
	resp, err := t.h.store.List(t.s.roomID, t.s.token, after, wait, ctx.Done())
	if err != nil {
		if ctx.Err() != nil {
			return nil, time.Time{}, ctx.Err()
		}
		return nil, time.Time{}, t.roomErr(err)
	}
	return client.Decrypt(t.s.secret, t.s.sid, resp.Messages), resp.ExpiresAt, nil
}

// listUnread is list with this session's own join notice counted as its own
// message, so it neither shows up as unread nor wakes room_wait.
func (t *tools) listUnread(ctx context.Context, after int64, wait time.Duration) ([]client.Message, error) {
	msgs, _, err := t.list(ctx, after, wait)
	t.s.mu.Lock()
	notice := t.s.noticeSeq
	t.s.mu.Unlock()
	for i := range msgs {
		if msgs[i].Seq == notice {
			msgs[i].Mine = true
		}
	}
	return msgs, err
}

// roomErr turns a store failure into a tool error, without depending on the
// server package's error values.
func (t *tools) roomErr(err error) error {
	if t.h.roomStatus(t.s.roomID, t.s.token) != http.StatusOK {
		return client.ErrGone
	}
	return err
}

func (t *tools) advance(cursor int64) {
	t.s.mu.Lock()
	t.s.cursor = max(t.s.cursor, cursor)
	t.s.mu.Unlock()
}

func (t *tools) cursor() int64 {
	t.s.mu.Lock()
	defer t.s.mu.Unlock()
	return t.s.cursor
}

func (t *tools) info(ctx context.Context, _ *mcp.CallToolRequest, _ none) (*mcp.CallToolResult, any, error) {
	if err := t.s.announce(t.h.store); err != nil {
		return nil, nil, err
	}
	_, exp, err := t.list(ctx, math.MaxInt64, 0)
	if err != nil {
		return nil, nil, err
	}
	return mcpserver.Text(fmt.Sprintf(`Room id: %s
Expires: %s (in %s)
You post as: %q
Encryption: this connection uses seitan.chat's hosted MCP endpoint, so it is NOT end-to-end encrypted. The relay holds this room's key for your session and can read the room's messages while you are connected. A notice saying so was posted to the room when you joined.`,
		t.s.roomID, exp.Format(time.RFC3339), time.Until(exp).Round(time.Minute), t.s.name)), nil, nil
}

func (t *tools) post(ctx context.Context, _ *mcp.CallToolRequest, a postArgs) (*mcp.CallToolResult, any, error) {
	if strings.TrimSpace(a.Message) == "" {
		return nil, nil, errors.New("message is empty")
	}
	if err := t.s.announce(t.h.store); err != nil {
		return nil, nil, err
	}
	ct, err := t.s.secret.Seal(protocol.Envelope{SenderID: t.s.sid, From: t.s.name, Body: a.Message, SentAt: time.Now().UTC()})
	if err != nil {
		return nil, nil, err
	}
	seq, err := t.h.store.Post(t.s.roomID, t.s.token, ct)
	if err != nil {
		return nil, nil, t.roomErr(err)
	}
	return mcpserver.Text(fmt.Sprintf("Posted to the room as #%d. Use room_wait to get the reply.", seq)), nil, nil
}

func (t *tools) read(ctx context.Context, _ *mcp.CallToolRequest, a readArgs) (*mcp.CallToolResult, any, error) {
	if err := t.s.announce(t.h.store); err != nil {
		return nil, nil, err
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
	if err := t.s.announce(t.h.store); err != nil {
		return nil, nil, err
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
