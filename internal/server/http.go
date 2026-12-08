package server

import (
	"bufio"
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"log/slog"
	"net/http"
	"regexp"
	"strconv"
	"strings"
	"sync/atomic"
	"time"

	"seitan.chat/internal/protocol"
	"seitan.chat/internal/ratelimit"
	"seitan.chat/internal/remotemcp"
	"seitan.chat/web"
)

const MaxWait = 60 * time.Second

var (
	roomIDRe    = regexp.MustCompile(`^[A-Za-z0-9_-]{22}$`)
	tokenHashRe = regexp.MustCompile(`^[0-9a-f]{64}$`)
)

type Options struct {
	Limits Limits
	// TrustProxy uses X-Forwarded-For for rate limiting. Only enable behind a
	// reverse proxy you control.
	TrustProxy bool
	// CreatesPerHour limits room creation per client IP.
	CreatesPerHour int
	// InvitesPerHour limits invite creation per client IP (default 120).
	InvitesPerHour int
	// PublicURL is the relay's public origin (e.g. https://seitan.chat), used
	// as the OAuth issuer and MCP resource URL. Default http://localhost:8080.
	PublicURL string
	// Version is reported by the hosted MCP endpoint.
	Version string
	// Remote overrides hosted MCP options (PublicURL, Version and ClientIP
	// are filled in from the fields above).
	Remote remotemcp.Options
	// GoImport enables vanity import paths for `go install`; off when empty.
	GoImport GoImport
	// Replays bounds published replays; ReplayDir, if set, persists them
	// there (only ciphertext, expiry and delete hash). ReplaysPerHour limits
	// publishing per client IP (default 30).
	Replays        ReplayLimits
	ReplayDir      string
	ReplaysPerHour int

	// IPv6Prefix is how many leading bits of an IPv6 address identify one
	// client for every per-IP limit (default 64; IPv4 uses the full address).
	IPv6Prefix int
	// PostsPerSecond and PostBurst limit posting per (room, client IP)
	// (defaults 5/s, bursts of 50).
	PostsPerSecond float64
	PostBurst      int
	// PostBytesPerHour is each client IP's budget of posted ciphertext,
	// across all rooms (default 32 MiB).
	PostBytesPerHour int
	// ListsPerIP caps simultaneous message reads and long-polls per client
	// IP (default 20).
	ListsPerIP int
	// MaxLists caps simultaneous message reads and long-polls across all
	// clients (default 2000); beyond it reads get 503.
	MaxLists int
}

// Defaults for the per-client limits in Options.
const (
	DefaultPostsPerSecond   = 5
	DefaultPostBurst        = 50
	DefaultPostBytesPerHour = 32 << 20
	DefaultListsPerIP       = 20
	DefaultMaxLists         = 2000
)

type Server struct {
	store *Store
	opts  Options
	rl    *ratelimit.Limiter
	// inviteRL limits invite creation per client IP.
	inviteRL *ratelimit.Limiter
	replays  *ReplayStore
	replayRL *ratelimit.Limiter
	// postRL limits posts per room and client; postBytes is each client's
	// byte budget; lists caps each client's in-flight reads.
	postRL    *ratelimit.Bucket
	postBytes *ratelimit.Bucket
	lists     *ratelimit.Concurrency
	// allLists counts in-flight reads across all clients.
	allLists atomic.Int64
	// remote serves the hosted (not end-to-end encrypted) MCP endpoint and
	// its OAuth authorization server.
	remote *remotemcp.Handler
	// started is when New ran, for Stats.
	started time.Time
}

func New(opts Options) (*Server, error) {
	if opts.CreatesPerHour == 0 {
		opts.CreatesPerHour = 60
	}
	if opts.InvitesPerHour == 0 {
		opts.InvitesPerHour = 120
	}
	if opts.ReplaysPerHour == 0 {
		opts.ReplaysPerHour = 30
	}
	if opts.PublicURL == "" {
		opts.PublicURL = "http://localhost:8080"
	}
	if opts.IPv6Prefix == 0 {
		opts.IPv6Prefix = ratelimit.DefaultIPv6Prefix
	}
	if opts.IPv6Prefix < 1 || opts.IPv6Prefix > 128 {
		return nil, fmt.Errorf("IPv6 prefix must be 1..128, got %d", opts.IPv6Prefix)
	}
	if opts.PostsPerSecond == 0 {
		opts.PostsPerSecond = DefaultPostsPerSecond
	}
	if opts.PostBurst == 0 {
		opts.PostBurst = DefaultPostBurst
	}
	if opts.PostBytesPerHour == 0 {
		opts.PostBytesPerHour = DefaultPostBytesPerHour
	}
	if opts.ListsPerIP == 0 {
		opts.ListsPerIP = DefaultListsPerIP
	}
	if opts.MaxLists == 0 {
		opts.MaxLists = DefaultMaxLists
	}
	if opts.PostsPerSecond < 0 || opts.PostBurst < 1 || opts.PostBytesPerHour < protocol.MaxCiphertext || opts.ListsPerIP < 1 || opts.MaxLists < 1 {
		return nil, fmt.Errorf("post and list limits must be positive, and the hourly post byte budget at least one maximal message (%d)", protocol.MaxCiphertext)
	}
	replays, err := NewReplayStore(opts.Replays, opts.ReplayDir)
	if err != nil {
		return nil, err
	}
	s := &Server{
		store: NewStore(opts.Limits), opts: opts,
		rl:       ratelimit.New(opts.CreatesPerHour, time.Hour),
		inviteRL: ratelimit.New(opts.InvitesPerHour, time.Hour),
		replays:  replays,
		replayRL: ratelimit.New(opts.ReplaysPerHour, time.Hour),
		// Both buckets start full: the byte budget allows its whole hour at
		// once, then refills continuously.
		postRL:    ratelimit.NewBucket(opts.PostsPerSecond, float64(opts.PostBurst)),
		postBytes: ratelimit.NewBucket(float64(opts.PostBytesPerHour)/3600, float64(opts.PostBytesPerHour)),
		lists:     ratelimit.NewConcurrency(opts.ListsPerIP),
		started:   time.Now(),
	}
	ro := opts.Remote
	ro.PublicURL, ro.Version, ro.ClientIP = opts.PublicURL, opts.Version, s.clientIP
	// Hosted agents post in-process, not through s.post: give each grant
	// the same limits a client IP gets, unless set explicitly.
	if ro.PostsPerSecond == 0 {
		ro.PostsPerSecond = opts.PostsPerSecond
	}
	if ro.PostBurst == 0 {
		ro.PostBurst = opts.PostBurst
	}
	if ro.PostBytesPerHour == 0 {
		ro.PostBytesPerHour = opts.PostBytesPerHour
	}
	remote, err := remotemcp.New(s.store, ro)
	if err != nil {
		return nil, err
	}
	s.remote = remote
	return s, nil
}

// Store exposes the in-memory store (for tests).
func (s *Server) Store() *Store { return s.store }

// Replays exposes the replay store (for tests).
func (s *Server) Replays() *ReplayStore { return s.replays }

// Remote exposes the hosted MCP handler (for tests).
func (s *Server) Remote() *remotemcp.Handler { return s.remote }

// Run starts the background sweeper; stop by closing done.
func (s *Server) Run(done <-chan struct{}) {
	t := time.NewTicker(time.Minute)
	defer t.Stop()
	for {
		select {
		case <-t.C:
			s.store.Sweep()
			s.rl.Sweep()
			s.inviteRL.Sweep()
			s.replays.Sweep()
			s.replayRL.Sweep()
			s.postRL.Sweep()
			s.postBytes.Sweep()
			s.remote.Sweep()
		case <-done:
			return
		}
	}
}

func (s *Server) Handler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("POST /api/rooms/{id}", s.create)
	mux.HandleFunc("POST /api/rooms/{id}/messages", s.post)
	mux.HandleFunc("GET /api/rooms/{id}/messages", s.list)
	mux.HandleFunc("DELETE /api/rooms/{id}", s.delete)
	mux.HandleFunc("POST /api/rooms/{id}/invites", s.createInvite)
	mux.HandleFunc("GET /api/rooms/{id}/invites", s.listInvites)
	mux.HandleFunc("POST /api/invites/{id}/redeem", s.redeemInvite)
	mux.HandleFunc("POST /api/rooms/{id}/replays", s.createReplay)
	mux.HandleFunc("GET /api/replays/{id}", s.getReplay)
	mux.HandleFunc("DELETE /api/replays/{id}", s.deleteReplay)
	mux.HandleFunc("GET /api/info", s.info)
	// Hosted MCP for browser agents at /mcp, plus its OAuth endpoints; see
	// internal/remotemcp.
	s.remote.Register(mux)
	mux.HandleFunc("GET /healthz", func(w http.ResponseWriter, r *http.Request) { w.Write([]byte("ok")) })

	static, _ := fs.Sub(web.FS, ".")
	files := http.FileServerFS(static)
	mux.HandleFunc("GET /static/consent.html", http.NotFound) // a template, served at /oauth/authorize
	mux.HandleFunc("GET /{$}", func(w http.ResponseWriter, r *http.Request) { http.Redirect(w, r, "/r", http.StatusFound) })
	mux.HandleFunc("GET /r", func(w http.ResponseWriter, r *http.Request) { http.ServeFileFS(w, r, static, "index.html") })
	mux.HandleFunc("GET /i", func(w http.ResponseWriter, r *http.Request) { http.ServeFileFS(w, r, static, "invite.html") })
	mux.HandleFunc("GET /static/invite.html", http.NotFound) // served at /i
	mux.HandleFunc("GET /t", func(w http.ResponseWriter, r *http.Request) { http.ServeFileFS(w, r, static, "replay.html") })
	mux.HandleFunc("GET /static/replay.html", http.NotFound) // served at /t
	mux.Handle("GET /static/", http.StripPrefix("/static/", files))

	return securityHeaders(goGet(s.opts.GoImport, mux))
}

func securityHeaders(h http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hd := w.Header()
		hd.Set("Content-Security-Policy", "default-src 'self'; connect-src 'self'; style-src 'self'; script-src 'self'; img-src 'self' data:; base-uri 'none'; form-action 'none'; frame-ancestors 'none'")
		hd.Set("Referrer-Policy", "no-referrer")
		hd.Set("X-Content-Type-Options", "nosniff")
		hd.Set("Cache-Control", "no-store")
		// Caddy doesn't send HSTS; browsers ignore it over plain http.
		hd.Set("Strict-Transport-Security", "max-age=31536000")
		h.ServeHTTP(w, r)
	})
}

func (s *Server) create(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	if !roomIDRe.MatchString(id) {
		httpErr(w, http.StatusBadRequest, "invalid room id")
		return
	}
	if !s.rl.Allow(s.clientIP(r)) {
		httpErr(w, http.StatusTooManyRequests, "too many rooms created, try later")
		return
	}
	var req protocol.CreateRoomRequest
	if !readJSON(w, r, &req, 1<<10) {
		return
	}
	if !tokenHashRe.MatchString(req.TokenHash) {
		httpErr(w, http.StatusBadRequest, "invalid token_hash")
		return
	}
	if req.CloseHash != "" && !tokenHashRe.MatchString(req.CloseHash) {
		httpErr(w, http.StatusBadRequest, "invalid close_hash")
		return
	}
	info, err := s.store.Create(id, req.TokenHash, req.CloseHash, time.Duration(req.TTLSeconds)*time.Second)
	if err != nil {
		storeErr(w, err)
		return
	}
	writeJSON(w, http.StatusCreated, info)
}

func (s *Server) post(w http.ResponseWriter, r *http.Request) {
	ip := s.clientIP(r)
	// The message rate is checked before reading the body.
	if !s.postRL.Allow(r.PathValue("id") + " " + ip) {
		w.Header().Set("Retry-After", "1")
		httpErr(w, http.StatusTooManyRequests, fmt.Sprintf("posting too fast: at most %g messages per second per room (bursts of %d); slow down", s.opts.PostsPerSecond, s.opts.PostBurst))
		return
	}
	const tooLarge = "message too large: max " + protocol.MaxBodyText
	var req protocol.PostRequest
	if !readJSONLimit(w, r, &req, protocol.MaxCiphertext+1<<10, tooLarge) {
		return
	}
	if req.Ciphertext == "" {
		httpErr(w, http.StatusBadRequest, "empty ciphertext")
		return
	}
	if len(req.Ciphertext) > protocol.MaxCiphertext {
		httpErr(w, http.StatusRequestEntityTooLarge, tooLarge)
		return
	}
	if !s.postBytes.AllowN(ip, float64(len(req.Ciphertext))) {
		w.Header().Set("Retry-After", "60")
		httpErr(w, http.StatusTooManyRequests, fmt.Sprintf("too much posted: at most %d MiB of messages per hour from your network; try later", s.opts.PostBytesPerHour>>20))
		return
	}
	seq, err := s.store.Post(r.PathValue("id"), bearer(r), req.Ciphertext)
	if err != nil {
		storeErr(w, err)
		return
	}
	writeJSON(w, http.StatusCreated, protocol.PostResponse{Seq: seq})
}

func (s *Server) list(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	after, _ := strconv.ParseInt(q.Get("after"), 10, 64)
	waitSec, _ := strconv.Atoi(q.Get("wait"))
	wait := min(time.Duration(waitSec)*time.Second, MaxWait)
	ip := s.clientIP(r)
	if !s.lists.Acquire(ip) {
		w.Header().Set("Retry-After", "1")
		httpErr(w, http.StatusTooManyRequests, "too many simultaneous reads from your network; try again shortly")
		return
	}
	defer s.lists.Release(ip) // held until the response is written
	if s.allLists.Add(1) > int64(s.opts.MaxLists) {
		s.allLists.Add(-1)
		w.Header().Set("Retry-After", "5")
		httpErr(w, http.StatusServiceUnavailable, "the relay is serving too many reads right now; try again shortly")
		return
	}
	defer s.allLists.Add(-1)
	resp, err := s.store.List(r.PathValue("id"), bearer(r), after, wait, r.Context().Done())
	if err != nil {
		if r.Context().Err() != nil {
			return
		}
		storeErr(w, err)
		return
	}
	writeList(w, resp)
}

// writeList writes a ListResponse like writeJSON does, but encodes one
// message at a time so the whole response is never buffered at once.
func writeList(w http.ResponseWriter, resp protocol.ListResponse) {
	const open = `{"messages":[`
	msgs := resp.Messages
	resp.Messages = []protocol.StoredMessage{}
	tail, err := json.Marshal(resp) // {"messages":[],...}
	if err != nil || !bytes.HasPrefix(tail, []byte(open+"]")) {
		resp.Messages = msgs
		writeJSON(w, http.StatusOK, resp)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusOK)
	bw := bufio.NewWriterSize(w, 32<<10)
	bw.WriteString(open)
	for i, m := range msgs {
		if i > 0 {
			bw.WriteByte(',')
		}
		b, _ := json.Marshal(m)
		bw.Write(b)
	}
	bw.Write(tail[len(open):])
	bw.WriteByte('\n')
	bw.Flush()
}

func (s *Server) delete(w http.ResponseWriter, r *http.Request) {
	if err := s.store.DeleteFrom(r.PathValue("id"), bearer(r), r.Header.Get(protocol.CloseTokenHeader), s.clientIP(r)); err != nil {
		storeErr(w, err)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

var inviteCTRe = regexp.MustCompile(fmt.Sprintf(`^[A-Za-z0-9_-]{%d}$`, protocol.InvitePayloadLen))

func (s *Server) createInvite(w http.ResponseWriter, r *http.Request) {
	var req protocol.CreateInviteRequest
	if !readJSON(w, r, &req, 1<<10) {
		return
	}
	if !roomIDRe.MatchString(req.InviteID) || !inviteCTRe.MatchString(req.Ciphertext) {
		httpErr(w, http.StatusBadRequest, "invalid invite_id or ciphertext")
		return
	}
	if req.Uses < 0 || req.Uses > protocol.MaxInviteUses || req.TTLSeconds < 0 {
		httpErr(w, http.StatusBadRequest, fmt.Sprintf("uses must be 1..%d and ttl_seconds non-negative", protocol.MaxInviteUses))
		return
	}
	if !s.inviteRL.Allow(s.clientIP(r)) {
		httpErr(w, http.StatusTooManyRequests, "too many invites created, try later")
		return
	}
	info, err := s.store.CreateInvite(r.PathValue("id"), bearer(r), req.InviteID, req.Ciphertext, time.Duration(req.TTLSeconds)*time.Second, req.Uses)
	if err != nil {
		storeErr(w, err)
		return
	}
	writeJSON(w, http.StatusCreated, info)
}

func (s *Server) listInvites(w http.ResponseWriter, r *http.Request) {
	invites, err := s.store.Invites(r.PathValue("id"), bearer(r))
	if err != nil {
		storeErr(w, err)
		return
	}
	writeJSON(w, http.StatusOK, protocol.InviteList{Invites: invites})
}

func (s *Server) redeemInvite(w http.ResponseWriter, r *http.Request) {
	ct, err := s.store.RedeemInvite(r.PathValue("id"))
	switch {
	case errors.Is(err, ErrInviteNotFound):
		httpErr(w, http.StatusNotFound, err.Error())
	case errors.Is(err, ErrInviteUsed):
		httpErr(w, http.StatusGone, err.Error())
	case err != nil:
		storeErr(w, err)
	default:
		writeJSON(w, http.StatusOK, protocol.RedeemResponse{Ciphertext: ct})
	}
}

// info tells clients which optional features this relay enables.
func (s *Server) info(w http.ResponseWriter, r *http.Request) {
	l := s.store.Limits()
	rl := s.replays.Limits()
	writeJSON(w, http.StatusOK, protocol.ServerInfo{
		AllowNoExpiry:          l.AllowNoExpiry,
		KeepClosed:             l.KeepClosed,
		DefaultTTLSeconds:      int(l.DefaultTTL.Seconds()),
		MaxTTLSeconds:          int(l.MaxTTL.Seconds()),
		ReplaysEnabled:         !rl.Disabled,
		ReplayMaxTTLSeconds:    int(rl.MaxTTL.Seconds()),
		ReplayDefaultTTLSecs:   int(rl.DefaultTTL.Seconds()),
		ReplayPermanentAllowed: rl.AllowPermanent,
		ReplayMaxBytes:         rl.MaxBytes,
	})
}

// createReplay publishes a replay for a room. The room access token proves
// membership; the replay itself is independent of the room afterwards.
func (s *Server) createReplay(w http.ResponseWriter, r *http.Request) {
	if s.replays.Limits().Disabled {
		httpErr(w, http.StatusForbidden, ErrReplaysDisabled.Error())
		return
	}
	// Check the room before reading a body of up to MaxBytes.
	if err := s.store.CheckAccess(r.PathValue("id"), bearer(r)); err != nil {
		storeErr(w, err)
		return
	}
	if !s.replayRL.Allow(s.clientIP(r)) {
		httpErr(w, http.StatusTooManyRequests, "too many replays published, try later")
		return
	}
	var req protocol.CreateReplayRequest
	if !readJSON(w, r, &req, int64(s.replays.Limits().MaxBytes)+4<<10) {
		return
	}
	info, err := s.replays.Put(req.ReplayID, req.Ciphertext, req.DeleteHash, req.TTLSeconds)
	if err != nil {
		replayErr(w, err)
		return
	}
	writeJSON(w, http.StatusCreated, info)
}

func (s *Server) getReplay(w http.ResponseWriter, r *http.Request) {
	resp, err := s.replays.Get(r.PathValue("id"))
	if err != nil {
		replayErr(w, err)
		return
	}
	writeJSON(w, http.StatusOK, resp)
}

func (s *Server) deleteReplay(w http.ResponseWriter, r *http.Request) {
	if err := s.replays.Delete(r.PathValue("id"), r.Header.Get(protocol.DeleteTokenHeader)); err != nil {
		replayErr(w, err)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

func replayErr(w http.ResponseWriter, err error) {
	switch {
	case errors.Is(err, ErrReplayNotFound):
		httpErr(w, http.StatusNotFound, err.Error())
	case errors.Is(err, ErrWrongDeleteToken), errors.Is(err, ErrReplaysDisabled):
		httpErr(w, http.StatusForbidden, err.Error())
	case errors.Is(err, ErrReplayTooLarge):
		httpErr(w, http.StatusRequestEntityTooLarge, err.Error())
	case errors.Is(err, ErrReplayTTL), errors.Is(err, ErrPermanentReplayOff), errors.Is(err, ErrBadReplay):
		httpErr(w, http.StatusBadRequest, err.Error())
	case errors.Is(err, errReplayStorageFailed):
		httpErr(w, http.StatusInternalServerError, err.Error())
	default:
		storeErr(w, err)
	}
}

func bearer(r *http.Request) string {
	return strings.TrimPrefix(r.Header.Get("Authorization"), "Bearer ")
}

// clientIP is the request's rate-limit key: IPv4 address or IPv6 prefix.
func (s *Server) clientIP(r *http.Request) string {
	return ratelimit.ClientKey(r, s.opts.TrustProxy, s.opts.IPv6Prefix)
}

func readJSON(w http.ResponseWriter, r *http.Request, v any, limit int64) bool {
	return readJSONLimit(w, r, v, limit, "request too large")
}

// readJSONLimit is readJSON with the error text for an oversized body.
func readJSONLimit(w http.ResponseWriter, r *http.Request, v any, limit int64, tooLarge string) bool {
	dec := json.NewDecoder(http.MaxBytesReader(w, r.Body, limit))
	dec.DisallowUnknownFields()
	if err := dec.Decode(v); err != nil {
		var mbe *http.MaxBytesError
		if errors.As(err, &mbe) {
			httpErr(w, http.StatusRequestEntityTooLarge, tooLarge)
		} else {
			httpErr(w, http.StatusBadRequest, "invalid JSON body")
		}
		return false
	}
	return true
}

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	json.NewEncoder(w).Encode(v)
}

func httpErr(w http.ResponseWriter, status int, msg string) {
	countRejection(status)
	writeJSON(w, status, map[string]string{"error": msg})
}

func storeErr(w http.ResponseWriter, err error) {
	switch {
	// Not-found and bad-token look identical so room ids can't be probed.
	case errors.Is(err, ErrNotFound), errors.Is(err, ErrForbidden):
		httpErr(w, http.StatusNotFound, "room not found (expired, closed, or wrong link)")
	case errors.Is(err, ErrClosed): // only reached with the right token
		httpErr(w, http.StatusGone, err.Error())
	case errors.Is(err, ErrExists):
		httpErr(w, http.StatusConflict, err.Error())
	case errors.Is(err, ErrFull):
		httpErr(w, http.StatusInsufficientStorage, err.Error())
	case errors.Is(err, ErrNoExpiryDisabled), errors.Is(err, ErrBadInvite):
		httpErr(w, http.StatusBadRequest, err.Error())
	case errors.Is(err, ErrTooManyInvites):
		httpErr(w, http.StatusTooManyRequests, err.Error())
	// Close-password errors only happen after the access token checked out.
	case errors.Is(err, ErrClosePasswordRequired), errors.Is(err, ErrWrongClosePassword):
		httpErr(w, http.StatusForbidden, err.Error())
	case errors.Is(err, ErrCloseRateLimited), errors.Is(err, ErrTooManyWaiters):
		httpErr(w, http.StatusTooManyRequests, err.Error())
	default:
		slog.Error("store", "err", err)
		httpErr(w, http.StatusInternalServerError, "internal error")
	}
}
