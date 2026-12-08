package server

import (
	"encoding/json"
	"errors"
	"io/fs"
	"log/slog"
	"net"
	"net/http"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"time"

	"seitan/internal/protocol"
	"seitan/internal/remotemcp"
	"seitan/web"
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
	// GoImport enables vanity import paths for `go install`; off when empty.
	GoImport GoImport
}

type Server struct {
	store *Store
	opts  Options
	rl    *rateLimiter
	// remote serves the hosted (not end-to-end encrypted) MCP endpoint.
	remote *remotemcp.Handler
}

func New(opts Options) *Server {
	if opts.CreatesPerHour == 0 {
		opts.CreatesPerHour = 60
	}
	s := &Server{store: NewStore(opts.Limits), opts: opts, rl: newRateLimiter(opts.CreatesPerHour, time.Hour)}
	s.remote = remotemcp.New(s.store, remotemcp.Options{})
	return s
}

// Run starts the background sweeper; stop by closing done.
func (s *Server) Run(done <-chan struct{}) {
	t := time.NewTicker(time.Minute)
	defer t.Stop()
	for {
		select {
		case <-t.C:
			s.store.Sweep()
			s.rl.sweep()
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
	mux.HandleFunc("GET /api/info", s.info)
	mux.Handle("/mcp/{secret}", s.remote) // hosted MCP for browser agents; see internal/remotemcp
	mux.HandleFunc("GET /healthz", func(w http.ResponseWriter, r *http.Request) { w.Write([]byte("ok")) })

	static, _ := fs.Sub(web.FS, ".")
	files := http.FileServerFS(static)
	mux.HandleFunc("GET /{$}", func(w http.ResponseWriter, r *http.Request) { http.Redirect(w, r, "/r", http.StatusFound) })
	mux.HandleFunc("GET /r", func(w http.ResponseWriter, r *http.Request) { http.ServeFileFS(w, r, static, "index.html") })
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
	if !s.rl.allow(s.clientIP(r)) {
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
	info, err := s.store.Create(id, req.TokenHash, time.Duration(req.TTLSeconds)*time.Second)
	if err != nil {
		storeErr(w, err)
		return
	}
	writeJSON(w, http.StatusCreated, info)
}

func (s *Server) post(w http.ResponseWriter, r *http.Request) {
	var req protocol.PostRequest
	if !readJSON(w, r, &req, protocol.MaxCiphertext+1<<10) {
		return
	}
	if req.Ciphertext == "" {
		httpErr(w, http.StatusBadRequest, "empty ciphertext")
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
	resp, err := s.store.List(r.PathValue("id"), bearer(r), after, wait, r.Context().Done())
	if err != nil {
		if r.Context().Err() != nil {
			return
		}
		storeErr(w, err)
		return
	}
	writeJSON(w, http.StatusOK, resp)
}

func (s *Server) delete(w http.ResponseWriter, r *http.Request) {
	if err := s.store.Delete(r.PathValue("id"), bearer(r)); err != nil {
		storeErr(w, err)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

// info tells clients which optional features this relay enables.
func (s *Server) info(w http.ResponseWriter, r *http.Request) {
	l := s.store.Limits()
	writeJSON(w, http.StatusOK, protocol.ServerInfo{
		AllowNoExpiry:     l.AllowNoExpiry,
		KeepClosed:        l.KeepClosed,
		DefaultTTLSeconds: int(l.DefaultTTL.Seconds()),
		MaxTTLSeconds:     int(l.MaxTTL.Seconds()),
	})
}

func bearer(r *http.Request) string {
	return strings.TrimPrefix(r.Header.Get("Authorization"), "Bearer ")
}

func (s *Server) clientIP(r *http.Request) string {
	if s.opts.TrustProxy {
		if xff := r.Header.Get("X-Forwarded-For"); xff != "" {
			parts := strings.Split(xff, ",")
			return strings.TrimSpace(parts[len(parts)-1])
		}
	}
	host, _, err := net.SplitHostPort(r.RemoteAddr)
	if err != nil {
		return r.RemoteAddr
	}
	return host
}

func readJSON(w http.ResponseWriter, r *http.Request, v any, limit int64) bool {
	dec := json.NewDecoder(http.MaxBytesReader(w, r.Body, limit))
	dec.DisallowUnknownFields()
	if err := dec.Decode(v); err != nil {
		var mbe *http.MaxBytesError
		if errors.As(err, &mbe) {
			httpErr(w, http.StatusRequestEntityTooLarge, "request too large")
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
	case errors.Is(err, ErrNoExpiryDisabled):
		httpErr(w, http.StatusBadRequest, err.Error())
	default:
		slog.Error("store", "err", err)
		httpErr(w, http.StatusInternalServerError, "internal error")
	}
}

type rateLimiter struct {
	mu     sync.Mutex
	limit  int
	window time.Duration
	hits   map[string][]time.Time
}

func newRateLimiter(limit int, window time.Duration) *rateLimiter {
	return &rateLimiter{limit: limit, window: window, hits: map[string][]time.Time{}}
}

func (l *rateLimiter) allow(key string) bool {
	l.mu.Lock()
	defer l.mu.Unlock()
	now := time.Now()
	h := prune(l.hits[key], now.Add(-l.window))
	if len(h) >= l.limit {
		l.hits[key] = h
		return false
	}
	l.hits[key] = append(h, now)
	return true
}

func (l *rateLimiter) sweep() {
	l.mu.Lock()
	defer l.mu.Unlock()
	cutoff := time.Now().Add(-l.window)
	for k, h := range l.hits {
		if h = prune(h, cutoff); len(h) == 0 {
			delete(l.hits, k)
		} else {
			l.hits[k] = h
		}
	}
}

func prune(h []time.Time, cutoff time.Time) []time.Time {
	i := 0
	for i < len(h) && h[i].Before(cutoff) {
		i++
	}
	return h[i:]
}
