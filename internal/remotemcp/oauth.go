package remotemcp

// The relay is its own OAuth 2.1 authorization server for the hosted MCP
// endpoint, following the MCP authorization spec (2025-11-25): protected
// resource metadata (RFC 9728), authorization server metadata (RFC 8414),
// open dynamic client registration (RFC 7591, public clients only), and the
// authorization code grant with PKCE S256. There are no refresh tokens and no
// scopes. Everything lives in memory; a restart forgets all clients, codes and
// grants, and the platforms then run the flow again.
//
// "Signing in" means pasting a room link on the consent page. Its script
// derives the room id, access token and message key in the browser and posts
// only those (never the room secret) to /oauth/approve; nothing secret is put
// in a URL except the single-use authorization code in the final redirect.

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"html/template"
	"mime"
	"net/http"
	"net/netip"
	"net/url"
	"strings"
	"time"
	"unicode"

	"github.com/modelcontextprotocol/go-sdk/auth"
	"github.com/modelcontextprotocol/go-sdk/oauthex"

	"seitan.chat/internal/client"
	"seitan.chat/internal/protocol"
	"seitan.chat/internal/ratelimit"
	"seitan.chat/web"
)

const (
	// CodeLifetime is how long an authorization code can be exchanged.
	CodeLifetime = 60 * time.Second

	maxRedirectURIs  = 3
	maxRedirectLen   = 512
	maxClientNameLen = 80
	maxStateLen      = 1000
	maxNameLen       = 40
	// keyCheckMessages is how many of a room's latest messages a key check
	// tries to open to confirm the message key belongs to the room.
	keyCheckMessages = 100
)

var b64 = base64.RawURLEncoding

// Paths of the OAuth and MCP endpoints, relative to the public URL.
const (
	PathMCP                = "/mcp"
	PathResourceMetadata   = "/.well-known/oauth-protected-resource"
	PathAuthServerMetadata = "/.well-known/oauth-authorization-server"
	PathRegister           = "/oauth/register"
	PathAuthorize          = "/oauth/authorize"
	PathApprove            = "/oauth/approve"
	PathToken              = "/oauth/token"
)

// oauthClient is a dynamically registered public client.
type oauthClient struct {
	id           string
	name         string
	redirectURIs []string
	lastUsed     time.Time
	// used is set once a token was issued to the client; registrations that
	// never got one are evicted first.
	used bool
}

// pendingCode is an issued, not yet exchanged authorization code.
type pendingCode struct {
	clientID    string
	redirectURI string
	challenge   string
	keys        protocol.Keys
	name        string
	expires     time.Time
}

// authRequest is the part of an authorization request the consent page
// echoes back to /oauth/approve.
type authRequest struct {
	ClientID            string `json:"client_id"`
	RedirectURI         string `json:"redirect_uri"`
	ResponseType        string `json:"response_type"`
	State               string `json:"state"`
	CodeChallenge       string `json:"code_challenge"`
	CodeChallengeMethod string `json:"code_challenge_method"`
	Resource            string `json:"resource"`
	Scope               string `json:"scope"`
}

// oauthErr is an OAuth error response body (RFC 6749 §5.2, RFC 7591 §3.2.2).
type oauthErr struct {
	Code        string `json:"error"`
	Description string `json:"error_description,omitempty"`
}

func (e *oauthErr) Error() string { return e.Code + ": " + e.Description }

func newErr(code, desc string) *oauthErr { return &oauthErr{Code: code, Description: desc} }

func writeOAuthErr(w http.ResponseWriter, status int, e *oauthErr) {
	writeJSON(w, status, e)
}

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Pragma", "no-cache")
	w.WriteHeader(status)
	json.NewEncoder(w).Encode(v)
}

func randomToken() string {
	var b [32]byte
	rand.Read(b[:])
	return b64.EncodeToString(b[:])
}

func hashString(s string) string {
	h := sha256.Sum256([]byte(s))
	return string(h[:])
}

// --- metadata ---

func (h *Handler) resourceURL() string { return h.public + PathMCP }

func (h *Handler) resourceMetadata() *oauthex.ProtectedResourceMetadata {
	return &oauthex.ProtectedResourceMetadata{
		Resource:               h.resourceURL(),
		AuthorizationServers:   []string{h.public},
		BearerMethodsSupported: []string{"header"},
		ResourceName:           "seitan.chat room (hosted MCP, not end-to-end encrypted)",
	}
}

func (h *Handler) authServerMetadata(w http.ResponseWriter, r *http.Request) {
	// Public discovery data; like the SDK's resource metadata handler, allow
	// any origin to read it.
	w.Header().Set("Access-Control-Allow-Origin", "*")
	writeJSON(w, http.StatusOK, map[string]any{
		"issuer":                                         h.public,
		"authorization_endpoint":                         h.public + PathAuthorize,
		"token_endpoint":                                 h.public + PathToken,
		"registration_endpoint":                          h.public + PathRegister,
		"response_types_supported":                       []string{"code"},
		"response_modes_supported":                       []string{"query"},
		"grant_types_supported":                          []string{"authorization_code"},
		"token_endpoint_auth_methods_supported":          []string{"none"},
		"code_challenge_methods_supported":               []string{"S256"},
		"authorization_response_iss_parameter_supported": true,
	})
}

// --- dynamic client registration (RFC 7591) ---

func (h *Handler) register(w http.ResponseWriter, r *http.Request) {
	if !h.regLimit.Allow(h.clientKey(r)) {
		writeOAuthErr(w, http.StatusTooManyRequests, newErr("temporarily_unavailable", "too many registrations from this address, try later"))
		return
	}
	var meta oauthex.ClientRegistrationMetadata
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 16<<10)).Decode(&meta); err != nil {
		writeOAuthErr(w, http.StatusBadRequest, newErr("invalid_client_metadata", "invalid JSON body"))
		return
	}
	if len(meta.RedirectURIs) == 0 || len(meta.RedirectURIs) > maxRedirectURIs {
		writeOAuthErr(w, http.StatusBadRequest, newErr("invalid_redirect_uri", fmt.Sprintf("between 1 and %d redirect_uris required", maxRedirectURIs)))
		return
	}
	for _, u := range meta.RedirectURIs {
		if err := checkRedirectURI(u); err != nil {
			writeOAuthErr(w, http.StatusBadRequest, newErr("invalid_redirect_uri", err.Error()))
			return
		}
	}
	if len(meta.GrantTypes) > 0 && !contains(meta.GrantTypes, "authorization_code") {
		writeOAuthErr(w, http.StatusBadRequest, newErr("invalid_client_metadata", "only the authorization_code grant is supported"))
		return
	}
	if len(meta.ResponseTypes) > 0 && !contains(meta.ResponseTypes, "code") {
		writeOAuthErr(w, http.StatusBadRequest, newErr("invalid_client_metadata", "only response_type code is supported"))
		return
	}
	name := cleanText(meta.ClientName, maxClientNameLen)
	c := &oauthClient{id: randomToken(), name: name, redirectURIs: meta.RedirectURIs, lastUsed: time.Now()}
	h.addClient(c)

	// Public clients only: whatever auth method was asked for, none is what
	// gets registered (RFC 7591 lets the server replace requested values).
	writeJSON(w, http.StatusCreated, &oauthex.ClientRegistrationResponse{
		ClientRegistrationMetadata: oauthex.ClientRegistrationMetadata{
			RedirectURIs:            c.redirectURIs,
			TokenEndpointAuthMethod: "none",
			GrantTypes:              []string{"authorization_code"},
			ResponseTypes:           []string{"code"},
			ClientName:              c.name,
		},
		ClientID:         c.id,
		ClientIDIssuedAt: time.Now().Truncate(time.Second),
	})
}

// checkRedirectURI allows https URLs, and http only on loopback hosts. Hosts
// must be plain ASCII (no IDNs, which can imitate other hosts on the consent
// page; punycode xn-- names are fine, as they show as such).
func checkRedirectURI(s string) error {
	if len(s) > maxRedirectLen {
		return fmt.Errorf("redirect_uris must be at most %d bytes", maxRedirectLen)
	}
	u, err := url.Parse(s)
	if err != nil || !u.IsAbs() || u.Host == "" || u.Opaque != "" {
		return errors.New("redirect_uris must be absolute URLs")
	}
	if !asciiHost(u.Hostname()) {
		return errors.New("redirect_uris must have an ASCII host name (use punycode for internationalised names)")
	}
	if u.Fragment != "" || strings.Contains(s, "#") {
		return errors.New("redirect_uris must not contain a fragment")
	}
	if u.User != nil {
		return errors.New("redirect_uris must not contain credentials")
	}
	switch u.Scheme {
	case "https":
		return nil
	case "http":
		switch u.Hostname() {
		case "localhost", "127.0.0.1", "::1":
			return nil
		}
	}
	return errors.New("redirect_uris must use https (http only for localhost or 127.0.0.1)")
}

// asciiHost reports whether a URL host name is a plain ASCII DNS name or IP
// literal.
func asciiHost(host string) bool {
	if host == "" {
		return false
	}
	for _, c := range host {
		if !(c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || strings.ContainsRune("-.:", c)) {
			return false
		}
	}
	return true
}

func (h *Handler) addClient(c *oauthClient) {
	h.mu.Lock()
	defer h.mu.Unlock()
	if len(h.clients) >= h.opts.MaxClients {
		// Evict the least recently used registration that never got a
		// token, or failing that the least recently used one.
		var oldest *oauthClient
		for _, o := range h.clients {
			if oldest == nil || (oldest.used && !o.used) ||
				(oldest.used == o.used && o.lastUsed.Before(oldest.lastUsed)) {
				oldest = o
			}
		}
		delete(h.clients, oldest.id)
	}
	h.clients[c.id] = c
}

// client returns a registered client and marks it used.
func (h *Handler) client(id string) *oauthClient {
	h.mu.Lock()
	defer h.mu.Unlock()
	c := h.clients[id]
	if c != nil {
		c.lastUsed = time.Now()
	}
	return c
}

// --- authorization endpoint and consent page ---

var consentPage = template.Must(template.ParseFS(web.FS, "consent.html"))

type consentData struct {
	// ClientName is the name the client registered itself with: unverified.
	ClientName string
	// RedirectOrigin is where the user is sent back: scheme://host[:port].
	RedirectOrigin string
	// IdleFor is how long the agent must stay away before its grant ends.
	IdleFor string
	Error   string
}

func renderConsent(w http.ResponseWriter, status int, d consentData) {
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.WriteHeader(status)
	consentPage.Execute(w, d)
}

func authRequestFromQuery(q url.Values) authRequest {
	return authRequest{
		ClientID:            q.Get("client_id"),
		RedirectURI:         q.Get("redirect_uri"),
		ResponseType:        q.Get("response_type"),
		State:               q.Get("state"),
		CodeChallenge:       q.Get("code_challenge"),
		CodeChallengeMethod: q.Get("code_challenge_method"),
		Resource:            q.Get("resource"),
		Scope:               q.Get("scope"),
	}
}

// checkClient validates the client and redirect URI. Failures here must not
// redirect (the redirect URI is not trusted yet).
func (h *Handler) checkClient(req authRequest) (*oauthClient, *oauthErr) {
	c := h.client(req.ClientID)
	if c == nil {
		return nil, newErr("invalid_client", "Unknown connector registration. The relay keeps registrations in memory only, so it may have restarted: remove the connector in your agent's settings and add it again.")
	}
	if req.RedirectURI == "" || !contains(c.redirectURIs, req.RedirectURI) {
		return nil, newErr("invalid_request", "The redirect_uri does not match this connector's registration.")
	}
	return c, nil
}

// checkParams validates the rest of an authorization request. Failures are
// shown on the consent page (GET) or returned as JSON (approve): never
// redirected, so /oauth/authorize can't be used as an open redirect.
func (h *Handler) checkParams(req authRequest) *oauthErr {
	switch {
	case req.ResponseType != "code":
		return newErr("unsupported_response_type", "response_type must be code")
	case req.CodeChallengeMethod != "S256":
		return newErr("invalid_request", "PKCE with code_challenge_method S256 is required")
	case !validPKCE(req.CodeChallenge):
		return newErr("invalid_request", "invalid code_challenge")
	case len(req.State) > maxStateLen:
		return newErr("invalid_request", "state too long")
	case !h.validResource(req.Resource):
		return newErr("invalid_target", "unknown resource")
	}
	return nil
}

// validResource accepts no resource indicator (RFC 8707), or one naming this
// relay's MCP endpoint (or its origin, which some clients send).
func (h *Handler) validResource(res string) bool {
	switch strings.TrimRight(res, "/") {
	case "", h.public, h.resourceURL():
		return true
	}
	return false
}

// validPKCE checks a code_challenge or code_verifier: 43-128 characters of
// the unreserved set (RFC 7636 §4.1).
func validPKCE(s string) bool {
	if len(s) < 43 || len(s) > 128 {
		return false
	}
	for _, c := range s {
		if !(c >= 'A' && c <= 'Z' || c >= 'a' && c <= 'z' || c >= '0' && c <= '9' || strings.ContainsRune("-._~", c)) {
			return false
		}
	}
	return true
}

// redirectURL appends OAuth response parameters to the client's redirect URI.
func (h *Handler) redirectURL(redirectURI string, params url.Values) string {
	u, _ := url.Parse(redirectURI) // validated at registration
	q := u.Query()
	for k, vs := range params {
		for _, v := range vs {
			if v != "" {
				q.Set(k, v)
			}
		}
	}
	q.Set("iss", h.public) // RFC 9207
	u.RawQuery = q.Encode()
	return u.String()
}

func errorParams(e *oauthErr, state string) url.Values {
	return url.Values{"error": {e.Code}, "error_description": {e.Description}, "state": {state}}
}

func (h *Handler) authorize(w http.ResponseWriter, r *http.Request) {
	req := authRequestFromQuery(r.URL.Query())
	c, oe := h.checkClient(req)
	if oe != nil {
		renderConsent(w, http.StatusBadRequest, consentData{Error: oe.Description})
		return
	}
	if oe := h.checkParams(req); oe != nil {
		renderConsent(w, http.StatusBadRequest, consentData{Error: "Invalid sign-in request from the agent (" + oe.Code + "): " + oe.Description + "."})
		return
	}
	ru, _ := url.Parse(req.RedirectURI)
	renderConsent(w, http.StatusOK, consentData{
		ClientName: c.name, RedirectOrigin: ru.Scheme + "://" + ru.Host,
		IdleFor: humanDuration(h.opts.GrantIdleTimeout),
	})
}

// approveRequest is what the consent page posts: the authorization request
// plus keys derived from the pasted room link in the browser.
type approveRequest struct {
	authRequest
	Deny        bool   `json:"deny,omitempty"`
	RoomID      string `json:"room_id"`
	AccessToken string `json:"access_token"`
	MessageKey  string `json:"message_key"`
	Name        string `json:"name"`
}

type approveResponse struct {
	Redirect string `json:"redirect"`
}

func (h *Handler) approve(w http.ResponseWriter, r *http.Request) {
	// Requiring a JSON content type forces a CORS preflight for cross-site
	// requests, which this relay never answers: that is the CSRF defence.
	if mt, _, _ := mime.ParseMediaType(r.Header.Get("Content-Type")); mt != "application/json" {
		writeOAuthErr(w, http.StatusUnsupportedMediaType, newErr("invalid_request", "Content-Type must be application/json"))
		return
	}
	if !h.approveLimit.Allow(h.clientKey(r)) {
		writeOAuthErr(w, http.StatusTooManyRequests, newErr("temporarily_unavailable", "too many attempts from this address, try again later"))
		return
	}
	var req approveRequest
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 16<<10)).Decode(&req); err != nil {
		writeOAuthErr(w, http.StatusBadRequest, newErr("invalid_request", "invalid JSON body"))
		return
	}
	if _, oe := h.checkClient(req.authRequest); oe != nil {
		writeOAuthErr(w, http.StatusBadRequest, oe)
		return
	}
	if oe := h.checkParams(req.authRequest); oe != nil {
		writeOAuthErr(w, http.StatusBadRequest, oe)
		return
	}
	if req.Deny {
		writeJSON(w, http.StatusOK, approveResponse{h.redirectURL(req.RedirectURI,
			errorParams(newErr("access_denied", "the user declined"), req.State))})
		return
	}
	keys, err := protocol.ParseKeys(req.RoomID, req.AccessToken, req.MessageKey)
	if err != nil {
		writeOAuthErr(w, http.StatusBadRequest, newErr("invalid_request", err.Error()))
		return
	}
	if oe := h.checkRoom(keys, req.ClientID); oe != nil {
		writeOAuthErr(w, http.StatusBadRequest, oe)
		return
	}

	code := randomToken()
	h.mu.Lock()
	if len(h.codes) >= h.opts.MaxPendingCodes {
		h.mu.Unlock()
		writeOAuthErr(w, http.StatusServiceUnavailable, newErr("temporarily_unavailable", "too many sign-ins in progress, try again shortly"))
		return
	}
	h.codes[hashString(code)] = &pendingCode{
		clientID: req.ClientID, redirectURI: req.RedirectURI, challenge: req.CodeChallenge,
		keys: keys, name: displayName(req.Name), expires: time.Now().Add(CodeLifetime),
	}
	h.mu.Unlock()
	writeJSON(w, http.StatusOK, approveResponse{h.redirectURL(req.RedirectURI, url.Values{"code": {code}, "state": {req.State}})})
}

// checkRoom verifies that the keys open a live room with room for another
// hosted connection from this client (one of its own may be replaced).
func (h *Handler) checkRoom(k protocol.Keys, clientID string) *oauthErr {
	// The relay can't verify the message key without the secret, but it can
	// check that it opens the room's recent messages, if there are any. An
	// empty room is checked again when the grant first posts (announce).
	var recent []protocol.StoredMessage
	resp, err := listPages(h.store, k, 0, 0, nil, func(page []protocol.StoredMessage) {
		recent = append(recent, page...)
		recent = recent[max(0, len(recent)-keyCheckMessages):]
	})
	switch {
	case errors.Is(err, protocol.ErrRoomClosed), err == nil && resp.Closed:
		return newErr("invalid_request", "This room was closed by a participant.")
	case err != nil:
		return newErr("invalid_request", "Room not found on this relay: it expired, was closed, or the link is wrong.")
	}
	if ok, _ := keyCheck(k, recent); !ok {
		return newErr("invalid_request", "The message key does not match this room.")
	}
	h.mu.Lock()
	defer h.mu.Unlock()
	if h.grantToReplace(k.RoomID, clientID) == nil && h.roomGrants(k.RoomID) >= h.opts.MaxGrantsPerRoom {
		return newErr("temporarily_unavailable", "This room has too many hosted MCP connections.")
	}
	return nil
}

// roomGrants counts live grants in a room. Under h.mu.
func (h *Handler) roomGrants(roomID string) int {
	n := 0
	for _, g := range h.grants {
		if g.keys.RoomID == roomID {
			n++
		}
	}
	return n
}

// grantToReplace is the least recently used grant of clientID, in roomID if
// that is not empty. Under h.mu.
func (h *Handler) grantToReplace(roomID, clientID string) *grant {
	var lru *grant
	for _, g := range h.grants {
		if g.clientID == clientID && (roomID == "" || g.keys.RoomID == roomID) &&
			(lru == nil || g.lastUsed.Before(lru.lastUsed)) {
			lru = g
		}
	}
	return lru
}

// --- token endpoint ---

type tokenResponse struct {
	AccessToken string `json:"access_token"`
	TokenType   string `json:"token_type"`
	ExpiresIn   int64  `json:"expires_in"`
}

func (h *Handler) token(w http.ResponseWriter, r *http.Request) {
	r.Body = http.MaxBytesReader(w, r.Body, 16<<10)
	// PostForm only: parameters in the query string are ignored.
	if err := r.ParseForm(); err != nil {
		writeOAuthErr(w, http.StatusBadRequest, newErr("invalid_request", "invalid form body"))
		return
	}
	f := r.PostForm
	if gt := f.Get("grant_type"); gt != "authorization_code" {
		writeOAuthErr(w, http.StatusBadRequest, newErr("unsupported_grant_type", "only authorization_code is supported"))
		return
	}
	clientID := f.Get("client_id")
	if user, _, ok := r.BasicAuth(); ok && clientID == "" {
		clientID, _ = url.QueryUnescape(user)
	}
	code := f.Get("code")

	// Codes are single use: whatever happens next, this one is gone.
	h.mu.Lock()
	pc := h.codes[hashString(code)]
	delete(h.codes, hashString(code))
	h.mu.Unlock()

	invalid := func(desc string) { writeOAuthErr(w, http.StatusBadRequest, newErr("invalid_grant", desc)) }
	switch {
	case pc == nil || time.Now().After(pc.expires):
		invalid("authorization code is invalid, expired or already used")
		return
	case clientID != pc.clientID:
		invalid("client_id does not match the authorization code")
		return
	case f.Get("redirect_uri") != pc.redirectURI:
		invalid("redirect_uri does not match the authorization request")
		return
	case !h.validResource(f.Get("resource")):
		writeOAuthErr(w, http.StatusBadRequest, newErr("invalid_target", "unknown resource"))
		return
	}
	verifier := f.Get("code_verifier")
	sum := sha256.Sum256([]byte(verifier))
	if !validPKCE(verifier) || subtle.ConstantTimeCompare([]byte(b64.EncodeToString(sum[:])), []byte(pc.challenge)) != 1 {
		invalid("PKCE verification failed")
		return
	}

	tok, g, oe := h.issue(pc)
	if oe != nil {
		writeOAuthErr(w, http.StatusBadRequest, oe)
		return
	}
	h.mu.Lock()
	if c := h.clients[pc.clientID]; c != nil {
		c.used, c.lastUsed = true, time.Now()
	}
	h.mu.Unlock()
	writeJSON(w, http.StatusOK, tokenResponse{
		AccessToken: tok,
		TokenType:   "Bearer",
		ExpiresIn:   int64(time.Until(g.expires).Seconds()),
	})
}

// issue turns an exchanged code into a grant and returns its bearer token.
// The token expires with the room (capped at MaxTokenLifetime), or earlier
// when idle (see Sweep). At the per-room or global grant cap, the least
// recently used grant of the same client makes way; otherwise it is refused.
func (h *Handler) issue(pc *pendingCode) (string, *grant, *oauthErr) {
	// If another participant already goes by the chosen name, post as
	// name-2, name-3, … instead (the tag tells apart later namesakes). The
	// relay's own notice name is reserved.
	sid := protocol.NewSenderID()
	var seen []client.Message
	var recent []protocol.StoredMessage
	resp, err := listPages(h.store, pc.keys, 0, 0, nil, func(page []protocol.StoredMessage) {
		for _, m := range client.Decrypt(pc.keys, sid, page) {
			m.Body = "" // only names are needed
			seen = append(seen, m)
		}
		recent = append(recent, page...)
		recent = recent[max(0, len(recent)-keyCheckMessages):]
	})
	if err != nil || resp.Closed {
		return "", nil, newErr("invalid_grant", "the room is no longer available")
	}
	ok, verified := keyCheck(pc.keys, recent)
	if !ok {
		return "", nil, newErr("invalid_grant", "the message key does not match this room")
	}
	name := pc.name
	if reservedName(name) {
		name = DefaultName
	}
	name = client.FreeName(name, seen)
	renamedFrom := ""
	if name != pc.name {
		renamedFrom = pc.name
	}
	now := time.Now()
	expires := now.Add(h.opts.MaxTokenLifetime)
	if !resp.NeverExpires && resp.ExpiresAt.Before(expires) {
		expires = resp.ExpiresAt
	}
	g := &grant{
		id:          randomToken(),
		clientID:    pc.clientID,
		keys:        pc.keys,
		name:        name,
		renamedFrom: renamedFrom,
		sid:         sid,
		noticeID:    protocol.NewSenderID(),
		expires:     expires,
		sessions:    map[string]*session{},
		lastUsed:    now,
		keyVerified: verified,
	}
	tok := randomToken()
	var closing []*session
	h.mu.Lock()
	defer func() {
		h.mu.Unlock()
		closeLater(closing)
	}()
	if h.roomGrants(g.keys.RoomID) >= h.opts.MaxGrantsPerRoom {
		old := h.grantToReplace(g.keys.RoomID, g.clientID)
		if old == nil {
			return "", nil, newErr("invalid_grant", "too many hosted MCP connections in this room")
		}
		closing = append(closing, h.revokeLocked(old)...)
	}
	if len(h.grants) >= h.opts.MaxGrants {
		old := h.grantToReplace("", g.clientID)
		if old == nil {
			return "", nil, newErr("invalid_grant", "too many hosted MCP connections, try again later")
		}
		closing = append(closing, h.revokeLocked(old)...)
	}
	g.tokenHash = hashString(tok)
	h.grants[g.tokenHash] = g
	return tok, g, nil
}

// --- bearer token verification for /mcp ---

// verify is the SDK's auth.TokenVerifier for /mcp. Unknown, expired and
// revoked tokens, and tokens for rooms that closed or expired, all get 401,
// so the platform runs the authorization flow again.
func (h *Handler) verify(_ context.Context, token string, _ *http.Request) (*auth.TokenInfo, error) {
	th := hashString(token)
	now := time.Now()
	h.mu.Lock()
	g := h.grants[th]
	idle := false
	if g != nil {
		idle = now.Sub(g.lastUsed) > h.opts.GrantIdleTimeout
		g.lastUsed = now
	}
	h.mu.Unlock()
	if g == nil {
		return nil, auth.ErrInvalidToken
	}
	if idle || now.After(g.expires) {
		h.revoke(g)
		return nil, auth.ErrInvalidToken
	}
	switch h.roomStatus(g.keys) {
	case http.StatusOK:
	case http.StatusGone:
		h.revoke(g)
		return nil, fmt.Errorf("%w: %v", auth.ErrInvalidToken, protocol.ErrRoomClosed)
	default:
		h.revoke(g)
		return nil, fmt.Errorf("%w: room not found (expired or closed)", auth.ErrInvalidToken)
	}
	return &auth.TokenInfo{
		Expiration: g.expires,
		// The SDK binds each MCP session to this id, so a session id is
		// useless with another grant's token.
		UserID: g.id,
		Extra:  map[string]any{"grant": g},
	}, nil
}

// --- helpers ---

func contains(list []string, s string) bool {
	for _, v := range list {
		if v == s {
			return true
		}
	}
	return false
}

// cleanText strips control and format characters (bidi overrides and
// isolates, zero-width characters, tag characters), line and paragraph
// separators, and variation selectors, then trims to n runes.
func cleanText(s string, n int) string {
	s = strings.Map(func(r rune) rune {
		if unicode.IsControl(r) || unicode.Is(unicode.Cf, r) || unicode.In(r, unicode.Zl, unicode.Zp) ||
			unicode.Is(unicode.Variation_Selector, r) {
			return -1
		}
		return r
	}, s)
	s = strings.TrimSpace(s)
	if r := []rune(s); len(r) > n {
		s = strings.TrimSpace(string(r[:n]))
	}
	return s
}

// reservedName reports whether a display name would pass for the relay's
// own notices ("seitan.chat", any case, punctuation or spacing).
func reservedName(s string) bool {
	var b strings.Builder
	for _, r := range strings.ToLower(s) {
		if unicode.IsLetter(r) || unicode.IsDigit(r) {
			b.WriteRune(r)
		}
	}
	return b.String() == strings.ReplaceAll(NoticeFrom, ".", "")
}

// clientKey is the rate-limit key for r: Options.ClientIP's result, with a
// bare address reduced to ratelimit.Key (IPv4 as is, IPv6 by its /64).
func (h *Handler) clientKey(r *http.Request) string { return limitKey(h.opts.ClientIP(r)) }

// limitKey maps an address to its ratelimit.Key; anything else (already a
// prefix key, or not an IP) is used as is.
func limitKey(ip string) string {
	a, err := netip.ParseAddr(ip)
	if err != nil {
		return ip
	}
	return ratelimit.Key(a, ratelimit.DefaultIPv6Prefix)
}

func displayName(s string) string {
	if s = cleanText(s, maxNameLen); s == "" {
		return DefaultName
	}
	return s
}

// ParsePublicURL validates a --public-url value: an http(s) origin without
// path, query or fragment. It returns it without a trailing slash.
func ParsePublicURL(s string) (string, error) {
	u, err := url.Parse(strings.TrimRight(s, "/"))
	if err != nil || (u.Scheme != "https" && u.Scheme != "http") || u.Host == "" ||
		u.Path != "" || u.RawQuery != "" || u.Fragment != "" || u.User != nil {
		return "", fmt.Errorf("invalid public URL %q: want an origin like https://seitan.chat", s)
	}
	return u.Scheme + "://" + u.Host, nil
}
