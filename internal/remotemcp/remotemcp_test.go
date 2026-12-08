package remotemcp_test

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"regexp"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/modelcontextprotocol/go-sdk/auth"
	"github.com/modelcontextprotocol/go-sdk/mcp"
	"github.com/modelcontextprotocol/go-sdk/oauthex"

	"seitan.chat/internal/protocol"
	"seitan.chat/internal/remotemcp"
	"seitan.chat/internal/server"
)

// recorder is an http.RoundTripper that remembers every URL the flow
// requests or is redirected to, so tests can check none carries a secret.
type recorder struct {
	mu   sync.Mutex
	urls []string
	next http.RoundTripper
}

func (r *recorder) add(u string) {
	r.mu.Lock()
	r.urls = append(r.urls, u)
	r.mu.Unlock()
}

func (r *recorder) RoundTrip(req *http.Request) (*http.Response, error) {
	r.add(req.URL.String())
	res, err := r.next.RoundTrip(req)
	if err == nil && res.Header.Get("Location") != "" {
		r.add(res.Header.Get("Location"))
	}
	return res, err
}

func (r *recorder) all() []string {
	r.mu.Lock()
	defer r.mu.Unlock()
	return slices.Clone(r.urls)
}

type fixture struct {
	t      *testing.T
	relay  *server.Server
	store  *server.Store
	h      *remotemcp.Handler
	base   string
	rec    *recorder
	hc     *http.Client
	secret protocol.Secret
}

func newFixture(t *testing.T, ro remotemcp.Options) *fixture {
	t.Helper()
	ts := httptest.NewUnstartedServer(nil)
	base := "http://" + ts.Listener.Addr().String()
	relay, err := server.New(server.Options{Limits: server.DefaultLimits, PublicURL: base, Remote: ro})
	if err != nil {
		t.Fatal(err)
	}
	ts.Config.Handler = relay.Handler()
	ts.Start()
	t.Cleanup(ts.Close)
	rec := &recorder{next: http.DefaultTransport}
	f := &fixture{
		t: t, relay: relay, store: relay.Store(), h: relay.Remote(), base: base, rec: rec,
		// Never follow redirects: the flow's redirects go to the client.
		hc: &http.Client{Transport: rec, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }},
	}
	f.secret = f.newRoom()
	return f
}

func (f *fixture) newRoom() protocol.Secret {
	sec, _ := protocol.NewSecret()
	if _, err := f.store.Create(sec.RoomID(), protocol.HashToken(sec.AccessToken()), "", time.Hour); err != nil {
		f.t.Fatal(err)
	}
	return sec
}

func (f *fixture) do(method, path, contentType, body string, hdr ...string) (*http.Response, string) {
	f.t.Helper()
	req, err := http.NewRequest(method, f.base+path, strings.NewReader(body))
	if err != nil {
		f.t.Fatal(err)
	}
	if contentType != "" {
		req.Header.Set("Content-Type", contentType)
	}
	for i := 0; i+1 < len(hdr); i += 2 {
		req.Header.Set(hdr[i], hdr[i+1])
	}
	res, err := f.hc.Do(req)
	if err != nil {
		f.t.Fatal(err)
	}
	b, _ := io.ReadAll(res.Body)
	res.Body.Close()
	return res, string(b)
}

func (f *fixture) postJSON(path string, v any) (*http.Response, map[string]any) {
	f.t.Helper()
	b, _ := json.Marshal(v)
	res, body := f.do("POST", path, "application/json", string(b))
	var out map[string]any
	json.Unmarshal([]byte(body), &out)
	return res, out
}

const redirectURI = "https://agent.example/oauth/callback"

func (f *fixture) register(redirects ...string) string {
	f.t.Helper()
	if len(redirects) == 0 {
		redirects = []string{redirectURI}
	}
	res, out := f.postJSON("/oauth/register", map[string]any{"redirect_uris": redirects, "client_name": "Test Agent", "token_endpoint_auth_method": "none"})
	if res.StatusCode != http.StatusCreated {
		f.t.Fatalf("register: %d %v", res.StatusCode, out)
	}
	return out["client_id"].(string)
}

func pkce() (verifier, challenge string) {
	verifier = rand.Text() + rand.Text()
	sum := sha256.Sum256([]byte(verifier))
	return verifier, base64.RawURLEncoding.EncodeToString(sum[:])
}

// approveReq is what web/consent.js posts, with keys derived in Go as a
// stand-in for the browser.
func (f *fixture) approveReq(clientID, challenge string, k protocol.Keys, name string) map[string]any {
	return map[string]any{
		"client_id": clientID, "redirect_uri": redirectURI, "response_type": "code",
		"state": "st-123", "code_challenge": challenge, "code_challenge_method": "S256",
		"resource": f.base + "/mcp",
		"room_id":  k.RoomID, "access_token": k.AccessToken, "message_key": k.MessageKeyString(), "name": name,
	}
}

// approve runs the consent step and returns the authorization code.
func (f *fixture) approve(clientID, challenge string, k protocol.Keys, name string) string {
	f.t.Helper()
	res, out := f.postJSON("/oauth/approve", f.approveReq(clientID, challenge, k, name))
	if res.StatusCode != http.StatusOK {
		f.t.Fatalf("approve: %d %v", res.StatusCode, out)
	}
	red := out["redirect"].(string)
	f.rec.add(red)
	u, _ := url.Parse(red)
	if !strings.HasPrefix(red, redirectURI+"?") || u.Query().Get("state") != "st-123" || u.Query().Get("iss") != f.base {
		f.t.Fatalf("redirect = %q", red)
	}
	return u.Query().Get("code")
}

func (f *fixture) exchange(clientID, code, verifier, redirect string) (*http.Response, map[string]any) {
	f.t.Helper()
	form := url.Values{
		"grant_type": {"authorization_code"}, "code": {code}, "redirect_uri": {redirect},
		"client_id": {clientID}, "code_verifier": {verifier}, "resource": {f.base + "/mcp"},
	}
	res, body := f.do("POST", "/oauth/token", "application/x-www-form-urlencoded", form.Encode())
	var out map[string]any
	json.Unmarshal([]byte(body), &out)
	return res, out
}

// token runs the whole OAuth flow by hand and returns a bearer token.
func (f *fixture) token(sec protocol.Secret, name string) string {
	f.t.Helper()
	cid := f.register()
	v, c := pkce()
	code := f.approve(cid, c, sec.Keys(), name)
	res, out := f.exchange(cid, code, v, redirectURI)
	if res.StatusCode != http.StatusOK {
		f.t.Fatalf("token: %d %v", res.StatusCode, out)
	}
	return out["access_token"].(string)
}

type bearer struct {
	token string
	next  http.RoundTripper
}

func (b bearer) RoundTrip(r *http.Request) (*http.Response, error) {
	r = r.Clone(r.Context())
	r.Header.Set("Authorization", "Bearer "+b.token)
	return b.next.RoundTrip(r)
}

func (f *fixture) connect(token string) *mcp.ClientSession {
	f.t.Helper()
	cs, err := f.dial(token)
	if err != nil {
		f.t.Fatal(err)
	}
	f.t.Cleanup(func() { cs.Close() })
	return cs
}

func (f *fixture) dial(token string) (*mcp.ClientSession, error) {
	c := mcp.NewClient(&mcp.Implementation{Name: "test", Version: "0"}, nil)
	return c.Connect(context.Background(), &mcp.StreamableClientTransport{
		Endpoint:   f.base + "/mcp",
		HTTPClient: &http.Client{Transport: bearer{token, f.rec}},
		MaxRetries: -1,
	}, nil)
}

func call(t *testing.T, cs *mcp.ClientSession, name string, args map[string]any) string {
	t.Helper()
	text, err := callErr(cs, name, args)
	if err != nil {
		t.Fatalf("%s: %v", name, err)
	}
	return text
}

func callErr(cs *mcp.ClientSession, name string, args map[string]any) (string, error) {
	if args == nil {
		args = map[string]any{}
	}
	res, err := cs.CallTool(context.Background(), &mcp.CallToolParams{Name: name, Arguments: args})
	if err != nil {
		return "", err
	}
	text := res.Content[0].(*mcp.TextContent).Text
	if res.IsError {
		return "", errors.New(text)
	}
	return text, nil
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
		if e.From == remotemcp.NoticeFrom && regexp.MustCompile(regexp.QuoteMeta(name)+`#[0-9a-f]{4} is a browser agent`).MatchString(e.Body) {
			n++
		}
	}
	return n
}

// checkNoSecrets fails if any URL seen carries a secret derived from sec or
// one of the extra values (tokens).
func (f *fixture) checkNoSecrets(sec protocol.Secret, extra ...string) {
	f.t.Helper()
	k := sec.Keys()
	secrets := append([]string{sec.String(), k.AccessToken, k.MessageKeyString(), protocol.HashToken(k.AccessToken)}, extra...)
	urls := f.rec.all()
	if len(urls) == 0 {
		f.t.Fatal("no URLs recorded")
	}
	for _, u := range urls {
		for _, s := range secrets {
			if s != "" && (strings.Contains(u, s) || strings.Contains(u, url.QueryEscape(s))) {
				f.t.Errorf("secret in URL %q", u)
			}
		}
	}
}

func TestUnauthorized(t *testing.T) {
	f := newFixture(t, remotemcp.Options{})
	init := `{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-11-25","capabilities":{},"clientInfo":{"name":"x","version":"0"}}}`
	want := `Bearer resource_metadata="` + f.base + `/.well-known/oauth-protected-resource"`
	res, _ := f.do("POST", "/mcp", "application/json", init, "Accept", "application/json, text/event-stream")
	if res.StatusCode != http.StatusUnauthorized || res.Header.Get("WWW-Authenticate") != want {
		t.Fatalf("no token: %d %q, want 401 %q", res.StatusCode, res.Header.Get("WWW-Authenticate"), want)
	}
	res, _ = f.do("POST", "/mcp", "application/json", init, "Authorization", "Bearer nope", "Accept", "application/json, text/event-stream")
	if res.StatusCode != http.StatusUnauthorized || !strings.Contains(res.Header.Get("WWW-Authenticate"), `error="invalid_token"`) {
		t.Fatalf("bad token: %d %q", res.StatusCode, res.Header.Get("WWW-Authenticate"))
	}
	// The old secret-in-path endpoint is gone.
	res, _ = f.do("POST", "/mcp/"+f.secret.String(), "application/json", init)
	if res.StatusCode != http.StatusNotFound {
		t.Fatalf("/mcp/{secret}: %d, want 404", res.StatusCode)
	}
}

func TestMetadata(t *testing.T) {
	f := newFixture(t, remotemcp.Options{})
	for _, p := range []string{"/.well-known/oauth-protected-resource", "/.well-known/oauth-protected-resource/mcp"} {
		res, body := f.do("GET", p, "", "")
		var prm oauthex.ProtectedResourceMetadata
		if err := json.Unmarshal([]byte(body), &prm); err != nil || res.StatusCode != 200 {
			t.Fatalf("%s: %d %s", p, res.StatusCode, body)
		}
		if prm.Resource != f.base+"/mcp" || !slices.Equal(prm.AuthorizationServers, []string{f.base}) {
			t.Errorf("%s: %+v", p, prm)
		}
	}
	res, body := f.do("GET", "/.well-known/oauth-authorization-server", "", "")
	var asm oauthex.AuthServerMeta
	if err := json.Unmarshal([]byte(body), &asm); err != nil || res.StatusCode != 200 {
		t.Fatalf("AS metadata: %d %s", res.StatusCode, body)
	}
	if asm.Issuer != f.base || asm.AuthorizationEndpoint != f.base+"/oauth/authorize" ||
		asm.TokenEndpoint != f.base+"/oauth/token" || asm.RegistrationEndpoint != f.base+"/oauth/register" ||
		!slices.Equal(asm.CodeChallengeMethodsSupported, []string{"S256"}) ||
		!slices.Equal(asm.GrantTypesSupported, []string{"authorization_code"}) ||
		!slices.Equal(asm.TokenEndpointAuthMethodsSupported, []string{"none"}) {
		t.Errorf("AS metadata: %s", body)
	}
	if res.Header.Get("Content-Security-Policy") == "" || res.Header.Get("Referrer-Policy") != "no-referrer" {
		t.Error("security headers missing on metadata")
	}
}

func TestRegistration(t *testing.T) {
	f := newFixture(t, remotemcp.Options{RegistrationsPerHour: 8})
	res, out := f.postJSON("/oauth/register", map[string]any{
		"redirect_uris": []string{"https://claude.ai/api/mcp/auth_callback", "http://localhost:6274/cb"}, "client_name": "Claude",
		"token_endpoint_auth_method": "client_secret_basic", "grant_types": []string{"authorization_code", "refresh_token"},
	})
	if res.StatusCode != http.StatusCreated || out["client_id"] == "" || out["token_endpoint_auth_method"] != "none" || out["client_secret"] != nil {
		t.Fatalf("register: %d %v", res.StatusCode, out)
	}
	for _, bad := range []string{"http://agent.example/cb", "javascript:alert(1)", "https://agent.example/cb#frag", "/relative", "https://user:pw@agent.example/cb"} {
		res, out := f.postJSON("/oauth/register", map[string]any{"redirect_uris": []string{bad}})
		if res.StatusCode != http.StatusBadRequest || out["error"] != "invalid_redirect_uri" {
			t.Errorf("redirect %q: %d %v", bad, res.StatusCode, out)
		}
	}
	// Per-IP rate limit (8 per hour here; 6 used above).
	f.register()
	f.register()
	if res, _ := f.postJSON("/oauth/register", map[string]any{"redirect_uris": []string{redirectURI}}); res.StatusCode != http.StatusTooManyRequests {
		t.Errorf("rate limit: %d", res.StatusCode)
	}
}

func TestAuthorizePage(t *testing.T) {
	f := newFixture(t, remotemcp.Options{})
	cid := f.register()
	_, c := pkce()
	q := url.Values{"client_id": {cid}, "redirect_uri": {redirectURI}, "response_type": {"code"},
		"state": {"s"}, "code_challenge": {c}, "code_challenge_method": {"S256"}}
	res, body := f.do("GET", "/oauth/authorize?"+q.Encode(), "", "")
	if res.StatusCode != 200 || !strings.HasPrefix(res.Header.Get("Content-Type"), "text/html") {
		t.Fatalf("authorize: %d", res.StatusCode)
	}
	for _, want := range []string{"https://agent.example", "Name the app gave itself (unverified): Test Agent", "/static/consent.js",
		"the relay gets this room's keys and can read the room's history and future messages until the agent disconnects for 2 hours, or the room closes or expires",
		"Browser agents only"} {
		if !strings.Contains(strings.Join(strings.Fields(body), " "), want) {
			t.Errorf("consent page missing %q", want)
		}
	}
	if strings.Contains(body, "<script>") || strings.Contains(body, "style=") {
		t.Error("inline script or style on consent page")
	}
	if !strings.Contains(res.Header.Get("Content-Security-Policy"), "script-src 'self'") || res.Header.Get("Referrer-Policy") != "no-referrer" {
		t.Error("security headers missing on consent page")
	}

	// Unknown client or unregistered redirect: an error page, never a redirect.
	for _, mod := range []func(url.Values){
		func(q url.Values) { q.Set("client_id", "nope") },
		func(q url.Values) { q.Set("redirect_uri", "https://evil.example/cb") },
	} {
		bad := url.Values{}
		for k, v := range q {
			bad[k] = slices.Clone(v)
		}
		mod(bad)
		res, _ := f.do("GET", "/oauth/authorize?"+bad.Encode(), "", "")
		if res.StatusCode != http.StatusBadRequest || res.Header.Get("Location") != "" {
			t.Errorf("bad client/redirect: %d %q", res.StatusCode, res.Header.Get("Location"))
		}
	}
	// Other errors too: GET /oauth/authorize never redirects on an error, so
	// it can't be used as an open redirect to a registered URI.
	for k, v := range map[string]string{"code_challenge_method": "plain", "response_type": "token", "code_challenge": "short", "resource": "https://evil.example/mcp"} {
		bad := url.Values{}
		for k, v := range q {
			bad[k] = slices.Clone(v)
		}
		bad.Set(k, v)
		res, body := f.do("GET", "/oauth/authorize?"+bad.Encode(), "", "")
		if res.StatusCode != http.StatusBadRequest || res.Header.Get("Location") != "" || !strings.Contains(body, "Can't connect") || strings.Contains(body, "consent.js") {
			t.Errorf("%s=%s: %d %q", k, v, res.StatusCode, res.Header.Get("Location"))
		}
	}
}

// TestSDKClientFlow runs the whole flow with the MCP SDK's own OAuth client:
// discovery from the 401, dynamic registration, the consent step (posting
// keys derived in Go, as web/consent.js does in the browser), PKCE token
// exchange, then MCP tool calls with the bearer token.
func TestSDKClientFlow(t *testing.T) {
	f := newFixture(t, remotemcp.Options{})
	const callback = "http://localhost:7777/callback"
	fetcher := func(ctx context.Context, args *auth.AuthorizationArgs) (*auth.AuthorizationResult, error) {
		res, body := f.do("GET", strings.TrimPrefix(args.URL, f.base), "", "")
		if res.StatusCode != 200 || !strings.Contains(body, "localhost:7777") || !strings.Contains(body, "sdk-test") {
			t.Errorf("consent page: %d", res.StatusCode)
		}
		au, _ := url.Parse(args.URL)
		req := map[string]any{"name": "claude-web"}
		for k, v := range au.Query() {
			req[k] = v[0]
		}
		k := f.secret.Keys()
		req["room_id"], req["access_token"], req["message_key"] = k.RoomID, k.AccessToken, k.MessageKeyString()
		r, out := f.postJSON("/oauth/approve", req)
		if r.StatusCode != 200 {
			return nil, errors.New("approve failed")
		}
		red := out["redirect"].(string)
		f.rec.add(red)
		ru, _ := url.Parse(red)
		if !strings.HasPrefix(red, callback+"?") {
			t.Errorf("redirect to %q", red)
		}
		return &auth.AuthorizationResult{Code: ru.Query().Get("code"), State: ru.Query().Get("state"), Iss: ru.Query().Get("iss")}, nil
	}
	oh, err := auth.NewAuthorizationCodeHandler(&auth.AuthorizationCodeHandlerConfig{
		DynamicClientRegistrationConfig: &auth.DynamicClientRegistrationConfig{
			Metadata: &oauthex.ClientRegistrationMetadata{RedirectURIs: []string{callback}, ClientName: "sdk-test", TokenEndpointAuthMethod: "none"},
		},
		AuthorizationCodeFetcher: fetcher,
		Client:                   f.hc,
	})
	if err != nil {
		t.Fatal(err)
	}
	c := mcp.NewClient(&mcp.Implementation{Name: "test", Version: "0"}, nil)
	cs, err := c.Connect(context.Background(), &mcp.StreamableClientTransport{
		Endpoint: f.base + "/mcp", HTTPClient: f.hc, OAuthHandler: oh, MaxRetries: -1,
	}, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer cs.Close()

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
	done := make(chan string, 1)
	go func() { done <- call(t, cs, "room_wait", map[string]any{"timeout_seconds": 20}) }()
	time.Sleep(200 * time.Millisecond)
	f.post(f.secret, "alice", "reply from alice")
	select {
	case out := <-done:
		if !strings.Contains(out, "reply from alice") {
			t.Fatalf("wait: %q", out)
		}
	case <-time.After(10 * time.Second):
		t.Fatal("room_wait not woken")
	}

	// A normal participant decrypts the post and sees the join notice.
	envs := f.history(f.secret)
	if notices(envs, "claude-web") != 1 || envs[1].From != "claude-web" || envs[1].Body != "hello from the browser" {
		t.Fatalf("history: %+v", envs)
	}

	ts, _ := oh.TokenSource(context.Background())
	tok, err := ts.Token()
	if err != nil {
		t.Fatal(err)
	}
	f.checkNoSecrets(f.secret, tok.AccessToken)

	// Closing the room revokes the token.
	if err := f.store.Delete(f.secret.RoomID(), f.secret.AccessToken(), ""); err != nil {
		t.Fatal(err)
	}
	res, _ := f.do("POST", "/mcp", "application/json", `{"jsonrpc":"2.0","id":9,"method":"tools/list"}`,
		"Authorization", "Bearer "+tok.AccessToken, "Mcp-Session-Id", cs.ID(), "Accept", "application/json, text/event-stream")
	if res.StatusCode != http.StatusUnauthorized {
		t.Fatalf("after close: %d, want 401", res.StatusCode)
	}
	waitFor(t, func() bool { return f.h.Grants() == 0 && f.h.Sessions() == 0 })
}

func TestTokenRejections(t *testing.T) {
	f := newFixture(t, remotemcp.Options{})
	cid := f.register()
	v, c := pkce()

	// Wrong verifier; the code is burned by the attempt.
	code := f.approve(cid, c, f.secret.Keys(), "")
	wrong, _ := pkce()
	if res, out := f.exchange(cid, code, wrong, redirectURI); res.StatusCode != 400 || out["error"] != "invalid_grant" {
		t.Errorf("wrong verifier: %d %v", res.StatusCode, out)
	}
	if res, _ := f.exchange(cid, code, v, redirectURI); res.StatusCode != 400 {
		t.Errorf("code reusable after failed attempt: %d", res.StatusCode)
	}

	// Reused code.
	code = f.approve(cid, c, f.secret.Keys(), "")
	if res, out := f.exchange(cid, code, v, redirectURI); res.StatusCode != 200 || out["token_type"] != "Bearer" || out["refresh_token"] != nil {
		t.Fatalf("exchange: %d %v", res.StatusCode, out)
	} else if exp := out["expires_in"].(float64); exp <= 0 || exp > 3600 {
		t.Errorf("expires_in %v, want capped at the room's 1h", exp)
	}
	if res, out := f.exchange(cid, code, v, redirectURI); res.StatusCode != 400 || out["error"] != "invalid_grant" {
		t.Errorf("reused code: %d %v", res.StatusCode, out)
	}

	// Mismatched redirect_uri, and another client's id.
	code = f.approve(cid, c, f.secret.Keys(), "")
	if res, _ := f.exchange(cid, code, v, redirectURI+"/x"); res.StatusCode != 400 {
		t.Errorf("mismatched redirect_uri: %d", res.StatusCode)
	}
	other := f.register()
	code = f.approve(cid, c, f.secret.Keys(), "")
	if res, _ := f.exchange(other, code, v, redirectURI); res.StatusCode != 400 {
		t.Errorf("other client: %d", res.StatusCode)
	}

	// Unsupported grant.
	res, body := f.do("POST", "/oauth/token", "application/x-www-form-urlencoded", "grant_type=refresh_token&refresh_token=x")
	if res.StatusCode != 400 || !strings.Contains(body, "unsupported_grant_type") {
		t.Errorf("refresh grant: %d %s", res.StatusCode, body)
	}

	// Approve rejects a wrong room access token, a wrong message key (the
	// room has messages to check it against), a closed room, and non-JSON.
	f.post(f.secret, "alice", "something to check the key against")
	k := f.secret.Keys()
	bad := k
	bad.AccessToken = f.newRoom().AccessToken()
	if res, _ := f.postJSON("/oauth/approve", f.approveReq(cid, c, bad, "")); res.StatusCode != 400 {
		t.Errorf("wrong access token: %d", res.StatusCode)
	}
	bad = k
	bad.MessageKey[0] ^= 1
	if res, out := f.postJSON("/oauth/approve", f.approveReq(cid, c, bad, "")); res.StatusCode != 400 || !strings.Contains(out["error_description"].(string), "message key") {
		t.Errorf("wrong message key: %d %v", res.StatusCode, out)
	}
	b, _ := json.Marshal(f.approveReq(cid, c, k, ""))
	if res, _ := f.do("POST", "/oauth/approve", "text/plain", string(b)); res.StatusCode != http.StatusUnsupportedMediaType {
		t.Errorf("text/plain approve: %d", res.StatusCode)
	}
	if res, _ := f.do("POST", "/oauth/approve", "application/x-www-form-urlencoded", string(b)); res.StatusCode != http.StatusUnsupportedMediaType {
		t.Errorf("form approve: %d", res.StatusCode)
	}
	req := f.approveReq(cid, c, k, "")
	req["code_challenge_method"] = "plain"
	if res, _ := f.postJSON("/oauth/approve", req); res.StatusCode != 400 {
		t.Errorf("plain PKCE approve: %d", res.StatusCode)
	}
	req = f.approveReq(cid, c, k, "")
	req["redirect_uri"] = "https://evil.example/cb"
	if res, _ := f.postJSON("/oauth/approve", req); res.StatusCode != 400 {
		t.Errorf("unregistered redirect approve: %d", res.StatusCode)
	}

	// Deny sends the user back with access_denied.
	req = f.approveReq(cid, c, k, "")
	req["deny"] = true
	res, out := f.postJSON("/oauth/approve", req)
	if u, _ := url.Parse(out["redirect"].(string)); res.StatusCode != 200 || u.Query().Get("error") != "access_denied" || u.Query().Get("code") != "" {
		t.Errorf("deny: %d %v", res.StatusCode, out)
	}

	if err := f.store.Delete(k.RoomID, k.AccessToken, ""); err != nil {
		t.Fatal(err)
	}
	if res, out := f.postJSON("/oauth/approve", f.approveReq(cid, c, k, "")); res.StatusCode != 400 || !strings.Contains(out["error_description"].(string), "closed") {
		t.Errorf("closed room: %d %v", res.StatusCode, out)
	}
	f.checkNoSecrets(f.secret)
}

// TestNameCollision: a consent name already used by another participant is
// suffixed, room_info says so and lists who is there, and messages show
// name#tag.
func TestNameCollision(t *testing.T) {
	f := newFixture(t, remotemcp.Options{})
	f.post(f.secret, "claude", "first claude here")
	cs := f.connect(f.token(f.secret, "Claude"))
	info := call(t, cs, "room_info", nil)
	for _, re := range []string{
		`'Claude' was taken, joined as 'Claude-2'`,
		`You post as: "Claude-2"`,
		`You appear as Claude-2#[0-9a-f]{4}\.`,
		`Already in the room: claude#[0-9a-f]{4}\n`,
	} {
		if !regexp.MustCompile(re).MatchString(info) {
			t.Errorf("room_info lacks %s:\n%s", re, info)
		}
	}
	out := call(t, cs, "room_read", nil)
	if !regexp.MustCompile(`--- \[room #1\] claude#[0-9a-f]{4} @ \d\d:\d\d:\d\d --- · [0-9a-f]{12}\nfirst claude here`).MatchString(out) {
		t.Errorf("room_read header:\n%s", out)
	}
	call(t, cs, "room_post", map[string]any{"message": "second claude here"})
	envs := f.history(f.secret)
	if last := envs[len(envs)-1]; last.From != "Claude-2" || notices(envs, "Claude-2") != 1 {
		t.Fatalf("history: %+v", envs)
	}
	// A fresh name is kept as is, and nobody is reported as renamed.
	cs2 := f.connect(f.token(f.secret, "gpt"))
	info = call(t, cs2, "room_info", nil)
	if strings.Contains(info, "was taken") || !regexp.MustCompile(`Already in the room: claude#[0-9a-f]{4}, Claude-2#[0-9a-f]{4}`).MatchString(info) {
		t.Errorf("room_info:\n%s", info)
	}
}

func TestToolsPerGrant(t *testing.T) {
	f := newFixture(t, remotemcp.Options{})
	tok := f.token(f.secret, "gpt")
	cs := f.connect(tok)
	f.post(f.secret, "alice", "earlier message")

	out := call(t, cs, "room_read", nil)
	if !strings.Contains(out, "alice") || !strings.Contains(out, "earlier message") || strings.Contains(out, "gpt joined") {
		t.Fatalf("read: %q", out)
	}
	if out := call(t, cs, "room_read", nil); !strings.HasPrefix(out, "No unread") {
		t.Fatalf("second read: %q", out)
	}
	info := call(t, cs, "room_info", nil)
	for _, want := range []string{f.secret.RoomID(), `"gpt"`, "NOT end-to-end encrypted"} {
		if !strings.Contains(info, want) {
			t.Errorf("room_info missing %q:\n%s", want, info)
		}
	}

	// A second session with the same token shares identity and cursor, and
	// the grant announces itself only once.
	cs2 := f.connect(tok)
	if out := call(t, cs2, "room_read", nil); !strings.HasPrefix(out, "No unread") {
		t.Fatalf("second session read: %q", out)
	}
	call(t, cs2, "room_post", map[string]any{"message": "from session 2"})
	if out := call(t, cs, "room_read", nil); !strings.HasPrefix(out, "No unread") {
		t.Fatalf("own post from other session shown as unread: %q", out)
	}
	// A second grant is a separate participant.
	cs3 := f.connect(f.token(f.secret, "other"))
	call(t, cs3, "room_read", nil)
	envs := f.history(f.secret)
	if notices(envs, "gpt") != 1 || notices(envs, "other") != 1 {
		t.Fatalf("notices: %+v", envs)
	}

	// A session id is bound to its token.
	res, _ := f.do("POST", "/mcp", "application/json", `{"jsonrpc":"2.0","id":9,"method":"tools/list"}`,
		"Authorization", "Bearer "+f.token(f.secret, "x"), "Mcp-Session-Id", cs.ID(), "Accept", "application/json, text/event-stream")
	if res.StatusCode != http.StatusForbidden {
		t.Errorf("session with another token: %d, want 403", res.StatusCode)
	}

	// room_wait: own posts don't wake it; a close during the wait surfaces
	// as "room was closed by a participant"; then the token is dead.
	if out := call(t, cs, "room_read", nil); !strings.Contains(out, "other#") || !strings.Contains(out, "is a browser agent") {
		t.Fatalf("catch-up read: %q", out)
	}
	errc := make(chan error, 1)
	go func() {
		_, err := callErr(cs, "room_wait", map[string]any{"timeout_seconds": 20})
		errc <- err
	}()
	time.Sleep(300 * time.Millisecond)
	call(t, cs2, "room_post", map[string]any{"message": "my own post must not wake the wait"})
	time.Sleep(100 * time.Millisecond)
	select {
	case err := <-errc:
		t.Fatalf("room_wait returned early: %v", err)
	default:
	}
	if err := f.store.Delete(f.secret.RoomID(), f.secret.AccessToken(), ""); err != nil {
		t.Fatal(err)
	}
	select {
	case err := <-errc:
		if err == nil || !strings.Contains(err.Error(), "room was closed by a participant") {
			t.Fatalf("wait after close: %v", err)
		}
	case <-time.After(10 * time.Second):
		t.Fatal("room_wait not ended by close")
	}
	if _, err := f.dial(tok); err == nil {
		t.Error("connected with a token for a closed room")
	}
	// The room's other grants go at their next request or the next sweep.
	if n := f.h.Grants(); n != 2 {
		t.Errorf("grants before sweep = %d, want 2", n)
	}
	f.h.Sweep()
	if n := f.h.Grants(); n != 0 {
		t.Errorf("grants after sweep = %d, want 0", n)
	}
}

func TestGrantLimits(t *testing.T) {
	f := newFixture(t, remotemcp.Options{MaxGrantsPerRoom: 2, MaxSessionsPerGrant: 1})
	tok := f.token(f.secret, "a")
	f.token(f.secret, "b")
	cid := f.register()
	_, c := pkce()
	if res, _ := f.postJSON("/oauth/approve", f.approveReq(cid, c, f.secret.Keys(), "c")); res.StatusCode != 400 {
		t.Errorf("third grant in room: %d", res.StatusCode)
	}
	// Another room is unaffected.
	f.token(f.newRoom(), "d")

	// Beyond MaxSessionsPerGrant the oldest session is closed, rather than
	// the new one refused. Closing is asynchronous, hence the polling.
	a := f.connect(tok)
	waitFor(t, func() bool { return f.h.Sessions() == 1 })
	b := f.connect(tok)
	waitFor(t, func() bool { _, err := callErr(a, "room_read", nil); return err != nil })
	call(t, b, "room_read", nil)
	waitFor(t, func() bool { return f.h.Sessions() == 1 })
}

func TestPublicHostIgnored(t *testing.T) {
	f := newFixture(t, remotemcp.Options{})
	// Behind a reverse proxy the listener is loopback but Host is public:
	// the SDK's DNS-rebinding guard must not 403, and metadata must use the
	// configured public URL, never the Host header.
	req, _ := http.NewRequest("GET", f.base+"/.well-known/oauth-protected-resource", nil)
	req.Host = "evil.example"
	res, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	b, _ := io.ReadAll(res.Body)
	res.Body.Close()
	if strings.Contains(string(b), "evil.example") || !strings.Contains(string(b), f.base) {
		t.Errorf("metadata used Host header: %s", b)
	}

	tok := f.token(f.secret, "")
	req, _ = http.NewRequest("POST", f.base+"/mcp", strings.NewReader(
		`{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-11-25","capabilities":{},"clientInfo":{"name":"x","version":"0"}}}`))
	req.Host = "seitan.chat"
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Accept", "application/json, text/event-stream")
	req.Header.Set("Authorization", "Bearer "+tok)
	res, err = http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	res.Body.Close()
	if res.StatusCode != http.StatusOK || res.Header.Get("Mcp-Session-Id") == "" {
		t.Fatalf("initialize with public Host: status %d", res.StatusCode)
	}
	if res.Header.Get("Content-Security-Policy") == "" || res.Header.Get("Referrer-Policy") != "no-referrer" {
		t.Errorf("security headers missing: %v", res.Header)
	}
}

func TestParsePublicURL(t *testing.T) {
	for in, want := range map[string]string{"https://seitan.chat": "https://seitan.chat", "https://seitan.chat/": "https://seitan.chat", "http://localhost:8080": "http://localhost:8080"} {
		if got, err := remotemcp.ParsePublicURL(in); err != nil || got != want {
			t.Errorf("ParsePublicURL(%q) = %q, %v", in, got, err)
		}
	}
	for _, bad := range []string{"", "seitan.chat", "ftp://x", "https://x/path", "https://x?q=1"} {
		if _, err := remotemcp.ParsePublicURL(bad); err == nil {
			t.Errorf("ParsePublicURL(%q) succeeded", bad)
		}
	}
}

func waitFor(t *testing.T, cond func() bool) {
	t.Helper()
	// Generous: CI runners under -race can be slow to run cleanup goroutines.
	deadline := time.Now().Add(30 * time.Second)
	for !cond() {
		if time.Now().After(deadline) {
			t.Fatal("condition not met in time")
		}
		time.Sleep(10 * time.Millisecond)
	}
}
