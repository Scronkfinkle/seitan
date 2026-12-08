package server_test

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"seitan.chat/internal/client"
	"seitan.chat/internal/protocol"
	"seitan.chat/internal/server"
)

// relay starts a server with opts (TrustProxy on, so tests can pose as
// different clients via X-Forwarded-For) and creates one room.
func relay(t *testing.T, opts server.Options) (*server.Server, *httptest.Server, *client.Conn) {
	t.Helper()
	opts.TrustProxy = true
	s, err := server.New(opts)
	if err != nil {
		t.Fatal(err)
	}
	ts := httptest.NewServer(s.Handler())
	t.Cleanup(ts.Close)
	sec, _ := protocol.NewSecret()
	c := &client.Conn{Server: ts.URL, Secret: sec, Name: "c", SenderID: protocol.NewSenderID(), HTTP: ts.Client()}
	if _, err := c.Create(context.Background(), time.Hour, ""); err != nil {
		t.Fatal(err)
	}
	return s, ts, c
}

func roomReq(t *testing.T, ts *httptest.Server, c *client.Conn, method, path, from string, body []byte) (int, []byte) {
	t.Helper()
	req, _ := http.NewRequest(method, ts.URL+"/api/rooms/"+c.Secret.RoomID()+path, bytes.NewReader(body))
	req.Header.Set("Authorization", "Bearer "+c.Secret.AccessToken())
	if from != "" {
		req.Header.Set("X-Forwarded-For", from)
	}
	res, err := ts.Client().Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer res.Body.Close()
	var buf bytes.Buffer
	buf.ReadFrom(res.Body)
	return res.StatusCode, buf.Bytes()
}

func postCT(t *testing.T, ts *httptest.Server, c *client.Conn, from, ct string) (int, string) {
	t.Helper()
	b, _ := json.Marshal(protocol.PostRequest{Ciphertext: ct})
	code, body := roomReq(t, ts, c, "POST", "/messages", from, b)
	return code, string(body)
}

// fill stores n messages of size bytes each directly in the store.
func fill(t *testing.T, s *server.Server, c *client.Conn, n, size int) {
	t.Helper()
	for i := range n {
		ct := fmt.Sprintf("%08d", i+1) + strings.Repeat("x", size-8)
		if _, err := s.Store().Post(c.Secret.RoomID(), c.Secret.AccessToken(), ct); err != nil {
			t.Fatal(err)
		}
	}
}

// List responses are capped by count and by bytes, with More set, and the
// client pages through them.
func TestListPaging(t *testing.T) {
	l := server.DefaultLimits
	s, ts, c := relay(t, server.Options{Limits: l})
	id, tok := c.Secret.RoomID(), c.Secret.AccessToken()
	fill(t, s, c, server.MaxListMessages+50, 10)

	resp, err := s.Store().List(id, tok, 0, 0, nil)
	if err != nil || len(resp.Messages) != server.MaxListMessages || !resp.More || resp.Messages[0].Seq != 1 {
		t.Fatalf("first page: %d msgs more=%v err=%v", len(resp.Messages), resp.More, err)
	}
	resp, _ = s.Store().List(id, tok, server.MaxListMessages, 0, nil)
	if len(resp.Messages) != 50 || resp.More || resp.Messages[0].Seq != server.MaxListMessages+1 {
		t.Fatalf("last page: %d msgs more=%v", len(resp.Messages), resp.More)
	}
	// On the wire: "more" is present only when set.
	code, body := roomReq(t, ts, c, "GET", "/messages?after=0", "", nil)
	var raw map[string]json.RawMessage
	if err := json.Unmarshal(body, &raw); code != 200 || err != nil || string(raw["more"]) != "true" {
		t.Fatalf("wire first page: %d %v more=%s", code, err, raw["more"])
	}
	_, body = roomReq(t, ts, c, "GET", fmt.Sprintf("/messages?after=%d", server.MaxListMessages), "", nil)
	raw = nil
	json.Unmarshal(body, &raw)
	if _, ok := raw["more"]; ok {
		t.Fatalf("more on last page: %s", body[len(body)-100:])
	}
}

func TestListByteCap(t *testing.T) {
	s, _, c := relay(t, server.Options{Limits: server.DefaultLimits})
	id, tok := c.Secret.RoomID(), c.Secret.AccessToken()
	size := 100 << 10
	fill(t, s, c, 25, size) // 2.5 MiB
	resp, _ := s.Store().List(id, tok, 0, 0, nil)
	want := server.MaxListBytes / size
	if len(resp.Messages) != want || !resp.More {
		t.Fatalf("got %d msgs more=%v, want %d", len(resp.Messages), resp.More, want)
	}
	total := 0
	for _, m := range resp.Messages {
		total += len(m.Ciphertext)
	}
	if total > server.MaxListBytes {
		t.Fatalf("page holds %d bytes", total)
	}
}

// A single message bigger than the byte cap is still returned on its own.
func TestListAtLeastOneMessage(t *testing.T) {
	l := server.DefaultLimits
	l.MaxRoomBytes = 8 << 20
	st := server.NewStore(l)
	sec, _ := protocol.NewSecret()
	id, tok := sec.RoomID(), sec.AccessToken()
	st.Create(id, protocol.HashToken(tok), "", time.Hour)
	big := strings.Repeat("y", server.MaxListBytes+1)
	st.Post(id, tok, big)
	st.Post(id, tok, big)
	resp, _ := st.List(id, tok, 0, 0, nil)
	if len(resp.Messages) != 1 || !resp.More {
		t.Fatalf("got %d msgs more=%v", len(resp.Messages), resp.More)
	}
}

// The streamed list response decodes exactly like the plain encoding.
func TestListWireFormat(t *testing.T) {
	s, ts, c := relay(t, server.Options{Limits: server.DefaultLimits})
	fill(t, s, c, 3, 20)
	_, body := roomReq(t, ts, c, "GET", "/messages?after=0", "", nil)
	want, _ := s.Store().List(c.Secret.RoomID(), c.Secret.AccessToken(), 0, 0, nil)
	wantJSON, _ := json.Marshal(want)
	if got := strings.TrimSpace(string(body)); got != string(wantJSON) {
		t.Fatalf("wire:\n%s\nwant:\n%s", got, wantJSON)
	}
	// An empty page is "messages":[] (not null).
	_, body = roomReq(t, ts, c, "GET", "/messages?after=3", "", nil)
	if !bytes.HasPrefix(body, []byte(`{"messages":[],`)) {
		t.Fatalf("empty page: %s", body)
	}
}

func TestClientListAllPages(t *testing.T) {
	ctx := context.Background()
	s, _, c := relay(t, server.Options{Limits: server.DefaultLimits})
	n := 2*server.MaxListMessages + 17
	for i := range n {
		ct, _ := c.Secret.Seal(protocol.Envelope{SenderID: "other", From: "o", Body: fmt.Sprint(i), SentAt: time.Now()})
		if _, err := s.Store().Post(c.Secret.RoomID(), c.Secret.AccessToken(), ct); err != nil {
			t.Fatal(err)
		}
	}
	msgs, _, err := c.ListAll(ctx, 0)
	if err != nil || len(msgs) != n || msgs[n-1].Seq != int64(n) || msgs[n-1].Body != fmt.Sprint(n-1) {
		t.Fatalf("ListAll: %d msgs, err %v", len(msgs), err)
	}
	msgs, _, _ = c.ListAll(ctx, 5)
	if len(msgs) != n-5 {
		t.Fatalf("ListAll after 5: %d", len(msgs))
	}
	// WaitOthers drains all pages too.
	msgs, cursor, err := c.WaitOthers(ctx, 0, 5*time.Second)
	if err != nil || len(msgs) != n || cursor != int64(n) {
		t.Fatalf("WaitOthers: %d msgs cursor %d err %v", len(msgs), cursor, err)
	}
}

// waitFor polls until cond holds.
func waitFor(t *testing.T, what string, cond func() bool) {
	t.Helper()
	for range 200 {
		if cond() {
			return
		}
		time.Sleep(10 * time.Millisecond)
	}
	t.Fatalf("timed out waiting for %s", what)
}

// Each client IP may have ListsPerIP reads in flight.
func TestListsPerIP(t *testing.T) {
	_, ts, c := relay(t, server.Options{Limits: server.DefaultLimits, ListsPerIP: 2})
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	var wg sync.WaitGroup
	var started sync.WaitGroup
	for range 2 {
		wg.Add(1)
		started.Add(1)
		go func() {
			defer wg.Done()
			started.Done()
			// Retry if the probe below briefly holds a slot.
			for ctx.Err() == nil {
				req, _ := http.NewRequestWithContext(ctx, "GET", ts.URL+"/api/rooms/"+c.Secret.RoomID()+"/messages?after=0&wait=30", nil)
				req.Header.Set("Authorization", "Bearer "+c.Secret.AccessToken())
				req.Header.Set("X-Forwarded-For", "2001:db8:7::1")
				res, err := ts.Client().Do(req)
				if err != nil {
					return
				}
				res.Body.Close()
				if res.StatusCode != http.StatusTooManyRequests {
					return
				}
				time.Sleep(5 * time.Millisecond)
			}
		}()
	}
	started.Wait()
	// The third from the same /64 is refused; another client is fine.
	waitFor(t, "429 for a third read", func() bool {
		code, _ := roomReq(t, ts, c, "GET", "/messages?after=0", "2001:db8:7::2", nil)
		return code == http.StatusTooManyRequests
	})
	if code, _ := roomReq(t, ts, c, "GET", "/messages?after=0", "2001:db8:8::1", nil); code != 200 {
		t.Fatalf("other client: %d", code)
	}
	cancel()
	wg.Wait()
	waitFor(t, "slots released", func() bool {
		code, _ := roomReq(t, ts, c, "GET", "/messages?after=0", "2001:db8:7::2", nil)
		return code == 200
	})
}

// At most MaxWaitersPerRoom long-polls may block on one room.
func TestWaitersPerRoom(t *testing.T) {
	l := server.DefaultLimits
	l.MaxWaitersPerRoom = 2
	s, ts, c := relay(t, server.Options{Limits: l})
	id, tok := c.Secret.RoomID(), c.Secret.AccessToken()
	done := make(chan struct{})
	var wg sync.WaitGroup
	for range 2 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			// Retry if the probe below briefly holds a slot.
			for {
				if _, err := s.Store().List(id, tok, 0, 30*time.Second, done); !errors.Is(err, server.ErrTooManyWaiters) {
					return
				}
				time.Sleep(5 * time.Millisecond)
			}
		}()
	}
	waitFor(t, "third waiter refused", func() bool {
		_, err := s.Store().List(id, tok, 0, 10*time.Millisecond, nil)
		return errors.Is(err, server.ErrTooManyWaiters)
	})
	if code, body := roomReq(t, ts, c, "GET", "/messages?after=0&wait=5", "", nil); code != http.StatusTooManyRequests {
		t.Fatalf("HTTP third waiter: %d %s", code, body)
	}
	// Reads that don't block aren't counted.
	if _, err := s.Store().List(id, tok, 0, 0, nil); err != nil {
		t.Fatal(err)
	}
	// A post wakes the waiters and frees their slots.
	s.Store().Post(id, tok, "ct")
	wg.Wait()
	close(done)
	if _, err := s.Store().List(id, tok, 1, 50*time.Millisecond, nil); err != nil {
		t.Fatalf("after waiters left: %v", err)
	}
}

// Posts are limited per (room, client): a burst, then a steady rate.
func TestPostRateLimit(t *testing.T) {
	_, ts, c := relay(t, server.Options{Limits: server.DefaultLimits})
	for i := range server.DefaultPostBurst {
		if code, body := postCT(t, ts, c, "198.51.100.1", "ct"); code != http.StatusCreated {
			t.Fatalf("post %d: %d %s", i, code, body)
		}
	}
	code, body := postCT(t, ts, c, "198.51.100.1", "ct")
	if code != http.StatusTooManyRequests || !strings.Contains(body, "posting too fast") {
		t.Fatalf("over burst: %d %s", code, body)
	}
	// Another client in the same room is unaffected.
	if code, _ := postCT(t, ts, c, "198.51.100.2", "ct"); code != http.StatusCreated {
		t.Fatalf("other client: %d", code)
	}
	// The bucket refills at PostsPerSecond.
	time.Sleep(time.Second / server.DefaultPostsPerSecond)
	if code, body := postCT(t, ts, c, "198.51.100.1", "ct"); code != http.StatusCreated {
		t.Fatalf("after refill: %d %s", code, body)
	}
}

// Each client IP has an hourly byte budget across rooms.
func TestPostByteBudget(t *testing.T) {
	_, ts, c := relay(t, server.Options{Limits: server.DefaultLimits, PostBytesPerHour: 2 * protocol.MaxCiphertext})
	big := strings.Repeat("z", protocol.MaxCiphertext)
	for i := range 2 {
		if code, body := postCT(t, ts, c, "198.51.100.1", big); code != http.StatusCreated {
			t.Fatalf("post %d: %d %s", i, code, body)
		}
	}
	code, body := postCT(t, ts, c, "198.51.100.1", big)
	if code != http.StatusTooManyRequests || !strings.Contains(body, "per hour") {
		t.Fatalf("over budget: %d %s", code, body)
	}
	if code, _ := postCT(t, ts, c, "198.51.100.2", big); code != http.StatusCreated {
		t.Fatalf("other client: %d", code)
	}
}

// Messages over the size limit are refused with a clear error, by the client
// before sending and by the relay.
func TestMessageSizeLimit(t *testing.T) {
	ctx := context.Background()
	_, ts, c := relay(t, server.Options{Limits: server.DefaultLimits})
	if _, err := c.Post(ctx, strings.Repeat("a", protocol.MaxBody)); err != nil {
		t.Fatalf("max body: %v", err)
	}
	// Worst-case escaping still fits at a more modest size.
	if _, err := c.Post(ctx, strings.Repeat("<", protocol.MaxBody/8)); err != nil {
		t.Fatalf("escaped body: %v", err)
	}
	if _, err := c.Post(ctx, strings.Repeat("a", protocol.MaxBody+1)); !errors.Is(err, client.ErrTooLarge) {
		t.Fatalf("client over limit: %v", err)
	}
	code, body := postCT(t, ts, c, "", strings.Repeat("z", protocol.MaxCiphertext+1))
	if code != http.StatusRequestEntityTooLarge || !strings.Contains(body, "max 64 KiB") {
		t.Fatalf("relay over limit: %d %s", code, body)
	}
}

// MaxLists caps reads in flight across all clients: beyond it, 503.
func TestMaxLists(t *testing.T) {
	_, ts, c := relay(t, server.Options{Limits: server.DefaultLimits, MaxLists: 2})
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	var wg sync.WaitGroup
	for i := range 2 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			// Each from its own client, so only the global cap applies.
			// Retry if the probe below briefly holds a slot.
			for ctx.Err() == nil {
				req, _ := http.NewRequestWithContext(ctx, "GET", ts.URL+"/api/rooms/"+c.Secret.RoomID()+"/messages?after=0&wait=30", nil)
				req.Header.Set("Authorization", "Bearer "+c.Secret.AccessToken())
				req.Header.Set("X-Forwarded-For", fmt.Sprintf("192.0.2.%d", i+1))
				res, err := ts.Client().Do(req)
				if err != nil {
					return
				}
				res.Body.Close()
				if res.StatusCode != http.StatusServiceUnavailable {
					return
				}
				time.Sleep(5 * time.Millisecond)
			}
		}()
	}
	waitFor(t, "503 for a third read", func() bool {
		code, _ := roomReq(t, ts, c, "GET", "/messages?after=0", "198.51.100.1", nil)
		return code == http.StatusServiceUnavailable
	})
	cancel()
	wg.Wait()
	waitFor(t, "slots released", func() bool {
		code, _ := roomReq(t, ts, c, "GET", "/messages?after=0", "198.51.100.1", nil)
		return code == 200
	})
}
