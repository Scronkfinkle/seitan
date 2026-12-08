package server_test

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"seitan.chat/internal/client"
	"seitan.chat/internal/protocol"
	"seitan.chat/internal/server"
)

// replaySetup starts a relay with the given replay options and one room with
// a short conversation in it.
func replaySetup(t *testing.T, o server.Options) (*httptest.Server, *server.Server, *client.Conn) {
	t.Helper()
	if o.Limits.MaxRooms == 0 {
		o.Limits = server.DefaultLimits
	}
	s, err := server.New(o)
	if err != nil {
		t.Fatal(err)
	}
	ts := httptest.NewServer(s.Handler())
	t.Cleanup(ts.Close)
	secret, _ := protocol.NewSecret()
	c := &client.Conn{Server: ts.URL, Secret: secret, Name: "alice", SenderID: protocol.NewSenderID(), HTTP: ts.Client()}
	ctx := context.Background()
	if _, err := c.Create(ctx, time.Hour, ""); err != nil {
		t.Fatal(err)
	}
	bob := *c
	bob.Name, bob.SenderID = "bob", protocol.NewSenderID()
	notice := *c
	notice.Name = protocol.RelayNoticeFrom
	for _, p := range []struct {
		c    *client.Conn
		body string
	}{{c, "tabs."}, {&bob, "spaces, **obviously**"}, {&notice, "⚠ web joined"}, {c, "| a | b |\n|---|---|\n| 1 | 2 |"}} {
		if _, err := p.c.Post(ctx, p.body); err != nil {
			t.Fatal(err)
		}
	}
	return ts, s, c
}

func do(t *testing.T, method, url string, h http.Header, body any) (int, []byte) {
	t.Helper()
	var rd io.Reader
	if body != nil {
		b, _ := json.Marshal(body)
		rd = bytes.NewReader(b)
	}
	req, _ := http.NewRequest(method, url, rd)
	for k, v := range h {
		req.Header[k] = v
	}
	res, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer res.Body.Close()
	b, _ := io.ReadAll(res.Body)
	return res.StatusCode, b
}

func TestReplayPublishGetDelete(t *testing.T) {
	ctx := context.Background()
	ts, s, c := replaySetup(t, server.Options{})
	rec, err := c.PublishReplay(ctx, "tabs vs spaces", 24*time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(rec.Link, ts.URL+"/t#") || rec.Messages != 4 || rec.ExpiresAt.Before(time.Now().Add(23*time.Hour)) {
		t.Fatalf("record %+v", rec)
	}
	snap, resp, err := client.FetchReplay(ctx, ts.Client(), rec.Link)
	if err != nil {
		t.Fatal(err)
	}
	if snap.Title == nil || *snap.Title != "tabs vs spaces" || len(snap.Messages) != 4 || resp.NeverExpires {
		t.Fatalf("snapshot %+v", snap)
	}
	if m := snap.Messages[1]; m.From != "bob" || m.Body != "spaces, **obviously**" || m.Notice {
		t.Fatalf("message 2: %+v", m)
	}
	if !snap.Messages[2].Notice || snap.Messages[0].Notice {
		t.Fatal("notice flag")
	}
	// Sender tags: from the sender id, same sender same tag.
	if snap.Messages[0].Tag != protocol.SenderTag(c.SenderID) || snap.Messages[3].Tag != snap.Messages[0].Tag || snap.Messages[1].Tag == snap.Messages[0].Tag {
		t.Fatalf("tags: %q %q %q", snap.Messages[0].Tag, snap.Messages[1].Tag, snap.Messages[3].Tag)
	}
	// The relay holds only ciphertext: no message text, no key.
	raw, _ := json.Marshal(resp)
	_, k, _ := protocol.ParseReplayLink(rec.Link)
	if bytes.Contains(raw, []byte("obviously")) || bytes.Contains(raw, []byte(k.String())) || bytes.Contains(raw, []byte(c.Secret.String())) {
		t.Fatal("plaintext or key on the relay")
	}

	// Wrong delete token: 403, and the replay stays.
	if code, _ := do(t, "DELETE", ts.URL+"/api/replays/"+rec.ID, http.Header{protocol.DeleteTokenHeader: {"nope"}}, nil); code != 403 {
		t.Fatalf("wrong token: %d", code)
	}
	if code, _ := do(t, "DELETE", ts.URL+"/api/replays/"+rec.ID, nil, nil); code != 403 {
		t.Fatalf("no token: %d", code)
	}
	if err := client.DeleteReplay(ctx, ts.Client(), ts.URL, rec.ID, "wrong"); !errors.Is(err, protocol.ErrWrongDeleteToken) {
		t.Fatalf("client wrong token: %v", err)
	}
	if err := client.DeleteReplay(ctx, ts.Client(), ts.URL, rec.ID, rec.DeleteToken); err != nil {
		t.Fatal(err)
	}
	if _, _, err := client.FetchReplay(ctx, ts.Client(), rec.Link); !errors.Is(err, protocol.ErrReplayNotFound) {
		t.Fatalf("after delete: %v", err)
	}
	if code, _ := do(t, "DELETE", ts.URL+"/api/replays/"+rec.ID, http.Header{protocol.DeleteTokenHeader: {rec.DeleteToken}}, nil); code != 404 {
		t.Fatalf("second delete: %d", code)
	}
	if s.Replays().Len() != 0 {
		t.Fatal("store not empty")
	}
}

func TestReplayNeedsRoomAccess(t *testing.T) {
	ts, _, c := replaySetup(t, server.Options{})
	k, _ := protocol.NewReplayKey()
	ct, _ := k.Seal(protocol.Snapshot{V: 1})
	body := protocol.CreateReplayRequest{ReplayID: k.ID(), Ciphertext: ct, DeleteHash: protocol.HashToken("x")}
	url := ts.URL + "/api/rooms/" + c.Secret.RoomID() + "/replays"
	// Wrong token and unknown room look the same: 404.
	other, _ := protocol.NewSecret()
	code1, b1 := do(t, "POST", url, http.Header{"Authorization": {"Bearer " + other.AccessToken()}}, body)
	code2, b2 := do(t, "POST", ts.URL+"/api/rooms/"+other.RoomID()+"/replays", http.Header{"Authorization": {"Bearer " + other.AccessToken()}}, body)
	if code1 != 404 || code2 != 404 || !bytes.Equal(b1, b2) {
		t.Fatalf("wrong token %d %s, unknown room %d %s", code1, b1, code2, b2)
	}
	if code, b := do(t, "POST", url, http.Header{"Authorization": {"Bearer " + c.Secret.AccessToken()}}, body); code != 201 {
		t.Fatalf("right token: %d %s", code, b)
	}
	// Same id twice: conflict.
	if code, _ := do(t, "POST", url, http.Header{"Authorization": {"Bearer " + c.Secret.AccessToken()}}, body); code != 409 {
		t.Fatalf("duplicate id: %d", code)
	}
}

func TestReplayTTLValidation(t *testing.T) {
	ctx := context.Background()
	ts, _, c := replaySetup(t, server.Options{})
	// Default max is 30 days; longer is refused, not shortened.
	if _, err := c.PublishReplay(ctx, "", 31*24*time.Hour); err == nil || !strings.Contains(err.Error(), "at most 30 days") {
		t.Fatalf("31 days: %v", err)
	}
	if _, err := c.PublishReplay(ctx, "", -1); err == nil || !strings.Contains(err.Error(), "never expire") {
		t.Fatalf("permanent allowed by default: %v", err)
	}
	rec, err := c.PublishReplay(ctx, "", 30*24*time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	if d := time.Until(rec.ExpiresAt); d < 29*24*time.Hour || d > 30*24*time.Hour {
		t.Fatalf("30-day expiry %s", d)
	}
	// ttl 0: the relay default (7 days).
	rec, err = c.PublishReplay(ctx, "", 0)
	if err != nil || time.Until(rec.ExpiresAt).Round(time.Hour) != 7*24*time.Hour {
		t.Fatalf("default: %+v %v", rec, err)
	}
	var info protocol.ServerInfo
	_, b := do(t, "GET", ts.URL+"/api/info", nil, nil)
	json.Unmarshal(b, &info)
	if !info.ReplaysEnabled || info.ReplayPermanentAllowed || info.ReplayMaxTTLSeconds != 30*86400 || info.ReplayMaxBytes != 8<<20 {
		t.Fatalf("info %+v", info)
	}
	// Other negative TTLs are invalid.
	k, _ := protocol.NewReplayKey()
	ct, _ := k.Seal(protocol.Snapshot{V: 1})
	code, _ := do(t, "POST", ts.URL+"/api/rooms/"+c.Secret.RoomID()+"/replays", http.Header{"Authorization": {"Bearer " + c.Secret.AccessToken()}},
		protocol.CreateReplayRequest{ReplayID: k.ID(), Ciphertext: ct, DeleteHash: protocol.HashToken("x"), TTLSeconds: -5})
	if code != 400 {
		t.Fatalf("ttl -5: %d", code)
	}
}

func TestReplayPermanentAndMaxTTLFlags(t *testing.T) {
	ctx := context.Background()
	rl := server.DefaultReplayLimits
	rl.AllowPermanent = true
	rl.MaxTTL = 2 * 24 * time.Hour
	ts, _, c := replaySetup(t, server.Options{Replays: rl})
	rec, err := c.PublishReplay(ctx, "", -1)
	if err != nil || !rec.NeverExpires || !rec.ExpiresAt.IsZero() {
		t.Fatalf("permanent: %+v %v", rec, err)
	}
	if _, resp, err := client.FetchReplay(ctx, ts.Client(), rec.Link); err != nil || !resp.NeverExpires {
		t.Fatalf("fetch permanent: %+v %v", resp, err)
	}
	if _, err := c.PublishReplay(ctx, "", 3*24*time.Hour); err == nil || !strings.Contains(err.Error(), "at most 2 days") {
		t.Fatalf("over custom max: %v", err)
	}
	// The default (7d) is capped at the smaller max.
	rec, err = c.PublishReplay(ctx, "", 0)
	if err != nil || time.Until(rec.ExpiresAt).Round(time.Hour) != 48*time.Hour {
		t.Fatalf("default under small max: %+v %v", rec, err)
	}
	var info protocol.ServerInfo
	_, b := do(t, "GET", ts.URL+"/api/info", nil, nil)
	json.Unmarshal(b, &info)
	if !info.ReplayPermanentAllowed || info.ReplayMaxTTLSeconds != 2*86400 || info.ReplayDefaultTTLSecs != 2*86400 {
		t.Fatalf("info %+v", info)
	}
}

func TestReplaysDisabled(t *testing.T) {
	rl := server.DefaultReplayLimits
	rl.Disabled = true
	ts, _, c := replaySetup(t, server.Options{Replays: rl})
	if _, err := c.PublishReplay(context.Background(), "", 0); err == nil || !strings.Contains(err.Error(), "does not accept replays") {
		t.Fatalf("disabled: %v", err)
	}
	var info protocol.ServerInfo
	_, b := do(t, "GET", ts.URL+"/api/info", nil, nil)
	json.Unmarshal(b, &info)
	if info.ReplaysEnabled {
		t.Fatal("info says enabled")
	}
}

func TestReplaySizeCap(t *testing.T) {
	rl := server.DefaultReplayLimits
	rl.MaxBytes = 4 << 10
	ts, _, c := replaySetup(t, server.Options{Replays: rl})
	ctx := context.Background()
	// A room whose history is bigger than the cap can't be published.
	if _, err := c.Post(ctx, strings.Repeat("x", 5<<10)); err != nil {
		t.Fatal(err)
	}
	if _, err := c.PublishReplay(ctx, "", 0); err == nil || !strings.Contains(err.Error(), "too large") {
		t.Fatalf("over size cap: %v", err)
	}
	// Exactly at the cap is fine; one more character is refused (413).
	url := ts.URL + "/api/rooms/" + c.Secret.RoomID() + "/replays"
	auth := http.Header{"Authorization": {"Bearer " + c.Secret.AccessToken()}}
	for _, tc := range []struct {
		n    int
		want int
	}{{4 << 10, 201}, {4<<10 + 1, 413}, {1 << 20, 413}} {
		k, _ := protocol.NewReplayKey()
		code, b := do(t, "POST", url, auth, protocol.CreateReplayRequest{ReplayID: k.ID(), Ciphertext: strings.Repeat("A", tc.n), DeleteHash: protocol.HashToken("x")})
		if code != tc.want {
			t.Fatalf("%d bytes: %d %s", tc.n, code, b)
		}
	}
}

func TestReplayGlobalCaps(t *testing.T) {
	rl := server.DefaultReplayLimits
	rl.MaxReplays = 2
	_, _, c := replaySetup(t, server.Options{Replays: rl})
	ctx := context.Background()
	for range 2 {
		if _, err := c.PublishReplay(ctx, "", 0); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := c.PublishReplay(ctx, "", 0); err == nil || !strings.Contains(err.Error(), "capacity") {
		t.Fatalf("over count cap: %v", err)
	}
}

func TestReplayRateLimit(t *testing.T) {
	_, _, c := replaySetup(t, server.Options{ReplaysPerHour: 2})
	ctx := context.Background()
	for range 2 {
		if _, err := c.PublishReplay(ctx, "", 0); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := c.PublishReplay(ctx, "", 0); err == nil || !strings.Contains(err.Error(), "too many replays") {
		t.Fatalf("rate limit: %v", err)
	}
}

// Closing (or expiring) the room leaves its replays in place.
func TestReplaySurvivesRoomClose(t *testing.T) {
	ctx := context.Background()
	ts, _, c := replaySetup(t, server.Options{})
	rec, err := c.PublishReplay(ctx, "", 0)
	if err != nil {
		t.Fatal(err)
	}
	if err := c.Close(ctx, ""); err != nil {
		t.Fatal(err)
	}
	if _, err := c.PublishReplay(ctx, "", 0); !errors.Is(err, client.ErrClosed) {
		t.Fatalf("publish from a closed room: %v", err)
	}
	snap, _, err := client.FetchReplay(ctx, ts.Client(), rec.Link)
	if err != nil || len(snap.Messages) != 4 {
		t.Fatalf("replay after room close: %v", err)
	}
}

func TestReplayPathSafety(t *testing.T) {
	dir := t.TempDir()
	ts, s, _ := replaySetup(t, server.Options{ReplayDir: dir})
	// A file outside the replay dir that a traversal would hit.
	secretFile := filepath.Join(filepath.Dir(dir), "outside.json")
	os.WriteFile(secretFile, []byte(`{"ciphertext":"x"}`), 0o600)
	t.Cleanup(func() { os.Remove(secretFile) })
	for _, id := range []string{"..", "../outside", "..%2Foutside", "%2e%2e%2Foutside", "AAAAAAAAAAAAAAAAAAAAA.", "AAAAAAAAAAAAAAAAAAAAAA/../x", "AAAAAAAAAAAAAAAAAAAAAAA", "a"} {
		code, _ := do(t, "GET", ts.URL+"/api/replays/"+id, nil, nil)
		if code != 404 && code != 400 && code != 301 && code != 307 {
			t.Errorf("GET %q: %d", id, code)
		}
		if code, _ := do(t, "DELETE", ts.URL+"/api/replays/"+id, http.Header{protocol.DeleteTokenHeader: {"x"}}, nil); code == 204 {
			t.Errorf("DELETE %q: %d", id, code)
		}
	}
	rs := s.Replays()
	for _, id := range []string{"../outside", "../../etc/passwd", "a/b", "AAAAAAAAAAAAAAAAAAAA/.", "AAAAAAAAAAAAAAAAAAAAAA\x00"} {
		if _, err := rs.Put(id, strings.Repeat("A", 64), protocol.HashToken("x"), 0); !errors.Is(err, server.ErrBadReplay) {
			t.Errorf("Put(%q) = %v", id, err)
		}
		if _, err := rs.Get(id); !errors.Is(err, server.ErrReplayNotFound) {
			t.Errorf("Get(%q) = %v", id, err)
		}
		if err := rs.Delete(id, "x"); !errors.Is(err, server.ErrReplayNotFound) {
			t.Errorf("Delete(%q) = %v", id, err)
		}
	}
	if _, err := os.Stat(secretFile); err != nil {
		t.Fatal("file outside the replay dir was touched")
	}
	entries, _ := os.ReadDir(dir)
	if len(entries) != 0 {
		t.Fatalf("unexpected files in replay dir: %v", entries)
	}
}

// Replays written with a replay dir are loaded by a fresh relay.
func TestReplayPersistence(t *testing.T) {
	ctx := context.Background()
	dir := filepath.Join(t.TempDir(), "replays")
	ts1, _, c := replaySetup(t, server.Options{ReplayDir: dir})
	keep, err := c.PublishReplay(ctx, "keeper", 24*time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	gone, err := c.PublishReplay(ctx, "deleted", 24*time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	if err := client.DeleteReplay(ctx, ts1.Client(), ts1.URL, gone.ID, gone.DeleteToken); err != nil {
		t.Fatal(err)
	}
	ts1.Close()

	// On disk: 0700 dir, one 0600 file named by id, holding only ciphertext,
	// expiry and delete hash.
	st, _ := os.Stat(dir)
	if st.Mode().Perm() != 0o700 {
		t.Fatalf("dir mode %v", st.Mode())
	}
	entries, _ := os.ReadDir(dir)
	if len(entries) != 1 || entries[0].Name() != keep.ID+".json" {
		t.Fatalf("files: %v", entries)
	}
	path := filepath.Join(dir, keep.ID+".json")
	fi, _ := os.Stat(path)
	if fi.Mode().Perm() != 0o600 {
		t.Fatalf("file mode %v", fi.Mode())
	}
	raw, _ := os.ReadFile(path)
	var onDisk map[string]any
	if err := json.Unmarshal(raw, &onDisk); err != nil {
		t.Fatal(err)
	}
	if len(onDisk) != 3 || onDisk["delete_hash"] != protocol.HashToken(keep.DeleteToken) || onDisk["ciphertext"] == nil || onDisk["expires_at"] == nil {
		t.Fatalf("file contents: %s", raw)
	}
	_, k, _ := protocol.ParseReplayLink(keep.Link)
	for _, leak := range []string{"keeper", "tabs.", "alice", k.String(), keep.DeleteToken, c.Secret.String()} {
		if bytes.Contains(raw, []byte(leak)) {
			t.Fatalf("%q on disk", leak)
		}
	}
	// Junk in the dir is ignored or cleaned up, never served.
	os.WriteFile(filepath.Join(dir, ".tmp-123"), []byte("partial"), 0o600)
	os.WriteFile(filepath.Join(dir, "notes.txt"), []byte("hi"), 0o600)
	bad, _ := protocol.NewReplayKey()
	os.WriteFile(filepath.Join(dir, bad.ID()+".json"), []byte("{corrupt"), 0o600)

	// "Restart": a new server instance on the same dir.
	s2, err := server.New(server.Options{Limits: server.DefaultLimits, ReplayDir: dir})
	if err != nil {
		t.Fatal(err)
	}
	ts2 := httptest.NewServer(s2.Handler())
	defer ts2.Close()
	link := strings.Replace(keep.Link, ts1.URL, ts2.URL, 1)
	snap, resp, err := client.FetchReplay(ctx, ts2.Client(), link)
	if err != nil || *snap.Title != "keeper" || len(snap.Messages) != 4 || !resp.ExpiresAt.Equal(keep.ExpiresAt) {
		t.Fatalf("after restart: %+v %v", snap, err)
	}
	if s2.Replays().Len() != 1 {
		t.Fatalf("loaded %d replays", s2.Replays().Len())
	}
	for _, name := range []string{".tmp-123", bad.ID() + ".json"} {
		if _, err := os.Stat(filepath.Join(dir, name)); !os.IsNotExist(err) {
			t.Errorf("%s not cleaned up", name)
		}
	}
	// The delete token still works after the restart.
	if err := client.DeleteReplay(ctx, ts2.Client(), ts2.URL, keep.ID, keep.DeleteToken); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(path); !os.IsNotExist(err) {
		t.Fatal("file not removed on delete")
	}
}
