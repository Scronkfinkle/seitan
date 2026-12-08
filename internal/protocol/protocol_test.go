package protocol

import (
	"encoding/json"
	"os"
	"strings"
	"testing"
	"time"
)

// fixedSecret is 0x00..0x1f, used for cross-language test vectors.
func fixedSecret() Secret {
	var s Secret
	for i := range s {
		s[i] = byte(i)
	}
	return s
}

func TestRoundTrip(t *testing.T) {
	s, _ := NewSecret()
	env := Envelope{SenderID: "abc", From: "alice", Body: "hello 🌍", SentAt: time.Now().UTC().Truncate(time.Second)}
	ct, err := s.Seal(env)
	if err != nil {
		t.Fatal(err)
	}
	got, err := s.Open(ct)
	if err != nil {
		t.Fatal(err)
	}
	if got != env {
		t.Fatalf("got %+v want %+v", got, env)
	}
}

func TestWrongKeyAndTamperFail(t *testing.T) {
	a, _ := NewSecret()
	b, _ := NewSecret()
	ct, _ := a.Seal(Envelope{Body: "x"})
	if _, err := b.Open(ct); err == nil {
		t.Fatal("opened with wrong key")
	}
	raw := []byte(ct)
	raw[len(raw)-2] ^= 1
	if _, err := a.Open(string(raw)); err == nil {
		t.Fatal("opened tampered ciphertext")
	}
}

func TestLink(t *testing.T) {
	s := fixedSecret()
	link := Link("https://example.com/", s)
	server, got, err := ParseLink(link)
	if err != nil || server != "https://example.com" || got != s {
		t.Fatalf("ParseLink(%q) = %q, %v, %v", link, server, got, err)
	}
	for _, bad := range []string{"", "example.com/r#abc", "https://example.com/r", "https://example.com/r#short"} {
		if _, _, err := ParseLink(bad); err == nil {
			t.Errorf("ParseLink(%q) succeeded", bad)
		}
	}
}

func TestDerivationsDistinct(t *testing.T) {
	s := fixedSecret()
	if s.RoomID() == s.AccessToken() || strings.HasPrefix(s.AccessToken(), s.RoomID()) {
		t.Fatal("derived values collide")
	}
}

// TestWriteVectors writes testdata/vectors.json, consumed by web/room_test.mjs
// to check the browser implementation matches byte for byte.
func TestWriteVectors(t *testing.T) {
	s := fixedSecret()
	ct, err := s.sealBytes([]byte(`{"sid":"s1","from":"go","body":"hi from go","at":"2026-01-01T00:00:00Z"}`))
	if err != nil {
		t.Fatal(err)
	}
	v := map[string]string{
		"secret":       s.String(),
		"room_id":      s.RoomID(),
		"access_token": s.AccessToken(),
		"token_hash":   HashToken(s.AccessToken()),
		"ciphertext":   ct,
	}
	b, _ := json.MarshalIndent(v, "", "  ")
	os.MkdirAll("../../testdata", 0o755)
	if err := os.WriteFile("../../testdata/vectors.json", b, 0o644); err != nil {
		t.Fatal(err)
	}
}

// TestReadJSVector opens a ciphertext produced by the JS implementation, if present.
func TestReadJSVector(t *testing.T) {
	b, err := os.ReadFile("../../testdata/js_ciphertext.txt")
	if err != nil {
		t.Skip("no JS vector; run web/room_test.mjs first")
	}
	env, err := fixedSecret().Open(strings.TrimSpace(string(b)))
	if err != nil {
		t.Fatal(err)
	}
	if env.Body != "hi from js" {
		t.Fatalf("body = %q", env.Body)
	}
}
