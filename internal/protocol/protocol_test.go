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
	// The bare origin redirects to /r, so it's a room link too.
	for _, ok := range []string{"https://example.com#" + s.String(), "https://example.com/#" + s.String(), "https://example.com/r/#" + s.String()} {
		if _, got, err := ParseLink(ok); err != nil || got != s {
			t.Errorf("ParseLink(%q) = %v, %v", ok, got, err)
		}
	}
	// Other paths carry 32-byte keys too, but they aren't room secrets.
	for path, want := range map[string]string{"/t": "replay", "/i": "invite", "/x": "not a seitan room link"} {
		_, _, err := ParseLink("https://example.com" + path + "#" + s.String())
		if err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("ParseLink(%s#...) = %v, want error containing %q", path, err, want)
		}
	}
}

func TestDerivationsDistinct(t *testing.T) {
	s := fixedSecret()
	if s.RoomID() == s.AccessToken() || strings.HasPrefix(s.AccessToken(), s.RoomID()) {
		t.Fatal("derived values collide")
	}
}

// TestKeysMatchSecret checks that sealing from derived keys alone is
// interchangeable with sealing from the secret.
func TestKeysMatchSecret(t *testing.T) {
	s, _ := NewSecret()
	k := s.Keys()
	if k.RoomID != s.RoomID() || k.AccessToken != s.AccessToken() {
		t.Fatal("keys differ from secret derivations")
	}
	parsed, err := ParseKeys(k.RoomID, k.AccessToken, k.MessageKeyString())
	if err != nil || parsed != k {
		t.Fatalf("ParseKeys round trip: %v", err)
	}
	ct, _ := parsed.Seal(Envelope{Body: "from keys"})
	if env, err := s.Open(ct); err != nil || env.Body != "from keys" {
		t.Fatalf("secret cannot open keys ciphertext: %v", err)
	}
	ct, _ = s.Seal(Envelope{Body: "from secret"})
	if env, err := parsed.Open(ct); err != nil || env.Body != "from secret" {
		t.Fatalf("keys cannot open secret ciphertext: %v", err)
	}
	for _, bad := range [][3]string{
		{"short", k.AccessToken, k.MessageKeyString()},
		{k.RoomID, "short", k.MessageKeyString()},
		{k.RoomID, k.AccessToken, "short"},
		{k.RoomID, k.AccessToken, k.MessageKeyString() + "AA"},
	} {
		if _, err := ParseKeys(bad[0], bad[1], bad[2]); err == nil {
			t.Errorf("ParseKeys(%q) succeeded", bad)
		}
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
		"message_key":  s.Keys().MessageKeyString(),
		"ciphertext":   ct,
	}
	k := fixedInvite()
	payload, err := k.Seal(s)
	if err != nil {
		t.Fatal(err)
	}
	v["invite_secret"] = k.String()
	v["invite_id"] = k.ID()
	v["invite_payload"] = payload
	// Non-ASCII on purpose: both sides must hash the UTF-8 bytes.
	v["close_password"] = closeVectorPassword
	v["close_token"] = CloseToken(closeVectorPassword, s.RoomID())
	v["close_hash"] = HashToken(v["close_token"])
	rk := fixedReplay()
	rct, err := rk.sealBytes([]byte(replayVectorPlaintext))
	if err != nil {
		t.Fatal(err)
	}
	v["replay_key"] = rk.String()
	v["replay_id"] = rk.ID()
	v["replay_plaintext"] = replayVectorPlaintext
	v["replay_ciphertext"] = rct
	v["sender_tag_sid"] = "s1-ünï"
	v["sender_tag"] = SenderTag(v["sender_tag_sid"])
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

// fixedInvite is 0x20..0x3f, used for cross-language test vectors.
func fixedInvite() InviteSecret {
	var k InviteSecret
	for i := range k {
		k[i] = byte(0x20 + i)
	}
	return k
}

// TestReadJSInvite opens an invite payload sealed by the JS implementation.
func TestReadJSInvite(t *testing.T) {
	b, err := os.ReadFile("../../testdata/js_invite.txt")
	if err != nil {
		t.Skip("no JS invite vector; run web/room_test.mjs first")
	}
	got, err := fixedInvite().Open(strings.TrimSpace(string(b)))
	if err != nil {
		t.Fatal(err)
	}
	if got != fixedSecret() {
		t.Fatal("JS invite opened to the wrong room secret")
	}
}

func TestInviteRoundTrip(t *testing.T) {
	room, _ := NewSecret()
	k, _ := NewInvite()
	payload, err := k.Seal(room)
	if err != nil {
		t.Fatal(err)
	}
	if len(payload) != InvitePayloadLen {
		t.Fatalf("payload length %d, want %d", len(payload), InvitePayloadLen)
	}
	got, err := k.Open(payload)
	if err != nil || got != room {
		t.Fatalf("Open = %v, %v", got, err)
	}
	other, _ := NewInvite()
	if _, err := other.Open(payload); err == nil {
		t.Fatal("opened with the wrong invite")
	}
	if k.ID() == room.RoomID() || len(k.ID()) != 22 {
		t.Fatalf("bad invite id %q", k.ID())
	}
	// The invite id is not derived like a room id from the same bytes.
	if k.ID() == Secret(k).RoomID() {
		t.Fatal("invite id collides with room id derivation")
	}
}

func TestInviteLink(t *testing.T) {
	k := fixedInvite()
	link := InviteLink("https://example.com/", k)
	if link != "https://example.com/i#"+k.String() {
		t.Fatalf("link = %q", link)
	}
	server, got, err := ParseInviteLink(link)
	if err != nil || server != "https://example.com" || got != k {
		t.Fatalf("ParseInviteLink = %q, %v, %v", server, got, err)
	}
	if !IsInviteLink(link) || IsInviteLink(Link("https://example.com", fixedSecret())) {
		t.Fatal("IsInviteLink")
	}
	// An invite link must never be mistaken for a room link, or vice versa.
	if _, _, err := ParseLink(link); err == nil {
		t.Fatal("ParseLink accepted an invite link")
	}
	if _, _, err := ParseInviteLink(Link("https://example.com", fixedSecret())); err == nil {
		t.Fatal("ParseInviteLink accepted a room link")
	}
	for _, bad := range []string{"", "https://example.com/i", "https://example.com/i#short", "example.com/i#" + k.String()} {
		if _, _, err := ParseInviteLink(bad); err == nil {
			t.Errorf("ParseInviteLink(%q) succeeded", bad)
		}
	}
}

const closeVectorPassword = "correct horse 🐎 bätterý"

func TestCloseToken(t *testing.T) {
	id := fixedSecret().RoomID()
	tok := CloseToken(closeVectorPassword, id)
	if len(tok) != 43 {
		t.Fatalf("close token length %d", len(tok))
	}
	if tok != CloseToken(closeVectorPassword, id) {
		t.Fatal("not deterministic")
	}
	other, _ := NewSecret()
	if tok == CloseToken(closeVectorPassword, other.RoomID()) {
		t.Fatal("close token not bound to the room id")
	}
	// Known answer, computed independently with Python's hashlib.pbkdf2_hmac.
	// 600,000 iterations since the 2026-12-08 audit (was 210,000).
	if got := CloseToken("password", "room"); got != "lbO8UAYLbBtfryzSm1IGcnIEtuaoDlZ24NmqYC0diMs" {
		t.Fatalf("known-answer close token = %q", got)
	}
	if tok == CloseToken(closeVectorPassword+" ", id) {
		t.Fatal("different passwords gave the same token")
	}
}
