package protocol

import (
	"encoding/json"
	"os"
	"strings"
	"testing"
)

const at0 = `"at":"2026-01-01T00:00:00Z"`

// envelopeRejectVectors are envelope plaintexts that Go (parseEnvelope) and
// web/room.js (parseEnvelope, room.open) must both reject. Written to
// testdata/strict_vectors.json for web/room_test.mjs.
var envelopeRejectVectors = []string{
	// The audit's PoC (#13): Go used to read mallory/evil, browsers alice/benign.
	`{"sid":"aaa","from":"alice","body":"benign","FROM":"mallory","Body":"evil","SID":"bbb"}`,
	`{"sid":"aaa","from":"alice","body":"benign",` + at0 + `,"FROM":"mallory","Body":"evil","SID":"bbb"}`,
	// Duplicate keys (both languages would keep the last one).
	`{"sid":"aaa","from":"alice","body":"benign",` + at0 + `,"from":"mallory"}`,
	`{"sid":"aaa","from":"alice","body":"benign",` + at0 + `,"body":"evil"}`,
	`{"sid":"aaa","sid":"bbb","from":"alice","body":"x",` + at0 + `}`,
	`{"sid":"a","from":{"x":1},"from":"alice","body":"b",` + at0 + `}`,
	`{"sid":"a","from":"alice","from":"mallory","body":"b",` + at0 + `}`,
	`{"sid":"a","from":"alice","body":"b",` + at0 + `,` + at0 + `}`,
	// Keys differing only in case.
	`{"sid":"a","From":"alice","body":"b",` + at0 + `}`,
	`{"SID":"a","from":"alice","body":"b",` + at0 + `}`,
	// Missing / extra keys.
	`{"sid":"a","from":"alice","body":"b"}`,
	`{"from":"alice","body":"b",` + at0 + `}`,
	`{"sid":"a","from":"alice","body":"b",` + at0 + `,"x":1}`,
	`{"sid":"a","from":"alice","body":"b",` + at0 + `,"__proto__":{"from":"mallory"}}`,
	`{}`,
	// Wrong types.
	`{"sid":null,"from":"alice","body":"b",` + at0 + `}`,
	`{"sid":"a","from":7,"body":"b",` + at0 + `}`,
	`{"sid":"a","from":"alice","body":["b"],` + at0 + `}`,
	`{"sid":"a","from":"alice","body":"b","at":0}`,
	`{"sid":"a","from":"alice","body":"b","at":null}`,
	`{"sid":"a","from":"alice","body":true,` + at0 + `}`,
	// Not RFC 3339.
	`{"sid":"a","from":"alice","body":"b","at":""}`,
	`{"sid":"a","from":"alice","body":"b","at":"2026-01-01"}`,
	`{"sid":"a","from":"alice","body":"b","at":"2026-01-01 00:00:00Z"}`,
	`{"sid":"a","from":"alice","body":"b","at":"2026-01-01t00:00:00z"}`,
	`{"sid":"a","from":"alice","body":"b","at":"2026-02-30T00:00:00Z"}`,
	`{"sid":"a","from":"alice","body":"b","at":"2025-02-29T00:00:00Z"}`,
	`{"sid":"a","from":"alice","body":"b","at":"2026-13-01T00:00:00Z"}`,
	`{"sid":"a","from":"alice","body":"b","at":"2026-01-01T24:00:00Z"}`,
	`{"sid":"a","from":"alice","body":"b","at":"2026-01-01T00:60:00Z"}`,
	`{"sid":"a","from":"alice","body":"b","at":"2026-01-01T00:00:60Z"}`,
	`{"sid":"a","from":"alice","body":"b","at":"2026-01-01T00:00:00.Z"}`,
	`{"sid":"a","from":"alice","body":"b","at":"2026-01-01T00:00:00.1234567890Z"}`,
	`{"sid":"a","from":"alice","body":"b","at":"2026-01-01T00:00:00+0100"}`,
	`{"sid":"a","from":"alice","body":"b","at":"2026-01-01T00:00:00+24:00"}`,
	`{"sid":"a","from":"alice","body":"b","at":"2026-01-01T00:00:00+01:60"}`,
	`{"sid":"a","from":"alice","body":"b","at":"2026-01-01T00:00:00"}`,
	`{"sid":"a","from":"alice","body":"b","at":"+02026-01-01T00:00:00Z"}`,
	// Not a single object.
	`[]`, `"x"`, `null`, `1`, ``,
	`{"sid":"a","from":"alice","body":"b",` + at0 + `} {}`,
	`{"sid":"a","from":"alice","body":"b",` + at0 + `}x`,
}

// envelopeAcceptVectors must be accepted by both, with these fields.
var envelopeAcceptVectors = []struct{ PT, SID, From, Body string }{
	{`{"sid":"s","from":"alice","body":"hi",` + at0 + `}`, "s", "alice", "hi"},
	{"\n {\"at\" : \"2024-02-29T23:59:59.123456789+05:30\", \"body\":\"\", \"from\":\"\",\"sid\":\"\"}\t", "", "", ""},
	{`{"sid":"s","from":"a\"b","body":"😀","at":"2026-01-01T00:00:00.5-01:00"}`, "s", `a"b`, "😀"},
	{`{"sid":"s","from":"x","body":"y","at":"2000-02-29T00:00:00.000Z"}`, "s", "x", "y"},
}

// snapshotRejectVectors are replay snapshot plaintexts both must reject.
const snapMsg = `{"seq":1,"from":"a","body":"b","at":"2026-01-01T00:00:00Z","notice":false}`

var snapshotRejectVectors = []string{
	`{"v":1,"title":null,"published_at":"2026-01-01T00:00:00Z","messages":[` + snapMsg + `],"v":1}`,
	`{"v":1,"title":null,"Title":"x","published_at":"2026-01-01T00:00:00Z","messages":[]}`,
	`{"v":1,"published_at":"2026-01-01T00:00:00Z","messages":[]}`,
	`{"v":1,"title":7,"published_at":"2026-01-01T00:00:00Z","messages":[]}`,
	`{"v":1,"title":null,"published_at":"2026-01-01T00:00:00Z","messages":{}}`,
	`{"v":1,"title":null,"published_at":"2026-01-01T00:00:00Z","messages":[` + snapMsg + `],"extra":1}`,
	`{"v":2,"title":null,"published_at":"2026-01-01T00:00:00Z","messages":[]}`,
	`{"v":1,"title":null,"published_at":"yesterday","messages":[]}`,
	`{"v":1,"title":null,"published_at":"2026-01-01T00:00:00Z","room_created_at":null,"messages":[]}`,
	`{"v":1,"title":null,"published_at":"2026-01-01T00:00:00Z","messages":[{"seq":1,"from":"a","FROM":"m","body":"b","at":"2026-01-01T00:00:00Z","notice":false}]}`,
	`{"v":1,"title":null,"published_at":"2026-01-01T00:00:00Z","messages":[{"seq":1,"from":"a","from":"m","body":"b","at":"2026-01-01T00:00:00Z","notice":false}]}`,
	`{"v":1,"title":null,"published_at":"2026-01-01T00:00:00Z","messages":[{"seq":1,"from":"a","body":"b","at":"2026-01-01T00:00:00Z"}]}`,
	`{"v":1,"title":null,"published_at":"2026-01-01T00:00:00Z","messages":[{"seq":"1","from":"a","body":"b","at":"2026-01-01T00:00:00Z","notice":false}]}`,
	`{"v":1,"title":null,"published_at":"2026-01-01T00:00:00Z","messages":[{"seq":1.5,"from":"a","body":"b","at":"2026-01-01T00:00:00Z","notice":false}]}`,
	`{"v":1,"title":null,"published_at":"2026-01-01T00:00:00Z","messages":[{"seq":1,"from":"a","body":"b","at":"2026-01-01T00:00:00Z","notice":0}]}`,
	`{"v":1,"title":null,"published_at":"2026-01-01T00:00:00Z","messages":[{"seq":1,"from":"a","body":"b","at":"2026-01-01T00:00:00Z","notice":false,"tag":null}]}`,
	`{"v":1,"title":null,"published_at":"2026-01-01T00:00:00Z","messages":[null]}`,
}

// b64RejectVectors: base64url strings both decoders must refuse (#29).
var b64RejectVectors = []string{
	"AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8=",  // padding
	"AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh9",   // non-zero trailing bits (canonical: ...Hh8)
	"AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh+",   // standard alphabet
	"AAECAwQFBgcICQoLDA0ODxAREhMU\nFRYXGBkaGxwdHh8", // newline (Go ignores CR/LF)
	"AAECAwQFBgcICQoLDA0ODxAREhMU FRYXGBkaGxwdHh8",  // space
	"AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8AA", // length ≡ 1 mod 4
}

// displayNameVectors: [name, tag, want] for DisplayName / room.js displayName.
var displayNameVectors = [][3]string{
	{"claude", "3f9a", "claude#3f9a"},
	{"claude", "", "claude#????"},
	{"claude", "3F9A", "claude#????"},
	{"claude", "3f9", "claude#????"},
	{"alice#3f9a", "c0de", `"alice#3f9a"#c0de`},
	{"alice#3f9a", "", `"alice#3f9a"#????`},
	{"alice＃3f9a", "c0de", `"alice＃3f9a"#c0de`},
	{"claude (you)", "c0de", `"claude (you)"#c0de`},
	{"claude (YOU)", "c0de", `"claude (YOU)"#c0de`},
	{" alice", "c0de", `" alice"#c0de`},
	{"alice ", "c0de", `"alice "#c0de`},
	{"alice ", "c0de", "\"alice \"#c0de"},
	{"\uFEFFalice", "c0de", "\"\uFEFFalice\"#c0de"},
	{"alice\u0085", "c0de", "\"alice\u0085\"#c0de"},
	{"", "c0de", `""#c0de`},
	{`say "hi"`, "c0de", `"say \"hi\""#c0de`},
	{`back\slash#`, "c0de", `"back\\slash#"#c0de`},
	{"bob smith", "c0de", "bob smith#c0de"},
	{"ünï", "c0de", "ünï#c0de"},
}

// reservedNameVectors: [name, "1" if reserved].
var reservedNameVectors = [][2]string{
	{"seitan.chat", "1"}, {"Seitan.Chat", "1"}, {"  SEITAN.CHAT\t", "1"}, {"\uFEFFseitan.chat ", "1"},
	{"seitan.chat-2", ""}, {"seitan", ""}, {"seitan.chat.", ""}, {"ſeitan.chat", ""}, {"SEİTAN.CHAT", ""},
}

func TestEnvelopeStrict(t *testing.T) {
	for _, pt := range envelopeRejectVectors {
		if env, err := parseEnvelope([]byte(pt)); err == nil {
			t.Errorf("accepted %s as %+v", pt, env)
		}
	}
	if _, err := parseEnvelope([]byte("{\"sid\":\"a\",\"from\":\"\xff\",\"body\":\"b\"," + at0 + "}")); err == nil {
		t.Error("accepted invalid UTF-8")
	}
	for _, v := range envelopeAcceptVectors {
		env, err := parseEnvelope([]byte(v.PT))
		if err != nil || env.SenderID != v.SID || env.From != v.From || env.Body != v.Body || env.SentAt.IsZero() {
			t.Errorf("parseEnvelope(%s) = %+v, %v", v.PT, env, err)
		}
	}
	// Through Open, rejects come back as errors, never partial envelopes.
	s := fixedSecret()
	ct, _ := s.sealBytes([]byte(envelopeRejectVectors[0]))
	if env, err := s.Open(ct); err == nil || env != (Envelope{}) {
		t.Fatalf("Open(PoC) = %+v, %v", env, err)
	}
}

func TestSnapshotStrict(t *testing.T) {
	k := fixedReplay()
	for _, pt := range snapshotRejectVectors {
		ct, _ := k.sealBytes([]byte(pt))
		if s, err := k.Open(ct); err == nil {
			t.Errorf("accepted %s as %+v", pt, s)
		}
	}
	ct, _ := k.sealBytes([]byte(replayVectorPlaintext))
	if _, err := k.Open(ct); err != nil {
		t.Fatal(err)
	}
}

func TestB64Strict(t *testing.T) {
	good := fixedSecret().String()
	if _, err := ParseSecret(good); err != nil {
		t.Fatal(err)
	}
	for _, s := range b64RejectVectors {
		if _, err := decodeB64(s); err == nil {
			t.Errorf("decoded %q", s)
		}
		if _, err := ParseSecret(s); err == nil {
			t.Errorf("ParseSecret(%q) succeeded", s)
		}
	}
}

func TestDisplayName(t *testing.T) {
	for _, v := range displayNameVectors {
		if got := DisplayName(v[0], v[1]); got != v[2] {
			t.Errorf("DisplayName(%q, %q) = %q, want %q", v[0], v[1], got, v[2])
		}
	}
	for _, v := range reservedNameVectors {
		if got := ReservedName(v[0]); got != (v[1] == "1") {
			t.Errorf("ReservedName(%q) = %v", v[0], got)
		}
	}
}

func TestLinkSchemes(t *testing.T) {
	s, k, r := fixedSecret(), fixedInvite(), fixedReplay()
	for _, server := range []string{"https://seitan.chat", "http://localhost:8080", "http://127.0.0.1:1", "http://[::1]:9", "HTTPS://example.com"} {
		if _, _, err := ParseLink(Link(server, s)); err != nil {
			t.Errorf("ParseLink(%s): %v", server, err)
		}
		if _, _, err := ParseInviteLink(InviteLink(server, k)); err != nil {
			t.Errorf("ParseInviteLink(%s): %v", server, err)
		}
		if _, _, err := ParseReplayLink(ReplayLink(server, r)); err != nil {
			t.Errorf("ParseReplayLink(%s): %v", server, err)
		}
		if err := CheckRelayURL(server); err != nil {
			t.Errorf("CheckRelayURL(%s): %v", server, err)
		}
	}
	for _, server := range []string{"http://seitan.chat", "http://192.168.1.2", "http://localhost.evil.com", "http://127.0.0.2", "ftp://seitan.chat", "javascript://x"} {
		if _, _, err := ParseLink(Link(server, s)); err == nil {
			t.Errorf("ParseLink accepted %s", server)
		}
		if _, _, err := ParseInviteLink(InviteLink(server, k)); err == nil {
			t.Errorf("ParseInviteLink accepted %s", server)
		}
		if _, _, err := ParseReplayLink(ReplayLink(server, r)); err == nil {
			t.Errorf("ParseReplayLink accepted %s", server)
		}
		if err := CheckRelayURL(server); err == nil {
			t.Errorf("CheckRelayURL accepted %s", server)
		}
	}
	if _, _, err := ParseLink(Link("http://seitan.chat", s)); err == nil || !strings.Contains(err.Error(), "https") {
		t.Errorf("unclear error: %v", err)
	}
}

func TestClosePasswordRules(t *testing.T) {
	if err := CheckClosePassword("short pass!"); err == nil {
		t.Error("accepted an 11-character password")
	}
	if err := CheckClosePassword("twelve chars"); err != nil {
		t.Error(err)
	}
	// 12 code points, more bytes; and NFD that composes to fewer.
	if err := CheckClosePassword("ééééééééééé🐎"); err != nil {
		t.Error(err)
	}
	if err := CheckClosePassword(strings.Repeat("é", 11)); err == nil {
		t.Error("NFD password counted before normalisation")
	}
	// NFC and NFD spellings give the same token; known answer computed with
	// Python: pbkdf2_hmac("sha256", NFC(pw).encode(), b"seitan/v1/close:room", 600000, 32).
	const want = "wOkNlyn01mlkLnOxYkSKdlNyUSoTMzgNItJ_1mMmpB4"
	if closeNFC == closeNFD || len(closeNFD) != len(closeNFC)+1 {
		t.Fatal("NFC/NFD test vectors are not the two spellings")
	}
	if got := CloseToken(closeNFC, "room"); got != want {
		t.Errorf("NFC close token = %q", got)
	}
	if got := CloseToken(closeNFD, "room"); got != want {
		t.Errorf("NFD close token = %q", got)
	}
}

// TestWriteStrictVectors writes testdata/strict_vectors.json for
// web/room_test.mjs: everything here must behave identically in JS.
func TestWriteStrictVectors(t *testing.T) {
	s, k := fixedSecret(), fixedReplay()
	seal := func(pts []string, f func([]byte) (string, error)) []map[string]string {
		var out []map[string]string
		for _, pt := range pts {
			ct, err := f([]byte(pt))
			if err != nil {
				t.Fatal(err)
			}
			out = append(out, map[string]string{"pt": pt, "ct": ct})
		}
		return out
	}
	badUTF8, _ := s.sealBytes([]byte("{\"sid\":\"a\",\"from\":\"\xff\",\"body\":\"b\"," + at0 + "}"))
	v := map[string]any{
		"envelope_reject":     seal(envelopeRejectVectors, s.sealBytes),
		"envelope_reject_ct":  []string{badUTF8},
		"envelope_accept":     envelopeAcceptVectors,
		"snapshot_reject":     seal(snapshotRejectVectors, k.sealBytes),
		"b64_reject":          b64RejectVectors,
		"display_names":       displayNameVectors,
		"reserved_names":      reservedNameVectors,
		"close_password_nfc":  closeNFC,
		"close_password_nfd":  closeNFD,
		"close_token_nfc_ans": "wOkNlyn01mlkLnOxYkSKdlNyUSoTMzgNItJ_1mMmpB4",
	}
	b, err := json.MarshalIndent(v, "", "  ")
	if err != nil {
		t.Fatal(err)
	}
	os.MkdirAll("../../testdata", 0o755)
	if err := os.WriteFile("../../testdata/strict_vectors.json", b, 0o644); err != nil {
		t.Fatal(err)
	}
}

// The same password in composed (NFC) and decomposed (NFD) form.
const (
	closeNFC = "café password"
	closeNFD = "café password"
)
