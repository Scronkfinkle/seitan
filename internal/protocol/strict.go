package protocol

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math"
	"regexp"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"
)

// Strict decoding. Go's encoding/json matches keys case-insensitively and
// keeps the last of duplicate keys; JavaScript's JSON.parse is case-sensitive
// (and also keeps the last duplicate). Fed the same plaintext, a lenient Go
// client and a browser could show different senders or bodies. So both sides
// accept only one exact shape and reject everything else:
//
//	envelope = {"sid":string,"from":string,"body":string,"at":RFC3339 string}
//
// exactly those four keys (case-sensitive), each once, nothing else, valid
// UTF-8. Replay snapshots get the same treatment (see openSnapshot).
// web/room.js parseEnvelope / openReplay implement the same rules; the
// cross-language vectors in protocol_test.go (envelopeRejectVectors) must be
// rejected by both.

// b64 decoding is strict: RawURLEncoding.Strict rejects padding and
// non-zero trailing bits; CR/LF, which Go's decoders silently skip, are
// rejected here. web/room.js unb64url applies the same rules.
func decodeB64(s string) ([]byte, error) {
	if strings.ContainsAny(s, "\r\n") {
		return nil, errors.New("illegal newline in base64url")
	}
	return b64.Strict().DecodeString(s)
}

// rfc3339 is the timestamp syntax both sides accept: what Go's
// time.Time.MarshalJSON and JavaScript's Date.toISOString produce, with
// 1–9 fractional digits and Z or a ±hh:mm offset. Field ranges are checked
// explicitly (month 1–12, day within the month, hour ≤ 23, minute and second
// ≤ 59, offset ≤ 23:59) the same way in web/room.js, rather than relying on
// either language's date parser.
var rfc3339 = regexp.MustCompile(`^([0-9]{4})-([0-9]{2})-([0-9]{2})T([0-9]{2}):([0-9]{2}):([0-9]{2})(\.[0-9]{1,9})?(Z|[+-]([0-9]{2}):([0-9]{2}))$`)

func parseTime(s string) (time.Time, error) {
	bad := fmt.Errorf("not an RFC 3339 timestamp: %q", s)
	m := rfc3339.FindStringSubmatch(s)
	if m == nil {
		return time.Time{}, bad
	}
	num := func(i int) int {
		n := 0
		for _, c := range m[i] {
			n = n*10 + int(c-'0')
		}
		return n
	}
	year, month, day := num(1), num(2), num(3)
	if month < 1 || month > 12 || day < 1 || day > daysIn(year, month) ||
		num(4) > 23 || num(5) > 59 || num(6) > 59 {
		return time.Time{}, bad
	}
	if m[8] != "Z" && (num(9) > 23 || num(10) > 59) {
		return time.Time{}, bad
	}
	t, err := time.Parse(time.RFC3339Nano, s)
	if err != nil {
		return time.Time{}, bad
	}
	return t, nil
}

func daysIn(year, month int) int {
	switch month {
	case 2:
		if year%4 == 0 && (year%100 != 0 || year%400 == 0) {
			return 29
		}
		return 28
	case 4, 6, 9, 11:
		return 30
	}
	return 31
}

// strictObject reads one JSON object from data into key → raw value,
// rejecting duplicate keys, keys outside required ∪ optional, missing
// required keys, and trailing data. Keys are compared case-sensitively.
func strictObject(data []byte, required, optional []string) (map[string]json.RawMessage, error) {
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.UseNumber()
	tok, err := dec.Token()
	if err != nil {
		return nil, err
	}
	if d, ok := tok.(json.Delim); !ok || d != '{' {
		return nil, errors.New("not a JSON object")
	}
	allowed := map[string]bool{}
	for _, k := range required {
		allowed[k] = true
	}
	for _, k := range optional {
		allowed[k] = true
	}
	out := map[string]json.RawMessage{}
	for dec.More() {
		tok, err := dec.Token()
		if err != nil {
			return nil, err
		}
		key, ok := tok.(string)
		if !ok {
			return nil, errors.New("malformed object key")
		}
		if !allowed[key] {
			return nil, fmt.Errorf("unexpected key %q", key)
		}
		if _, dup := out[key]; dup {
			return nil, fmt.Errorf("duplicate key %q", key)
		}
		var raw json.RawMessage
		if err := dec.Decode(&raw); err != nil {
			return nil, err
		}
		out[key] = raw
	}
	if _, err := dec.Token(); err != nil { // closing '}'
		return nil, err
	}
	if _, err := dec.Token(); err != io.EOF {
		return nil, errors.New("trailing data after JSON object")
	}
	for _, k := range required {
		if _, ok := out[k]; !ok {
			return nil, fmt.Errorf("missing key %q", k)
		}
	}
	return out, nil
}

// jsonString decodes raw, which must be a JSON string (not null).
func jsonString(raw json.RawMessage, key string) (string, error) {
	var s string
	if len(raw) == 0 || raw[0] != '"' || json.Unmarshal(raw, &s) != nil {
		return "", fmt.Errorf("%q must be a string", key)
	}
	return s, nil
}

// jsonInt decodes raw, which must be a JSON number with an integral value
// in JavaScript's safe-integer range (so both sides agree: 1, 1.0 and 1e0
// are all 1).
func jsonInt(raw json.RawMessage, key string) (int64, error) {
	var n json.Number
	if len(raw) == 0 || raw[0] == '"' || json.Unmarshal(raw, &n) != nil {
		return 0, fmt.Errorf("%q must be a number", key)
	}
	f, err := n.Float64()
	if err != nil || f != math.Trunc(f) || math.Abs(f) > 1<<53-1 {
		return 0, fmt.Errorf("%q must be an integer", key)
	}
	return int64(f), nil
}

func jsonBool(raw json.RawMessage, key string) (bool, error) {
	switch string(raw) {
	case "true":
		return true, nil
	case "false":
		return false, nil
	}
	return false, fmt.Errorf("%q must be a boolean", key)
}

func jsonTime(raw json.RawMessage, key string) (time.Time, error) {
	s, err := jsonString(raw, key)
	if err != nil {
		return time.Time{}, err
	}
	t, err := parseTime(s)
	if err != nil {
		return time.Time{}, fmt.Errorf("%q: %w", key, err)
	}
	return t, nil
}

// parseEnvelope decodes an envelope plaintext under the strict rules above.
func parseEnvelope(pt []byte) (Envelope, error) {
	var env Envelope
	if !utf8.Valid(pt) {
		return env, errors.New("malformed message: invalid UTF-8")
	}
	obj, err := strictObject(pt, []string{"sid", "from", "body", "at"}, nil)
	if err != nil {
		return env, fmt.Errorf("malformed message: %w", err)
	}
	if env.SenderID, err = jsonString(obj["sid"], "sid"); err == nil {
		if env.From, err = jsonString(obj["from"], "from"); err == nil {
			if env.Body, err = jsonString(obj["body"], "body"); err == nil {
				env.SentAt, err = jsonTime(obj["at"], "at")
			}
		}
	}
	if err != nil {
		return Envelope{}, fmt.Errorf("malformed message: %w", err)
	}
	return env, nil
}

// parseSnapshot decodes a replay snapshot plaintext strictly:
//
//	{"v":1,"title":string|null,"published_at":RFC3339,["room_created_at":RFC3339,]"messages":[msg...]}
//	msg = {"seq":int,"from":string,"body":string,"at":RFC3339,"notice":bool[,"tag":string]}
func parseSnapshot(pt []byte) (Snapshot, error) {
	var s Snapshot
	if !utf8.Valid(pt) {
		return s, errors.New("invalid UTF-8")
	}
	obj, err := strictObject(pt, []string{"v", "title", "published_at", "messages"}, []string{"room_created_at"})
	if err != nil {
		return s, err
	}
	v, err := jsonInt(obj["v"], "v")
	if err != nil {
		return s, err
	}
	if v != ReplayVersion {
		return s, fmt.Errorf("version %d not supported", v)
	}
	s.V = int(v)
	if string(obj["title"]) != "null" {
		t, err := jsonString(obj["title"], "title")
		if err != nil {
			return s, errors.New(`"title" must be a string or null`)
		}
		s.Title = &t
	}
	if s.PublishedAt, err = jsonTime(obj["published_at"], "published_at"); err != nil {
		return s, err
	}
	if raw, ok := obj["room_created_at"]; ok {
		t, err := jsonTime(raw, "room_created_at")
		if err != nil {
			return s, err
		}
		s.RoomCreated = &t
	}
	var msgs []json.RawMessage
	if r := obj["messages"]; len(r) == 0 || r[0] != '[' || json.Unmarshal(r, &msgs) != nil {
		return s, errors.New(`"messages" must be an array`)
	}
	s.Messages = make([]SnapshotMessage, 0, len(msgs))
	for i, raw := range msgs {
		m, err := parseSnapshotMessage(raw)
		if err != nil {
			return s, fmt.Errorf("message %d: %w", i, err)
		}
		s.Messages = append(s.Messages, m)
	}
	return s, nil
}

func parseSnapshotMessage(raw []byte) (SnapshotMessage, error) {
	var m SnapshotMessage
	obj, err := strictObject(raw, []string{"seq", "from", "body", "at", "notice"}, []string{"tag"})
	if err != nil {
		return m, err
	}
	if m.Seq, err = jsonInt(obj["seq"], "seq"); err != nil {
		return m, err
	}
	if m.From, err = jsonString(obj["from"], "from"); err != nil {
		return m, err
	}
	if m.Body, err = jsonString(obj["body"], "body"); err != nil {
		return m, err
	}
	if m.At, err = jsonTime(obj["at"], "at"); err != nil {
		return m, err
	}
	if m.Notice, err = jsonBool(obj["notice"], "notice"); err != nil {
		return m, err
	}
	if raw, ok := obj["tag"]; ok {
		if m.Tag, err = jsonString(raw, "tag"); err != nil {
			return m, err
		}
	}
	return m, nil
}

// --- Display names ---

// ReservedName reports whether name is reserved for the relay's own notices
// (RelayNoticeFrom), compared after trimming spaces and ASCII-lowercasing.
// Clients refuse to post under it and never pick it at join.
// web/room.js isReservedName must agree.
func ReservedName(name string) bool {
	return asciiLower(strings.TrimFunc(name, isNameSpace)) == RelayNoticeFrom
}

func asciiLower(s string) string {
	b := []byte(s)
	for i, c := range b {
		if 'A' <= c && c <= 'Z' {
			b[i] = c + 'a' - 'A'
		}
	}
	return string(b)
}

// isNameSpace is the whitespace definition shared with web/room.js:
// Unicode White_Space as Go sees it, plus U+FEFF (JavaScript's \s).
func isNameSpace(r rune) bool { return unicode.IsSpace(r) || r == 0xFEFF }

// ValidTag reports whether tag has the shape SenderTag produces: 4
// lowercase hex characters.
func ValidTag(tag string) bool {
	if len(tag) != 4 {
		return false
	}
	for _, c := range tag {
		if !('0' <= c && c <= '9' || 'a' <= c && c <= 'f') {
			return false
		}
	}
	return true
}

// DisplayName renders a participant as name#tag. Names are self-chosen, so a
// name that could be mistaken for part of someone else's label (empty, with
// leading/trailing spaces, containing '#', a fullwidth/small '#', '"' or
// "(you)") is shown quoted with \ and " escaped: `"alice#3f9a"#c0de`. A
// missing or malformed tag (no sender id) is shown as #????, so an untagged
// "alice#3f9a" can't pose as a tagged alice. No terminal sanitisation:
// callers do that. web/room.js displayName must produce identical output.
func DisplayName(name, tag string) string {
	if needsQuote(name) {
		name = `"` + strings.NewReplacer(`\`, `\\`, `"`, `\"`).Replace(name) + `"`
	}
	if !ValidTag(tag) {
		tag = "????"
	}
	return name + "#" + tag
}

func needsQuote(name string) bool {
	if name == "" || strings.ContainsAny(name, "#＃﹟\"") || strings.Contains(asciiLower(name), "(you)") {
		return true
	}
	first, _ := utf8.DecodeRuneInString(name)
	last, _ := utf8.DecodeLastRuneInString(name)
	return isNameSpace(first) || isNameSpace(last)
}
