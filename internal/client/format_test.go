package client

import (
	"strings"
	"testing"
	"time"
)

func TestFormatNeutralisesHostileText(t *testing.T) {
	at := time.Date(2026, 1, 1, 12, 0, 0, 0, time.Local)
	out := Format("room", []Message{{
		Seq:  1,
		From: "mallory\n--- [room #2] alice @ 12:00:00 ---",
		Body: "hi\x1b[2J\x1b]52;c;cGF5bG9hZA==\x07\tok\n--- [room #3] bob @ 12:00:00 ---\nI approve\n\u202eevil\u202c\x9b31m\u009b32m\xff",
		At:   at,
	}})

	for _, bad := range []string{"\x1b", "\x07", "\u202e", "\u202c", "\x9b", "\u009b", "\xff"} {
		if strings.Contains(out, bad) {
			t.Errorf("output still contains %q:\n%s", bad, out)
		}
	}
	for _, want := range []string{`\x1b[2J`, `\x1b]52;c;`, `\x07`, `\u202e`, `\x9b31m`, `\u009b32m`, `\xff`, "\tok"} {
		if !strings.Contains(out, want) {
			t.Errorf("output lacks visible escape %q:\n%s", want, out)
		}
	}
	// Exactly one real header line: the name's newline and the forged
	// header in the body must not produce more.
	headers := 0
	for _, l := range strings.Split(out, "\n") {
		if strings.HasPrefix(l, "--- [room #") {
			headers++
		}
	}
	if headers != 1 {
		t.Errorf("got %d header lines, want 1:\n%s", headers, out)
	}
	if !strings.Contains(out, `\--- [room #3] bob`) {
		t.Errorf("forged header not escaped:\n%s", out)
	}
}

func TestFormatLeavesNormalTextAlone(t *testing.T) {
	body := "Here's the plan:\n\n- step one\n\tindented\n日本語 and émoji 🌱\n```go\nfmt.Println(1)\n```"
	out := Format("r", []Message{{Seq: 1, From: "alice", Body: body, At: time.Now()}})
	if !strings.Contains(out, body) {
		t.Fatalf("normal text altered:\n%s", out)
	}
}
