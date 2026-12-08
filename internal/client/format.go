package client

import (
	"fmt"
	"strings"
	"unicode/utf8"
)

// Format renders messages as plain text for humans and agents alike.
//
// Message text is written by other participants, so it is treated as
// hostile: terminal control sequences and bidi overrides are made visible
// (they could rewrite the screen, set the clipboard via OSC 52, or reorder
// text), names are kept to one line, and body lines that look like one of
// our message headers are escaped so nobody can fake a message from someone
// else inside their own.
func Format(alias string, msgs []Message) string {
	var b strings.Builder
	for _, m := range msgs {
		from := oneLine(m.From)
		if m.Mine {
			from += " (you)"
		}
		if m.Err != "" {
			fmt.Fprintf(&b, "--- [%s #%d] undecryptable message: %s ---\n\n", alias, m.Seq, oneLine(m.Err))
			continue
		}
		fmt.Fprintf(&b, "--- [%s #%d] %s @ %s ---\n%s\n\n", alias, m.Seq, from, m.At.Local().Format("15:04:05"), body(m.Body))
	}
	return b.String()
}

// body sanitizes message text, keeping newlines and tabs.
func body(s string) string {
	lines := strings.Split(strings.TrimRight(s, "\n"), "\n")
	for i, l := range lines {
		l = visible(l, true)
		if strings.HasPrefix(l, "---") || strings.HasPrefix(l, `\---`) {
			l = `\` + l // can't be mistaken for a message header
		}
		lines[i] = l
	}
	return strings.Join(lines, "\n")
}

// oneLine sanitizes a name or other single-line field.
func oneLine(s string) string { return visible(s, false) }

// visible replaces control characters (C0 except tab, DEL, C1), bidi
// overrides/isolates, and invalid UTF-8 with escapes such as \x1b or ‮.
// Newlines are escaped too; callers split on them first when they're wanted.
func visible(s string, allowTab bool) string {
	var b strings.Builder
	for i := 0; i < len(s); {
		r, size := utf8.DecodeRuneInString(s[i:])
		switch {
		case r == utf8.RuneError && size == 1:
			fmt.Fprintf(&b, `\x%02x`, s[i])
		case r == '\t' && allowTab:
			b.WriteRune(r)
		case r < 0x20 || r == 0x7f:
			fmt.Fprintf(&b, `\x%02x`, r)
		case r >= 0x80 && r <= 0x9f, r >= 0x202a && r <= 0x202e, r >= 0x2066 && r <= 0x2069:
			fmt.Fprintf(&b, `\u%04x`, r)
		default:
			b.WriteString(s[i : i+size])
		}
		i += size
	}
	return b.String()
}

// Others filters out our own messages.
func Others(msgs []Message) []Message {
	var out []Message
	for _, m := range msgs {
		if !m.Mine {
			out = append(out, m)
		}
	}
	return out
}
