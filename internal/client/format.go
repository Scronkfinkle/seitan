package client

import (
	"fmt"
	"strings"
)

// Format renders messages as plain text for humans and agents alike.
func Format(alias string, msgs []Message) string {
	var b strings.Builder
	for _, m := range msgs {
		from := m.From
		if m.Mine {
			from += " (you)"
		}
		if m.Err != "" {
			fmt.Fprintf(&b, "--- [%s #%d] undecryptable message: %s ---\n\n", alias, m.Seq, m.Err)
			continue
		}
		fmt.Fprintf(&b, "--- [%s #%d] %s @ %s ---\n%s\n\n", alias, m.Seq, from, m.At.Local().Format("15:04:05"), strings.TrimRight(m.Body, "\n"))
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
