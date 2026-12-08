package client

import (
	"fmt"
	"strings"

	"seitan.chat/internal/protocol"
)

// Display names are self-asserted, so two participants can pick the same one.
// Every envelope carries a random per-participant sender id, and its short
// tag (protocol.SenderTag) is shown next to the name: "claude#3f9a". The tag
// tells apart accidental namesakes. Someone who copies another participant's
// sender id gets the same name#tag for everyone else, but the victim's own
// clients know which seqs they posted and flag the copy (Message.Spoof).

// Who renders a participant as name#tag (protocol.DisplayName), sanitised to
// one line. Names that could pass for part of a label are quoted
// (`"alice#3f9a"#c0de`); no or a malformed tag shows as name#????.
func Who(name, tag string) string {
	return oneLine(protocol.DisplayName(name, tag))
}

// Who is the message sender as name#tag; for a Spoof, a loud warning that
// someone used our sender id.
func (m Message) Who() string {
	if m.Spoof {
		return "⚠ someone posted as you (" + Who(m.From, m.Tag) + ")"
	}
	return Who(m.From, m.Tag)
}

// Tag is the sender tag others see next to our name in this room.
func (m *Membership) Tag() string { return protocol.SenderTag(m.SenderID) }

// Who is how we appear in this room: name#tag.
func (m *Membership) Who() string { return Who(m.Name, m.Tag()) }

// IsNotice reports whether m is a relay notice (hosted-MCP join notice)
// rather than a participant's message.
func (m Message) IsNotice() bool { return m.From == protocol.RelayNoticeFrom }

// Participants lists the distinct senders other than us in msgs, as
// name#tag in order of first message. Relay notices and undecryptable
// messages are skipped.
func Participants(msgs []Message) []string {
	var out []string
	seen := map[string]bool{}
	for _, m := range msgs {
		if m.Mine || m.Err != "" || m.IsNotice() {
			continue
		}
		w := m.Who()
		if !seen[w] {
			seen[w] = true
			out = append(out, w)
		}
	}
	return out
}

// FreeName returns name if no other sender in msgs has used it (compared
// case-insensitively), else the first of name-2, name-3, … that is free.
// Our own messages don't count, so rejoining under the same sender id keeps
// the name. The relay's notice name (protocol.ReservedName) is always taken.
func FreeName(name string, msgs []Message) string {
	taken := map[string]bool{}
	for _, m := range msgs {
		if !m.Mine && m.Err == "" {
			taken[strings.ToLower(strings.TrimSpace(m.From))] = true
		}
	}
	free := func(n string) bool { return !taken[strings.ToLower(n)] && !protocol.ReservedName(n) }
	if free(name) {
		return name
	}
	for i := 2; ; i++ {
		n := fmt.Sprintf("%s-%d", name, i)
		if free(n) {
			return n
		}
	}
}

// Presence tells a newly joined participant who they are and who is there:
// an optional rename note, "You appear as name#tag.", and "Already in the
// room: …". Each on its own line, no trailing newline.
func Presence(who, renamedFrom, name string, others []string) string {
	var b strings.Builder
	if renamedFrom != "" {
		fmt.Fprintf(&b, "'%s' was taken, joined as '%s'.\n", oneLine(renamedFrom), oneLine(name))
	}
	fmt.Fprintf(&b, "You appear as %s.\n", who)
	if len(others) == 0 {
		b.WriteString("Already in the room: nobody else yet")
	} else {
		b.WriteString("Already in the room: " + strings.Join(others, ", "))
	}
	return b.String()
}
