package remotemcp

import (
	"math"
	"testing"
	"time"

	"seitan.chat/internal/protocol"
)

func TestCleanText(t *testing.T) {
	// Invisible characters written as code points to keep this file readable.
	u := func(r rune) string { return string(r) }
	for in, want := range map[string]string{
		"Claude" + u(0x202E) + " ai":                                          "Claude ai",
		"a" + u(0x200B) + "b" + u(0x200F) + "c" + u(0x2066) + "d" + u(0x2069): "abcd",
		"x" + u(0xFEFF) + "y" + u(0x2028) + "z" + u(0x2029):                   "xyz",
		"tag" + u(0xE0041) + u(0xE007F) + " smuggle":                          "tag smuggle",
		"vs" + u(0xFE0F) + "16":                                               "vs16",
		"  plain  ":                                                           "plain",
	} {
		if got := cleanText(in, 80); got != want {
			t.Errorf("cleanText(%q) = %q, want %q", in, got, want)
		}
	}
}

func TestLimitKey(t *testing.T) {
	for in, want := range map[string]string{
		"192.0.2.7":                 "192.0.2.7",
		"::ffff:192.0.2.7":          "192.0.2.7",
		"2001:db8:1:2:aaaa::1":      "2001:db8:1:2::/64",
		"2001:db8:1:2:ffff:ffff::9": "2001:db8:1:2::/64",
		"fe80::1%eth0":              "fe80::/64",
		"not-an-ip":                 "not-an-ip",
		"2001:db8:1:2::/64":         "2001:db8:1:2::/64", // already a key
	} {
		if got := limitKey(in); got != want {
			t.Errorf("limitKey(%q) = %q, want %q", in, got, want)
		}
	}
}

func TestReservedNameFold(t *testing.T) {
	for _, s := range []string{"seitan.chat", "SEITAN.CHAT", "seitan chat", "seitan-chat", "Seitan" + string(rune(0x2024)) + "Chat"} {
		if !reservedName(s) {
			t.Errorf("%q not reserved", s)
		}
	}
	for _, s := range []string{"seitan", "claude", "seitan.chat.bot"} {
		if reservedName(s) {
			t.Errorf("%q reserved", s)
		}
	}
}

func TestRedirectHosts(t *testing.T) {
	for _, ok := range []string{"https://claude.ai/api/mcp/auth_callback", "https://xn--clude-6ve.ai/cb", "http://127.0.0.1:9/cb", "http://[::1]:9/cb"} {
		if err := checkRedirectURI(ok); err != nil {
			t.Errorf("%q: %v", ok, err)
		}
	}
	u := func(r rune) string { return string(r) }
	for _, bad := range []string{"https://cl" + u(0x430) + "ude.ai/cb", "https://cl%D0%B0ude.ai/cb", "https://exa" + u(0x200B) + "mple.com/cb", "https://" + u(0xE4) + ".example/cb"} {
		if err := checkRedirectURI(bad); err == nil {
			t.Errorf("%q accepted", bad)
		}
	}
}

// pagingStore returns at most two messages per List, setting More, like the
// relay's capped Store.List.
type pagingStore struct {
	msgs []protocol.StoredMessage
}

func (s *pagingStore) Post(id, token, ct string) (int64, error) {
	seq := int64(len(s.msgs) + 1)
	s.msgs = append(s.msgs, protocol.StoredMessage{Seq: seq, Ciphertext: ct, ReceivedAt: time.Now()})
	return seq, nil
}

func (s *pagingStore) List(id, token string, after int64, wait time.Duration, done <-chan struct{}) (protocol.ListResponse, error) {
	resp := protocol.ListResponse{ExpiresAt: time.Now().Add(time.Hour)}
	for _, m := range s.msgs {
		if m.Seq <= after {
			continue
		}
		if len(resp.Messages) == 2 {
			resp.More = true
			break
		}
		resp.Messages = append(resp.Messages, m)
	}
	return resp, nil
}

func TestPagedHistory(t *testing.T) {
	sec, _ := protocol.NewSecret()
	st := &pagingStore{}
	for _, from := range []string{"a", "b", "c", "d", "claude"} {
		ct, _ := sec.Seal(protocol.Envelope{SenderID: protocol.NewSenderID(), From: from, Body: "hi", SentAt: time.Now()})
		st.Post("", "", ct)
	}
	k := sec.Keys()
	resp, err := listAll(st, k, 0, 0, nil)
	if err != nil || len(resp.Messages) != 5 || resp.More {
		t.Fatalf("listAll: %d messages, more=%v, %v", len(resp.Messages), resp.More, err)
	}
	if r, _ := st.List("", "", math.MaxInt64, 0, nil); r.More {
		t.Fatal("roomStatus probe paged")
	}
	h, err := New(st, Options{PublicURL: "https://relay.example"})
	if err != nil {
		t.Fatal(err)
	}
	// The name collision is on the last page.
	_, g, oe := h.issue(&pendingCode{clientID: "c", keys: k, name: "claude"})
	if oe != nil {
		t.Fatal(oe)
	}
	if g.name != "claude-2" || !g.keyVerified {
		t.Errorf("name %q, verified %v", g.name, g.keyVerified)
	}
}
