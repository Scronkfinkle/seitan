package ratelimit

import (
	"net/http"
	"net/http/httptest"
	"testing"
	"time"
)

func req(remote string, xff ...string) *http.Request {
	r := httptest.NewRequest("GET", "/", nil)
	r.RemoteAddr = remote
	for _, v := range xff {
		r.Header.Add("X-Forwarded-For", v)
	}
	return r
}

func TestClientKeyIPv6Prefix(t *testing.T) {
	for _, c := range []struct {
		remote string
		bits   int
		want   string
	}{
		{"192.0.2.7:1234", 64, "192.0.2.7"},
		{"[::ffff:192.0.2.7]:1234", 64, "192.0.2.7"}, // IPv4-mapped is IPv4
		{"[2001:db8:1:2:aaaa:bbbb:cccc:dddd]:1234", 64, "2001:db8:1:2::/64"},
		{"[2001:db8:1:2::1%eth0]:1234", 64, "2001:db8:1:2::/64"},
		{"[2001:db8:1:2ff::1]:1234", 56, "2001:db8:1:200::/56"},
		{"pipe", 64, "pipe"},
	} {
		if got := ClientKey(req(c.remote), false, c.bits); got != c.want {
			t.Errorf("%s /%d = %q, want %q", c.remote, c.bits, got, c.want)
		}
	}
	// Two hosts in one /64 share a key; another /64 doesn't.
	a := ClientIP(req("[2001:db8::1]:1"), false)
	b := ClientIP(req("[2001:db8::ffff:1]:1"), false)
	c := ClientIP(req("[2001:db8:0:1::1]:1"), false)
	if a != b || a == c {
		t.Fatalf("keys %q %q %q", a, b, c)
	}
}

func TestClientKeyForwardedFor(t *testing.T) {
	for _, c := range []struct {
		name   string
		remote string
		trust  bool
		xff    []string
		want   string
	}{
		{"no trust ignores header", "127.0.0.1:1", false, []string{"198.51.100.1"}, "127.0.0.1"},
		{"trusted proxy", "127.0.0.1:1", true, []string{"198.51.100.1"}, "198.51.100.1"},
		{"last entry of a list", "127.0.0.1:1", true, []string{"6.6.6.6, 198.51.100.1"}, "198.51.100.1"},
		{"last line wins over spoofed first line", "127.0.0.1:1", true, []string{"198.51.100.1", "203.0.113.5"}, "203.0.113.5"},
		{"spoofed earlier line ignored", "[::1]:1", true, []string{"6.6.6.6", "6.6.6.7, 203.0.113.5"}, "203.0.113.5"},
		{"ipv6 client via proxy", "127.0.0.1:1", true, []string{"2001:db8:5:6::9"}, "2001:db8:5:6::/64"},
		{"not from loopback: header ignored", "192.0.2.50:1", true, []string{"198.51.100.1"}, "192.0.2.50"},
		{"garbage falls back to the connection", "127.0.0.1:1", true, []string{"not-an-ip"}, "127.0.0.1"},
		{"no header", "127.0.0.1:1", true, nil, "127.0.0.1"},
	} {
		if got := ClientKey(req(c.remote, c.xff...), c.trust, 64); got != c.want {
			t.Errorf("%s: got %q, want %q", c.name, got, c.want)
		}
	}
}

func TestBucket(t *testing.T) {
	b := NewBucket(5, 50)
	now := time.Now()
	b.now = func() time.Time { return now }
	for i := range 50 {
		if !b.Allow("k") {
			t.Fatalf("burst refused at %d", i)
		}
	}
	if b.Allow("k") {
		t.Fatal("over burst allowed")
	}
	if !b.Allow("other") {
		t.Fatal("keys not independent")
	}
	now = now.Add(time.Second) // 5 more tokens
	for range 5 {
		if !b.Allow("k") {
			t.Fatal("refill refused")
		}
	}
	if b.Allow("k") {
		t.Fatal("refilled too much")
	}
	if b.AllowN("fresh", 51) {
		t.Fatal("cost above burst allowed")
	}
	now = now.Add(time.Hour)
	b.Sweep()
	if len(b.buckets) != 0 {
		t.Fatalf("full buckets not swept: %d", len(b.buckets))
	}
}

func TestConcurrency(t *testing.T) {
	c := NewConcurrency(2)
	if !c.Acquire("a") || !c.Acquire("a") {
		t.Fatal("refused within limit")
	}
	if c.Acquire("a") {
		t.Fatal("over limit")
	}
	if !c.Acquire("b") {
		t.Fatal("keys not independent")
	}
	c.Release("a")
	if !c.Acquire("a") {
		t.Fatal("release didn't free a slot")
	}
	c.Release("a")
	c.Release("a")
	c.Release("b")
	if len(c.n) != 0 {
		t.Fatalf("leaked keys: %v", c.n)
	}
}
