// Package ratelimit holds the relay's small in-memory limiters, keyed by
// client (see ClientIP), shared by the room API and the OAuth endpoints.
package ratelimit

import (
	"net"
	"net/http"
	"net/netip"
	"strings"
	"sync"
	"time"
)

type Limiter struct {
	mu     sync.Mutex
	limit  int
	window time.Duration
	hits   map[string][]time.Time
}

// New allows limit events per key within window.
func New(limit int, window time.Duration) *Limiter {
	return &Limiter{limit: limit, window: window, hits: map[string][]time.Time{}}
}

// Allow records an event for key and reports whether it is within the limit.
func (l *Limiter) Allow(key string) bool {
	l.mu.Lock()
	defer l.mu.Unlock()
	now := time.Now()
	h := prune(l.hits[key], now.Add(-l.window))
	if len(h) >= l.limit {
		l.hits[key] = h
		return false
	}
	l.hits[key] = append(h, now)
	return true
}

// Sweep forgets keys with no recent events. Run periodically.
func (l *Limiter) Sweep() {
	l.mu.Lock()
	defer l.mu.Unlock()
	cutoff := time.Now().Add(-l.window)
	for k, h := range l.hits {
		if h = prune(h, cutoff); len(h) == 0 {
			delete(l.hits, k)
		} else {
			l.hits[k] = h
		}
	}
}

func prune(h []time.Time, cutoff time.Time) []time.Time {
	i := 0
	for i < len(h) && h[i].Before(cutoff) {
		i++
	}
	return h[i:]
}

// Bucket is a token-bucket limiter per key: each key holds up to burst
// tokens, refilled at rate tokens per second. Use it for request rates
// (cost 1) or byte budgets (cost = bytes).
type Bucket struct {
	mu      sync.Mutex
	rate    float64
	burst   float64
	buckets map[string]*bucket
	now     func() time.Time
}

type bucket struct {
	tokens float64
	at     time.Time
}

// NewBucket allows bursts of burst, refilling rate per second.
func NewBucket(rate, burst float64) *Bucket {
	return &Bucket{rate: rate, burst: burst, buckets: map[string]*bucket{}, now: time.Now}
}

// AllowN takes n tokens from key's bucket if it has them. A cost above the
// burst is never allowed.
func (b *Bucket) AllowN(key string, n float64) bool {
	b.mu.Lock()
	defer b.mu.Unlock()
	now := b.now()
	k := b.buckets[key]
	if k == nil {
		k = &bucket{tokens: b.burst, at: now}
		b.buckets[key] = k
	}
	k.tokens = min(b.burst, k.tokens+now.Sub(k.at).Seconds()*b.rate)
	k.at = now
	if k.tokens < n {
		return false
	}
	k.tokens -= n
	return true
}

// Allow is AllowN(key, 1).
func (b *Bucket) Allow(key string) bool { return b.AllowN(key, 1) }

// Sweep forgets keys whose bucket has refilled. Run periodically.
func (b *Bucket) Sweep() {
	b.mu.Lock()
	defer b.mu.Unlock()
	now := b.now()
	for key, k := range b.buckets {
		if k.tokens+now.Sub(k.at).Seconds()*b.rate >= b.burst {
			delete(b.buckets, key)
		}
	}
}

// Concurrency caps in-flight operations per key.
type Concurrency struct {
	mu    sync.Mutex
	limit int
	n     map[string]int
}

// NewConcurrency allows limit simultaneous operations per key.
func NewConcurrency(limit int) *Concurrency {
	return &Concurrency{limit: limit, n: map[string]int{}}
}

// Acquire reserves a slot for key, reporting false if all are taken. Call
// Release once per successful Acquire.
func (c *Concurrency) Acquire(key string) bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.n[key] >= c.limit {
		return false
	}
	c.n[key]++
	return true
}

func (c *Concurrency) Release(key string) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.n[key] <= 1 {
		delete(c.n, key)
	} else {
		c.n[key]--
	}
}

// DefaultIPv6Prefix is how much of an IPv6 address identifies one client:
// a /64 is the smallest block handed to a single site, so keying by the full
// address would let one host rotate through 2^64 keys.
const DefaultIPv6Prefix = 64

// ClientIP returns the request's rate-limit key: the client's IPv4 address,
// or its IPv6 address masked to DefaultIPv6Prefix. See ClientKey.
func ClientIP(r *http.Request, trustProxy bool) string {
	return ClientKey(r, trustProxy, DefaultIPv6Prefix)
}

// ClientKey returns the request's rate-limit key: an IPv4 address, or an
// IPv6 prefix of v6Bits bits ("2001:db8::/64").
//
// With trustProxy, and only when the connection itself comes from loopback
// (our own reverse proxy), the client is the last X-Forwarded-For entry
// across all such header lines: the one our proxy appended. Anything earlier
// was supplied by the client and is ignored.
func ClientKey(r *http.Request, trustProxy bool, v6Bits int) string {
	host, _, err := net.SplitHostPort(r.RemoteAddr)
	if err != nil {
		host = r.RemoteAddr
	}
	addr, err := netip.ParseAddr(host)
	if err != nil {
		return host // not an IP connection (tests, unix sockets)
	}
	if trustProxy && addr.IsLoopback() {
		if a, err := netip.ParseAddr(lastForwarded(r.Header.Values("X-Forwarded-For"))); err == nil {
			addr = a
		}
	}
	return Key(addr, v6Bits)
}

// lastForwarded is the last entry of the last X-Forwarded-For line.
func lastForwarded(lines []string) string {
	if len(lines) == 0 {
		return ""
	}
	parts := strings.Split(lines[len(lines)-1], ",")
	return strings.TrimSpace(parts[len(parts)-1])
}

// Key is the rate-limit key for addr: IPv4 (and IPv4-mapped IPv6) as is,
// other IPv6 masked to v6Bits.
func Key(addr netip.Addr, v6Bits int) string {
	addr = addr.Unmap().WithZone("")
	if addr.Is4() {
		return addr.String()
	}
	if v6Bits <= 0 || v6Bits > 128 {
		v6Bits = DefaultIPv6Prefix
	}
	p, err := addr.Prefix(v6Bits)
	if err != nil {
		return addr.String()
	}
	return p.String()
}
