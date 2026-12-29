// Package egress is the outbound proxy pool for direct Zen requests,
// ported from alztrk/opencode-ip-rotator's proxy pool: Zen's free tier
// is limited per public IP, so egress IPs rotate round-robin and a
// proxy that answered 429 (limit hit on that IP) is parked briefly so
// retries land on a fresh IP instead of the burned one.
package egress

import (
	"fmt"
	"net/url"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

// DefaultBadCooldown is how long a proxy that returned a rate-limit
// response stays out of rotation.
const DefaultBadCooldown = time.Minute

// Pool is a round-robin set of HTTP(S) proxy URLs with per-proxy
// failure parking. Safe for concurrent use.
type Pool struct {
	urls     []*url.URL
	keys     []string
	counter  atomic.Uint64
	mu       sync.Mutex
	badUntil map[string]time.Time
	cooldown time.Duration
}

// New parses proxy URLs ("http://host:port", optional userinfo).
// Invalid entries are returned as errors alongside the valid pool;
// empty input yields a nil pool.
func New(raw []string) (*Pool, []error) {
	p := &Pool{badUntil: map[string]time.Time{}, cooldown: DefaultBadCooldown}
	var errs []error
	seen := map[string]bool{}
	for _, s := range raw {
		s = strings.TrimSpace(s)
		if s == "" {
			continue
		}
		u, err := url.Parse(s)
		if err != nil || u.Host == "" || (u.Scheme != "http" && u.Scheme != "https") {
			errs = append(errs, fmt.Errorf("egress: invalid proxy %q", s))
			continue
		}
		key := u.String()
		if seen[key] {
			continue
		}
		seen[key] = true
		p.urls = append(p.urls, u)
		p.keys = append(p.keys, key)
	}
	if len(p.urls) == 0 {
		return nil, errs
	}
	return p, errs
}

// Len reports the number of configured proxies (0 for a nil pool).
func (p *Pool) Len() int {
	if p == nil {
		return 0
	}
	return len(p.urls)
}

// Candidates returns every proxy in round-robin order starting at the
// next slot, skipping parked ones. When all are parked it returns the
// full rotation anyway — a parked proxy beats no egress at all, and
// by the time every IP is burned the caller rotates via WARP instead.
func (p *Pool) Candidates() []*url.URL {
	if p == nil || len(p.urls) == 0 {
		return nil
	}
	start := p.counter.Add(1) - 1
	now := time.Now()
	p.mu.Lock()
	defer p.mu.Unlock()
	out := make([]*url.URL, 0, len(p.urls))
	for i := range p.urls {
		idx := int((start + uint64(i)) % uint64(len(p.urls)))
		if until, bad := p.badUntil[p.keys[idx]]; bad && now.Before(until) {
			continue
		}
		out = append(out, p.urls[idx])
	}
	if len(out) == 0 {
		for i := range p.urls {
			out = append(out, p.urls[int((start+uint64(i))%uint64(len(p.urls)))])
		}
	}
	return out
}

// ReportFailure parks a proxy for the pool cooldown (a 429 means this
// egress IP exhausted its free-tier budget).
func (p *Pool) ReportFailure(u *url.URL) {
	if p == nil || u == nil {
		return
	}
	p.mu.Lock()
	p.badUntil[u.String()] = time.Now().Add(p.cooldown)
	p.mu.Unlock()
}

// IsParked reports whether a proxy is currently parked (tests/diagnostics).
func (p *Pool) IsParked(u *url.URL) bool {
	if p == nil || u == nil {
		return false
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	until, bad := p.badUntil[u.String()]
	return bad && time.Now().Before(until)
}
