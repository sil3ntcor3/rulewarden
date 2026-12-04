package auth

import (
	"net/netip"
	"strings"
	"sync"
	"time"

	"golang.org/x/time/rate"

	"github.com/sil3ntcor3/rulewarden/internal/store"
)

// maxTrackedKeys bounds the memory used by the throttling maps.
const maxTrackedKeys = 10000

// IPLimiter is a per-client token bucket used to throttle login attempts before any
// password hashing happens (threat model S1, D2). IPv6 clients are grouped by /64 so one
// host cannot evade the limit by rotating addresses within its prefix.
type IPLimiter struct {
	mu      sync.Mutex
	clock   store.Clock
	limit   rate.Limit
	burst   int
	max     int
	buckets map[string]*ipBucket
}

type ipBucket struct {
	lim      *rate.Limiter
	lastSeen time.Time
}

// NewIPLimiter allows burst attempts at once and then limit attempts per second per client.
func NewIPLimiter(limit rate.Limit, burst int, clock store.Clock) *IPLimiter {
	return &IPLimiter{clock: clock, limit: limit, burst: burst, max: maxTrackedKeys, buckets: map[string]*ipBucket{}}
}

// clientKey normalises an IP (optionally with a port) to the bucket key.
func clientKey(ip string) string {
	if ap, err := netip.ParseAddrPort(ip); err == nil {
		ip = ap.Addr().String()
	}
	addr, err := netip.ParseAddr(strings.Trim(ip, "[]"))
	if err != nil {
		return ip
	}
	addr = addr.Unmap()
	if addr.Is6() {
		p, _ := addr.Prefix(64)
		return p.String()
	}
	return addr.String()
}

// Allow consumes one token for ip. When the bucket is empty it returns false and how long
// until the next token.
func (l *IPLimiter) Allow(ip string) (bool, time.Duration) {
	now := l.clock.Now()
	key := clientKey(ip)
	l.mu.Lock()
	defer l.mu.Unlock()
	b, ok := l.buckets[key]
	if !ok {
		l.makeRoom(now)
		b = &ipBucket{lim: rate.NewLimiter(l.limit, l.burst)}
		l.buckets[key] = b
	}
	b.lastSeen = now
	r := b.lim.ReserveN(now, 1)
	if !r.OK() {
		return false, time.Hour
	}
	if d := r.DelayFrom(now); d > 0 {
		r.CancelAt(now)
		return false, d
	}
	return true, 0
}

// makeRoom keeps the map bounded: it first drops buckets that have refilled completely
// (equivalent to a new bucket), then, if still full, the least recently used ones.
func (l *IPLimiter) makeRoom(now time.Time) {
	if len(l.buckets) < l.max {
		return
	}
	refill := time.Duration(float64(l.burst) / float64(l.limit) * float64(time.Second))
	for k, b := range l.buckets {
		if now.Sub(b.lastSeen) >= refill {
			delete(l.buckets, k)
		}
	}
	for len(l.buckets) >= l.max {
		var oldestKey string
		var oldest time.Time
		for k, b := range l.buckets {
			if oldestKey == "" || b.lastSeen.Before(oldest) {
				oldestKey, oldest = k, b.lastSeen
			}
		}
		delete(l.buckets, oldestKey)
	}
}

// Len returns the number of tracked clients.
func (l *IPLimiter) Len() int {
	l.mu.Lock()
	defer l.mu.Unlock()
	return len(l.buckets)
}

// phantomLockouts simulates account lockout for usernames that do not exist, so the
// "too many attempts" response cannot be used to enumerate accounts (spec §3.14).
type phantomLockouts struct {
	mu      sync.Mutex
	max     int
	entries map[string]*phantomEntry
}

type phantomEntry struct {
	failed      int
	lockouts    int
	lockedUntil time.Time
	lastSeen    time.Time
}

func newPhantomLockouts() *phantomLockouts {
	return &phantomLockouts{max: maxTrackedKeys, entries: map[string]*phantomEntry{}}
}

// lockedUntil returns when the phantom account unlocks (zero if not locked).
func (p *phantomLockouts) lockedUntil(username string, now time.Time) time.Time {
	p.mu.Lock()
	defer p.mu.Unlock()
	if e, ok := p.entries[strings.ToLower(username)]; ok && now.Before(e.lockedUntil) {
		return e.lockedUntil
	}
	return time.Time{}
}

// fail records a failure with the same policy as real accounts.
func (p *phantomLockouts) fail(username string, now time.Time, pol store.LockoutPolicy) store.LoginFailure {
	p.mu.Lock()
	defer p.mu.Unlock()
	key := strings.ToLower(username)
	e, ok := p.entries[key]
	if !ok {
		if len(p.entries) >= p.max {
			p.prune(now)
		}
		e = &phantomEntry{}
		p.entries[key] = e
	}
	e.lastSeen = now
	e.failed++
	out := store.LoginFailure{}
	if e.failed >= pol.Threshold {
		e.lockouts++
		e.failed = 0
		e.lockedUntil = now.Add(pol.Duration(e.lockouts))
		out.Locked, out.LockedUntil = true, e.lockedUntil
	}
	out.FailedLogins, out.LockoutCount = e.failed, e.lockouts
	return out
}

// prune drops unlocked entries, then the least recently seen until there is room.
func (p *phantomLockouts) prune(now time.Time) {
	for k, e := range p.entries {
		if !now.Before(e.lockedUntil) && now.Sub(e.lastSeen) > 24*time.Hour {
			delete(p.entries, k)
		}
	}
	for len(p.entries) >= p.max {
		var oldestKey string
		var oldest time.Time
		for k, e := range p.entries {
			if oldestKey == "" || e.lastSeen.Before(oldest) {
				oldestKey, oldest = k, e.lastSeen
			}
		}
		delete(p.entries, oldestKey)
	}
}
