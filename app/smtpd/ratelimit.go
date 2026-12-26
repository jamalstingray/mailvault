package smtpd

import (
	"sync"
	"time"
)

// sweepInterval is how often allow prunes the bucket map. Sweeping inline on a
// timer beats a background goroutine here: the limiter has no lifecycle of its
// own, and a goroutine would have to be started and stopped alongside the
// server for no benefit.
const sweepInterval = time.Minute

// bucket is one host's token allowance.
type bucket struct {
	tokens float64
	last   time.Time
}

// limiter is the per-IP connection rate limit: a single host may open `burst`
// sessions immediately, then one more per refill interval.
//
// Rate limiting by source IP is the cheapest filter in the pipeline
// because it rejects before the SMTP dialogue even starts.
type limiter struct {
	mu        sync.Mutex
	buckets   map[string]*bucket
	rate      float64 // tokens per second
	burst     float64
	lastSweep time.Time

	// now is injectable so tests can advance time without sleeping.
	now func() time.Time
}

// newLimiter builds a limiter. A perMinute of zero or less disables it.
func newLimiter(perMinute, burst int) *limiter {
	return &limiter{
		buckets: make(map[string]*bucket),
		rate:    float64(perMinute) / 60.0,
		burst:   float64(burst),
		now:     time.Now,
	}
}

// allow consumes one token for ip and reports whether the connection may
// proceed.
func (l *limiter) allow(ip string) bool {
	if l.rate <= 0 {
		return true
	}

	l.mu.Lock()
	defer l.mu.Unlock()

	now := l.now()
	l.sweepLocked(now)

	b, ok := l.buckets[ip]
	if !ok {
		b = &bucket{tokens: l.burst, last: now}
		l.buckets[ip] = b
	} else {
		b.tokens = min(l.burst, b.tokens+now.Sub(b.last).Seconds()*l.rate)
		b.last = now
	}

	if b.tokens < 1 {
		return false
	}
	b.tokens--

	return true
}

// sweepLocked drops buckets that have refilled completely.
//
// A full bucket is indistinguishable from a host that has never connected, so
// forgetting it loses no information — the eviction is exact, not heuristic.
// That is what keeps an attacker cycling source addresses from growing the map
// without bound, while a host that is still being throttled keeps its state.
func (l *limiter) sweepLocked(now time.Time) {
	if now.Sub(l.lastSweep) < sweepInterval {
		return
	}
	l.lastSweep = now

	for ip, b := range l.buckets {
		if b.tokens+now.Sub(b.last).Seconds()*l.rate >= l.burst {
			delete(l.buckets, ip)
		}
	}
}
