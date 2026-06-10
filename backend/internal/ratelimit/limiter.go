// Package ratelimit is an in-memory token-bucket limiter keyed by string. It is
// process-local; a single-instance auth service is fine for personal scale (PRD §8).
// Buckets are reaped lazily as they age out so the map doesn't grow without bound.
package ratelimit

import (
	"math"
	"sync"
	"time"
)

// Spec defines a token bucket's refill rate (events per window) and burst (= capacity).
type Spec struct {
	Events int
	Window time.Duration
	Burst  int // optional; defaults to Events
}

// Limiter holds buckets keyed by string.
type Limiter struct {
	spec Spec
	mu   sync.Mutex
	bks  map[string]*bucket
}

type bucket struct {
	tokens   float64
	lastSeen time.Time
}

// New returns a Limiter with the given spec.
func New(s Spec) *Limiter {
	if s.Burst == 0 {
		s.Burst = s.Events
	}
	return &Limiter{spec: s, bks: make(map[string]*bucket)}
}

// Allow consumes one token from key's bucket. Returns ok and the Retry-After hint
// (zero when ok).
func (l *Limiter) Allow(key string) (bool, time.Duration) {
	l.mu.Lock()
	defer l.mu.Unlock()

	now := time.Now()
	b, ok := l.bks[key]
	refillPerSec := float64(l.spec.Events) / l.spec.Window.Seconds()
	if !ok {
		b = &bucket{tokens: float64(l.spec.Burst), lastSeen: now}
		l.bks[key] = b
	} else {
		elapsed := now.Sub(b.lastSeen).Seconds()
		b.tokens = math.Min(float64(l.spec.Burst), b.tokens+elapsed*refillPerSec)
		b.lastSeen = now
	}
	if b.tokens < 1 {
		needed := 1 - b.tokens
		wait := time.Duration(float64(time.Second) * (needed / refillPerSec))
		return false, wait
	}
	b.tokens--
	// Opportunistic GC: prune buckets last seen > 10 windows ago.
	if len(l.bks) > 4096 {
		cutoff := now.Add(-10 * l.spec.Window)
		for k, v := range l.bks {
			if v.lastSeen.Before(cutoff) {
				delete(l.bks, k)
			}
		}
	}
	return true, 0
}
