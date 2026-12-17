// Package ratelimit is a per-key token bucket: capacity rpm, refilled at rpm per minute.
package ratelimit

import (
	"math"
	"sync"
	"time"
)

type bucket struct {
	rpm    int
	tokens float64
	last   time.Time
}

type Limiter struct {
	mu      sync.Mutex
	buckets map[string]*bucket
	Now     func() time.Time
}

func New() *Limiter {
	return &Limiter{buckets: map[string]*bucket{}, Now: time.Now}
}

// Allow takes one token for key. rpm <= 0 means unlimited. When denied it returns how long until the next token.
func (l *Limiter) Allow(key string, rpm int) (bool, time.Duration) {
	if rpm <= 0 {
		return true, 0
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	now := l.Now()
	b, ok := l.buckets[key]
	if !ok || b.rpm != rpm {
		// New agent or rpm changed by a policy swap: start with a full bucket at the new size.
		b = &bucket{rpm: rpm, tokens: float64(rpm), last: now}
		l.buckets[key] = b
	}
	rate := float64(rpm) / 60.0
	b.tokens = math.Min(float64(rpm), b.tokens+now.Sub(b.last).Seconds()*rate)
	b.last = now
	if b.tokens >= 1 {
		b.tokens--
		return true, 0
	}
	return false, time.Duration((1 - b.tokens) / rate * float64(time.Second))
}
