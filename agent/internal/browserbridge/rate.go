package browserbridge

import (
	"sync"
	"time"
)

type bucket struct {
	tokens float64
	last   time.Time
}

type rateLimiter struct {
	mu       sync.Mutex
	rate     float64
	burst    float64
	now      func() time.Time
	buckets  map[uint32]*bucket
	lastTrim time.Time
}

func newRateLimiter(perSecond, burst int, now func() time.Time) *rateLimiter {
	return &rateLimiter{
		rate: float64(perSecond), burst: float64(burst), now: now,
		buckets: make(map[uint32]*bucket), lastTrim: now(),
	}
}

func (r *rateLimiter) Allow(uid uint32) bool {
	r.mu.Lock()
	defer r.mu.Unlock()
	now := r.now()
	if len(r.buckets) > 1024 || now.Sub(r.lastTrim) > time.Minute {
		for key, existing := range r.buckets {
			if now.Sub(existing.last) > 10*time.Minute {
				delete(r.buckets, key)
			}
		}
		r.lastTrim = now
	}
	current := r.buckets[uid]
	if current == nil {
		current = &bucket{tokens: r.burst, last: now}
		r.buckets[uid] = current
	}
	elapsed := now.Sub(current.last).Seconds()
	if elapsed > 0 {
		current.tokens += elapsed * r.rate
		if current.tokens > r.burst {
			current.tokens = r.burst
		}
	}
	current.last = now
	if current.tokens < 1 {
		return false
	}
	current.tokens--
	return true
}
