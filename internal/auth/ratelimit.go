package auth

import (
	"sync"

	"golang.org/x/time/rate"
)

// PerIPLimiter is a generic per-IP token bucket for rate limiting the login and passkey endpoints (see login.go), state is in memory only so a restart clears all limits
type PerIPLimiter struct {
	mu       sync.Mutex
	limiters map[string]*rate.Limiter
	r        rate.Limit
	burst    int
}

const maxLimiters = 10000

// NewPerIPLimiter creates a limiter allowing `burst` requests immediately, refilling at `perMinute` requests/minute after
func NewPerIPLimiter(perMinute, burst int) *PerIPLimiter {
	return &PerIPLimiter{
		limiters: make(map[string]*rate.Limiter),
		r:        rate.Limit(float64(perMinute) / 60.0),
		burst:    burst,
	}
}

// Allow reports whether a request from ip is within the limit.
func (l *PerIPLimiter) Allow(ip string) bool {
	ip = limitKey(ip)
	l.mu.Lock()
	lim, ok := l.limiters[ip]
	if !ok {
		if len(l.limiters) > maxLimiters {
			// a full bucket is the same as a new one
			for k, old := range l.limiters {
				if old.Tokens() >= float64(l.burst) {
					delete(l.limiters, k)
				}
			}
			if len(l.limiters) > maxLimiters {
				l.limiters = make(map[string]*rate.Limiter)
			}
		}
		lim = rate.NewLimiter(l.r, l.burst)
		l.limiters[ip] = lim
	}
	l.mu.Unlock()
	return lim.Allow()
}
