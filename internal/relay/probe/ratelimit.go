package probe

import (
	"encoding/json"
	"log/slog"
	"math"
	"net"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"time"
)

const (
	defaultPingMaxRequests = 9
	defaultPingWindow      = 10 * time.Second
)

// ipRateLimiter enforces a per-IP sliding-window request quota in memory.
type ipRateLimiter struct {
	maxReq int
	window time.Duration

	mu        sync.Mutex
	hits      map[string][]time.Time
	lastSweep time.Time
}

func newIPRateLimiter(maxReq int, window time.Duration) *ipRateLimiter {
	return &ipRateLimiter{
		maxReq: maxReq,
		window: window,
		hits:   make(map[string][]time.Time),
	}
}

// Allow checks and records a request timestamp for key under the sliding window.
// When denied, it returns false and how long the caller should wait before retrying.
func (l *ipRateLimiter) Allow(key string, now time.Time) (bool, time.Duration) {
	if l == nil || l.maxReq <= 0 || l.window <= 0 {
		return true, 0
	}

	l.mu.Lock()
	defer l.mu.Unlock()

	cutoff := now.Add(-l.window)
	if !l.lastSweep.IsZero() && (now.Sub(l.lastSweep) >= l.window || l.lastSweep.After(now)) {
		l.sweepExpiredLocked(cutoff)
		l.lastSweep = now
	} else if l.lastSweep.IsZero() {
		l.lastSweep = now
	}

	prev := l.hits[key]
	recent := prev[:0]
	for _, ts := range prev {
		if ts.After(cutoff) {
			recent = append(recent, ts)
		}
	}

	if len(recent) >= l.maxReq {
		l.hits[key] = recent
		retryAfter := recent[0].Add(l.window).Sub(now)
		if retryAfter < time.Second {
			retryAfter = time.Second
		}
		return false, retryAfter
	}

	recent = append(recent, now)
	l.hits[key] = recent
	return true, 0
}

func (l *ipRateLimiter) sweepExpiredLocked(cutoff time.Time) {
	for ip, times := range l.hits {
		hasRecent := false
		for _, ts := range times {
			if ts.After(cutoff) {
				hasRecent = true
				break
			}
		}
		if !hasRecent {
			delete(l.hits, ip)
		}
	}
}

func extractClientIP(remoteAddr string) string {
	trimmed := strings.TrimSpace(remoteAddr)
	if host, _, err := net.SplitHostPort(trimmed); err == nil && host != "" {
		return host
	}
	if trimmed == "" {
		return "unknown"
	}
	return trimmed
}

func writePingRateLimited(w http.ResponseWriter, r *http.Request, logger *slog.Logger, retryAfter time.Duration) {
	secs := int(math.Ceil(retryAfter.Seconds()))
	if secs < 1 {
		secs = 1
	}
	w.Header().Set("Retry-After", strconv.Itoa(secs))
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(http.StatusTooManyRequests)
	_ = json.NewEncoder(w).Encode(map[string]any{
		"error":               "rate_limited",
		"retry_after_seconds": secs,
	})
	if logger != nil {
		logger.Warn("rate-limited /ping request", "remote_addr", r.RemoteAddr, "retry_after_seconds", secs)
	}
}
