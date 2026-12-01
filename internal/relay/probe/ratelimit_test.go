package probe

import (
	"net/http"
	"net/http/httptest"
	"testing"
	"time"
)

func TestIPRateLimiterSlidingWindow(t *testing.T) {
	limiter := newIPRateLimiter(3, 10*time.Second)
	base := time.Date(2026, 12, 1, 12, 0, 0, 0, time.UTC)

	for i := 0; i < 3; i++ {
		allowed, retry := limiter.Allow("1.2.3.4", base.Add(time.Duration(i)*time.Second))
		if !allowed || retry != 0 {
			t.Fatalf("request %d should succeed, got allowed=%v retry=%v", i, allowed, retry)
		}
	}

	// 4th request within 10s should be rejected with Retry-After based on oldest entry at t=0.
	allowed, retry := limiter.Allow("1.2.3.4", base.Add(5*time.Second))
	if allowed {
		t.Fatalf("4th request within window should be rejected")
	}
	if retry != 5*time.Second {
		t.Fatalf("expected retry 5s, got %v", retry)
	}

	// A different client IP should remain unaffected.
	if ok, _ := limiter.Allow("5.6.7.8", base.Add(5*time.Second)); !ok {
		t.Fatalf("different client IP should not be rate limited")
	}

	// Once t=0 expires after t+10s, 1 slot opens again.
	if ok, _ := limiter.Allow("1.2.3.4", base.Add(10*time.Second)); !ok {
		t.Fatalf("request after oldest slot expired should be allowed")
	}

	// Advance past window to trigger stale bucket pruning cleanly.
	if ok, _ := limiter.Allow("9.9.9.9", base.Add(25*time.Second)); !ok {
		t.Fatalf("request after window advance should succeed")
	}
	limiter.mu.Lock()
	_, staleKept := limiter.hits["1.2.3.4"]
	limiter.mu.Unlock()
	if staleKept {
		t.Fatalf("expected expired IP bucket to be swept")
	}
}

func TestPingHandlerRateLimitAndCORS(t *testing.T) {
	h := newPingHandler("relay-test", 3, 10*time.Second, nil)

	// Preflight OPTIONS should pass with CORS headers and not consume GET quota.
	for i := 0; i < 4; i++ {
		req := httptest.NewRequest(http.MethodOptions, "/ping", nil)
		req.RemoteAddr = "198.51.100.10:54321"
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		if rec.Code != http.StatusNoContent {
			t.Fatalf("OPTIONS status=%d, want 204", rec.Code)
		}
		if rec.Header().Get("Access-Control-Allow-Origin") != "*" {
			t.Fatalf("missing CORS header on OPTIONS")
		}
	}

	// 3 GET requests (equivalent to 1 warmup + 2 timed probes) must pass.
	for i := 0; i < 3; i++ {
		req := httptest.NewRequest(http.MethodGet, "/ping", nil)
		req.RemoteAddr = "198.51.100.10:54321"
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		if rec.Code != http.StatusOK {
			t.Fatalf("GET %d status=%d, want 200", i, rec.Code)
		}
	}

	// 4th GET triggers 429 with CORS headers intact and Retry-After header.
	req := httptest.NewRequest(http.MethodGet, "/ping", nil)
	req.RemoteAddr = "198.51.100.10:54322" // Different source port, same IP
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusTooManyRequests {
		t.Fatalf("4th GET status=%d, want 429", rec.Code)
	}
	if rec.Header().Get("Access-Control-Allow-Origin") != "*" {
		t.Fatalf("expected CORS header on 429 response")
	}
	if rec.Header().Get("Retry-After") == "" {
		t.Fatalf("expected Retry-After header on 429 response")
	}

	// Another IP can still probe cleanly.
	reqOther := httptest.NewRequest(http.MethodGet, "/ping", nil)
	reqOther.RemoteAddr = "203.0.113.7:12345"
	recOther := httptest.NewRecorder()
	h.ServeHTTP(recOther, reqOther)
	if recOther.Code != http.StatusOK {
		t.Fatalf("other IP status=%d, want 200", recOther.Code)
	}
}
