// Package probe implements lightweight latency probing on relay nodes:
//  1. Relay -> Host probe inside the WireGuard tunnel (ICMP ping on Linux / DryRun simulation).
//  2. User Browser -> Relay HTTP /ping endpoint for theoretical TCP reference RTT in the portal.
//
// NOTE: Browsers cannot send raw UDP sockets, so Browser -> Relay uses TCP/HTTPS fetch timing
// purely as a reference metric. See docs/LATENCY.md before replacing with WebRTC or host-client UDP probing.
package probe

import (
	"context"
	"encoding/json"
	"log/slog"
	"math"
	"net/http"
	"net/netip"
	"os/exec"
	"regexp"
	"strconv"
	"strings"
	"time"
)

// HostProber measures round-trip latency (in milliseconds) from the relay to a connected host's tunnel IP.
type HostProber interface {
	ProbeHostMS(ctx context.Context, clientWGIP string) (int, bool)
}

// ICMPPingProber uses the Linux `ping` binary to measure RTT toward a tunnel peer (e.g. 10.66.0.2).
// Works out-of-the-box for Linux netns / wg-quick peers.
//
// Extension point (Milestone 2): Windows WinDivert hosts without a virtual Wintun adapter may not
// reply to OS ICMP packets; swap or fall back to an in-tunnel UDP echo probe port on host-client later.
type ICMPPingProber struct {
	Timeout time.Duration
}

func (p ICMPPingProber) ProbeHostMS(ctx context.Context, clientWGIP string) (int, bool) {
	timeout := p.Timeout
	if timeout <= 0 {
		timeout = time.Second
	}
	probeCtx, cancel := context.WithTimeout(ctx, timeout+500*time.Millisecond)
	defer cancel()

	waitSec := strconv.Itoa(max(1, int(math.Ceil(timeout.Seconds()))))
	out, err := exec.CommandContext(probeCtx, "ping", "-n", "-c", "1", "-W", waitSec, clientWGIP).Output()
	if err != nil {
		return 0, false
	}
	return ParsePingRTTMS(string(out))
}

var pingTimeRE = regexp.MustCompile(`time[=<]\s*([0-9]+(?:\.[0-9]+)?)\s*ms`)

// ParsePingRTTMS extracts rounded millisecond RTT from `ping` command stdout.
func ParsePingRTTMS(output string) (int, bool) {
	m := pingTimeRE.FindStringSubmatch(output)
	if len(m) < 2 {
		return 0, false
	}
	val, err := strconv.ParseFloat(m[1], 64)
	if err != nil || val < 0 {
		return 0, false
	}
	ms := int(math.Round(val))
	if ms == 0 {
		ms = 1
	}
	return ms, true
}

// DryRunProber produces stable simulated tunnel latencies for local UI/control-plane debugging.
type DryRunProber struct{}

func (DryRunProber) ProbeHostMS(_ context.Context, clientWGIP string) (int, bool) {
	addr, err := netip.ParseAddr(clientWGIP)
	if err != nil || !addr.Is4() {
		return 25, true
	}
	b := addr.As4()
	return 18 + int(b[3]%20), true
}

func newPingHandler(nodeID string, maxReq int, window time.Duration, logger *slog.Logger) http.Handler {
	limiter := newIPRateLimiter(maxReq, window)
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Access-Control-Allow-Origin", "*")
		w.Header().Set("Access-Control-Allow-Methods", "GET, OPTIONS")
		w.Header().Set("Access-Control-Allow-Headers", "Content-Type")
		w.Header().Set("Cache-Control", "no-store, no-cache, must-revalidate")
		if r.Method == http.MethodOptions {
			w.WriteHeader(http.StatusNoContent)
			return
		}
		if r.Method != http.MethodGet && r.Method != http.MethodHead {
			http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
			return
		}
		if allowed, retryAfter := limiter.Allow(extractClientIP(r.RemoteAddr), time.Now()); !allowed {
			writePingRateLimited(w, r, logger, retryAfter)
			return
		}
		w.Header().Set("Content-Type", "application/json; charset=utf-8")
		if r.Method == http.MethodHead {
			w.WriteHeader(http.StatusOK)
			return
		}
		_ = json.NewEncoder(w).Encode(map[string]any{
			"status":   "ok",
			"node_id":  nodeID,
			"protocol": "tcp-http",
			"note":     "Browser -> Relay theoretical reference RTT only",
			"time":     time.Now().UTC(),
		})
	})
}

// ServeHTTPPing exposes a minimal CORS-enabled HTTP /ping endpoint on listenAddr so the
// web portal can measure User Browser -> Relay Node TCP reference latency directly.
func ServeHTTPPing(ctx context.Context, listenAddr, nodeID string, logger *slog.Logger) error {
	mux := http.NewServeMux()
	mux.Handle("/ping", newPingHandler(nodeID, defaultPingMaxRequests, defaultPingWindow, logger))

	srv := &http.Server{
		Addr:              listenAddr,
		Handler:           mux,
		ReadHeaderTimeout: 5 * time.Second,
	}

	go func() {
		<-ctx.Done()
		shutdownCtx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		defer cancel()
		_ = srv.Shutdown(shutdownCtx)
	}()

	logger.Info("relay browser probe endpoint listening", "addr", listenAddr, "path", "/ping")
	err := srv.ListenAndServe()
	if err != nil && err != http.ErrServerClosed && !strings.Contains(err.Error(), "Server closed") {
		return err
	}
	return nil
}
