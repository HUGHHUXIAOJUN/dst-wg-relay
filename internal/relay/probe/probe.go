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
	"io"
	"log/slog"
	"math"
	"net"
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

// StartUDPEcho binds a lightweight stateless UDP responder on listenAddr answering
// "DWRPROBE:<nonce>" packets with "DWRPONG:<nonce>" for cloud security-group reachability checks.
func StartUDPEcho(ctx context.Context, listenAddr string, logger *slog.Logger) (io.Closer, uint16, error) {
	pc, err := net.ListenPacket("udp4", listenAddr)
	if err != nil {
		return nil, 0, err
	}
	var port uint16
	if ua, ok := pc.LocalAddr().(*net.UDPAddr); ok && ua.Port > 0 && ua.Port <= 65535 {
		port = uint16(ua.Port)
	}
	if logger != nil {
		logger.Info("relay udp reachability probe listening", "addr", pc.LocalAddr().String(), "port", port)
	}

	go func() {
		<-ctx.Done()
		_ = pc.Close()
	}()
	go func() {
		buf := make([]byte, 256)
		for {
			n, remoteAddr, err := pc.ReadFrom(buf)
			if err != nil {
				return
			}
			nonce, ok := parseProbeNonce(buf[:n])
			if !ok {
				continue
			}
			_, _ = pc.WriteTo([]byte("DWRPONG:"+nonce), remoteAddr)
		}
	}()
	return pc, port, nil
}

// StartTCPEcho binds a lightweight TCP responder on listenAddr answering
// "DWRPROBE:<nonce>" payloads with "DWRPONG:<nonce>\n" for TCP security-group reachability checks.
func StartTCPEcho(ctx context.Context, listenAddr string, logger *slog.Logger) (io.Closer, uint16, error) {
	ln, err := net.Listen("tcp4", listenAddr)
	if err != nil {
		return nil, 0, err
	}
	var port uint16
	if ta, ok := ln.Addr().(*net.TCPAddr); ok && ta.Port > 0 && ta.Port <= 65535 {
		port = uint16(ta.Port)
	}
	if logger != nil {
		logger.Info("relay tcp reachability probe listening", "addr", ln.Addr().String(), "port", port)
	}

	go func() {
		<-ctx.Done()
		_ = ln.Close()
	}()
	go func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			go func(c net.Conn) {
				defer c.Close()
				_ = c.SetDeadline(time.Now().Add(2 * time.Second))
				buf := make([]byte, 256)
				n, err := c.Read(buf)
				if err != nil || n == 0 {
					return
				}
				nonce, ok := parseProbeNonce(buf[:n])
				if !ok {
					return
				}
				_, _ = c.Write([]byte("DWRPONG:" + nonce + "\n"))
			}(conn)
		}
	}()
	return ln, port, nil
}

func parseProbeNonce(raw []byte) (string, bool) {
	msg := strings.TrimRight(string(raw), "\r\n")
	nonce, ok := strings.CutPrefix(msg, "DWRPROBE:")
	if !ok || len(nonce) == 0 || len(nonce) > 64 {
		return "", false
	}
	return nonce, true
}
