package server

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/hex"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"strconv"
	"strings"
	"time"

	"dst-wg-relay/internal/pkg/proto"
)

// ReachabilityProbeFn checks external reachability of a node's HTTP probe endpoint,
// UDP echo port, and (when AllowTCP is enabled) TCP echo port.
type ReachabilityProbeFn func(ctx context.Context, node proto.NodeRecord) (tcpOK *bool, udpOK *bool, tcpPortOK *bool)

const defaultReachabilityInterval = 60 * time.Second

var (
	testNet1 = netip.MustParsePrefix("192.0.2.0/24")
	testNet2 = netip.MustParsePrefix("198.51.100.0/24")
	testNet3 = netip.MustParsePrefix("203.0.113.0/24")
)

func (s *Server) scheduleReachabilityProbe(rec proto.NodeRecord, force bool) {
	if !s.enableProbe || s.probeFn == nil {
		return
	}
	if !force && rec.Reachability != nil && !rec.Reachability.CheckedAt.IsZero() {
		if s.nowFn().Sub(rec.Reachability.CheckedAt) < s.probeInterval {
			return
		}
	}

	s.probeMu.Lock()
	if _, busy := s.probeInFlight[rec.NodeID]; busy {
		s.probeMu.Unlock()
		return
	}
	s.probeInFlight[rec.NodeID] = struct{}{}
	s.probeMu.Unlock()

	nodeSnapshot := rec.Clone()
	go func() {
		defer func() {
			s.probeMu.Lock()
			delete(s.probeInFlight, nodeSnapshot.NodeID)
			s.probeMu.Unlock()
		}()
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		tcpOK, udpOK, tcpPortOK := s.probeFn(ctx, nodeSnapshot)
		if tcpOK == nil && udpOK == nil && tcpPortOK == nil {
			return
		}
		_ = s.alloc.UpdateNodeReachability(nodeSnapshot.NodeID, nodeSnapshot.InstanceID, tcpOK, udpOK, tcpPortOK, s.nowFn().UTC())
	}()
}

// DefaultNodeReachabilityProbe performs lightweight HTTP GET on ProbeURL, UDP echo check on UDPProbePort,
// and TCP echo check on UDPProbePort when the node enables AllowTCP.
func DefaultNodeReachabilityProbe(ctx context.Context, node proto.NodeRecord) (*bool, *bool, *bool) {
	var tcpOK, udpOK, tcpPortOK *bool

	probeURL := strings.TrimSpace(node.ProbeURL)
	if probeURL != "" && !isTestNetURL(probeURL) {
		ok := checkHTTPProbe(ctx, probeURL)
		tcpOK = &ok
	}

	if node.UDPProbePort > 0 {
		targetHost := strings.TrimSpace(node.PublicIP)
		if isTestNetHost(targetHost) {
			if isLoopbackURL(probeURL) {
				targetHost = "127.0.0.1"
			} else {
				targetHost = ""
			}
		}
		if targetHost != "" {
			ok := checkEchoProbe(ctx, "udp4", targetHost, node.UDPProbePort)
			udpOK = &ok
			if node.AllowTCP {
				tOK := checkEchoProbe(ctx, "tcp4", targetHost, node.UDPProbePort)
				tcpPortOK = &tOK
			}
		}
	}

	return tcpOK, udpOK, tcpPortOK
}

func checkHTTPProbe(ctx context.Context, rawURL string) bool {
	reqCtx, cancel := context.WithTimeout(ctx, 2500*time.Millisecond)
	defer cancel()

	req, err := http.NewRequestWithContext(reqCtx, http.MethodGet, rawURL, nil)
	if err != nil {
		return false
	}
	client := &http.Client{Timeout: 2500 * time.Millisecond}
	resp, err := client.Do(req)
	if err != nil {
		return false
	}
	_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 4096))
	_ = resp.Body.Close()
	return resp.StatusCode >= 200 && resp.StatusCode < 300
}

func checkEchoProbe(ctx context.Context, network, host string, port uint16) bool {
	if network == "udp4" || network == "udp" {
		return checkUDPEchoWithRetry(ctx, network, host, port, 3)
	}
	return checkEchoProbeOnce(ctx, network, host, port, 2*time.Second)
}

func checkUDPEchoWithRetry(ctx context.Context, network, host string, port uint16, attempts int) bool {
	if attempts < 1 {
		attempts = 1
	}
	for i := 0; i < attempts; i++ {
		if ctx.Err() != nil {
			return false
		}
		if checkEchoProbeOnce(ctx, network, host, port, 1200*time.Millisecond) {
			return true
		}
		if i+1 < attempts {
			select {
			case <-ctx.Done():
				return false
			case <-time.After(120 * time.Millisecond):
			}
		}
	}
	return false
}

func checkEchoProbeOnce(ctx context.Context, network, host string, port uint16, timeout time.Duration) bool {
	addr := net.JoinHostPort(host, strconv.Itoa(int(port)))
	var dialer net.Dialer
	dialCtx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()

	conn, err := dialer.DialContext(dialCtx, network, addr)
	if err != nil {
		return false
	}
	defer conn.Close()

	deadline := time.Now().Add(timeout)
	if ctxDeadline, ok := ctx.Deadline(); ok && ctxDeadline.Before(deadline) {
		deadline = ctxDeadline
	}
	_ = conn.SetDeadline(deadline)
	var nonceBytes [6]byte
	if _, err := rand.Read(nonceBytes[:]); err != nil {
		return false
	}
	nonce := hex.EncodeToString(nonceBytes[:])
	if _, err := fmt.Fprintf(conn, "DWRPROBE:%s\n", nonce); err != nil {
		return false
	}
	buf := make([]byte, 128)
	n, err := conn.Read(buf)
	if err != nil || n == 0 {
		return false
	}
	expected := []byte("DWRPONG:" + nonce)
	return bytes.HasPrefix(buf[:n], expected)
}

func isTestNetURL(rawURL string) bool {
	u, err := url.Parse(rawURL)
	if err != nil {
		return false
	}
	return isTestNetHost(u.Hostname())
}

func isLoopbackURL(rawURL string) bool {
	u, err := url.Parse(rawURL)
	if err != nil {
		return false
	}
	h := strings.TrimSpace(u.Hostname())
	if strings.EqualFold(h, "localhost") {
		return true
	}
	addr, err := netip.ParseAddr(h)
	return err == nil && addr.IsLoopback()
}

func isTestNetHost(host string) bool {
	addr, err := netip.ParseAddr(strings.TrimSpace(host))
	if err != nil || !addr.Is4() {
		return false
	}
	return testNet1.Contains(addr) || testNet2.Contains(addr) || testNet3.Contains(addr)
}
