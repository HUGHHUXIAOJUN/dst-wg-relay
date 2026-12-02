package tunnel

import (
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/netip"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"golang.zx2c4.com/wireguard/conn"
	"golang.zx2c4.com/wireguard/device"
	"golang.zx2c4.com/wireguard/tun/netstack"

	"dst-wg-relay/internal/pkg/gamespec"
	"dst-wg-relay/internal/pkg/proto"
)

const (
	forwardDialTimeout    = 5 * time.Second
	forwardUDPIdleTimeout = 2 * time.Minute
	forwardUDPMaxSessions = 1024
	forwardUDPBufSize     = 64 * 1024
)

// ForwardTarget configures one relay-exposed local service mapping in port_forward mode.
type ForwardTarget struct {
	Protocol   string `json:"protocol"` // "tcp", "udp", or "both"
	LocalAddr  string `json:"local_addr"`
	PublicPort uint16 `json:"public_port,omitempty"`
}

// ParseForwardSpecs parses CLI/env target expressions into normalized ForwardTarget entries.
// Supported forms:
//   - "tcp:127.0.0.1:2888", "udp:127.0.0.1:7777", "both:localhost:8080"
//   - "localhost:2888", "127.0.0.1:2888", ":2888", "2888" (defaults to "tcp" / "127.0.0.1")
func ParseForwardSpecs(specs []string) ([]ForwardTarget, error) {
	if len(specs) == 0 {
		return nil, nil
	}
	if len(specs) > 8 {
		return nil, fmt.Errorf("at most 8 --forward rules are allowed per tunnel (got %d)", len(specs))
	}

	out := make([]ForwardTarget, 0, len(specs))
	for _, raw := range specs {
		s := strings.TrimSpace(raw)
		if s == "" {
			continue
		}
		protoStr := "tcp"
		addrPart := s
		switch {
		case strings.HasPrefix(strings.ToLower(s), "tcp:"):
			protoStr = "tcp"
			addrPart = s[4:]
		case strings.HasPrefix(strings.ToLower(s), "udp:"):
			protoStr = "udp"
			addrPart = s[4:]
		case strings.HasPrefix(strings.ToLower(s), "both:"):
			protoStr = "both"
			addrPart = s[5:]
		case strings.HasPrefix(strings.ToLower(s), "tcp+udp:"):
			protoStr = "both"
			addrPart = s[8:]
		case strings.HasPrefix(strings.ToLower(s), "udp+tcp:"):
			protoStr = "both"
			addrPart = s[8:]
		}

		localAddr, err := normalizeLocalForwardAddr(addrPart)
		if err != nil {
			return nil, fmt.Errorf("invalid forward target %q: %w", raw, err)
		}
		out = append(out, ForwardTarget{
			Protocol:  protoStr,
			LocalAddr: localAddr,
		})
	}
	if len(out) == 0 {
		return nil, fmt.Errorf("no valid forward targets supplied")
	}
	return out, nil
}

func normalizeLocalForwardAddr(raw string) (string, error) {
	s := strings.TrimSpace(raw)
	if s == "" {
		return "", fmt.Errorf("empty address")
	}
	if portNum, err := strconv.Atoi(s); err == nil {
		if portNum < 1 || portNum > 65535 {
			return "", fmt.Errorf("port out of range: %d", portNum)
		}
		return net.JoinHostPort("127.0.0.1", strconv.Itoa(portNum)), nil
	}

	host, portStr, err := net.SplitHostPort(s)
	if err != nil {
		return "", err
	}
	portNum, err := strconv.Atoi(portStr)
	if err != nil || portNum < 1 || portNum > 65535 {
		return "", fmt.Errorf("invalid port %q", portStr)
	}
	host = strings.TrimSpace(host)
	if host == "" {
		host = "127.0.0.1"
	}
	return net.JoinHostPort(host, strconv.Itoa(portNum)), nil
}

// NormalizeListenAddr normalizes user listen specs like "10808", ":10808", or "127.0.0.1:10808".
func NormalizeListenAddr(raw string) (string, error) {
	return normalizeLocalForwardAddr(raw)
}

func openNetstackWireGuard(lease proto.TunnelLease, privateKey string, dnsServers []netip.Addr, logPrefix string) (*device.Device, *netstack.Net, netip.Addr, error) {
	privHex, err := wgBase64ToHex(privateKey)
	if err != nil {
		return nil, nil, netip.Addr{}, fmt.Errorf("decode client private key: %w", err)
	}
	peerHex, err := wgBase64ToHex(lease.NodePublicKey)
	if err != nil {
		return nil, nil, netip.Addr{}, fmt.Errorf("decode relay public key: %w", err)
	}
	clientWGIP, err := netip.ParseAddr(lease.ClientWGIP)
	if err != nil || !clientWGIP.Is4() {
		return nil, nil, netip.Addr{}, fmt.Errorf("invalid client_wg_ip %q", lease.ClientWGIP)
	}
	nodeIP, err := resolveIPv4(lease.NodePublicIP)
	if err != nil {
		return nil, nil, netip.Addr{}, fmt.Errorf("resolve relay endpoint %q: %w", lease.NodePublicIP, err)
	}

	tunDev, tnet, err := netstack.CreateNetTUN([]netip.Addr{clientWGIP}, dnsServers, wgTunnelMTU)
	if err != nil {
		return nil, nil, netip.Addr{}, fmt.Errorf("create userspace netstack tun: %w", err)
	}

	wgLogger := device.NewLogger(device.LogLevelError, logPrefix)
	dev := device.NewDevice(tunDev, conn.NewDefaultBind(), wgLogger)

	ipc := buildWireGuardIPC(privHex, peerHex, fmt.Sprintf("%s:%d", nodeIP.String(), lease.NodeWGPort))
	if err := dev.IpcSet(ipc); err != nil {
		dev.Close()
		return nil, nil, netip.Addr{}, fmt.Errorf("configure wireguard device: %w", err)
	}
	if err := dev.Up(); err != nil {
		dev.Close()
		return nil, nil, netip.Addr{}, fmt.Errorf("bring wireguard device up: %w", err)
	}
	return dev, tnet, clientWGIP, nil
}

// ForwardEngine bridges relay-mapped public ports into local TCP/UDP services via
// pure userspace WireGuard + gVisor netstack (cross-platform, zero admin drivers required).
type ForwardEngine struct {
	Targets []ForwardTarget
	Logger  *slog.Logger
}

func (e *ForwardEngine) Name() string { return "wireguard-netstack-forward" }

func (e *ForwardEngine) Start(ctx context.Context, lease proto.TunnelLease, privateKey string, _ gamespec.Spec) error {
	if len(e.Targets) == 0 {
		return fmt.Errorf("forward engine requires at least one ForwardTarget")
	}
	if len(lease.Ports) == 0 {
		return fmt.Errorf("tunnel lease contains no allocated ports")
	}
	dev, tnet, clientWGIP, err := openNetstackWireGuard(lease, privateKey, nil, "[wg-fwd] ")
	if err != nil {
		return err
	}

	runCtx, cancel := context.WithCancel(ctx)
	defer cancel()

	var (
		wg      sync.WaitGroup
		closers []io.Closer
	)
	closeAll := func() {
		cancel()
		for _, c := range closers {
			_ = c.Close()
		}
		dev.Close()
		wg.Wait()
	}

	for i, pubPort := range lease.Ports {
		target := e.Targets[min(i, len(e.Targets)-1)]
		protoStr := strings.ToLower(strings.TrimSpace(target.Protocol))
		if i < len(lease.PortProtocols) && strings.TrimSpace(lease.PortProtocols[i]) != "" {
			protoStr = strings.ToLower(strings.TrimSpace(lease.PortProtocols[i]))
		}

		needTCP := protoStr == "tcp" || protoStr == "both"
		needUDP := protoStr == "udp" || protoStr == "both"

		if needTCP {
			ln, err := tnet.ListenTCP(&net.TCPAddr{Port: int(pubPort)})
			if err != nil {
				closeAll()
				return fmt.Errorf("netstack ListenTCP port %d: %w", pubPort, err)
			}
			closers = append(closers, ln)
			wg.Add(1)
			go func(l net.Listener, localAddr string, p uint16) {
				defer wg.Done()
				serveTCPForward(runCtx, l, localAddr, e.Logger, p)
			}(ln, target.LocalAddr, pubPort)
		}
		if needUDP {
			pc, err := tnet.ListenUDP(&net.UDPAddr{Port: int(pubPort)})
			if err != nil {
				closeAll()
				return fmt.Errorf("netstack ListenUDP port %d: %w", pubPort, err)
			}
			closers = append(closers, pc)
			wg.Add(1)
			go func(conn net.PacketConn, localAddr string, p uint16) {
				defer wg.Done()
				serveUDPForward(runCtx, conn, localAddr, e.Logger, p)
			}(pc, target.LocalAddr, pubPort)
		}

		if e.Logger != nil {
			e.Logger.Info("netstack port forward active",
				"protocol", protoStr,
				"public_endpoint", fmt.Sprintf("%s:%d", lease.NodePublicIP, pubPort),
				"wg_listen", fmt.Sprintf("%s:%d", clientWGIP.String(), pubPort),
				"local_target", target.LocalAddr,
			)
		}
	}

	<-runCtx.Done()
	closeAll()
	if e.Logger != nil {
		e.Logger.Info("netstack port forward stopped", "tunnel_id", lease.ID)
	}
	return nil
}

type tcpCloseWriter interface {
	CloseWrite() error
}

func serveTCPForward(ctx context.Context, ln net.Listener, localAddr string, logger *slog.Logger, pubPort uint16) {
	go func() {
		<-ctx.Done()
		_ = ln.Close()
	}()

	for {
		remote, err := ln.Accept()
		if err != nil {
			if ctx.Err() == nil && !errors.Is(err, net.ErrClosed) && logger != nil {
				logger.Warn("tcp forward accept stopped", "port", pubPort, "err", err)
			}
			return
		}
		go func(src net.Conn) {
			dialer := net.Dialer{Timeout: forwardDialTimeout}
			dst, err := dialer.DialContext(ctx, "tcp", localAddr)
			if err != nil {
				if logger != nil {
					logger.Warn("dial local tcp service failed", "port", pubPort, "local_target", localAddr, "err", err)
				}
				_ = src.Close()
				return
			}
			proxyBidirectionalTCP(ctx, src, dst)
		}(remote)
	}
}

func proxyBidirectionalTCP(ctx context.Context, a, b net.Conn) {
	stopDone := context.AfterFunc(ctx, func() {
		_ = a.Close()
		_ = b.Close()
	})
	defer stopDone()
	defer a.Close()
	defer b.Close()

	var wg sync.WaitGroup
	wg.Add(2)

	copyOneWay := func(dst, src net.Conn) {
		defer wg.Done()
		_, _ = io.Copy(dst, src)
		if cw, ok := dst.(tcpCloseWriter); ok {
			_ = cw.CloseWrite()
		} else {
			_ = dst.Close()
		}
	}
	go copyOneWay(b, a)
	go copyOneWay(a, b)
	wg.Wait()
}

type udpForwardSession struct {
	localConn  net.Conn
	lastActive atomic.Int64
}

func serveUDPForward(ctx context.Context, pc net.PacketConn, localAddr string, logger *slog.Logger, pubPort uint16) {
	go func() {
		<-ctx.Done()
		_ = pc.Close()
	}()

	var (
		mu       sync.Mutex
		sessions = make(map[string]*udpForwardSession)
		wg       sync.WaitGroup
	)
	defer func() {
		mu.Lock()
		for k, sess := range sessions {
			_ = sess.localConn.Close()
			delete(sessions, k)
		}
		mu.Unlock()
		wg.Wait()
	}()

	// Reap idle UDP pseudo-sessions periodically.
	wg.Add(1)
	go func() {
		defer wg.Done()
		ticker := time.NewTicker(30 * time.Second)
		defer ticker.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case now := <-ticker.C:
				cutoff := now.Add(-forwardUDPIdleTimeout).UnixNano()
				mu.Lock()
				for k, sess := range sessions {
					if sess.lastActive.Load() < cutoff {
						_ = sess.localConn.Close()
						delete(sessions, k)
					}
				}
				mu.Unlock()
			}
		}
	}()

	buf := make([]byte, forwardUDPBufSize)
	for {
		n, remoteAddr, err := pc.ReadFrom(buf)
		if err != nil {
			if ctx.Err() == nil && !errors.Is(err, net.ErrClosed) && logger != nil {
				logger.Warn("udp forward read stopped", "port", pubPort, "err", err)
			}
			return
		}
		if n == 0 {
			continue
		}
		key := remoteAddr.String()

		mu.Lock()
		sess, exists := sessions[key]
		if !exists {
			if len(sessions) >= forwardUDPMaxSessions {
				mu.Unlock()
				continue
			}
			dialer := net.Dialer{Timeout: forwardDialTimeout}
			localConn, dialErr := dialer.DialContext(ctx, "udp", localAddr)
			if dialErr != nil {
				mu.Unlock()
				if logger != nil {
					logger.Warn("dial local udp service failed", "port", pubPort, "local_target", localAddr, "err", dialErr)
				}
				continue
			}
			sess = &udpForwardSession{localConn: localConn}
			sess.lastActive.Store(time.Now().UnixNano())
			sessions[key] = sess

			wg.Add(1)
			go func(sessionKey string, peerAddr net.Addr, s *udpForwardSession) {
				defer wg.Done()
				replyBuf := make([]byte, forwardUDPBufSize)
				for {
					rn, rErr := s.localConn.Read(replyBuf)
					if rErr != nil {
						mu.Lock()
						if cur, ok := sessions[sessionKey]; ok && cur == s {
							delete(sessions, sessionKey)
						}
						mu.Unlock()
						_ = s.localConn.Close()
						return
					}
					if rn > 0 {
						s.lastActive.Store(time.Now().UnixNano())
						_, _ = pc.WriteTo(replyBuf[:rn], peerAddr)
					}
				}
			}(key, remoteAddr, sess)
		} else {
			sess.lastActive.Store(time.Now().UnixNano())
		}
		mu.Unlock()

		_, _ = sess.localConn.Write(buf[:n])
	}
}
