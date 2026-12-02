package tunnel

import (
	"context"
	"encoding/base64"
	"encoding/hex"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/netip"
	"os"
	"strings"
	"sync"
	"sync/atomic"

	"golang.zx2c4.com/wireguard/conn"
	"golang.zx2c4.com/wireguard/device"
	"golang.zx2c4.com/wireguard/tun"

	"dst-wg-relay/internal/client/divert"
	"dst-wg-relay/internal/pkg/gamespec"
	"dst-wg-relay/internal/pkg/proto"
)

const wgTunnelMTU = 1420

// WireGuardEngine runs an in-memory wireguard-go device bridged directly to the
// OS process split-tunnel packet interceptor (WinDivert on Windows).
type WireGuardEngine struct {
	Logger *slog.Logger
}

func (e *WireGuardEngine) Name() string { return "wireguard-go" }

func (e *WireGuardEngine) Start(ctx context.Context, lease proto.TunnelLease, privateKey string, spec gamespec.Spec) error {
	privHex, err := wgBase64ToHex(privateKey)
	if err != nil {
		return fmt.Errorf("decode client private key: %w", err)
	}
	peerHex, err := wgBase64ToHex(lease.NodePublicKey)
	if err != nil {
		return fmt.Errorf("decode relay public key: %w", err)
	}
	clientWGIP, err := netip.ParseAddr(lease.ClientWGIP)
	if err != nil || !clientWGIP.Is4() {
		return fmt.Errorf("invalid client_wg_ip %q", lease.ClientWGIP)
	}
	serverWGIP, err := netip.ParseAddr(lease.ServerWGIP)
	if err != nil || !serverWGIP.Is4() {
		return fmt.Errorf("invalid server_wg_ip %q", lease.ServerWGIP)
	}
	nodeIP, err := resolveIPv4(lease.NodePublicIP)
	if err != nil {
		return fmt.Errorf("resolve relay endpoint %q: %w", lease.NodePublicIP, err)
	}

	mTun := newMemoryTUN(wgTunnelMTU, clientWGIP)
	wgLogLevel := device.LogLevelError
	wgLogger := device.NewLogger(wgLogLevel, "[wg] ")
	dev := device.NewDevice(mTun, conn.NewDefaultBind(), wgLogger)

	ipc := buildWireGuardIPC(privHex, peerHex, fmt.Sprintf("%s:%d", nodeIP.String(), lease.NodeWGPort))
	if err := dev.IpcSet(ipc); err != nil {
		dev.Close()
		return fmt.Errorf("configure wireguard device: %w", err)
	}
	if err := dev.Up(); err != nil {
		dev.Close()
		return fmt.Errorf("bring wireguard device up: %w", err)
	}

	var localPorts []uint16
	if !spec.RequirePortAlign && len(spec.DefaultPorts) > 0 {
		n := min(len(spec.DefaultPorts), len(lease.Ports))
		localPorts = append([]uint16(nil), spec.DefaultPorts[:n]...)
	}

	inj, err := divert.StartProcessSplitter(ctx, divert.SplitterOptions{
		ClientWGIP:   clientWGIP,
		ServerWGIP:   serverWGIP,
		NodePublicIP: nodeIP,
		NodeWGPort:   lease.NodeWGPort,
		ProcessNames: spec.ProcessNames,
		ServerPorts:  lease.Ports,
		LocalPorts:   localPorts,
		MatchDomain:  spec.MatchesDomain,
		Logger:       e.Logger,
	}, mTun.EnqueueOutbound)
	if err != nil {
		dev.Close()
		return err
	}
	mTun.SetInjector(inj)

	if e.Logger != nil {
		e.Logger.Info("wireguard-go userspace tunnel active",
			"tunnel_id", lease.ID,
			"client_wg_ip", clientWGIP.String(),
			"endpoint", fmt.Sprintf("%s:%d", nodeIP.String(), lease.NodeWGPort),
			"ports", lease.Ports,
			"local_ports", localPorts,
		)
	}

	<-ctx.Done()
	dev.Close()
	if e.Logger != nil {
		e.Logger.Info("wireguard-go tunnel stopped", "tunnel_id", lease.ID)
	}
	return nil
}

func buildWireGuardIPC(privateKeyHex, peerPublicKeyHex, endpoint string) string {
	var b strings.Builder
	b.WriteString("private_key=")
	b.WriteString(privateKeyHex)
	b.WriteByte('\n')
	b.WriteString("replace_peers=true\n")
	b.WriteString("public_key=")
	b.WriteString(peerPublicKeyHex)
	b.WriteByte('\n')
	b.WriteString("endpoint=")
	b.WriteString(endpoint)
	b.WriteByte('\n')
	b.WriteString("allowed_ip=0.0.0.0/0\n")
	b.WriteString("persistent_keepalive_interval=25\n")
	return b.String()
}

func wgBase64ToHex(b64 string) (string, error) {
	raw, err := base64.StdEncoding.DecodeString(strings.TrimSpace(b64))
	if err != nil {
		return "", err
	}
	if len(raw) != 32 {
		return "", fmt.Errorf("expected 32-byte WireGuard key, got %d bytes", len(raw))
	}
	return hex.EncodeToString(raw), nil
}

func resolveIPv4(host string) (netip.Addr, error) {
	if addr, err := netip.ParseAddr(strings.TrimSpace(host)); err == nil && addr.Is4() {
		return addr, nil
	}
	ipAddr, err := net.ResolveIPAddr("ip4", host)
	if err != nil {
		return netip.Addr{}, err
	}
	addr, ok := netip.AddrFromSlice(ipAddr.IP.To4())
	if !ok {
		return netip.Addr{}, fmt.Errorf("no IPv4 address resolved for %q", host)
	}
	return addr, nil
}

type memoryTUN struct {
	mtu        int
	clientWGIP netip.Addr
	outbound   chan []byte
	closed     chan struct{}
	events     chan tun.Event
	closeOnce  sync.Once
	injector   atomic.Pointer[divert.PacketInjector]
}

func newMemoryTUN(mtu int, clientWGIP netip.Addr) *memoryTUN {
	m := &memoryTUN{
		mtu:        mtu,
		clientWGIP: clientWGIP,
		outbound:   make(chan []byte, 512),
		closed:     make(chan struct{}),
		events:     make(chan tun.Event, 2),
	}
	m.events <- tun.EventUp
	return m
}

func (m *memoryTUN) SetInjector(inj divert.PacketInjector) {
	if inj == nil {
		return
	}
	m.injector.Store(&inj)
}

func (m *memoryTUN) EnqueueOutbound(pkt []byte) error {
	select {
	case <-m.closed:
		return os.ErrClosed
	case m.outbound <- pkt:
		return nil
	default:
		// Drop rather than blocking the WinDivert recv loop if tunnel queue saturates.
		return nil
	}
}

func (m *memoryTUN) File() *os.File { return nil }

func (m *memoryTUN) Read(bufs [][]byte, sizes []int, offset int) (int, error) {
	if len(bufs) == 0 || len(sizes) < len(bufs) {
		return 0, io.ErrShortBuffer
	}
	select {
	case <-m.closed:
		return 0, os.ErrClosed
	case pkt := <-m.outbound:
		if offset >= len(bufs[0]) {
			return 0, io.ErrShortBuffer
		}
		n := copy(bufs[0][offset:], pkt)
		sizes[0] = n
		count := 1
		for count < len(bufs) {
			select {
			case nextPkt := <-m.outbound:
				if offset >= len(bufs[count]) {
					return count, nil
				}
				sizes[count] = copy(bufs[count][offset:], nextPkt)
				count++
			default:
				return count, nil
			}
		}
		return count, nil
	}
}

func (m *memoryTUN) Write(bufs [][]byte, offset int) (int, error) {
	if offset < 0 {
		_ = m.Close()
		return 0, io.EOF
	}
	injPtr := m.injector.Load()
	for _, buf := range bufs {
		if len(buf) <= offset {
			continue
		}
		pkt := buf[offset:]
		if reply, handled := divert.BuildICMPEchoReply(pkt, m.clientWGIP); handled {
			_ = m.EnqueueOutbound(reply)
			continue
		}
		if injPtr != nil {
			_ = (*injPtr).InjectInbound(pkt)
		}
	}
	return len(bufs), nil
}

func (m *memoryTUN) MTU() (int, error)        { return m.mtu, nil }
func (m *memoryTUN) Name() (string, error)    { return "dst-wg-mem0", nil }
func (m *memoryTUN) Events() <-chan tun.Event { return m.events }
func (m *memoryTUN) BatchSize() int           { return 16 }

func (m *memoryTUN) Close() error {
	m.closeOnce.Do(func() {
		close(m.closed)
		close(m.events)
	})
	return nil
}
