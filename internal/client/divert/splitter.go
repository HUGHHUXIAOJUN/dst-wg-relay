package divert

import (
	"context"
	"log/slog"
	"net/netip"
)

// PacketSink receives outbound IPv4 packets that should enter the WireGuard tunnel.
type PacketSink func(pkt []byte) error

// SplitterOptions configures OS-level process split-tunneling for one tunnel lease.
type SplitterOptions struct {
	ClientWGIP   netip.Addr
	ServerWGIP   netip.Addr
	NodePublicIP netip.Addr
	NodeWGPort   uint16
	ProcessNames []string
	ServerPorts  []uint16
	LocalPorts   []uint16
	MatchDomain  func(string) bool
	Logger       *slog.Logger
}

// PacketInjector injects inbound IPv4 packets decrypted from WireGuard back to local sockets.
type PacketInjector interface {
	InjectInbound(pkt []byte) error
}

// StartProcessSplitter opens the platform packet interceptor (WinDivert on Windows)
// and pumps outbound game traffic into sink until ctx cancels.
func StartProcessSplitter(ctx context.Context, opts SplitterOptions, sink PacketSink) (PacketInjector, error) {
	return startPlatformSplitter(ctx, opts, sink)
}
