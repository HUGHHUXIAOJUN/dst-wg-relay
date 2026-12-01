// Package wg manages WireGuard interface peers dynamically on the relay host.
package wg

import (
	"bufio"
	"bytes"
	"context"
	"fmt"
	"log/slog"
	"os/exec"
	"strconv"
	"strings"
	"sync"
	"time"
)

// PeerSpec describes one desired WireGuard peer on the relay interface.
type PeerSpec struct {
	PublicKey  string
	AllowedIP  string // Single host CIDR such as 10.66.0.2/32
	TunnelID   string
}

// PeerStats reports live WireGuard handshake and traffic counters for one peer.
type PeerStats struct {
	PublicKey       string
	LatestHandshake time.Time
	RxBytes         uint64
	TxBytes         uint64
}

// Manager reconciles active WireGuard peers and reads live peer telemetry.
type Manager interface {
	SyncPeers(ctx context.Context, desired []PeerSpec) error
	ListPeerStats(ctx context.Context) (map[string]PeerStats, error)
}

// CLIManager executes `wg` commands against a kernel WireGuard interface (Linux).
type CLIManager struct {
	iface  string
	logger *slog.Logger
}

// NewCLIManager creates a WireGuard manager driving interface iface (e.g., "wg0").
func NewCLIManager(iface string, logger *slog.Logger) *CLIManager {
	return &CLIManager{iface: iface, logger: logger}
}

func (m *CLIManager) ListPeerStats(ctx context.Context) (map[string]PeerStats, error) {
	cmd := exec.CommandContext(ctx, "wg", "show", m.iface, "dump")
	out, err := cmd.Output()
	if err != nil {
		return nil, fmt.Errorf("wg show %s dump: %w", m.iface, err)
	}
	return ParseDump(out), nil
}

// SyncPeers computes minimal peer additions/removals against current `wg show dump`.
func (m *CLIManager) SyncPeers(ctx context.Context, desired []PeerSpec) error {
	current, err := m.ListPeerStats(ctx)
	if err != nil {
		return err
	}

	desiredMap := make(map[string]PeerSpec, len(desired))
	for _, p := range desired {
		desiredMap[p.PublicKey] = p
	}

	for pub := range current {
		if _, keep := desiredMap[pub]; !keep {
			if err := m.runSet(ctx, "peer", pub, "remove"); err != nil {
				return fmt.Errorf("remove peer %s: %w", pub, err)
			}
			m.logger.Info("removed wireguard peer", "public_key", pub)
		}
	}

	for pub, spec := range desiredMap {
		if _, exists := current[pub]; exists {
			continue
		}
		allowed := spec.AllowedIP
		if !strings.Contains(allowed, "/") {
			allowed += "/32"
		}
		if err := m.runSet(ctx, "peer", pub, "allowed-ips", allowed); err != nil {
			return fmt.Errorf("add peer %s: %w", pub, err)
		}
		m.logger.Info("added wireguard peer", "tunnel_id", spec.TunnelID, "allowed_ip", allowed)
	}
	return nil
}

func (m *CLIManager) runSet(ctx context.Context, args ...string) error {
	fullArgs := append([]string{"set", m.iface}, args...)
	var stderr bytes.Buffer
	cmd := exec.CommandContext(ctx, "wg", fullArgs...)
	cmd.Stderr = &stderr
	if err := cmd.Run(); err != nil {
		return fmt.Errorf("%w: %s", err, strings.TrimSpace(stderr.String()))
	}
	return nil
}

// ParseDump parses `wg show <iface> dump` output into peer telemetry keyed by public key.
func ParseDump(raw []byte) map[string]PeerStats {
	res := make(map[string]PeerStats)
	scanner := bufio.NewScanner(bytes.NewReader(raw))
	first := true
	for scanner.Scan() {
		line := strings.TrimSpace(scanner.Text())
		if line == "" {
			continue
		}
		if first {
			// First line is the interface itself: private_key, public_key, listen_port, fwmark.
			first = false
			continue
		}
		fields := strings.Split(line, "\t")
		if len(fields) < 7 {
			continue
		}
		pub := fields[0]
		hsUnix, _ := strconv.ParseInt(fields[4], 10, 64)
		rx, _ := strconv.ParseUint(fields[5], 10, 64)
		tx, _ := strconv.ParseUint(fields[6], 10, 64)
		var hs time.Time
		if hsUnix > 0 {
			hs = time.Unix(hsUnix, 0).UTC()
		}
		res[pub] = PeerStats{
			PublicKey:       pub,
			LatestHandshake: hs,
			RxBytes:         rx,
			TxBytes:         tx,
		}
	}
	return res
}

// DryRunManager logs peer transitions in memory for local testing without root/wg0.
type DryRunManager struct {
	mu     sync.Mutex
	logger *slog.Logger
	peers  map[string]PeerSpec
}

// NewDryRunManager creates an in-memory WireGuard manager.
func NewDryRunManager(logger *slog.Logger) *DryRunManager {
	if logger == nil {
		logger = slog.Default()
	}
	return &DryRunManager{
		logger: logger,
		peers:  make(map[string]PeerSpec),
	}
}

func (d *DryRunManager) SyncPeers(_ context.Context, desired []PeerSpec) error {
	d.mu.Lock()
	defer d.mu.Unlock()

	next := make(map[string]PeerSpec, len(desired))
	for _, p := range desired {
		next[p.PublicKey] = p
		if _, ok := d.peers[p.PublicKey]; !ok {
			d.logger.Info("[dry-run] wg peer added", "tunnel_id", p.TunnelID, "allowed_ip", p.AllowedIP)
		}
	}
	for pub, old := range d.peers {
		if _, ok := next[pub]; !ok {
			d.logger.Info("[dry-run] wg peer removed", "tunnel_id", old.TunnelID, "allowed_ip", old.AllowedIP)
		}
	}
	d.peers = next
	return nil
}

func (d *DryRunManager) ListPeerStats(_ context.Context) (map[string]PeerStats, error) {
	d.mu.Lock()
	defer d.mu.Unlock()

	out := make(map[string]PeerStats, len(d.peers))
	now := time.Now().UTC()
	for pub := range d.peers {
		out[pub] = PeerStats{
			PublicKey:       pub,
			LatestHandshake: now,
		}
	}
	return out, nil
}
