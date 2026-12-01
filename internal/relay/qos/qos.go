// Package qos applies per-tunnel bandwidth caps on the relay WireGuard interface using Linux tc.
package qos

import (
	"context"
	"fmt"
	"log/slog"
	"os/exec"
	"sync"
)

// Manager manages per-peer rate limiting on the relay wg interface.
type Manager interface {
	SyncPeerLimits(ctx context.Context, clientIPs []string, rateMbps int) error
}

// TCManager applies simple HTB root + per-IP u32 filter rules on Linux.
type TCManager struct {
	wgIface string
	logger  *slog.Logger
}

// NewTCManager creates a Linux `tc` QoS manager targeting wgIface.
func NewTCManager(wgIface string, logger *slog.Logger) *TCManager {
	return &TCManager{wgIface: wgIface, logger: logger}
}

// SyncPeerLimits replaces class/filter rate limits cleanly for active peers when rateMbps > 0.
func (m *TCManager) SyncPeerLimits(ctx context.Context, clientIPs []string, rateMbps int) error {
	if rateMbps <= 0 {
		return nil
	}
	_ = exec.CommandContext(ctx, "tc", "qdisc", "del", "dev", m.wgIface, "root").Run()
	if err := exec.CommandContext(ctx, "tc", "qdisc", "add", "dev", m.wgIface, "root", "handle", "1:", "htb", "default", "999").Run(); err != nil {
		return fmt.Errorf("tc root htb on %s: %w", m.wgIface, err)
	}
	rateStr := fmt.Sprintf("%dmbit", rateMbps)
	for i, ip := range clientIPs {
		classID := fmt.Sprintf("1:%d", i+10)
		if err := exec.CommandContext(ctx, "tc", "class", "add", "dev", m.wgIface, "parent", "1:", "classid", classID, "htb", "rate", rateStr, "ceil", rateStr).Run(); err != nil {
			m.logger.Warn("tc class add failed", "ip", ip, "err", err)
			continue
		}
		_ = exec.CommandContext(ctx, "tc", "filter", "add", "dev", m.wgIface, "protocol", "ip", "parent", "1:0", "prio", "1", "u32", "match", "ip", "dst", ip+"/32", "flowid", classID).Run()
	}
	return nil
}

// DryRunManager logs desired per-peer rate caps without modifying kernel traffic control.
type DryRunManager struct {
	mu        sync.Mutex
	logger    *slog.Logger
	lastCount int
}

// NewDryRunManager returns a simulation QoS manager.
func NewDryRunManager(logger *slog.Logger) *DryRunManager {
	if logger == nil {
		logger = slog.Default()
	}
	return &DryRunManager{logger: logger}
}

func (d *DryRunManager) SyncPeerLimits(_ context.Context, clientIPs []string, rateMbps int) error {
	d.mu.Lock()
	defer d.mu.Unlock()
	if len(clientIPs) != d.lastCount {
		d.lastCount = len(clientIPs)
		d.logger.Info("[dry-run] qos peer limits synced", "peers", len(clientIPs), "rate_mbps", rateMbps)
	}
	return nil
}
