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

type cmdRunner func(ctx context.Context, name string, args ...string) error

func defaultCmdRunner(ctx context.Context, name string, args ...string) error {
	return exec.CommandContext(ctx, name, args...).Run()
}

// TCManager applies simple HTB root + per-IP u32 filter rules on Linux.
type TCManager struct {
	wgIface string
	logger  *slog.Logger
	runCmd  cmdRunner

	mu          sync.Mutex
	hasQdisc    bool
	clearedOnce bool
}

// NewTCManager creates a Linux `tc` QoS manager targeting wgIface.
func NewTCManager(wgIface string, logger *slog.Logger) *TCManager {
	return &TCManager{
		wgIface: wgIface,
		logger:  logger,
		runCmd:  defaultCmdRunner,
	}
}

// SyncPeerLimits replaces class/filter rate limits cleanly for active peers when rateMbps > 0,
// or deletes any existing root qdisc once when rateMbps <= 0.
func (m *TCManager) SyncPeerLimits(ctx context.Context, clientIPs []string, rateMbps int) error {
	m.mu.Lock()
	defer m.mu.Unlock()

	run := m.runCmd
	if run == nil {
		run = defaultCmdRunner
	}

	if rateMbps <= 0 {
		if m.hasQdisc || !m.clearedOnce {
			_ = run(ctx, "tc", "qdisc", "del", "dev", m.wgIface, "root")
			m.hasQdisc = false
			m.clearedOnce = true
		}
		return nil
	}

	_ = run(ctx, "tc", "qdisc", "del", "dev", m.wgIface, "root")
	if err := run(ctx, "tc", "qdisc", "add", "dev", m.wgIface, "root", "handle", "1:", "htb", "default", "999"); err != nil {
		return fmt.Errorf("tc root htb on %s: %w", m.wgIface, err)
	}
	m.hasQdisc = true
	m.clearedOnce = false

	rateStr := fmt.Sprintf("%dmbit", rateMbps)
	for i, ip := range clientIPs {
		classID := fmt.Sprintf("1:%d", i+10)
		if err := run(ctx, "tc", "class", "add", "dev", m.wgIface, "parent", "1:", "classid", classID, "htb", "rate", rateStr, "ceil", rateStr); err != nil {
			if m.logger != nil {
				m.logger.Warn("tc class add failed", "ip", ip, "err", err)
			}
			continue
		}
		_ = run(ctx, "tc", "filter", "add", "dev", m.wgIface, "protocol", "ip", "parent", "1:0", "prio", "1", "u32", "match", "ip", "dst", ip+"/32", "flowid", classID)
	}
	return nil
}

// DryRunManager logs desired per-peer rate caps without modifying kernel traffic control.
type DryRunManager struct {
	mu          sync.Mutex
	logger      *slog.Logger
	initialized bool
	lastCount   int
	lastRate    int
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
	if !d.initialized || len(clientIPs) != d.lastCount || rateMbps != d.lastRate {
		d.initialized = true
		d.lastCount = len(clientIPs)
		d.lastRate = rateMbps
		if d.logger != nil {
			if rateMbps <= 0 {
				d.logger.Info("[dry-run] qos peer limits disabled (no tc rate cap)", "peers", len(clientIPs))
			} else {
				d.logger.Info("[dry-run] qos peer limits synced", "peers", len(clientIPs), "rate_mbps", rateMbps)
			}
		}
	}
	return nil
}
