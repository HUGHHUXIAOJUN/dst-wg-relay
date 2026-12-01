// Package nft generates and applies atomic nftables rulesets for relay DNAT,
// SNAT masquerade, and DNS-populated egress whitelisting.
package nft

import (
	"bytes"
	"context"
	"fmt"
	"log/slog"
	"net/netip"
	"os/exec"
	"sort"
	"strings"
	"sync"
	"time"
)

const defaultTableName = "dst_relay"

// PortMapping forwards one public UDP port on the relay to a client's tunnel IP and port.
type PortMapping struct {
	PublicPort uint16
	TargetIP   string
	TargetPort uint16
}

// Config configures interface names used in generated nftables rules.
type Config struct {
	TableName  string
	PublicIface string
	WGIface    string
	WGPort     uint16
}

// Manager applies relay NAT and egress whitelist policies.
type Manager interface {
	EnsureBase(ctx context.Context) error
	SyncPortMappings(ctx context.Context, mappings []PortMapping) error
	AllowEgressIPs(ctx context.Context, ips []netip.Addr, ttl time.Duration) error
}

// RenderBaseRuleset renders the initial nftables table, maps, sets, and chains.
func RenderBaseRuleset(cfg Config) string {
	table := cfg.TableName
	if table == "" {
		table = defaultTableName
	}
	return fmt.Sprintf(`add table ip %[1]s
flush table ip %[1]s

table ip %[1]s {
    map port_to_peer {
        type inet_service : ipv4_addr . inet_service
    }

    set egress_whitelist {
        type ipv4_addr
        flags timeout
        timeout 10m
    }

    chain prerouting {
        type nat hook prerouting priority dstnat; policy accept;
        iifname "%[2]s" udp dport != %[4]d dnat ip to udp dport map @port_to_peer
    }

    chain postrouting {
        type nat hook postrouting priority srcnat; policy accept;
        oifname "%[3]s" ct status dnat masquerade
        iifname "%[3]s" oifname "%[2]s" masquerade
    }

    chain forward {
        type filter hook forward priority filter; policy accept;
        ct state established,related accept
        iifname "%[2]s" oifname "%[3]s" ct status dnat accept
        iifname "%[3]s" oifname "%[2]s" ip daddr @egress_whitelist accept
        iifname "%[3]s" oifname "%[2]s" drop
    }
}
`, table, sanitizeIdent(cfg.PublicIface), sanitizeIdent(cfg.WGIface), cfg.WGPort)
}

// RenderPortMapSyncScript builds an atomic `nft -f -` script replacing all port mappings
// without disturbing @egress_whitelist entries.
func RenderPortMapSyncScript(table string, mappings []PortMapping) string {
	if table == "" {
		table = defaultTableName
	}
	sorted := make([]PortMapping, len(mappings))
	copy(sorted, mappings)
	sort.Slice(sorted, func(i, j int) bool { return sorted[i].PublicPort < sorted[j].PublicPort })

	var b strings.Builder
	fmt.Fprintf(&b, "flush map ip %s port_to_peer\n", table)
	if len(sorted) == 0 {
		return b.String()
	}
	fmt.Fprintf(&b, "add element ip %s port_to_peer { ", table)
	for i, m := range sorted {
		if i > 0 {
			b.WriteString(", ")
		}
		fmt.Fprintf(&b, "%d : %s . %d", m.PublicPort, m.TargetIP, m.TargetPort)
	}
	b.WriteString(" }\n")
	return b.String()
}

// RenderAllowEgressScript adds IPv4 addresses into @egress_whitelist with explicit TTLs.
func RenderAllowEgressScript(table string, ips []netip.Addr, ttl time.Duration) string {
	if table == "" {
		table = defaultTableName
	}
	secs := int(ttl.Seconds())
	if secs < 60 {
		secs = 60
	}
	if secs > 3600 {
		secs = 3600
	}
	var elems []string
	for _, ip := range ips {
		if ip.Is4() {
			elems = append(elems, fmt.Sprintf("%s timeout %ds", ip.String(), secs))
		}
	}
	if len(elems) == 0 {
		return ""
	}
	return fmt.Sprintf("add element ip %s egress_whitelist { %s }\n", table, strings.Join(elems, ", "))
}

func sanitizeIdent(v string) string {
	return strings.NewReplacer(`"`, "", `;`, "", `\`, "").Replace(v)
}

// CLIManager executes atomic scripts using `nft -f -`.
type CLIManager struct {
	cfg    Config
	logger *slog.Logger
}

// NewCLIManager creates an nftables manager executing `nft -f -` on Linux.
func NewCLIManager(cfg Config, logger *slog.Logger) *CLIManager {
	if cfg.TableName == "" {
		cfg.TableName = defaultTableName
	}
	return &CLIManager{cfg: cfg, logger: logger}
}

func (m *CLIManager) EnsureBase(ctx context.Context) error {
	return runNFT(ctx, RenderBaseRuleset(m.cfg))
}

func (m *CLIManager) SyncPortMappings(ctx context.Context, mappings []PortMapping) error {
	return runNFT(ctx, RenderPortMapSyncScript(m.cfg.TableName, mappings))
}

func (m *CLIManager) AllowEgressIPs(ctx context.Context, ips []netip.Addr, ttl time.Duration) error {
	script := RenderAllowEgressScript(m.cfg.TableName, ips, ttl)
	if script == "" {
		return nil
	}
	return runNFT(ctx, script)
}

func runNFT(ctx context.Context, script string) error {
	var stderr bytes.Buffer
	cmd := exec.CommandContext(ctx, "nft", "-f", "-")
	cmd.Stdin = strings.NewReader(script)
	cmd.Stderr = &stderr
	if err := cmd.Run(); err != nil {
		return fmt.Errorf("nft -f -: %w: %s", err, strings.TrimSpace(stderr.String()))
	}
	return nil
}

// DryRunManager logs rendered nftables updates without requiring Linux root privileges.
type DryRunManager struct {
	mu       sync.Mutex
	cfg      Config
	logger   *slog.Logger
	lastSync string
}

// NewDryRunManager creates a non-privileged simulation firewall manager.
func NewDryRunManager(cfg Config, logger *slog.Logger) *DryRunManager {
	if cfg.TableName == "" {
		cfg.TableName = defaultTableName
	}
	return &DryRunManager{cfg: cfg, logger: logger}
}

func (d *DryRunManager) EnsureBase(_ context.Context) error {
	d.logger.Info("[dry-run] nftables base ruleset ready", "table", d.cfg.TableName, "public_iface", d.cfg.PublicIface)
	return nil
}

func (d *DryRunManager) SyncPortMappings(_ context.Context, mappings []PortMapping) error {
	d.mu.Lock()
	defer d.mu.Unlock()
	script := strings.TrimSpace(RenderPortMapSyncScript(d.cfg.TableName, mappings))
	if script != d.lastSync {
		d.lastSync = script
		d.logger.Info("[dry-run] nft port_to_peer updated", "count", len(mappings), "script", script)
	}
	return nil
}

func (d *DryRunManager) AllowEgressIPs(_ context.Context, ips []netip.Addr, ttl time.Duration) error {
	script := strings.TrimSpace(RenderAllowEgressScript(d.cfg.TableName, ips, ttl))
	if script != "" {
		d.logger.Info("[dry-run] nft egress_whitelist updated", "script", script)
	}
	return nil
}
