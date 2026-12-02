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

// Config configures interface names, table isolation, and port range used in generated nftables rules.
type Config struct {
	TableName       string
	PublicIface     string
	WGIface         string
	WGPort          uint16
	PortStart       uint16
	PortEnd         uint16
	PeerUDPPPSLimit int // Per-peer outbound UDP packets/sec limit (0 disables; inbound allows 2x)
	PeerUDPBurst    int // Token-bucket burst packets before UDP flood drop triggers
}

// Manager applies relay NAT and egress whitelist policies.
type Manager interface {
	EnsureBase(ctx context.Context) error
	SyncPortMappings(ctx context.Context, mappings []PortMapping) error
	AllowEgressIPs(ctx context.Context, ips []netip.Addr, ttl time.Duration) error
	SyncStaticEgressCIDRs(ctx context.Context, prefixes []netip.Prefix) error
}

// RenderBaseRuleset renders the initial nftables table, maps, sets, and chains.
func RenderBaseRuleset(cfg Config) string {
	table := SanitizeTableName(cfg.TableName)
	pubIface := sanitizeIdent(cfg.PublicIface)
	wgIface := sanitizeIdent(cfg.WGIface)

	dnatRule := fmt.Sprintf(`iifname "%s" udp dport != %d dnat ip to udp dport map @port_to_peer`, pubIface, cfg.WGPort)
	if cfg.PortStart > 0 && cfg.PortEnd >= cfg.PortStart {
		if cfg.WGPort != 0 && cfg.WGPort >= cfg.PortStart && cfg.WGPort <= cfg.PortEnd {
			dnatRule = fmt.Sprintf(`iifname "%s" udp dport != %d udp dport %d-%d dnat ip to udp dport map @port_to_peer`, pubIface, cfg.WGPort, cfg.PortStart, cfg.PortEnd)
		} else {
			dnatRule = fmt.Sprintf(`iifname "%s" udp dport %d-%d dnat ip to udp dport map @port_to_peer`, pubIface, cfg.PortStart, cfg.PortEnd)
		}
	}

	var floodSets, floodRules string
	if cfg.PeerUDPPPSLimit > 0 {
		egressPPS := cfg.PeerUDPPPSLimit
		egressBurst := cfg.PeerUDPBurst
		if egressBurst <= 0 {
			egressBurst = max(2000, egressPPS/2)
		}
		ingressPPS := egressPPS * 2
		ingressBurst := egressBurst * 2
		floodSets = `
    set peer_udp_egress_limit {
        type ipv4_addr
        size 65535
        flags dynamic,timeout
        timeout 5m
    }

    set peer_udp_ingress_limit {
        type ipv4_addr
        size 65535
        flags dynamic,timeout
        timeout 5m
    }
`
		floodRules = fmt.Sprintf(
			"        iifname %q oifname %q meta l4proto udp update @peer_udp_egress_limit { ip saddr limit rate over %d/second burst %d packets } counter drop\n"+
				"        iifname %q oifname %q ct status dnat meta l4proto udp update @peer_udp_ingress_limit { ip daddr limit rate over %d/second burst %d packets } counter drop\n",
			wgIface, pubIface, egressPPS, egressBurst,
			pubIface, wgIface, ingressPPS, ingressBurst,
		)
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

    set static_egress_cidrs {
        type ipv4_addr
        flags interval
    }
%[5]s
    chain prerouting {
        type nat hook prerouting priority dstnat; policy accept;
        %[4]s
    }

    chain postrouting {
        type nat hook postrouting priority srcnat; policy accept;
        oifname "%[3]s" ct status dnat masquerade
        iifname "%[3]s" oifname "%[2]s" masquerade
    }

    chain forward {
        type filter hook forward priority filter; policy accept;
%[6]s        ct state established,related accept
        iifname "%[2]s" oifname "%[3]s" ct status dnat accept
        iifname "%[3]s" oifname "%[2]s" ip daddr @egress_whitelist accept
        iifname "%[3]s" oifname "%[2]s" ip daddr @static_egress_cidrs accept
        iifname "%[3]s" oifname "%[2]s" drop
        iifname "%[3]s" oifname != "%[2]s" drop
    }
}
`, table, pubIface, wgIface, dnatRule, floodSets, floodRules)
}

// RenderPortMapSyncScript builds an atomic `nft -f -` script replacing all port mappings
// without disturbing @egress_whitelist entries.
func RenderPortMapSyncScript(table string, mappings []PortMapping) string {
	table = SanitizeTableName(table)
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
	table = SanitizeTableName(table)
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

// RenderStaticEgressCIDRsScript builds an atomic script replacing custom template static IPv4/CIDR rules.
func RenderStaticEgressCIDRsScript(table string, prefixes []netip.Prefix) string {
	table = SanitizeTableName(table)
	minimal := minimalNonOverlappingIPv4Prefixes(prefixes)
	var b strings.Builder
	fmt.Fprintf(&b, "flush set ip %s static_egress_cidrs\n", table)
	if len(minimal) == 0 {
		return b.String()
	}
	elems := make([]string, 0, len(minimal))
	for _, p := range minimal {
		elems = append(elems, p.String())
	}
	fmt.Fprintf(&b, "add element ip %s static_egress_cidrs { %s }\n", table, strings.Join(elems, ", "))
	return b.String()
}

func minimalNonOverlappingIPv4Prefixes(prefixes []netip.Prefix) []netip.Prefix {
	var valid []netip.Prefix
	for _, p := range prefixes {
		if p.IsValid() && p.Addr().Is4() {
			valid = append(valid, p.Masked())
		}
	}
	// Sort broadest prefix (fewest mask bits) first so covered sub-prefixes are skipped cleanly.
	sort.Slice(valid, func(i, j int) bool {
		if valid[i].Bits() != valid[j].Bits() {
			return valid[i].Bits() < valid[j].Bits()
		}
		return valid[i].String() < valid[j].String()
	})
	var out []netip.Prefix
	for _, candidate := range valid {
		covered := false
		for _, kept := range out {
			if kept.Overlaps(candidate) && kept.Bits() <= candidate.Bits() {
				covered = true
				break
			}
		}
		if !covered {
			out = append(out, candidate)
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].String() < out[j].String() })
	return out
}

// SanitizeTableName normalizes an nftables table identifier to [a-zA-Z_][a-zA-Z0-9_]*.
func SanitizeTableName(v string) string {
	v = strings.TrimSpace(v)
	if v == "" {
		return defaultTableName
	}
	var b strings.Builder
	b.Grow(len(v))
	for i := 0; i < len(v); i++ {
		c := v[i]
		isAlpha := (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z')
		isDigit := c >= '0' && c <= '9'
		if isAlpha || c == '_' || (i > 0 && isDigit) {
			b.WriteByte(c)
		} else if i == 0 && isDigit {
			b.WriteString("t_")
			b.WriteByte(c)
		} else {
			b.WriteByte('_')
		}
	}
	if b.Len() == 0 {
		return defaultTableName
	}
	return b.String()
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
	cfg.TableName = SanitizeTableName(cfg.TableName)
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

func (m *CLIManager) SyncStaticEgressCIDRs(ctx context.Context, prefixes []netip.Prefix) error {
	return runNFT(ctx, RenderStaticEgressCIDRsScript(m.cfg.TableName, prefixes))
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
	cfg.TableName = SanitizeTableName(cfg.TableName)
	if logger == nil {
		logger = slog.Default()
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

func (d *DryRunManager) SyncStaticEgressCIDRs(_ context.Context, prefixes []netip.Prefix) error {
	script := strings.TrimSpace(RenderStaticEgressCIDRsScript(d.cfg.TableName, prefixes))
	if len(prefixes) > 0 {
		d.logger.Info("[dry-run] nft static_egress_cidrs synced", "count", len(prefixes), "script", script)
	}
	return nil
}
