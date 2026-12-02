//go:build linux

package tunnel

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"strings"

	"dst-wg-relay/internal/pkg/gamespec"
	"dst-wg-relay/internal/pkg/proto"
)

const defaultLinuxNetns = "dstns"

// NewGameProcessEngine returns the Linux network-namespace WireGuard engine so
// dedicated game shards can isolate outbound traffic cleanly without altering host SSH routes.
func NewGameProcessEngine(netns string, logger *slog.Logger) Engine {
	return &LinuxNetnsEngine{
		Namespace: netns,
		Logger:    logger,
	}
}

// LinuxNetnsEngine provisions an isolated Linux network namespace backed by a kernel WireGuard interface.
type LinuxNetnsEngine struct {
	Namespace string
	Logger    *slog.Logger
}

func (e *LinuxNetnsEngine) Name() string { return "linux-netns-wg" }

func (e *LinuxNetnsEngine) Start(ctx context.Context, lease proto.TunnelLease, privateKey string, spec gamespec.Spec) error {
	if os.Geteuid() != 0 {
		return errors.New("Linux game namespace isolation requires root privileges (re-run with sudo, or pass --dry-run to only align ports)")
	}

	ns := sanitizeNetnsName(e.Namespace)
	wgIf := netnsWGIfaceName(ns)

	clientIP, err := netip.ParseAddr(lease.ClientWGIP)
	if err != nil || !clientIP.Is4() {
		return fmt.Errorf("invalid client_wg_ip %q", lease.ClientWGIP)
	}
	prefixBits := 16
	if cidr, err := netip.ParsePrefix(lease.TunnelCIDR); err == nil {
		prefixBits = cidr.Bits()
	}
	clientCIDR := fmt.Sprintf("%s/%d", clientIP.String(), prefixBits)

	nodeIP, err := resolveIPv4(lease.NodePublicIP)
	if err != nil {
		return fmt.Errorf("resolve relay endpoint %q: %w", lease.NodePublicIP, err)
	}

	dnsHost := "10.66.0.1"
	if lease.DNSServer != "" {
		if h, _, splitErr := net.SplitHostPort(lease.DNSServer); splitErr == nil && h != "" {
			dnsHost = h
		} else if ip, ipErr := netip.ParseAddr(lease.DNSServer); ipErr == nil {
			dnsHost = ip.String()
		}
	}

	if err := ensureNetns(ns, dnsHost); err != nil {
		return err
	}

	// Always recreate interface cleanly in root netns before moving it into target netns so
	// the WireGuard UDP socket stays bound to the host routing table.
	_ = runCmd("ip", "link", "del", wgIf)
	_ = runCmd("ip", "-n", ns, "link", "del", wgIf)

	if err := runCmd("ip", "link", "add", wgIf, "type", "wireguard"); err != nil {
		return fmt.Errorf("create wireguard interface %s: %w", wgIf, err)
	}
	cleanupRootIface := true
	defer func() {
		if cleanupRootIface {
			_ = runCmd("ip", "link", "del", wgIf)
		}
	}()

	wgConf := buildWGSetConf(privateKey, lease.NodePublicKey, fmt.Sprintf("%s:%d", nodeIP.String(), lease.NodeWGPort))
	confFile, err := os.CreateTemp("", "dwr-wg-*.conf")
	if err != nil {
		return fmt.Errorf("create temp wg config: %w", err)
	}
	confPath := confFile.Name()
	_ = confFile.Chmod(0o600)
	_, writeErr := confFile.WriteString(wgConf)
	_ = confFile.Close()
	defer os.Remove(confPath)
	if writeErr != nil {
		return fmt.Errorf("write temp wg config: %w", writeErr)
	}

	if err := runCmd("wg", "setconf", wgIf, confPath); err != nil {
		return fmt.Errorf("configure wireguard %s: %w", wgIf, err)
	}
	if err := runCmd("ip", "link", "set", wgIf, "netns", ns); err != nil {
		return fmt.Errorf("move %s into netns %s: %w", wgIf, ns, err)
	}
	cleanupRootIface = false
	defer func() {
		_ = runCmd("ip", "-n", ns, "link", "del", wgIf)
	}()

	if err := runCmd("ip", "-n", ns, "addr", "replace", clientCIDR, "dev", wgIf); err != nil {
		return fmt.Errorf("assign address %s in %s: %w", clientCIDR, ns, err)
	}
	if err := runCmd("ip", "-n", ns, "link", "set", wgIf, "mtu", "1420", "up"); err != nil {
		return fmt.Errorf("bring up %s in %s: %w", wgIf, ns, err)
	}
	if err := runCmd("ip", "-n", ns, "route", "replace", "default", "dev", wgIf); err != nil {
		return fmt.Errorf("set default route in %s: %w", ns, err)
	}

	natApplied := false
	if nftRules := buildNetnsNATScript(wgIf, clientIP.String(), lease, spec); nftRules != "" {
		if err := runCmdWithInput(nftRules, "ip", "netns", "exec", ns, "nft", "-f", "-"); err != nil {
			return fmt.Errorf("configure port-rewrite nft in %s: %w", ns, err)
		}
		natApplied = true
		defer func() {
			_ = runCmd("ip", "netns", "exec", ns, "nft", "delete", "table", "ip", "dst_client_nat")
		}()
	}

	if e.Logger != nil {
		e.Logger.Info("Linux netns WireGuard tunnel active",
			"tunnel_id", lease.ID,
			"netns", ns,
			"wg_iface", wgIf,
			"client_wg_ip", clientCIDR,
			"dns_server", dnsHost,
			"endpoint", fmt.Sprintf("%s:%d", nodeIP.String(), lease.NodeWGPort),
			"ports", lease.Ports,
			"port_rewrite_nat", natApplied,
			"launch_hint", fmt.Sprintf("sudo ip netns exec %s <command>", ns),
		)
	}

	<-ctx.Done()
	if e.Logger != nil {
		e.Logger.Info("Linux netns WireGuard tunnel stopped", "tunnel_id", lease.ID, "netns", ns)
	}
	return nil
}

func ensureNetns(ns, dnsIP string) error {
	out, err := exec.Command("ip", "netns", "list").CombinedOutput()
	if err != nil {
		return fmt.Errorf("list network namespaces: %w (%s)", err, strings.TrimSpace(string(out)))
	}
	exists := false
	for _, line := range strings.Split(string(out), "\n") {
		fields := strings.Fields(line)
		if len(fields) > 0 && fields[0] == ns {
			exists = true
			break
		}
	}
	if !exists {
		if err := runCmd("ip", "netns", "add", ns); err != nil {
			return fmt.Errorf("create netns %s: %w", ns, err)
		}
	}
	if err := runCmd("ip", "-n", ns, "link", "set", "lo", "up"); err != nil {
		return fmt.Errorf("bring up lo in %s: %w", ns, err)
	}
	nsEtc := filepath.Join("/etc/netns", ns)
	if err := os.MkdirAll(nsEtc, 0o755); err != nil {
		return fmt.Errorf("mkdir %s: %w", nsEtc, err)
	}
	resolvContent := fmt.Sprintf("nameserver %s\n", dnsIP)
	if err := os.WriteFile(filepath.Join(nsEtc, "resolv.conf"), []byte(resolvContent), 0o644); err != nil {
		return fmt.Errorf("write resolv.conf for %s: %w", ns, err)
	}
	return nil
}

func buildWGSetConf(privateKey, peerPublicKey, endpoint string) string {
	return fmt.Sprintf("[Interface]\nPrivateKey = %s\n\n[Peer]\nPublicKey = %s\nEndpoint = %s\nAllowedIPs = 0.0.0.0/0\nPersistentKeepalive = 25\n",
		strings.TrimSpace(privateKey),
		strings.TrimSpace(peerPublicKey),
		strings.TrimSpace(endpoint),
	)
}

func buildNetnsNATScript(wgIf, clientWGIP string, lease proto.TunnelLease, spec gamespec.Spec) string {
	if spec.RequirePortAlign || len(spec.DefaultPorts) == 0 || len(lease.Ports) == 0 {
		return ""
	}
	n := min(len(spec.DefaultPorts), len(lease.Ports))
	var inRules, outRules []string
	for i := 0; i < n; i++ {
		loc := spec.DefaultPorts[i]
		pub := lease.Ports[i]
		if loc == 0 || loc == pub {
			continue
		}
		protoName := strings.ToLower(strings.TrimSpace(spec.Protocol))
		if i < len(lease.PortProtocols) && lease.PortProtocols[i] != "" {
			protoName = strings.ToLower(strings.TrimSpace(lease.PortProtocols[i]))
		}
		for _, p := range expandProtoNames(protoName) {
			inRules = append(inRules, fmt.Sprintf("    iifname %q %s dport %d dnat to %s:%d", wgIf, p, pub, clientWGIP, loc))
			outRules = append(outRules, fmt.Sprintf("    oifname %q %s sport %d snat to %s:%d", wgIf, p, loc, clientWGIP, pub))
		}
	}
	if len(inRules) == 0 {
		return ""
	}
	var b strings.Builder
	b.WriteString("table ip dst_client_nat\n")
	b.WriteString("delete table ip dst_client_nat\n")
	b.WriteString("table ip dst_client_nat {\n")
	b.WriteString("  chain prerouting {\n    type nat hook prerouting priority dstnat; policy accept;\n")
	for _, r := range inRules {
		b.WriteString(r)
		b.WriteByte('\n')
	}
	b.WriteString("  }\n")
	b.WriteString("  chain postrouting {\n    type nat hook postrouting priority srcnat; policy accept;\n")
	for _, r := range outRules {
		b.WriteString(r)
		b.WriteByte('\n')
	}
	b.WriteString("  }\n}\n")
	return b.String()
}

func expandProtoNames(protoName string) []string {
	switch protoName {
	case "tcp":
		return []string{"tcp"}
	case "both":
		return []string{"udp", "tcp"}
	default:
		return []string{"udp"}
	}
}

func sanitizeNetnsName(raw string) string {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return defaultLinuxNetns
	}
	var b strings.Builder
	for i := 0; i < len(raw); i++ {
		c := raw[i]
		if (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') || c == '-' || c == '_' {
			b.WriteByte(c)
		} else {
			b.WriteByte('-')
		}
	}
	out := strings.Trim(b.String(), "-")
	if out == "" {
		return defaultLinuxNetns
	}
	return out
}

func netnsWGIfaceName(ns string) string {
	if ns == defaultLinuxNetns {
		return "wg-dst"
	}
	cand := "wg-" + ns
	if len(cand) > 15 {
		cand = cand[:15]
	}
	return strings.TrimRight(cand, "-_")
}

func runCmd(name string, args ...string) error {
	out, err := exec.Command(name, args...).CombinedOutput()
	if err != nil {
		return fmt.Errorf("%s %s: %w (%s)", name, strings.Join(args, " "), err, strings.TrimSpace(string(out)))
	}
	return nil
}

func runCmdWithInput(stdinText string, name string, args ...string) error {
	cmd := exec.Command(name, args...)
	cmd.Stdin = bytes.NewBufferString(stdinText)
	out, err := cmd.CombinedOutput()
	if err != nil {
		return fmt.Errorf("%s %s: %w (%s)", name, strings.Join(args, " "), err, strings.TrimSpace(string(out)))
	}
	return nil
}
