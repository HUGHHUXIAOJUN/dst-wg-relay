package nft

import (
	"bytes"
	"context"
	"fmt"
	"os"
	"os/exec"
	"runtime"
	"strconv"
	"strings"
	"time"
)

// HostFirewallReport summarizes automatic host-level forwarding repairs and
// remaining local firewall diagnostics detected on a Linux relay host.
type HostFirewallReport struct {
	Repaired bool
	Warnings []string
}

// HostFirewallManager is optionally implemented by nft.Manager backends running
// against a real host network stack.
type HostFirewallManager interface {
	EnsureHostForward(ctx context.Context) HostFirewallReport
	CleanupHostForward(ctx context.Context)
}

type dockerRuleSpec struct {
	inIface  string
	outIface string
}

type hostOSOps struct {
	goos     string
	runCmd   func(ctx context.Context, name string, args ...string) (string, int, error)
	readFile func(path string) (string, error)
}

func defaultHostOSOps() hostOSOps {
	return hostOSOps{
		goos:     runtime.GOOS,
		runCmd:   execHostCmd,
		readFile: readHostFile,
	}
}

func execHostCmd(ctx context.Context, name string, args ...string) (string, int, error) {
	cctx, cancel := context.WithTimeout(ctx, 3*time.Second)
	defer cancel()
	var stdout, stderr bytes.Buffer
	cmd := exec.CommandContext(cctx, name, args...)
	cmd.Stdout = &stdout
	cmd.Stderr = &stderr
	err := cmd.Run()
	code := 0
	if cmd.ProcessState != nil {
		code = cmd.ProcessState.ExitCode()
	} else if err != nil {
		code = -1
	}
	if err != nil && stdout.Len() == 0 && stderr.Len() > 0 {
		return strings.TrimSpace(stderr.String()), code, err
	}
	return stdout.String(), code, err
}

func readHostFile(path string) (string, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return "", err
	}
	return string(b), nil
}

// ResolvePublicInterface resolves "auto"/empty interface values to the Linux
// default IPv4 route interface, falling back to "eth0" when unavailable.
func ResolvePublicInterface(ctx context.Context, configured string, dryRun bool) string {
	return resolvePublicInterfaceWith(ctx, configured, dryRun, runtime.GOOS, execHostCmd)
}

func resolvePublicInterfaceWith(
	ctx context.Context,
	configured string,
	dryRun bool,
	goos string,
	runCmd func(ctx context.Context, name string, args ...string) (string, int, error),
) string {
	trimmed := strings.TrimSpace(configured)
	if trimmed != "" && !strings.EqualFold(trimmed, "auto") {
		return trimmed
	}
	if dryRun || goos != "linux" || runCmd == nil {
		return "eth0"
	}
	out, _, err := runCmd(ctx, "ip", "-4", "route", "show", "default")
	if err == nil {
		if iface := ParseDefaultRouteIface(out); iface != "" {
			return iface
		}
	}
	return "eth0"
}

// ParseDefaultRouteIface extracts the egress interface name from `ip route show default` output.
func ParseDefaultRouteIface(routeOutput string) string {
	for _, line := range strings.Split(routeOutput, "\n") {
		fields := strings.Fields(line)
		if len(fields) < 3 || fields[0] != "default" {
			continue
		}
		for i := 1; i+1 < len(fields); i++ {
			if fields[i] == "dev" && strings.TrimSpace(fields[i+1]) != "" {
				return sanitizeIdent(fields[i+1])
			}
		}
	}
	return ""
}

// EnsureHostForward checks and idempotently repairs Docker DOCKER-USER forwarding
// rules for wgIface <-> publicIface, then returns remaining local firewall warnings.
func (m *CLIManager) EnsureHostForward(ctx context.Context) HostFirewallReport {
	ops := m.hostOps
	if ops.goos == "" {
		ops = defaultHostOSOps()
	}
	if ops.goos != "linux" {
		return HostFirewallReport{}
	}

	var report HostFirewallReport
	wgIf := sanitizeIdent(m.cfg.WGIface)
	pubIf := sanitizeIdent(m.cfg.PublicIface)

	dockerOut, dockerCode, dockerErr := ops.runCmd(ctx, "iptables", "-S", "DOCKER-USER")
	hasDockerUser := dockerErr == nil && dockerCode == 0
	if hasDockerUser && wgIf != "" && pubIf != "" {
		desired := []dockerRuleSpec{
			{inIface: wgIf, outIface: pubIf},
			{inIface: pubIf, outIface: wgIf},
		}
		for _, spec := range desired {
			_, checkCode, checkErr := ops.runCmd(ctx, "iptables", "-C", "DOCKER-USER", "-i", spec.inIface, "-o", spec.outIface, "-j", "ACCEPT")
			if checkErr == nil && checkCode == 0 {
				continue
			}
			errOut, insCode, insErr := ops.runCmd(ctx, "iptables", "-I", "DOCKER-USER", "1", "-i", spec.inIface, "-o", spec.outIface, "-j", "ACCEPT")
			if insErr == nil && insCode == 0 {
				report.Repaired = true
				m.recordAddedDockerRule(spec)
				if m.logger != nil {
					m.logger.Info("added DOCKER-USER forwarding allow rule", "in_iface", spec.inIface, "out_iface", spec.outIface)
				}
			} else {
				report.Warnings = append(report.Warnings, fmt.Sprintf("检测到 Docker DOCKER-USER 链，但自动放行 %s<->%s 失败: %s", spec.inIface, spec.outIface, strings.TrimSpace(errOut)))
			}
		}
		if refreshed, rCode, rErr := ops.runCmd(ctx, "iptables", "-S", "DOCKER-USER"); rErr == nil && rCode == 0 {
			dockerOut = refreshed
		}
	}

	ipForwardVal := ""
	if v, err := ops.readFile("/proc/sys/net/ipv4/ip_forward"); err == nil {
		ipForwardVal = strings.TrimSpace(v)
	}

	pubExists, pubUp := true, true
	if pubIf != "" {
		if linkOut, linkCode, linkErr := ops.runCmd(ctx, "ip", "-o", "link", "show", "dev", pubIf); linkErr != nil || linkCode != 0 {
			pubExists = false
			pubUp = false
		} else {
			pubExists, pubUp = parseIPLinkState(linkOut)
		}
	}

	var inputOut, forwardOut, ufwBeforeOut, ufwUserOut string
	if out, code, err := ops.runCmd(ctx, "iptables", "-S", "INPUT"); err == nil && code == 0 {
		inputOut = out
	}
	if out, code, err := ops.runCmd(ctx, "iptables", "-S", "FORWARD"); err == nil && code == 0 {
		forwardOut = out
	}
	if strings.Contains(forwardOut, "-j ufw-before-forward") {
		if out, code, err := ops.runCmd(ctx, "iptables", "-S", "ufw-before-forward"); err == nil && code == 0 {
			ufwBeforeOut = out
		}
	}
	if strings.Contains(forwardOut, "-j ufw-user-forward") || strings.Contains(ufwBeforeOut, "-j ufw-user-forward") {
		if out, code, err := ops.runCmd(ctx, "iptables", "-S", "ufw-user-forward"); err == nil && code == 0 {
			ufwUserOut = out
		}
	}

	analyzed := AnalyzeHostFirewall(m.cfg, ipForwardVal, pubExists, pubUp, inputOut, forwardOut, dockerOut, ufwBeforeOut+"\n"+ufwUserOut)
	report.Warnings = dedupeStrings(append(report.Warnings, analyzed...))
	return report
}

// CleanupHostForward removes DOCKER-USER rules inserted by this CLIManager instance.
func (m *CLIManager) CleanupHostForward(ctx context.Context) {
	ops := m.hostOps
	if ops.goos == "" {
		ops = defaultHostOSOps()
	}
	if ops.goos != "linux" {
		return
	}
	m.mu.Lock()
	added := append([]dockerRuleSpec(nil), m.addedDockerRules...)
	m.addedDockerRules = nil
	m.mu.Unlock()

	for _, spec := range added {
		_, _, _ = ops.runCmd(ctx, "iptables", "-D", "DOCKER-USER", "-i", spec.inIface, "-o", spec.outIface, "-j", "ACCEPT")
	}
}

func (m *CLIManager) recordAddedDockerRule(spec dockerRuleSpec) {
	m.mu.Lock()
	defer m.mu.Unlock()
	for _, existing := range m.addedDockerRules {
		if existing == spec {
			return
		}
	}
	m.addedDockerRules = append(m.addedDockerRules, spec)
}

func parseIPLinkState(linkOutput string) (exists bool, up bool) {
	trimmed := strings.TrimSpace(linkOutput)
	if trimmed == "" {
		return false, false
	}
	upper := strings.ToUpper(trimmed)
	hasUpFlag := strings.Contains(upper, "<") && (strings.Contains(upper, ",UP") || strings.Contains(upper, "<UP"))
	stateDown := strings.Contains(upper, "STATE DOWN")
	return true, hasUpFlag && !stateDown
}

// AnalyzeHostFirewall inspects kernel forwarding, public interface state, and
// iptables INPUT/FORWARD rules to produce actionable Chinese diagnostics.
func AnalyzeHostFirewall(
	cfg Config,
	ipForwardVal string,
	pubExists bool,
	pubUp bool,
	inputRules string,
	forwardRules string,
	dockerUserRules string,
	ufwForwardRules string,
) []string {
	var warns []string
	wgIf := sanitizeIdent(cfg.WGIface)
	pubIf := sanitizeIdent(cfg.PublicIface)

	if trimmed := strings.TrimSpace(ipForwardVal); trimmed != "" && trimmed != "1" {
		warns = append(warns, fmt.Sprintf("Linux 内核 net.ipv4.ip_forward=%s 未开启（请设为 1）", trimmed))
	}
	if pubIf != "" {
		if !pubExists {
			warns = append(warns, fmt.Sprintf("公网网卡 %s 不存在（请确认 --public-iface 或使用 auto）", pubIf))
		} else if !pubUp {
			warns = append(warns, fmt.Sprintf("公网网卡 %s 未处于 UP 状态", pubIf))
		}
	}

	if msg := checkForwardBlocked(wgIf, pubIf, forwardRules, dockerUserRules, ufwForwardRules); msg != "" {
		warns = append(warns, msg)
	}

	warns = append(warns, checkInputBlocked(cfg, pubIf, inputRules)...)
	return dedupeStrings(warns)
}

func checkForwardBlocked(wgIf, pubIf, forwardRules, dockerUserRules, ufwForwardRules string) string {
	if strings.TrimSpace(forwardRules) == "" || wgIf == "" || pubIf == "" {
		return ""
	}
	policy, rules := parseIPTablesChain(forwardRules, "FORWARD")
	_, dockerRules := parseIPTablesChain(dockerUserRules, "DOCKER-USER")
	_, ufwBeforeRules := parseIPTablesChain(ufwForwardRules, "ufw-before-forward")
	_, ufwUserRules := parseIPTablesChain(ufwForwardRules, "ufw-user-forward")

	outOK := evalForwardDirection(wgIf, pubIf, policy, rules, dockerRules, ufwBeforeRules, ufwUserRules)
	inOK := evalForwardDirection(pubIf, wgIf, policy, rules, dockerRules, ufwBeforeRules, ufwUserRules)
	if outOK && inOK {
		return ""
	}
	return fmt.Sprintf("本机 FORWARD 链拦截了 %s<->%s 转发流量（请检查 Docker DOCKER-USER 或 UFW 路由规则）", wgIf, pubIf)
}

func evalForwardDirection(inIf, outIf, policy string, fwdRules, dockerRules, ufwBeforeRules, ufwUserRules []iptRule) bool {
	for _, r := range fwdRules {
		if r.target == "DOCKER-USER" {
			if dec, decided := evalSubchainForward(inIf, outIf, dockerRules, nil); decided {
				return dec
			}
			continue
		}
		if r.target == "ufw-before-forward" {
			if dec, decided := evalSubchainForward(inIf, outIf, ufwBeforeRules, ufwUserRules); decided {
				return dec
			}
			continue
		}
		if r.target == "ufw-user-forward" {
			if dec, decided := evalSubchainForward(inIf, outIf, ufwUserRules, nil); decided {
				return dec
			}
			continue
		}
		if r.stateful || r.src != "" || r.dst != "" {
			continue
		}
		if !ifaceMatches(r.inIf, r.negInIf, inIf) || !ifaceMatches(r.outIf, r.negOutIf, outIf) {
			continue
		}
		if r.target == "ACCEPT" {
			return true
		}
		if r.target == "DROP" || r.target == "REJECT" {
			return false
		}
	}
	return policy != "DROP"
}

func evalSubchainForward(inIf, outIf string, rules, nestedUserRules []iptRule) (allow bool, decided bool) {
	for _, r := range rules {
		if r.target == "ufw-user-forward" && nestedUserRules != nil {
			if allowNested, decNested := evalSubchainForward(inIf, outIf, nestedUserRules, nil); decNested {
				return allowNested, true
			}
			continue
		}
		if r.stateful || r.src != "" || r.dst != "" {
			continue
		}
		if !ifaceMatches(r.inIf, r.negInIf, inIf) || !ifaceMatches(r.outIf, r.negOutIf, outIf) {
			continue
		}
		if r.target == "ACCEPT" {
			return true, true
		}
		if r.target == "DROP" || r.target == "REJECT" {
			return false, true
		}
	}
	return false, false
}

func checkInputBlocked(cfg Config, pubIf, inputRules string) []string {
	if strings.TrimSpace(inputRules) == "" || pubIf == "" {
		return nil
	}
	policy, rules := parseIPTablesChain(inputRules, "INPUT")

	type portReq struct {
		label string
		proto string
		start uint16
		end   uint16
	}
	var reqs []portReq
	if cfg.WGPort > 0 {
		reqs = append(reqs, portReq{
			label: fmt.Sprintf("%d/udp", cfg.WGPort),
			proto: "udp",
			start: cfg.WGPort,
			end:   cfg.WGPort,
		})
	}
	if cfg.PortStart > 0 && cfg.PortEnd >= cfg.PortStart {
		reqs = append(reqs, portReq{
			label: fmt.Sprintf("%d-%d/udp", cfg.PortStart, cfg.PortEnd),
			proto: "udp",
			start: cfg.PortStart,
			end:   cfg.PortEnd,
		})
		if cfg.AllowTCP {
			reqs = append(reqs, portReq{
				label: fmt.Sprintf("%d-%d/tcp", cfg.PortStart, cfg.PortEnd),
				proto: "tcp",
				start: cfg.PortStart,
				end:   cfg.PortEnd,
			})
		}
	}
	if cfg.ProbePort > 0 {
		reqs = append(reqs, portReq{
			label: fmt.Sprintf("%d/tcp", cfg.ProbePort),
			proto: "tcp",
			start: cfg.ProbePort,
			end:   cfg.ProbePort,
		})
	}

	var warns []string
	for _, req := range reqs {
		if !evalInputPort(pubIf, req.proto, req.start, req.end, policy, rules) {
			warns = append(warns, fmt.Sprintf("本机 iptables INPUT 未放行 %s", req.label))
		}
	}
	return warns
}

func evalInputPort(pubIf, proto string, portStart, portEnd uint16, policy string, rules []iptRule) bool {
	for _, r := range rules {
		if r.stateful || r.src != "" || r.dst != "" {
			continue
		}
		if !ifaceMatches(r.inIf, r.negInIf, pubIf) {
			continue
		}
		if r.proto != "" && r.proto != "all" && r.proto != proto {
			continue
		}
		switch r.target {
		case "ACCEPT":
			if ruleCoversPortRange(r, portStart, portEnd) {
				return true
			}
		case "DROP", "REJECT":
			if ruleOverlapsPortRange(r, portStart, portEnd) {
				return false
			}
		}
	}
	return policy != "DROP"
}

type iptRule struct {
	target   string
	inIf     string
	negInIf  bool
	outIf    string
	negOutIf bool
	proto    string
	src      string
	dst      string
	ports    []portSpan
	stateful bool
}

type portSpan struct {
	start uint16
	end   uint16
}

func parseIPTablesChain(raw, chain string) (policy string, rules []iptRule) {
	policy = "ACCEPT"
	for _, line := range strings.Split(raw, "\n") {
		fields := strings.Fields(line)
		if len(fields) < 3 {
			continue
		}
		if fields[0] == "-P" && fields[1] == chain {
			policy = strings.ToUpper(fields[2])
			continue
		}
		if fields[0] != "-A" || fields[1] != chain {
			continue
		}
		r, ok := parseIPTablesRuleTokens(fields[2:])
		if ok {
			rules = append(rules, r)
		}
	}
	return policy, rules
}

func parseIPTablesRuleTokens(toks []string) (iptRule, bool) {
	var r iptRule
	for i := 0; i < len(toks); i++ {
		neg := false
		t := toks[i]
		if t == "!" && i+1 < len(toks) {
			neg = true
			i++
			t = toks[i]
		}
		nextVal := func() (string, bool) {
			if i+1 >= len(toks) {
				return "", false
			}
			i++
			return toks[i], true
		}
		switch t {
		case "-j":
			if v, ok := nextVal(); ok {
				r.target = v
			}
		case "-i":
			if v, ok := nextVal(); ok {
				r.inIf = v
				r.negInIf = neg
			}
		case "-o":
			if v, ok := nextVal(); ok {
				r.outIf = v
				r.negOutIf = neg
			}
		case "-p":
			if v, ok := nextVal(); ok && !neg {
				r.proto = strings.ToLower(v)
			}
		case "-s":
			if v, ok := nextVal(); ok && v != "0.0.0.0/0" {
				r.src = v
			}
		case "-d":
			if v, ok := nextVal(); ok && v != "0.0.0.0/0" {
				r.dst = v
			}
		case "--dport", "--dports":
			if v, ok := nextVal(); ok && !neg {
				r.ports = append(r.ports, parseIPTablesPorts(v)...)
			}
		case "--state", "--ctstate":
			if v, ok := nextVal(); ok {
				upper := strings.ToUpper(v)
				if !strings.Contains(upper, "NEW") {
					r.stateful = true
				}
			}
		}
	}
	return r, r.target != ""
}

func parseIPTablesPorts(raw string) []portSpan {
	var out []portSpan
	for _, part := range strings.Split(raw, ",") {
		part = strings.TrimSpace(part)
		if part == "" {
			continue
		}
		if a, b, ok := strings.Cut(part, ":"); ok {
			p1, e1 := strconv.Atoi(a)
			p2, e2 := strconv.Atoi(b)
			if e1 == nil && e2 == nil && p1 > 0 && p2 >= p1 && p2 <= 65535 {
				out = append(out, portSpan{start: uint16(p1), end: uint16(p2)})
			}
			continue
		}
		p, err := strconv.Atoi(part)
		if err == nil && p > 0 && p <= 65535 {
			out = append(out, portSpan{start: uint16(p), end: uint16(p)})
		}
	}
	return out
}

func ifaceMatches(ruleIface string, neg bool, targetIface string) bool {
	if ruleIface == "" {
		return true
	}
	exact := ruleIface == targetIface
	if strings.HasSuffix(ruleIface, "+") {
		prefix := strings.TrimSuffix(ruleIface, "+")
		exact = strings.HasPrefix(targetIface, prefix)
	}
	if neg {
		return !exact
	}
	return exact
}

func ruleCoversPortRange(r iptRule, start, end uint16) bool {
	if len(r.ports) == 0 {
		return true
	}
	for _, sp := range r.ports {
		if sp.start <= start && sp.end >= end {
			return true
		}
	}
	return false
}

func ruleOverlapsPortRange(r iptRule, start, end uint16) bool {
	if len(r.ports) == 0 {
		return true
	}
	for _, sp := range r.ports {
		if sp.start <= end && sp.end >= start {
			return true
		}
	}
	return false
}

func dedupeStrings(in []string) []string {
	if len(in) <= 1 {
		return in
	}
	seen := make(map[string]struct{}, len(in))
	out := make([]string, 0, len(in))
	for _, s := range in {
		if s == "" {
			continue
		}
		if _, ok := seen[s]; ok {
			continue
		}
		seen[s] = struct{}{}
		out = append(out, s)
	}
	return out
}
