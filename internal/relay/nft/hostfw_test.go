package nft

import (
	"context"
	"fmt"
	"strings"
	"testing"
)

func TestResolvePublicInterfaceAndRouteParser(t *testing.T) {
	if got := ParseDefaultRouteIface("10.0.0.0/24 dev ens3 proto kernel\ndefault via 10.0.0.1 dev ens3 proto dhcp src 10.0.0.192 metric 100\n"); got != "ens3" {
		t.Fatalf("expected ens3, got %q", got)
	}
	if got := ParseDefaultRouteIface(""); got != "" {
		t.Fatalf("expected empty on blank route output, got %q", got)
	}

	got := resolvePublicInterfaceWith(context.Background(), "auto", false, "linux", func(_ context.Context, name string, args ...string) (string, int, error) {
		if name == "ip" {
			return "default via 172.31.0.1 dev ens5 proto dhcp\n", 0, nil
		}
		return "", 1, fmt.Errorf("unexpected cmd %s", name)
	})
	if got != "ens5" {
		t.Fatalf("expected resolved ens5, got %q", got)
	}

	if explicit := resolvePublicInterfaceWith(context.Background(), "enp0s3", false, "linux", nil); explicit != "enp0s3" {
		t.Fatalf("expected explicit interface preserved, got %q", explicit)
	}
}

func TestEnsureHostForwardRepairsDockerUserAndCleansUp(t *testing.T) {
	var cmds []string
	dockerRules := "-N DOCKER-USER\n-A DOCKER-USER -j RETURN\n"
	hasOut := false
	hasIn := false

	mgr := NewCLIManager(Config{
		TableName:   "dst_relay",
		PublicIface: "ens3",
		WGIface:     "wg0",
		WGPort:      51820,
		ProbePort:   18080,
		PortStart:   20000,
		PortEnd:     21000,
	}, nil)
	mgr.hostOps = hostOSOps{
		goos: "linux",
		readFile: func(path string) (string, error) {
			return "1\n", nil
		},
		runCmd: func(_ context.Context, name string, args ...string) (string, int, error) {
			line := name + " " + strings.Join(args, " ")
			cmds = append(cmds, line)
			switch {
			case name == "ip" && len(args) >= 4 && args[2] == "show":
				return "2: ens3: <BROADCAST,MULTICAST,UP,LOWER_UP> mtu 9000 qdisc mq state UP group default", 0, nil
			case line == "iptables -S DOCKER-USER":
				var b strings.Builder
				b.WriteString("-N DOCKER-USER\n")
				if hasOut {
					b.WriteString("-A DOCKER-USER -i wg0 -o ens3 -j ACCEPT\n")
				}
				if hasIn {
					b.WriteString("-A DOCKER-USER -i ens3 -o wg0 -j ACCEPT\n")
				}
				b.WriteString("-A DOCKER-USER -j RETURN\n")
				return b.String(), 0, nil
			case line == "iptables -C DOCKER-USER -i wg0 -o ens3 -j ACCEPT":
				if hasOut {
					return "", 0, nil
				}
				return "Bad rule", 1, fmt.Errorf("exit 1")
			case line == "iptables -I DOCKER-USER 1 -i wg0 -o ens3 -j ACCEPT":
				hasOut = true
				return "", 0, nil
			case line == "iptables -C DOCKER-USER -i ens3 -o wg0 -j ACCEPT":
				if hasIn {
					return "", 0, nil
				}
				return "Bad rule", 1, fmt.Errorf("exit 1")
			case line == "iptables -I DOCKER-USER 1 -i ens3 -o wg0 -j ACCEPT":
				hasIn = true
				return "", 0, nil
			case line == "iptables -D DOCKER-USER -i wg0 -o ens3 -j ACCEPT":
				hasOut = false
				return "", 0, nil
			case line == "iptables -D DOCKER-USER -i ens3 -o wg0 -j ACCEPT":
				hasIn = false
				return "", 0, nil
			case line == "iptables -S INPUT":
				return "-P INPUT ACCEPT\n-A INPUT -m state --state RELATED,ESTABLISHED -j ACCEPT\n-A INPUT -i lo -j ACCEPT\n", 0, nil
			case line == "iptables -S FORWARD":
				return "-P FORWARD DROP\n-A FORWARD -j DOCKER-USER\n-A FORWARD -j DOCKER-FORWARD\n", 0, nil
			}
			return dockerRules, 1, fmt.Errorf("unexpected cmd: %s", line)
		},
	}

	report := mgr.EnsureHostForward(context.Background())
	if !report.Repaired || len(report.Warnings) != 0 {
		t.Fatalf("expected Repaired=true and 0 warnings after inserting DOCKER-USER rules, got %+v", report)
	}
	if !hasOut || !hasIn {
		t.Fatalf("expected both DOCKER-USER rules inserted, hasOut=%v hasIn=%v", hasOut, hasIn)
	}

	// Second check should be idempotent (no repair needed).
	report2 := mgr.EnsureHostForward(context.Background())
	if report2.Repaired || len(report2.Warnings) != 0 {
		t.Fatalf("expected idempotent second check, got %+v", report2)
	}

	// Cleanup must delete rules added by CLIManager.
	mgr.CleanupHostForward(context.Background())
	if hasOut || hasIn {
		t.Fatalf("expected CleanupHostForward to remove added rules, hasOut=%v hasIn=%v", hasOut, hasIn)
	}
}

func TestAnalyzeHostFirewallDiagnostics(t *testing.T) {
	cfg := Config{
		PublicIface: "ens3",
		WGIface:     "wg0",
		WGPort:      51820,
		ProbePort:   18080,
		PortStart:   20000,
		PortEnd:     21000,
		AllowTCP:    true,
	}

	// Case 1: Clean Docker + iptables INPUT ACCEPT.
	warns := AnalyzeHostFirewall(
		cfg, "1", true, true,
		"-P INPUT ACCEPT\n-A INPUT -m state --state RELATED,ESTABLISHED -j ACCEPT\n-A INPUT -i lo -j ACCEPT\n",
		"-P FORWARD DROP\n-A FORWARD -j DOCKER-USER\n-A FORWARD -j DOCKER-FORWARD\n",
		"-N DOCKER-USER\n-A DOCKER-USER -i wg0 -o ens3 -j ACCEPT\n-A DOCKER-USER -i ens3 -o wg0 -j ACCEPT\n",
		"",
	)
	if len(warns) != 0 {
		t.Fatalf("expected clean Docker setup to produce 0 warnings, got %v", warns)
	}

	// Case 2: Docker FORWARD DROP missing wg0 rule, ip_forward=0, and INPUT REJECT before allowing 18080/20000:21000 tcp.
	warns = AnalyzeHostFirewall(
		cfg, "0", true, true,
		"-P INPUT ACCEPT\n-A INPUT -m state --state RELATED,ESTABLISHED -j ACCEPT\n-A INPUT -i lo -j ACCEPT\n-A INPUT -p udp -m udp --dport 51820 -j ACCEPT\n-A INPUT -p udp -m udp --dport 20000:21000 -j ACCEPT\n-A INPUT -j REJECT --reject-with icmp-host-prohibited\n",
		"-P FORWARD DROP\n-A FORWARD -j DOCKER-USER\n-A FORWARD -j DOCKER-FORWARD\n",
		"-N DOCKER-USER\n",
		"",
	)
	joined := strings.Join(warns, " | ")
	for _, want := range []string{
		"ip_forward=0",
		"FORWARD 链拦截了 wg0<->ens3",
		"18080/tcp",
		"20000-21000/tcp",
	} {
		if !strings.Contains(joined, want) {
			t.Fatalf("expected warning mentioning %q, got %v", want, warns)
		}
	}
	for _, notWant := range []string{"51820/udp", "20000-21000/udp"} {
		if strings.Contains(joined, notWant) {
			t.Fatalf("did not expect warning for already allowed %s, got %v", notWant, warns)
		}
	}

	// Case 3: UFW active with explicit `ufw route allow` rules must pass; missing public NIC warns cleanly.
	warns = AnalyzeHostFirewall(
		cfg, "1", true, true,
		"-P INPUT DROP\n-A INPUT -p udp --dport 51820 -j ACCEPT\n-A INPUT -p udp --dport 20000:21000 -j ACCEPT\n-A INPUT -p tcp --dport 20000:21000 -j ACCEPT\n-A INPUT -p tcp --dport 18080 -j ACCEPT\n",
		"-P FORWARD DROP\n-A FORWARD -j ufw-before-forward\n",
		"",
		"-N ufw-before-forward\n-A ufw-before-forward -j ufw-user-forward\n-N ufw-user-forward\n-A ufw-user-forward -i wg0 -o ens3 -j ACCEPT\n-A ufw-user-forward -i ens3 -o wg0 -j ACCEPT\n",
	)
	if len(warns) != 0 {
		t.Fatalf("expected explicit UFW allow rules to pass cleanly, got %v", warns)
	}
}
