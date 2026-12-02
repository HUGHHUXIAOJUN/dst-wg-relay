package nft

import (
	"net/netip"
	"strings"
	"testing"
	"time"
)

func TestRenderScripts(t *testing.T) {
	base := RenderBaseRuleset(Config{
		TableName:   "dst_relay",
		PublicIface: "eth0",
		WGIface:     "wg0",
		WGPort:      51820,
	})
	for _, want := range []string{
		`table ip dst_relay`,
		`map port_to_peer`,
		`set egress_whitelist`,
		`iifname "eth0" udp dport != 51820 dnat ip to udp dport map @port_to_peer`,
		`oifname "wg0" ct status dnat masquerade`,
		`iifname "wg0" oifname "eth0" drop`,
	} {
		if !strings.Contains(base, want) {
			t.Fatalf("base ruleset missing %q:\n%s", want, base)
		}
	}

	syncScript := RenderPortMapSyncScript("dst_relay", []PortMapping{
		{PublicPort: 20002, TargetIP: "10.66.0.2", TargetPort: 20002},
		{PublicPort: 20001, TargetIP: "10.66.0.2", TargetPort: 20001},
	})
	wantSync := "flush map ip dst_relay port_to_peer\nadd element ip dst_relay port_to_peer { 20001 : 10.66.0.2 . 20001, 20002 : 10.66.0.2 . 20002 }\n"
	if syncScript != wantSync {
		t.Fatalf("unexpected sync script:\ngot:\n%s\nwant:\n%s", syncScript, wantSync)
	}

	allow := RenderAllowEgressScript("dst_relay", []netip.Addr{
		netip.MustParseAddr("54.1.2.3"),
		netip.MustParseAddr("2001:db8::1"), // skipped (IPv4 table)
	}, 20*time.Second)
	if allow != "add element ip dst_relay egress_whitelist { 54.1.2.3 timeout 60s }\n" {
		t.Fatalf("unexpected allow script: %s", allow)
	}

	staticScript := RenderStaticEgressCIDRsScript("dst_relay", []netip.Prefix{
		netip.MustParsePrefix("43.130.0.0/16"),
		netip.MustParsePrefix("43.130.1.5/32"), // covered by /16, must be skipped to prevent interval conflict
		netip.MustParsePrefix("1.2.3.4/32"),
	})
	wantStatic := "flush set ip dst_relay static_egress_cidrs\nadd element ip dst_relay static_egress_cidrs { 1.2.3.4/32, 43.130.0.0/16 }\n"
	if staticScript != wantStatic {
		t.Fatalf("unexpected static cidr script:\ngot:\n%s\nwant:\n%s", staticScript, wantStatic)
	}
}

func TestMultiInstanceIsolationRules(t *testing.T) {
	if got := SanitizeTableName("dst-relay-panel2"); got != "dst_relay_panel2" {
		t.Fatalf("unexpected sanitized table name: %q", got)
	}
	if got := SanitizeTableName("2nd"); got != "t_2nd" {
		t.Fatalf("unexpected digit-prefixed table name: %q", got)
	}
	if got := SanitizeTableName(""); got != defaultTableName {
		t.Fatalf("unexpected empty table fallback: %q", got)
	}

	scoped := RenderBaseRuleset(Config{
		TableName:   "dst-relay-p2",
		PublicIface: "eth0",
		WGIface:     "wg1",
		WGPort:      51821,
		PortStart:   20500,
		PortEnd:     20999,
	})
	for _, want := range []string{
		`add table ip dst_relay_p2`,
		`table ip dst_relay_p2`,
		`iifname "eth0" udp dport 20500-20999 dnat ip to udp dport map @port_to_peer`,
		`oifname "wg1" ct status dnat masquerade`,
		`iifname "wg1" oifname "eth0" ip daddr @egress_whitelist accept`,
		`iifname "wg1" oifname != "eth0" drop`,
	} {
		if !strings.Contains(scoped, want) {
			t.Fatalf("scoped ruleset missing %q:\n%s", want, scoped)
		}
	}
	if strings.Contains(scoped, `udp dport != 51821`) {
		t.Fatalf("did not expect != WGPort when WGPort is outside port range:\n%s", scoped)
	}

	overlap := RenderBaseRuleset(Config{
		TableName:   "dst_relay_overlap",
		PublicIface: "eth0",
		WGIface:     "wg1",
		WGPort:      20550,
		PortStart:   20500,
		PortEnd:     20999,
	})
	if !strings.Contains(overlap, `iifname "eth0" udp dport != 20550 udp dport 20500-20999 dnat ip to udp dport map @port_to_peer`) {
		t.Fatalf("expected WGPort exclusion when WGPort overlaps port range:\n%s", overlap)
	}
}

func TestPerPeerUDPFloodProtectionRules(t *testing.T) {
	rules := RenderBaseRuleset(Config{
		TableName:       "dst_relay",
		PublicIface:     "eth0",
		WGIface:         "wg0",
		WGPort:          51820,
		PortStart:       20000,
		PortEnd:         21000,
		PeerUDPPPSLimit: 5000,
		PeerUDPBurst:    2000,
	})
	for _, want := range []string{
		`set peer_udp_egress_limit`,
		`set peer_udp_ingress_limit`,
		`flags dynamic,timeout`,
		`update @peer_udp_egress_limit { ip saddr limit rate over 5000/second burst 2000 packets } counter drop`,
		`update @peer_udp_ingress_limit { ip daddr limit rate over 10000/second burst 4000 packets } counter drop`,
	} {
		if !strings.Contains(rules, want) {
			t.Fatalf("missing UDP flood rule %q in:\n%s", want, rules)
		}
	}
	egressIdx := strings.Index(rules, "update @peer_udp_egress_limit")
	estIdx := strings.Index(rules, "ct state established,related accept")
	if egressIdx < 0 || estIdx < 0 || egressIdx > estIdx {
		t.Fatalf("UDP flood drop rule MUST appear before ct state established,related accept:\n%s", rules)
	}
}

func TestAllowTCPPortMapRules(t *testing.T) {
	baseNoTCP := RenderBaseRuleset(Config{
		TableName:   "dst_relay",
		PublicIface: "eth0",
		WGIface:     "wg0",
		WGPort:      51820,
		PortStart:   20000,
		PortEnd:     21000,
		AllowTCP:    false,
	})
	if strings.Contains(baseNoTCP, "tcp_port_to_peer") {
		t.Fatalf("did not expect tcp_port_to_peer when AllowTCP=false:\n%s", baseNoTCP)
	}

	baseTCP := RenderBaseRuleset(Config{
		TableName:   "dst_relay",
		PublicIface: "eth0",
		WGIface:     "wg0",
		WGPort:      51820,
		PortStart:   20000,
		PortEnd:     21000,
		AllowTCP:    true,
	})
	for _, want := range []string{
		`map tcp_port_to_peer`,
		`set peer_tcp_syn_limit`,
		`iifname "eth0" tcp dport 20000-21000 dnat ip to tcp dport map @tcp_port_to_peer`,
		`ct status dnat tcp flags syn / fin,syn,rst,ack update @peer_tcp_syn_limit`,
	} {
		if !strings.Contains(baseTCP, want) {
			t.Fatalf("AllowTCP base ruleset missing %q:\n%s", want, baseTCP)
		}
	}

	script := RenderPortMapSyncScriptWithTCP("dst_relay", true, []PortMapping{
		{PublicPort: 20000, TargetIP: "10.66.0.2", TargetPort: 20000, Protocol: "udp"},
		{PublicPort: 20001, TargetIP: "10.66.0.3", TargetPort: 20001, Protocol: "tcp"},
		{PublicPort: 20002, TargetIP: "10.66.0.4", TargetPort: 20002, Protocol: "both"},
	})
	want := "flush map ip dst_relay port_to_peer\n" +
		"add element ip dst_relay port_to_peer { 20000 : 10.66.0.2 . 20000, 20002 : 10.66.0.4 . 20002 }\n" +
		"flush map ip dst_relay tcp_port_to_peer\n" +
		"add element ip dst_relay tcp_port_to_peer { 20001 : 10.66.0.3 . 20001, 20002 : 10.66.0.4 . 20002 }\n"
	if script != want {
		t.Fatalf("unexpected mixed TCP/UDP sync script:\ngot:\n%s\nwant:\n%s", script, want)
	}
}

func TestAllowEgressSSRFProtectionRules(t *testing.T) {
	egressRules := RenderBaseRuleset(Config{
		TableName:   "dst_relay_egress",
		PublicIface: "eth0",
		WGIface:     "wg0",
		WGPort:      51820,
		AllowEgress: true,
	})
	for _, want := range []string{
		`ip daddr { 10.0.0.0/8, 100.64.0.0/10, 127.0.0.0/8, 169.254.0.0/16, 172.16.0.0/12, 192.168.0.0/16, 224.0.0.0/4 } drop`,
		`iifname "wg0" oifname "eth0" accept`,
	} {
		if !strings.Contains(egressRules, want) {
			t.Fatalf("AllowEgress ruleset missing %q:\n%s", want, egressRules)
		}
	}
	dropIdx := strings.Index(egressRules, "169.254.0.0/16")
	accIdx := strings.Index(egressRules, `iifname "wg0" oifname "eth0" accept`)
	if dropIdx < 0 || accIdx < 0 || dropIdx > accIdx {
		t.Fatalf("SSRF private/metadata drop rule MUST precede general egress accept:\n%s", egressRules)
	}
}
