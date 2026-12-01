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
}
