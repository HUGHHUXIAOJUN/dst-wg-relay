//go:build linux

package tunnel

import (
	"strings"
	"testing"

	"dst-wg-relay/internal/pkg/gamespec"
	"dst-wg-relay/internal/pkg/proto"
)

func TestBuildWGSetConfAndNetnsNames(t *testing.T) {
	conf := buildWGSetConf("privKey=", "pubKey=", "1.95.127.5:51820")
	for _, want := range []string{
		"[Interface]",
		"PrivateKey = privKey=",
		"PublicKey = pubKey=",
		"Endpoint = 1.95.127.5:51820",
		"AllowedIPs = 0.0.0.0/0",
		"PersistentKeepalive = 25",
	} {
		if !strings.Contains(conf, want) {
			t.Fatalf("missing %q in wg setconf:\n%s", want, conf)
		}
	}

	if got := sanitizeNetnsName("dstns"); got != "dstns" {
		t.Fatalf("unexpected netns: %q", got)
	}
	if got := netnsWGIfaceName("dstns"); got != "wg-dst" {
		t.Fatalf("unexpected default wg iface: %q", got)
	}
	if got := netnsWGIfaceName("very-long-namespace-name"); len(got) > 15 {
		t.Fatalf("wg iface exceeds 15 chars: %q", got)
	}
}

func TestBuildNetnsNATScript(t *testing.T) {
	// DST requires port alignment -> no NAT table needed
	if got := buildNetnsNATScript("wg-dst", "10.66.0.2", proto.TunnelLease{Ports: []uint16{20000}}, gamespec.Spec{RequirePortAlign: true, DefaultPorts: []uint16{10999}}); got != "" {
		t.Fatalf("expected empty nft script for aligned ports, got:\n%s", got)
	}

	// Custom game port rewrite -> generates prerouting + postrouting rules
	got := buildNetnsNATScript("wg-dst", "10.66.0.2", proto.TunnelLease{
		Ports:         []uint16{20025},
		PortProtocols: []string{"tcp"},
	}, gamespec.Spec{
		RequirePortAlign: false,
		DefaultPorts:     []uint16{25565},
		Protocol:         "tcp",
	})
	for _, want := range []string{
		`iifname "wg-dst" tcp dport 20025 dnat to 10.66.0.2:25565`,
		`oifname "wg-dst" tcp sport 25565 snat to 10.66.0.2:20025`,
	} {
		if !strings.Contains(got, want) {
			t.Fatalf("missing %q in nft script:\n%s", want, got)
		}
	}
}
