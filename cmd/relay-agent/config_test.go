package main

import (
	"flag"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestResolveRelayConfigPathInstanceAndFallback(t *testing.T) {
	tmp := t.TempDir()
	exeDir := filepath.Join(tmp, "opt")
	workDir := filepath.Join(tmp, "work")
	if err := os.MkdirAll(exeDir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(workDir, 0o755); err != nil {
		t.Fatal(err)
	}
	exePath := filepath.Join(exeDir, "relay-agent")
	defExe := filepath.Join(exeDir, "relay-agent.json")
	instWork := filepath.Join(workDir, "relay-agent-panel2.json")

	if err := os.WriteFile(defExe, []byte(`{"node_id":"relay-01"}`), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(instWork, []byte(`{"node_id":"relay-02"}`), 0o600); err != nil {
		t.Fatal(err)
	}

	// No instance -> picks relay-agent.json beside exe
	got, ok, err := resolveRelayConfigPath("", "", exePath, workDir)
	if err != nil || !ok || got != defExe {
		t.Fatalf("expected %q, got %q %v %v", defExe, got, ok, err)
	}
	// Instance "panel2" -> prefers relay-agent-panel2.json in search dirs before generic relay-agent.json
	got, ok, err = resolveRelayConfigPath("", "panel2", exePath, workDir)
	if err != nil || !ok || got != instWork {
		t.Fatalf("expected %q, got %q %v %v", instWork, got, ok, err)
	}
}

func TestLoadRelayConfigAndPrecedence(t *testing.T) {
	t.Setenv("DWR_CONTROL_URL", "")
	t.Setenv("DWR_ALLOW_TCP", "")
	t.Setenv("DWR_ENROLL_TOKEN", "")
	t.Setenv("DWR_ADMIN_TOKEN", "")

	tmp := t.TempDir()
	cfgPath := filepath.Join(tmp, "relay-agent.json")
	raw := `{
		"comment": "Huawei Cloud 300G / 3Mbps / 2 rooms",
		"control": "http://127.0.0.1:8080",
		"enroll_token": "tok-from-json",
		"node_id": "relay-01",
		"max_tunnels": 2,
		"rate_mbps": 3,
		"monthly_limit_gb": 300,
		"allow_tcp": true,
		"allow_egress": true,
		"dns_proxy": true,
		"client_offline_ttl": "5m"
	}`
	if err := os.WriteFile(cfgPath, []byte(raw), 0o600); err != nil {
		t.Fatal(err)
	}

	cfg, _, err := loadRelayConfig(cfgPath)
	if err != nil {
		t.Fatalf("loadRelayConfig: %v", err)
	}

	fs := flag.NewFlagSet("run", flag.ContinueOnError)
	refs := relayFlagRefs{
		instance:          fs.String("instance", "", ""),
		nftTable:          fs.String("nft-table", "", ""),
		controlURL:        fs.String("control", "http://127.0.0.1:8080", ""),
		enrollToken:       fs.String("enroll-token", "dev-admin-secret", ""),
		adminToken:        fs.String("admin-token", "", ""),
		stateDir:          fs.String("state-dir", "/tmp/dwr", ""),
		nodeID:            fs.String("node-id", "relay-01", ""),
		nodeName:          fs.String("name", "node", ""),
		region:            fs.String("region", "auto", ""),
		publicIP:          fs.String("public-ip", "203.0.113.10", ""),
		publicIface:       fs.String("public-iface", "eth0", ""),
		wgIface:           fs.String("wg-iface", "wg0", ""),
		wgPort:            fs.Uint("wg-port", 51820, ""),
		wgPubKey:          fs.String("wg-pubkey", "", ""),
		tunnelCIDR:        fs.String("tunnel-cidr", "10.66.0.0/16", ""),
		portStart:         fs.Uint("port-start", 20000, ""),
		portEnd:           fs.Uint("port-end", 21000, ""),
		maxTunnels:        fs.Int("max-tunnels", 100, ""),
		rateMbps:          fs.Int("rate-mbps", 10, ""),
		peerUDPPPS:        fs.Int("peer-udp-pps", 5000, ""),
		peerUDPBurst:      fs.Int("peer-udp-burst", 2000, ""),
		isPrivate:         fs.Bool("private", false, ""),
		allowTCP:          fs.Bool("allow-tcp", false, ""),
		allowEgress:       fs.Bool("allow-egress", false, ""),
		enableDNS:         fs.Bool("dns-proxy", false, ""),
		dnsListen:         fs.String("dns-listen", "", ""),
		upstreamDNS:       fs.String("upstream-dns", "1.1.1.1:53", ""),
		probeListen:       fs.String("probe-listen", ":18080", ""),
		probeURL:          fs.String("probe-url", "", ""),
		udpProbe:          fs.Bool("udp-probe", true, ""),
		grpcPush:          fs.Bool("grpc-push", true, ""),
		grpcAddr:          fs.String("grpc-addr", "", ""),
		syncInterval:      fs.Duration("sync-interval", 5*time.Second, ""),
		idleTimeoutFlag:   fs.String("idle-timeout", "never", ""),
		clientOfflineTTL:  fs.Duration("client-offline-ttl", 3*time.Minute, ""),
		trafficMode:       fs.String("traffic-mode", "auto", ""),
		trafficIface:      fs.String("traffic-iface", "", ""),
		monthlyLimitGB:    fs.Float64("monthly-limit-gb", 0, ""),
		customTmplFile:    fs.String("custom-templates-file", "", ""),
		customTmplURL:     fs.String("custom-templates-url", "", ""),
		customTmplRefresh: fs.Duration("custom-templates-refresh", 10*time.Minute, ""),
		customTmplNote:    fs.String("custom-templates-note", "", ""),
		dryRun:            fs.Bool("dry-run", false, ""),
	}
	if err := fs.Parse([]string{"--rate-mbps", "5"}); err != nil {
		t.Fatal(err)
	}
	if err := applyRelayConfig(fs, &cfg, refs); err != nil {
		t.Fatalf("applyRelayConfig: %v", err)
	}
	if *refs.enrollToken != "tok-from-json" || *refs.maxTunnels != 2 || *refs.rateMbps != 5 || *refs.monthlyLimitGB != 300 || !*refs.allowTCP || !*refs.allowEgress || !*refs.enableDNS || *refs.clientOfflineTTL != 5*time.Minute {
		t.Fatalf("unexpected resolved relay config values: tok=%q max=%d rate=%d limit=%v tcp=%v egress=%v dns=%v ttl=%v",
			*refs.enrollToken, *refs.maxTunnels, *refs.rateMbps, *refs.monthlyLimitGB, *refs.allowTCP, *refs.allowEgress, *refs.enableDNS, *refs.clientOfflineTTL)
	}

	// Typo field rejected strictly
	bad := filepath.Join(tmp, "bad.json")
	if err := os.WriteFile(bad, []byte(`{"rate_mbps_typo": 3}`), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, _, err := loadRelayConfig(bad); err == nil || !strings.Contains(err.Error(), "unknown field") {
		t.Fatalf("expected unknown field error, got %v", err)
	}
}
