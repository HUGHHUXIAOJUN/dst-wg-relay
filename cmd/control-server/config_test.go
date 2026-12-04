package main

import (
	"flag"
	"os"
	"path/filepath"
	"testing"
	"time"
)

func TestControlConfigLoadAndPrecedence(t *testing.T) {
	t.Setenv("DWR_LISTEN", "")
	t.Setenv("DWR_ADMIN_TOKEN", "")
	t.Setenv("DWR_TRUST_PROXY", "")
	t.Setenv("DWR_REACHABILITY_PROBE", "")

	tmp := t.TempDir()
	cfgPath := filepath.Join(tmp, "control-server.json")
	raw := `{
		"listen": ":18088",
		"data": "/var/lib/dst-wg-relay/control.db",
		"admin_token": "secret-tok",
		"web_dir": "/opt/dst-wg-relay/web-dist",
		"trust_proxy": true,
		"reachability_probe": false,
		"lease_ttl": "5m",
		"max_tunnels_per_user": 4
	}`
	if err := os.WriteFile(cfgPath, []byte(raw), 0o600); err != nil {
		t.Fatal(err)
	}

	cfg, _, err := loadControlConfig(cfgPath)
	if err != nil {
		t.Fatalf("loadControlConfig: %v", err)
	}

	fs := flag.NewFlagSet("control", flag.ContinueOnError)
	refs := controlFlagRefs{
		listen:            fs.String("listen", ":8080", ""),
		grpcListen:        fs.String("grpc-listen", "", ""),
		dataPath:          fs.String("data", "./data/control.db", ""),
		migrateJSON:       fs.String("migrate-json", "", ""),
		adminToken:        fs.String("admin-token", "dev-admin-secret", ""),
		webDir:            fs.String("web-dir", "./web/portal/dist", ""),
		trustProxy:        fs.Bool("trust-proxy", false, ""),
		reachabilityProbe: fs.Bool("reachability-probe", true, ""),
		leaseTTL:          fs.Duration("lease-ttl", 3*time.Minute, ""),
		nodeOfflineAfter:  fs.Duration("node-offline-after", 90*time.Second, ""),
		nodeEvictAfter:    fs.Duration("node-evict-after", 10*time.Minute, ""),
		maxPerUser:        fs.Int("max-tunnels-per-user", 2, ""),
		maxPerIP:          fs.Int("max-tunnels-per-ip", 2, ""),
	}
	if err := fs.Parse([]string{"--listen", ":9080"}); err != nil {
		t.Fatal(err)
	}
	if err := applyControlConfig(fs, &cfg, refs); err != nil {
		t.Fatalf("applyControlConfig: %v", err)
	}
	if *refs.listen != ":9080" || *refs.adminToken != "secret-tok" || !*refs.trustProxy || *refs.reachabilityProbe || *refs.leaseTTL != 5*time.Minute || *refs.maxPerUser != 4 {
		t.Fatalf("unexpected resolved control values: listen=%q tok=%q proxy=%v probe=%v ttl=%v max=%d",
			*refs.listen, *refs.adminToken, *refs.trustProxy, *refs.reachabilityProbe, *refs.leaseTTL, *refs.maxPerUser)
	}

	// Verify DWR_TRUST_PROXY / DWR_REACHABILITY_PROBE env vars override JSON defaults.
	t.Setenv("DWR_TRUST_PROXY", "false")
	t.Setenv("DWR_REACHABILITY_PROBE", "true")
	fs2 := flag.NewFlagSet("control-env", flag.ContinueOnError)
	refs2 := controlFlagRefs{
		listen:            fs2.String("listen", ":8080", ""),
		grpcListen:        fs2.String("grpc-listen", "", ""),
		dataPath:          fs2.String("data", "./data/control.db", ""),
		migrateJSON:       fs2.String("migrate-json", "", ""),
		adminToken:        fs2.String("admin-token", "dev-admin-secret", ""),
		webDir:            fs2.String("web-dir", "./web/portal/dist", ""),
		trustProxy:        fs2.Bool("trust-proxy", false, ""),
		reachabilityProbe: fs2.Bool("reachability-probe", true, ""),
		leaseTTL:          fs2.Duration("lease-ttl", 3*time.Minute, ""),
		nodeOfflineAfter:  fs2.Duration("node-offline-after", 90*time.Second, ""),
		nodeEvictAfter:    fs2.Duration("node-evict-after", 10*time.Minute, ""),
		maxPerUser:        fs2.Int("max-tunnels-per-user", 2, ""),
		maxPerIP:          fs2.Int("max-tunnels-per-ip", 2, ""),
	}
	if err := applyControlConfig(fs2, &cfg, refs2); err != nil {
		t.Fatalf("applyControlConfig env: %v", err)
	}
	if *refs2.trustProxy || !*refs2.reachabilityProbe {
		t.Fatalf("expected env vars to override JSON bools, got proxy=%v probe=%v", *refs2.trustProxy, *refs2.reachabilityProbe)
	}
}
