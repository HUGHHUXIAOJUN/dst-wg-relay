package agent

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"dst-wg-relay/internal/pkg/proto"
	"dst-wg-relay/internal/relay/nft"
	"dst-wg-relay/internal/relay/qos"
	"dst-wg-relay/internal/relay/traffic"
	"dst-wg-relay/internal/relay/wg"
)

func TestResolveRegionAutoAndManual(t *testing.T) {
	if got := ResolveRegion(context.Background(), "广州BGP", "1.95.127.5", false, nil); got != "广州BGP" {
		t.Fatalf("expected manual region preserved, got %q", got)
	}
	if got := ResolveRegion(context.Background(), "auto", "203.0.113.10", true, nil); got != "Local-Test" {
		t.Fatalf("expected dry-run IP fallback Local-Test, got %q", got)
	}

	geoSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_ = json.NewEncoder(w).Encode(map[string]string{
			"status":     "success",
			"country":    "中国",
			"regionName": "广东",
			"city":       "广州",
		})
	}))
	defer geoSrv.Close()

	got := resolveRegionWithTemplate(context.Background(), "auto", "1.95.127.5", false, geoSrv.URL+"/%s", geoSrv.Client())
	if got != "中国-广东-广州" {
		t.Fatalf("expected GeoIP region 中国-广东-广州, got %q", got)
	}
}

func TestTemplateLoaderPerNodeIsolationAndOnlineFallback(t *testing.T) {
	dir := t.TempDir()
	filePath := filepath.Join(dir, "custom.json")
	if err := os.WriteFile(filePath, []byte(`{
		"note": "仅节点A支持",
		"games": [
			{"id": "dst", "name": "hack", "allowed_domain_suffixes": [".hack.com"]},
			{"id": "mc", "name": "Minecraft", "process_names": ["javaw.exe"], "allowed_domain_suffixes": [".mojang.com"], "allowed_cidrs": ["1.2.3.4"]}
		]
	}`), 0o644); err != nil {
		t.Fatal(err)
	}

	var serveOK atomic.Bool
	serveOK.Store(true)
	remoteSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if !serveOK.Load() {
			w.WriteHeader(http.StatusBadGateway)
			return
		}
		_ = json.NewEncoder(w).Encode(map[string]any{
			"note": "在线放行说明",
			"games": []map[string]any{
				{
					"id":                      "terraria",
					"name":                    "Terraria",
					"process_names":           []string{"TerrariaServer.exe"},
					"allowed_domain_suffixes": []string{".terraria.org"},
					"allowed_cidrs":           []string{"5.6.7.0/24"},
				},
			},
		})
	}))
	defer remoteSrv.Close()

	loader := NewTemplateLoader(filePath, remoteSrv.URL, "", 10*time.Minute, nil)
	t0 := time.Date(2026, 12, 2, 1, 0, 0, 0, time.UTC)
	if changed := loader.Reload(context.Background(), t0, true); !changed {
		t.Fatalf("expected initial reload to report changes")
	}

	enabled, note, custom, cidrs := loader.Snapshot()
	if !enabled || len(custom) != 2 || len(cidrs) != 2 {
		t.Fatalf("unexpected snapshot: enabled=%v custom=%d cidrs=%v", enabled, len(custom), cidrs)
	}
	if note != "仅节点A支持；在线放行说明" {
		t.Fatalf("unexpected combined note: %q", note)
	}
	if !loader.MatchDomain("authserver.mojang.com") || !loader.MatchDomain("lobby-v2.klei.com") || loader.MatchDomain("hack.com") {
		t.Fatalf("domain matcher must allow built-in + custom without allowing built-in override")
	}

	// Online fetch failure should gracefully preserve cached online templates.
	serveOK.Store(false)
	loader.Reload(context.Background(), t0.Add(15*time.Minute), true)
	_, _, customAfterFail, _ := loader.Snapshot()
	if len(customAfterFail) != 2 {
		t.Fatalf("expected cached online template preserved across transient error, got %d", len(customAfterFail))
	}
}

func TestDetectStaleTunnelsIdleVsClientOffline(t *testing.T) {
	t0 := time.Date(2026, 12, 2, 1, 0, 0, 0, time.UTC)
	tuns := []proto.TunnelLease{
		{ID: "tun_alive_idle", ClientPublicKey: "pk_idle", CreatedAt: t0},
		{ID: "tun_active", ClientPublicKey: "pk_active", CreatedAt: t0},
		{ID: "tun_exited", ClientPublicKey: "pk_exited", CreatedAt: t0},
	}

	// 1. Default IdleTimeout=0 ("never"): idle client with fresh WG keepalive handshake must NEVER be kicked,
	// while an exited client whose handshake stalled beyond 3m MUST be evicted.
	agNever := New(Config{
		Node:             proto.NodeRegisterRequest{NodeID: "n1", Name: "N1", Region: "R", PublicIP: "1.2.3.4", WGPort: 51820, WGPublicKey: "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=", TunnelCIDR: "10.66.0.0/16", PortRangeStart: 20000, PortRangeEnd: 20100, MaxTunnels: 10},
		ClientOfflineTTL: 3 * time.Minute,
		IdleTimeout:      0,
	}, nil, nil, nil)

	statsAt5m := map[string]wg.PeerStats{
		"pk_idle":   {PublicKey: "pk_idle", LatestHandshake: t0.Add(4*time.Minute + 50*time.Second), RxBytes: 0, TxBytes: 0},
		"pk_active": {PublicKey: "pk_active", LatestHandshake: t0.Add(5 * time.Minute), RxBytes: 50000, TxBytes: 50000},
		"pk_exited": {PublicKey: "pk_exited", LatestHandshake: t0.Add(1 * time.Minute), RxBytes: 1000, TxBytes: 1000},
	}
	stale := agNever.detectStaleTunnels(tuns, statsAt5m, t0.Add(5*time.Minute))
	if len(stale) != 1 || stale[0] != "tun_exited" {
		t.Fatalf("IdleTimeout=0 should evict only exited client tun_exited, got %v", stale)
	}

	// 2. IdleTimeout=10m: alive client with zero/keepalive-only byte deltas gets evicted after 10m,
	// while client with active data traffic stays alive.
	ag10m := New(Config{
		Node:             proto.NodeRegisterRequest{NodeID: "n1", Name: "N1", Region: "R", PublicIP: "1.2.3.4", WGPort: 51820, WGPublicKey: "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=", TunnelCIDR: "10.66.0.0/16", PortRangeStart: 20000, PortRangeEnd: 20100, MaxTunnels: 10},
		ClientOfflineTTL: 3 * time.Minute,
		IdleTimeout:      10 * time.Minute,
	}, nil, nil, nil)

	activeTwo := tuns[:2]
	// Initial seed at t0.
	if got := ag10m.detectStaleTunnels(activeTwo, map[string]wg.PeerStats{
		"pk_idle":   {LatestHandshake: t0, RxBytes: 1000, TxBytes: 1000},
		"pk_active": {LatestHandshake: t0, RxBytes: 1000, TxBytes: 1000},
	}, t0); len(got) != 0 {
		t.Fatalf("unexpected stale at t0: %v", got)
	}
	// At +11m: pk_idle only accumulated +100 bytes (keepalive/ICMP noise < 512B), pk_active grew by +10000B.
	got11m := ag10m.detectStaleTunnels(activeTwo, map[string]wg.PeerStats{
		"pk_idle":   {LatestHandshake: t0.Add(10*time.Minute + 50*time.Second), RxBytes: 1050, TxBytes: 1050},
		"pk_active": {LatestHandshake: t0.Add(10*time.Minute + 50*time.Second), RxBytes: 6000, TxBytes: 6000},
	}, t0.Add(11*time.Minute))
	if len(got11m) != 1 || got11m[0] != "tun_alive_idle" {
		t.Fatalf("IdleTimeout=10m should evict only idle room, got %v", got11m)
	}
}

func TestAgentTrafficLimitCutOffAndControlReset(t *testing.T) {
	var rawRx atomic.Uint64
	rawRx.Store(1000)
	tr, err := traffic.New(traffic.Config{
		Mode:              traffic.ModeProc,
		Interface:         "eth0",
		MonthlyLimitBytes: 5000,
		ProcReader: func() ([]byte, error) {
			return []byte(fmt.Sprintf("  eth0: %d 1 0 0 0 0 0 0 0 0 0 0 0 0 0 0\n", rawRx.Load())), nil
		},
	})
	if err != nil {
		t.Fatal(err)
	}

	var mu sync.Mutex
	var resetSeq uint64
	var lastExceeded bool
	var appliedSeqFromAgent uint64

	ctrlSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/api/v1/nodes/n1/register":
			_ = json.NewEncoder(w).Encode(proto.NodeRecord{NodeID: "n1", Online: true})
		case "/api/v1/nodes/n1/heartbeat":
			var hb proto.NodeHeartbeatRequest
			_ = json.NewDecoder(r.Body).Decode(&hb)
			mu.Lock()
			lastExceeded = hb.TrafficExceeded
			appliedSeqFromAgent = hb.AppliedTrafficResetSeq
			seq := resetSeq
			mu.Unlock()
			_ = json.NewEncoder(w).Encode(proto.NodeRecord{NodeID: "n1", Online: true, TrafficResetSeq: seq})
		case "/api/v1/nodes/n1/snapshot":
			_ = json.NewEncoder(w).Encode(proto.NodeSnapshotResponse{
				Node: proto.NodeRecord{NodeID: "n1", Online: true, TrafficResetSeq: resetSeq},
				Tunnels: []proto.TunnelLease{{
					ID:              "tun_1",
					ClientPublicKey: "BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB=",
					ClientWGIP:      "10.66.0.2",
					Ports:           []uint16{20000},
					CreatedAt:       time.Now().UTC(),
				}},
			})
		}
	}))
	defer ctrlSrv.Close()

	wgMgr := wg.NewDryRunManager(nil)
	nftMgr := nft.NewDryRunManager(nft.Config{TableName: "t", PublicIface: "eth0", WGIface: "wg0"}, nil)
	qosMgr := qos.NewDryRunManager(nil)

	ag := New(Config{
		ControlURL:     ctrlSrv.URL,
		EnrollToken:    "tok",
		Node:           proto.NodeRegisterRequest{NodeID: "n1", Name: "N1", Region: "R", PublicIP: "1.2.3.4", WGPort: 51820, WGPublicKey: "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=", TunnelCIDR: "10.66.0.0/16", PortRangeStart: 20000, PortRangeEnd: 20100, MaxTunnels: 10},
		TrafficTracker: tr,
	}, wgMgr, nftMgr, qosMgr)

	// 1. Initial reconcile -> normal, adds peer tun_1.
	t0 := time.Date(2026, 12, 2, 10, 0, 0, 0, time.UTC)
	if err := ag.reconcileAt(context.Background(), t0); err != nil {
		t.Fatalf("initial reconcileAt failed: %v", err)
	}
	if st := ag.StatusSnapshot(); st.ActiveTunnels != 1 || st.TrafficExceeded {
		t.Fatalf("expected 1 active tunnel before breach, got %+v", st)
	}

	// 2. Exceed monthly traffic limit -> must flush data plane & report TrafficExceeded=true.
	rawRx.Store(8000)
	if err := ag.reconcileAt(context.Background(), t0.Add(10*time.Second)); err != nil {
		t.Fatalf("breach reconcileAt failed: %v", err)
	}
	if st := ag.StatusSnapshot(); st.ActiveTunnels != 0 || !st.TrafficExceeded {
		t.Fatalf("expected 0 active tunnels and TrafficExceeded=true, got %+v", st)
	}
	mu.Lock()
	if !lastExceeded {
		mu.Unlock()
		t.Fatalf("expected agent heartbeat to report TrafficExceeded=true")
	}
	// 3. Control plane schedules a traffic reset (resetSeq = 1).
	resetSeq = 1
	mu.Unlock()

	if err := ag.reconcileAt(context.Background(), t0.Add(20*time.Second)); err != nil {
		t.Fatalf("reset reconcileAt failed: %v", err)
	}
	if st := ag.StatusSnapshot(); st.TrafficExceeded {
		t.Fatalf("expected TrafficExceeded cleared after reset, got %+v", st)
	}
	mu.Lock()
	defer mu.Unlock()
	if appliedSeqFromAgent != 1 || lastExceeded {
		t.Fatalf("expected agent to ack reset_seq=1 and exceeded=false, got seq=%d exceeded=%v", appliedSeqFromAgent, lastExceeded)
	}
}
