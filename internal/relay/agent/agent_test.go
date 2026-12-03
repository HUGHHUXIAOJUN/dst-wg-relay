package agent

import (
	"context"
	"encoding/json"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"dst-wg-relay/internal/pkg/proto"
	"dst-wg-relay/internal/pkg/pushrpc"
	"dst-wg-relay/internal/relay/nft"
	"dst-wg-relay/internal/relay/qos"
	"dst-wg-relay/internal/relay/traffic"
	"dst-wg-relay/internal/relay/wg"

	"google.golang.org/grpc"
	"google.golang.org/grpc/test/bufconn"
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

func TestResolveRegionMultiSourceFallbackRetryAndTimeout(t *testing.T) {
	// Case 1: primary (ip-api) fails, secondary (ipinfo.io) succeeds immediately.
	failSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Error(w, "upstream busy", http.StatusServiceUnavailable)
	}))
	defer failSrv.Close()

	ipInfoSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_ = json.NewEncoder(w).Encode(map[string]string{
			"ip":      "1.95.127.5",
			"country": "CN",
			"region":  "Guizhou",
			"city":    "Guiyang",
		})
	}))
	defer ipInfoSrv.Close()

	providers := []geoIPProvider{
		{name: "ip-api", urlTemplate: failSrv.URL + "/%s", parse: parseIPAPIResponse},
		{name: "ipinfo", urlTemplate: ipInfoSrv.URL + "/%s", parse: parseIPInfoResponse},
	}
	if got := resolveRegionWithProviders(context.Background(), "auto", "1.95.127.5", false, providers, 0, ipInfoSrv.Client()); got != "CN-Guizhou-Guiyang" {
		t.Fatalf("expected ipinfo fallback CN-Guizhou-Guiyang, got %q", got)
	}

	// Case 2: first round fails on all sources, second round (single retry) succeeds.
	var primaryCalls atomic.Int32
	var fallbackCalls atomic.Int32
	flakyPrimary := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if primaryCalls.Add(1) == 1 {
			http.Error(w, "temporary error", http.StatusBadGateway)
			return
		}
		_ = json.NewEncoder(w).Encode(map[string]string{
			"status":     "success",
			"country":    "中国",
			"regionName": "贵州省",
			"city":       "贵阳",
		})
	}))
	defer flakyPrimary.Close()

	flakyFallback := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		fallbackCalls.Add(1)
		http.Error(w, "temporary error", http.StatusBadGateway)
	}))
	defer flakyFallback.Close()

	retryProviders := []geoIPProvider{
		{name: "ip-api", urlTemplate: flakyPrimary.URL + "/%s", parse: parseIPAPIResponse},
		{name: "ipinfo", urlTemplate: flakyFallback.URL + "/%s", parse: parseIPInfoResponse},
	}
	if got := resolveRegionWithProviders(context.Background(), "auto", "1.95.127.5", false, retryProviders, time.Millisecond, flakyPrimary.Client()); got != "中国-贵州省-贵阳" {
		t.Fatalf("expected retry to resolve 中国-贵州省-贵阳, got %q", got)
	}
	if primaryCalls.Load() != 2 || fallbackCalls.Load() != 1 {
		t.Fatalf("expected 2 primary calls and 1 fallback call before success, got primary=%d fallback=%d", primaryCalls.Load(), fallbackCalls.Load())
	}

	// Case 3: all attempts fail across initial round + single retry -> returns "超时".
	var deadCalls atomic.Int32
	deadSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		deadCalls.Add(1)
		http.Error(w, "down", http.StatusGatewayTimeout)
	}))
	defer deadSrv.Close()

	deadProviders := []geoIPProvider{
		{name: "ip-api", urlTemplate: deadSrv.URL + "/%s", parse: parseIPAPIResponse},
		{name: "ipinfo", urlTemplate: deadSrv.URL + "/%s", parse: parseIPInfoResponse},
	}
	if got := resolveRegionWithProviders(context.Background(), "auto", "1.95.127.5", false, deadProviders, time.Millisecond, deadSrv.Client()); got != "超时" {
		t.Fatalf("expected timeout fallback 超时, got %q", got)
	}
	if deadCalls.Load() != 4 {
		t.Fatalf("expected 4 total calls (2 providers x 2 rounds), got %d", deadCalls.Load())
	}

	// Case 4: hanging providers respect overall context deadline instead of stacking 21s.
	hangSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		select {
		case <-r.Context().Done():
		case <-time.After(2 * time.Second):
		}
	}))
	defer hangSrv.Close()

	hangProviders := []geoIPProvider{
		{name: "ip-api", urlTemplate: hangSrv.URL + "/%s", parse: parseIPAPIResponse},
		{name: "ipinfo", urlTemplate: hangSrv.URL + "/%s", parse: parseIPInfoResponse},
	}
	boundedCtx, cancel := context.WithTimeout(context.Background(), 120*time.Millisecond)
	defer cancel()
	started := time.Now()
	if got := resolveRegionWithProviders(boundedCtx, "auto", "1.95.127.5", false, hangProviders, time.Second, hangSrv.Client()); got != "超时" {
		t.Fatalf("expected bounded deadline fallback 超时, got %q", got)
	}
	if elapsed := time.Since(started); elapsed >= 500*time.Millisecond {
		t.Fatalf("expected total deadline cap under 500ms, took %v", elapsed)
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

func TestComputeWGHandshakeSignal(t *testing.T) {
	t0 := time.Date(2026, 12, 2, 11, 0, 0, 0, time.UTC)
	ag := New(Config{
		Node: proto.NodeRegisterRequest{NodeID: "n1", Name: "N1", Region: "R", PublicIP: "1.2.3.4", WGPort: 51820, WGPublicKey: "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=", TunnelCIDR: "10.66.0.0/16", PortRangeStart: 20000, PortRangeEnd: 20100, MaxTunnels: 10},
	}, wg.NewDryRunManager(nil), nft.NewDryRunManager(nft.Config{TableName: "t", PublicIface: "eth0", WGIface: "wg0"}, nil), qos.NewDryRunManager(nil))

	if sig := ag.computeWGHandshakeSignal(nil, nil, t0); sig != nil {
		t.Fatalf("expected nil handshake signal before any tunnel, got %v", *sig)
	}

	tuns := []proto.TunnelLease{{ID: "t1", ClientPublicKey: "pk1", CreatedAt: t0}}
	// Before 25s threshold -> still nil.
	if sig := ag.computeWGHandshakeSignal(tuns, map[string]wg.PeerStats{"pk1": {}}, t0.Add(10*time.Second)); sig != nil {
		t.Fatalf("expected nil before threshold, got %v", *sig)
	}
	// After 25s with zero LatestHandshake -> false (suspected security group block).
	if sig := ag.computeWGHandshakeSignal(tuns, map[string]wg.PeerStats{"pk1": {}}, t0.Add(30*time.Second)); sig == nil || *sig {
		t.Fatalf("expected false after stalled handshake threshold, got %v", sig)
	}
	// Once a peer handshakes, signal becomes true and stays true.
	if sig := ag.computeWGHandshakeSignal(tuns, map[string]wg.PeerStats{"pk1": {LatestHandshake: t0.Add(31 * time.Second)}}, t0.Add(32*time.Second)); sig == nil || !*sig {
		t.Fatalf("expected true once handshake seen, got %v", sig)
	}
	if sig := ag.computeWGHandshakeSignal(nil, nil, t0.Add(40*time.Second)); sig == nil || !*sig {
		t.Fatalf("expected true sticky once verified, got %v", sig)
	}
}

type agentTestPushHandler struct {
	hub *pushrpc.Hub
}

func (h agentTestPushHandler) SubscribeNodeEvents(req *pushrpc.NodeSubscribeRequest, stream grpc.ServerStream) error {
	ch, unsub := h.hub.Subscribe(req.NodeID, req.InstanceID)
	defer unsub()
	for {
		select {
		case <-stream.Context().Done():
			return nil
		case ev := <-ch:
			if err := stream.SendMsg(&ev); err != nil {
				return err
			}
			if ev.Type == pushrpc.EventNodeReleased {
				return nil
			}
		}
	}
}

func TestAgentGRPCPushImmediateSyncAndRelease(t *testing.T) {
	hub := pushrpc.NewHub()
	lis := bufconn.Listen(1024 * 1024)
	grpcSrv := pushrpc.NewServer(agentTestPushHandler{hub: hub})
	go func() { _ = grpcSrv.Serve(lis) }()
	defer grpcSrv.Stop()

	var tunnelPresent atomic.Bool
	ctrlSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/api/v1/nodes/register":
			_ = json.NewEncoder(w).Encode(proto.NodeRecord{NodeID: "n1", Online: true})
		case "/api/v1/nodes/n1/heartbeat":
			_ = json.NewEncoder(w).Encode(proto.NodeRecord{NodeID: "n1", Online: true})
		case "/api/v1/nodes/n1/snapshot":
			var tuns []proto.TunnelLease
			if tunnelPresent.Load() {
				tuns = []proto.TunnelLease{{
					ID:              "tun_push",
					ClientPublicKey: "BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB=",
					ClientWGIP:      "10.66.0.2",
					Ports:           []uint16{20000},
					CreatedAt:       time.Now().UTC(),
				}}
			}
			_ = json.NewEncoder(w).Encode(proto.NodeSnapshotResponse{
				Node:    proto.NodeRecord{NodeID: "n1", Online: true},
				Tunnels: tuns,
			})
		}
	}))
	defer ctrlSrv.Close()

	var released atomic.Bool
	ag := New(Config{
		ControlURL:      ctrlSrv.URL,
		EnrollToken:     "tok",
		NodeToken:       "ntk_1",
		Node:            proto.NodeRegisterRequest{NodeID: "n1", InstanceID: "inst_1", Name: "N1", Region: "R", PublicIP: "1.2.3.4", WGPort: 51820, WGPublicKey: "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=", TunnelCIDR: "10.66.0.0/16", PortRangeStart: 20000, PortRangeEnd: 20100, MaxTunnels: 10},
		SyncInterval:    10 * time.Minute, // Long polling fallback proves gRPC push triggers instant wakeup!
		EnableGRPCPush:  true,
		GRPCDialOpts:    []grpc.DialOption{grpc.WithContextDialer(func(ctx context.Context, _ string) (net.Conn, error) { return lis.DialContext(ctx) })},
		OnReleased:      func() { released.Store(true) },
		ProbeListenAddr: "",
	}, wg.NewDryRunManager(nil), nft.NewDryRunManager(nft.Config{TableName: "t", PublicIface: "eth0", WGIface: "wg0"}, nil), qos.NewDryRunManager(nil))

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	runErr := make(chan error, 1)
	go func() { runErr <- ag.Run(ctx) }()

	// Wait briefly until subscriber connects, then flip tunnelPresent & push EventSync!
	time.Sleep(120 * time.Millisecond)
	tunnelPresent.Store(true)
	hub.Publish(pushrpc.NodePushEvent{Type: pushrpc.EventSync, NodeID: "n1", InstanceID: "inst_1"})

	deadline := time.Now().Add(2 * time.Second)
	synced := false
	for time.Now().Before(deadline) {
		if ag.StatusSnapshot().ActiveTunnels == 1 {
			synced = true
			break
		}
		time.Sleep(20 * time.Millisecond)
	}
	if !synced {
		t.Fatalf("expected instant gRPC EventSync to reconcile ActiveTunnels=1 before 10m poll")
	}

	// Push EventNodeReleased -> agent must immediately exit cleanly and call OnReleased.
	hub.Publish(pushrpc.NodePushEvent{Type: pushrpc.EventNodeReleased, NodeID: "n1", InstanceID: "inst_1"})
	select {
	case err := <-runErr:
		if err != nil {
			t.Fatalf("expected clean exit on EventNodeReleased, got %v", err)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("agent did not exit promptly after EventNodeReleased push")
	}
	if !released.Load() {
		t.Fatal("expected OnReleased callback on EventNodeReleased push")
	}
}

type recordingQoSManager struct {
	mu    sync.Mutex
	rates []int
}

func (r *recordingQoSManager) SyncPeerLimits(_ context.Context, _ []string, rateMbps int) error {
	r.mu.Lock()
	r.rates = append(r.rates, rateMbps)
	r.mu.Unlock()
	return nil
}

func TestAgentDisableQoSRateZero(t *testing.T) {
	var registeredRate int
	ctrlSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/api/v1/nodes/register":
			var req proto.NodeRegisterRequest
			_ = json.NewDecoder(r.Body).Decode(&req)
			registeredRate = req.RateLimitMbps
			_ = json.NewEncoder(w).Encode(proto.NodeRecord{NodeID: "n1", Online: true, RateLimitMbps: req.RateLimitMbps})
		case "/api/v1/nodes/n1/heartbeat":
			_ = json.NewEncoder(w).Encode(proto.NodeRecord{NodeID: "n1", Online: true})
		case "/api/v1/nodes/n1/snapshot":
			_ = json.NewEncoder(w).Encode(proto.NodeSnapshotResponse{
				Node: proto.NodeRecord{NodeID: "n1", Online: true},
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

	recQoS := &recordingQoSManager{}
	agZero := New(Config{
		ControlURL:  ctrlSrv.URL,
		EnrollToken: "tok",
		Node:        proto.NodeRegisterRequest{NodeID: "n1", Name: "N1", Region: "R", PublicIP: "1.2.3.4", WGPort: 51820, WGPublicKey: "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=", TunnelCIDR: "10.66.0.0/16", PortRangeStart: 20000, PortRangeEnd: 20100, MaxTunnels: 10},
		DisableQoS:  true,
	}, wg.NewDryRunManager(nil), nft.NewDryRunManager(nft.Config{TableName: "t", PublicIface: "eth0", WGIface: "wg0"}, nil), recQoS)

	if err := agZero.reconcileAt(context.Background(), time.Now().UTC()); err != nil {
		t.Fatalf("reconcileAt failed: %v", err)
	}
	if registeredRate != 0 || agZero.StatusSnapshot().RateLimitMbps != 0 {
		t.Fatalf("expected RateLimitMbps=0 when DisableQoS=true, got registered=%d status=%d", registeredRate, agZero.StatusSnapshot().RateLimitMbps)
	}
	recQoS.mu.Lock()
	defer recQoS.mu.Unlock()
	if len(recQoS.rates) != 1 || recQoS.rates[0] != 0 {
		t.Fatalf("expected SyncPeerLimits called with rateMbps=0, got %v", recQoS.rates)
	}

	// Default zero-value PeerRateMbps without DisableQoS preserves 10 Mbps default.
	agDefault := New(Config{
		Node: proto.NodeRegisterRequest{NodeID: "n1", Name: "N1", Region: "R", PublicIP: "1.2.3.4", WGPort: 51820, WGPublicKey: "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=", TunnelCIDR: "10.66.0.0/16", PortRangeStart: 20000, PortRangeEnd: 20100, MaxTunnels: 10},
	}, nil, nil, nil)
	if agDefault.StatusSnapshot().RateLimitMbps != 10 {
		t.Fatalf("expected default RateLimitMbps=10, got %d", agDefault.StatusSnapshot().RateLimitMbps)
	}
}

type fakeHostFWManager struct {
	nft.DryRunManager
	mu       sync.Mutex
	warnings []string
	cleaned  bool
}

func (f *fakeHostFWManager) EnsureHostForward(_ context.Context) nft.HostFirewallReport {
	f.mu.Lock()
	defer f.mu.Unlock()
	return nft.HostFirewallReport{
		Warnings: append([]string(nil), f.warnings...),
	}
}

func (f *fakeHostFWManager) CleanupHostForward(_ context.Context) {
	f.mu.Lock()
	f.cleaned = true
	f.mu.Unlock()
}

func TestHostFirewallDiagnosticsReportedAndCleared(t *testing.T) {
	var (
		mu          sync.Mutex
		gotCheckOK  *bool
		gotWarnings []string
	)
	ctrlSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.Method == http.MethodPost && r.URL.Path == "/api/v1/nodes/register":
			_ = json.NewEncoder(w).Encode(proto.NodeRecord{NodeID: "n1", Online: true})
		case r.Method == http.MethodPost && r.URL.Path == "/api/v1/nodes/n1/heartbeat":
			var req proto.NodeHeartbeatRequest
			_ = json.NewDecoder(r.Body).Decode(&req)
			mu.Lock()
			gotCheckOK = req.HostCheckOK
			gotWarnings = append([]string(nil), req.HostWarnings...)
			mu.Unlock()
			_ = json.NewEncoder(w).Encode(proto.NodeRecord{NodeID: "n1", Online: true})
		case r.Method == http.MethodGet && r.URL.Path == "/api/v1/nodes/n1/snapshot":
			_ = json.NewEncoder(w).Encode(proto.NodeSnapshotResponse{Node: proto.NodeRecord{NodeID: "n1", Online: true}})
		}
	}))
	defer ctrlSrv.Close()

	fwMgr := &fakeHostFWManager{
		DryRunManager: *nft.NewDryRunManager(nft.Config{TableName: "t", PublicIface: "ens3", WGIface: "wg0"}, nil),
		warnings:      []string{"本机 FORWARD 链拦截了 wg0<->ens3 转发流量"},
	}
	ag := New(Config{
		ControlURL:  ctrlSrv.URL,
		EnrollToken: "tok",
		Node:        proto.NodeRegisterRequest{NodeID: "n1", Name: "N1", Region: "R", PublicIP: "1.2.3.4", WGPort: 51820, WGPublicKey: "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=", TunnelCIDR: "10.66.0.0/16", PortRangeStart: 20000, PortRangeEnd: 20100, MaxTunnels: 10},
	}, wg.NewDryRunManager(nil), fwMgr, qos.NewDryRunManager(nil))

	t0 := time.Date(2026, 12, 3, 9, 0, 0, 0, time.UTC)
	if err := ag.reconcileAt(context.Background(), t0); err != nil {
		t.Fatalf("first reconcileAt: %v", err)
	}
	mu.Lock()
	if gotCheckOK == nil || *gotCheckOK || len(gotWarnings) != 1 {
		mu.Unlock()
		t.Fatalf("expected HostCheckOK=false and 1 warning, got ok=%v warnings=%v", gotCheckOK, gotWarnings)
	}
	mu.Unlock()
	if st := ag.StatusSnapshot(); len(st.HostWarnings) != 1 {
		t.Fatalf("expected StatusSnapshot HostWarnings populated, got %+v", st)
	}

	fwMgr.mu.Lock()
	fwMgr.warnings = nil
	fwMgr.mu.Unlock()

	if err := ag.reconcileAt(context.Background(), t0.Add(hostFirewallCheckInterval+time.Second)); err != nil {
		t.Fatalf("second reconcileAt: %v", err)
	}
	mu.Lock()
	if gotCheckOK == nil || !*gotCheckOK || len(gotWarnings) != 0 {
		mu.Unlock()
		t.Fatalf("expected HostCheckOK=true and empty warnings, got ok=%v warnings=%v", gotCheckOK, gotWarnings)
	}
	mu.Unlock()
}
