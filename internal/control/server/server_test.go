package server

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"dst-wg-relay/internal/control/allocator"
	"dst-wg-relay/internal/control/auth"
	"dst-wg-relay/internal/control/store"
	"dst-wg-relay/internal/pkg/gamespec"
	"dst-wg-relay/internal/pkg/proto"
	"dst-wg-relay/internal/pkg/pushrpc"
	"dst-wg-relay/internal/pkg/wgkey"
)

func TestControlPlaneEndToEndHTTP(t *testing.T) {
	st, err := store.NewJSONStore("")
	if err != nil {
		t.Fatalf("NewJSONStore: %v", err)
	}
	now := time.Date(2026, 12, 1, 10, 0, 0, 0, time.UTC)
	alloc := allocator.New(st, allocator.DefaultConfig())
	authSvc := auth.New(st, "secret-token")
	srv := New(alloc, Options{
		AdminToken: "secret-token",
		Auth:       authSvc,
		NowFn:      func() time.Time { return now },
	})
	ts := httptest.NewServer(srv.Handler())
	defer ts.Close()

	// 1. Register a normal user account and get their EnrollToken
	userRegBody, _ := json.Marshal(proto.AuthRegisterRequest{Username: "alice", Password: "password123"})
	uResp, err := http.Post(ts.URL+"/api/v1/auth/register", "application/json", bytes.NewReader(userRegBody))
	if err != nil {
		t.Fatalf("auth register: %v", err)
	}
	defer uResp.Body.Close()
	if uResp.StatusCode != http.StatusOK {
		t.Fatalf("expected 200 on user register, got %d", uResp.StatusCode)
	}
	var authResp proto.AuthResponse
	if err := json.NewDecoder(uResp.Body).Decode(&authResp); err != nil {
		t.Fatalf("decode authResp: %v", err)
	}

	// 2. Register a public admin node (rejected without token, accepted with admin token)
	nodeKP, _ := wgkey.GenerateKeyPair()
	regBody, _ := json.Marshal(proto.NodeRegisterRequest{
		NodeID:         "hk-1",
		InstanceID:     "inst_hk1",
		Name:           "HK Public Node",
		Region:         "HK",
		PublicIP:       "203.0.113.10",
		WGPort:         51820,
		WGPublicKey:    nodeKP.PublicKey,
		TunnelCIDR:     "10.66.0.0/16",
		PortRangeStart: 20000,
		PortRangeEnd:   20020,
		MaxTunnels:     10,
		RateLimitMbps:  15,
		NodeToken:      "ntk_hk1_secret",
		ProbeURL:       "https://hk-1.example.com/ping",
	})

	resp, err := http.Post(ts.URL+"/api/v1/nodes/register", "application/json", bytes.NewReader(regBody))
	if err != nil {
		t.Fatalf("post register unauth: %v", err)
	}
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("expected 401 without token, got %d", resp.StatusCode)
	}

	req, _ := http.NewRequest(http.MethodPost, ts.URL+"/api/v1/nodes/register", bytes.NewReader(regBody))
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Authorization", "Bearer secret-token")
	resp, err = http.DefaultClient.Do(req)
	if err != nil {
		t.Fatalf("post register auth: %v", err)
	}
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("expected 200 with token, got %d", resp.StatusCode)
	}

	// 3. Alice registers a private node using her EnrollToken
	privKP, _ := wgkey.GenerateKeyPair()
	privBody, _ := json.Marshal(proto.NodeRegisterRequest{
		NodeID:         "alice-priv-1",
		InstanceID:     "inst_ap1",
		Name:           "Alice Home Relay",
		Region:         "SZ",
		PublicIP:       "203.0.113.55",
		WGPort:         51820,
		WGPublicKey:    privKP.PublicKey,
		TunnelCIDR:     "10.67.0.0/24",
		PortRangeStart: 21000,
		PortRangeEnd:   21020,
		MaxTunnels:     4,
		IsPrivate:      true,
		NodeToken:      "ntk_ap1_secret",
	})
	pReq, _ := http.NewRequest(http.MethodPost, ts.URL+"/api/v1/nodes/register", bytes.NewReader(privBody))
	pReq.Header.Set("Content-Type", "application/json")
	pReq.Header.Set("Authorization", "Bearer "+authResp.User.EnrollToken)
	pResp, err := http.DefaultClient.Do(pReq)
	if err != nil {
		t.Fatalf("register private node: %v", err)
	}
	_ = pResp.Body.Close()
	if pResp.StatusCode != http.StatusOK {
		t.Fatalf("expected 200 for enroll token, got %d", pResp.StatusCode)
	}

	// Guest sees only hk-1 (1 node); Alice sees both hk-1 and alice-priv-1 (2 nodes)
	guestNodesHTTP, err := http.Get(ts.URL + "/api/v1/nodes")
	if err != nil {
		t.Fatalf("list guest nodes: %v", err)
	}
	defer guestNodesHTTP.Body.Close()
	if guestNodesHTTP.StatusCode != http.StatusOK {
		t.Fatalf("expected 200 listing guest nodes, got %d", guestNodesHTTP.StatusCode)
	}
	var guestNodes struct {
		Nodes []proto.NodePublicView `json:"nodes"`
	}
	if err := json.NewDecoder(guestNodesHTTP.Body).Decode(&guestNodes); err != nil {
		t.Fatalf("decode guestNodes: %v", err)
	}
	if len(guestNodes.Nodes) != 1 || guestNodes.Nodes[0].NodeID != "hk-1" {
		t.Fatalf("guest should only see hk-1, got %+v", guestNodes.Nodes)
	}

	aliceNodesReq, _ := http.NewRequest(http.MethodGet, ts.URL+"/api/v1/nodes?scope=usable", nil)
	aliceNodesReq.Header.Set("Authorization", "Bearer "+authResp.Token)
	aliceNodesHTTP, err := http.DefaultClient.Do(aliceNodesReq)
	if err != nil {
		t.Fatalf("list alice nodes: %v", err)
	}
	defer aliceNodesHTTP.Body.Close()
	if aliceNodesHTTP.StatusCode != http.StatusOK {
		t.Fatalf("expected 200 listing alice nodes, got %d", aliceNodesHTTP.StatusCode)
	}
	var aliceNodes struct {
		Nodes []proto.NodePublicView `json:"nodes"`
	}
	if err := json.NewDecoder(aliceNodesHTTP.Body).Decode(&aliceNodes); err != nil {
		t.Fatalf("decode aliceNodes: %v", err)
	}
	if len(aliceNodes.Nodes) != 2 {
		t.Fatalf("alice should see public + her private node (2 total), got %+v", aliceNodes.Nodes)
	}

	// 4. Host client allocates 2-shard DST tunnel on public node hk-1 (no user login needed)
	clientKP, _ := wgkey.GenerateKeyPair()
	allocBody, _ := json.Marshal(proto.AllocateTunnelRequest{
		UserID:          "player-1",
		NodeID:          "hk-1",
		GameID:          "dst",
		SessionKey:      "dst:Cluster_1",
		ShardCount:      2,
		ClientPublicKey: clientKP.PublicKey,
	})
	resp, err = http.Post(ts.URL+"/api/v1/tunnels/allocate", "application/json", bytes.NewReader(allocBody))
	if err != nil {
		t.Fatalf("allocate: %v", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("expected 200 on allocate, got %d", resp.StatusCode)
	}
	var allocResp proto.AllocateTunnelResponse
	_ = json.NewDecoder(resp.Body).Decode(&allocResp)
	if allocResp.ControlToken == "" || len(allocResp.Tunnel.Ports) != 2 {
		t.Fatalf("unexpected allocResp: %+v", allocResp)
	}

	// Relay uses its own X-Node-Token to pull snapshot & report latency
	snapReq, _ := http.NewRequest(http.MethodGet, ts.URL+"/api/v1/nodes/hk-1/snapshot", nil)
	snapReq.Header.Set("X-Node-Token", "ntk_hk1_secret")
	snapReq.Header.Set("X-Relay-Instance", "inst_hk1")
	snapHTTP, err := http.DefaultClient.Do(snapReq)
	if err != nil {
		t.Fatalf("snapshot: %v", err)
	}
	defer snapHTTP.Body.Close()
	var snap proto.NodeSnapshotResponse
	_ = json.NewDecoder(snapHTTP.Body).Decode(&snap)
	if len(snap.Tunnels) != 1 || snap.Tunnels[0].ControlToken != "" {
		t.Fatalf("expected 1 sanitized tunnel in snapshot, got %+v", snap.Tunnels)
	}

	// 5. Alice explicitly deletes her private node -> old inst_ap1 gets 410 Gone
	delReq, _ := http.NewRequest(http.MethodDelete, ts.URL+"/api/v1/nodes/alice-priv-1", nil)
	delReq.Header.Set("Authorization", "Bearer "+authResp.Token)
	delHTTP, err := http.DefaultClient.Do(delReq)
	if err != nil {
		t.Fatalf("delete private node: %v", err)
	}
	_ = delHTTP.Body.Close()
	if delHTTP.StatusCode != http.StatusOK {
		t.Fatalf("expected 200 deleting own node, got %d", delHTTP.StatusCode)
	}

	staleSnapReq, _ := http.NewRequest(http.MethodGet, ts.URL+"/api/v1/nodes/alice-priv-1/snapshot", nil)
	staleSnapReq.Header.Set("X-Node-Token", "ntk_ap1_secret")
	staleSnapReq.Header.Set("X-Relay-Instance", "inst_ap1")
	staleSnapHTTP, err := http.DefaultClient.Do(staleSnapReq)
	if err != nil {
		t.Fatalf("stale snapshot: %v", err)
	}
	_ = staleSnapHTTP.Body.Close()
	if staleSnapHTTP.StatusCode != http.StatusGone {
		t.Fatalf("expected 410 Gone for explicitly released node instance, got %d", staleSnapHTTP.StatusCode)
	}
}

func TestPerNodeGamesAndTrafficResetHTTP(t *testing.T) {
	st, _ := store.NewJSONStore("")
	now := time.Date(2026, 12, 2, 3, 0, 0, 0, time.UTC)
	alloc := allocator.New(st, allocator.Config{
		LeaseTTL:          5 * time.Minute,
		NodeOfflineAfter:  time.Minute,
		NodeEvictAfter:    10 * time.Minute,
		MaxTunnelsPerUser: 5,
		MaxTunnelsPerIP:   5,
	})
	authSvc := auth.New(st, "admin-sec")
	srv := New(alloc, Options{AdminToken: "admin-sec", Auth: authSvc, NowFn: func() time.Time { return now }})
	ts := httptest.NewServer(srv.Handler())
	defer ts.Close()

	kp, _ := wgkey.GenerateKeyPair()
	regBody, _ := json.Marshal(proto.NodeRegisterRequest{
		NodeID:                   "gz-1",
		InstanceID:               "inst_gz1",
		Name:                     "GZ Relay",
		Region:                   "广州",
		PublicIP:                 "203.0.113.10",
		WGPort:                   51820,
		WGPublicKey:              kp.PublicKey,
		TunnelCIDR:               "10.66.0.0/24",
		PortRangeStart:           20000,
		PortRangeEnd:             20010,
		MaxTunnels:               5,
		MonthlyTrafficLimitBytes: 1000,
		CustomTemplatesEnabled:   true,
		CustomTemplatesNote:      "支持自定义MC",
		CustomGames:              []gamespec.Spec{{ID: "mc", Name: "Minecraft", ProcessNames: []string{"javaw.exe"}, DefaultShardCount: 1, MaxShardCount: 2}},
	})
	regReq, _ := http.NewRequest(http.MethodPost, ts.URL+"/api/v1/nodes/register", bytes.NewReader(regBody))
	regReq.Header.Set("Content-Type", "application/json")
	regReq.Header.Set("Authorization", "Bearer admin-sec")
	regResp, err := http.DefaultClient.Do(regReq)
	if err != nil || regResp.StatusCode != http.StatusOK {
		t.Fatalf("register failed: err=%v resp=%v", err, regResp)
	}
	_ = regResp.Body.Close()

	// Default /games shows only built-ins (2); ?node_id=gz-1 shows built-ins + mc (3).
	defResp, _ := http.Get(ts.URL + "/api/v1/games")
	var defOut struct {
		Games []gamespec.Spec `json:"games"`
	}
	_ = json.NewDecoder(defResp.Body).Decode(&defOut)
	_ = defResp.Body.Close()
	if len(defOut.Games) != 2 {
		t.Fatalf("expected 2 default games, got %d", len(defOut.Games))
	}

	nodeGamesResp, _ := http.Get(ts.URL + "/api/v1/games?node_id=gz-1")
	var nodeGamesOut struct {
		Games                  []gamespec.Spec `json:"games"`
		CustomGames            []gamespec.Spec `json:"custom_games"`
		CustomTemplatesEnabled bool            `json:"custom_templates_enabled"`
		CustomTemplatesNote    string          `json:"custom_templates_note"`
	}
	_ = json.NewDecoder(nodeGamesResp.Body).Decode(&nodeGamesOut)
	_ = nodeGamesResp.Body.Close()
	if !nodeGamesOut.CustomTemplatesEnabled || len(nodeGamesOut.Games) != 3 || len(nodeGamesOut.CustomGames) != 1 || nodeGamesOut.CustomTemplatesNote != "支持自定义MC" {
		t.Fatalf("unexpected /games?node_id=gz-1 response: %+v", nodeGamesOut)
	}

	// Report traffic exceeded -> allocate returns 409 traffic_exceeded -> unauth reset returns 401 -> admin reset returns 200.
	hbBody, _ := json.Marshal(proto.NodeHeartbeatRequest{InstanceID: "inst_gz1", TrafficExceeded: true})
	hbReq, _ := http.NewRequest(http.MethodPost, ts.URL+"/api/v1/nodes/gz-1/heartbeat", bytes.NewReader(hbBody))
	hbReq.Header.Set("Content-Type", "application/json")
	hbReq.Header.Set("Authorization", "Bearer admin-sec")
	hbHTTP, _ := http.DefaultClient.Do(hbReq)
	_ = hbHTTP.Body.Close()

	cKP, _ := wgkey.GenerateKeyPair()
	allocBody, _ := json.Marshal(proto.AllocateTunnelRequest{UserID: "u1", NodeID: "gz-1", GameID: "mc", ClientPublicKey: cKP.PublicKey})
	allocResp, _ := http.Post(ts.URL+"/api/v1/tunnels/allocate", "application/json", bytes.NewReader(allocBody))
	_ = allocResp.Body.Close()
	if allocResp.StatusCode != http.StatusConflict {
		t.Fatalf("expected 409 Conflict on traffic exceeded node, got %d", allocResp.StatusCode)
	}

	unauthReset, _ := http.Post(ts.URL+"/api/v1/nodes/gz-1/reset-traffic", "application/json", nil)
	_ = unauthReset.Body.Close()
	if unauthReset.StatusCode != http.StatusUnauthorized {
		t.Fatalf("expected 401 on unauthenticated reset-traffic, got %d", unauthReset.StatusCode)
	}

	admResetReq, _ := http.NewRequest(http.MethodPost, ts.URL+"/api/v1/nodes/gz-1/reset-traffic", nil)
	admResetReq.Header.Set("Authorization", "Bearer admin-sec")
	admResetResp, err := http.DefaultClient.Do(admResetReq)
	if err != nil || admResetResp.StatusCode != http.StatusOK {
		t.Fatalf("expected 200 on admin reset-traffic, err=%v resp=%v", err, admResetResp)
	}
	var rOut proto.ResetNodeTrafficResponse
	_ = json.NewDecoder(admResetResp.Body).Decode(&rOut)
	_ = admResetResp.Body.Close()
	if rOut.Action != "reset_scheduled" || rOut.TrafficResetSeq != 1 {
		t.Fatalf("unexpected reset HTTP payload: %+v", rOut)
	}
}

func TestReachabilityProbeAndNodeTokenTunnelKickHTTP(t *testing.T) {
	// Real local HTTP /ping server + UDP echo server on loopback to exercise DefaultNodeReachabilityProbe.
	pingSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(`{"status":"ok"}`))
	}))
	defer pingSrv.Close()

	st, _ := store.NewJSONStore("")
	now := time.Date(2026, 12, 2, 5, 0, 0, 0, time.UTC)
	alloc := allocator.New(st, allocator.DefaultConfig())
	srv := New(alloc, Options{
		AdminToken:              "admin-sec",
		EnableReachabilityProbe: true,
		NowFn:                   func() time.Time { return now },
	})
	ts := httptest.NewServer(srv.Handler())
	defer ts.Close()

	// Note: 203.0.113.10 with loopback ProbeURL makes DefaultNodeReachabilityProbe hit 127.0.0.1 for UDP too.
	pc, err := netListenLoopbackUDP(t)
	if err != nil {
		t.Fatal(err)
	}
	defer pc.Close()

	kp, _ := wgkey.GenerateKeyPair()
	regBody, _ := json.Marshal(proto.NodeRegisterRequest{
		NodeID:         "reach-http",
		InstanceID:     "inst_rh",
		Name:           "Reach HTTP",
		Region:         "Local",
		PublicIP:       "203.0.113.10",
		WGPort:         51820,
		WGPublicKey:    kp.PublicKey,
		TunnelCIDR:     "10.66.0.0/24",
		PortRangeStart: 1000,
		PortRangeEnd:   max(pc.port, 20020),
		MaxTunnels:     5,
		NodeToken:      "ntk_rh_sec",
		ProbeURL:       pingSrv.URL,
		UDPProbePort:   pc.port,
	})
	regReq, _ := http.NewRequest(http.MethodPost, ts.URL+"/api/v1/nodes/register", bytes.NewReader(regBody))
	regReq.Header.Set("Content-Type", "application/json")
	regReq.Header.Set("Authorization", "Bearer admin-sec")
	regResp, err := http.DefaultClient.Do(regReq)
	if err != nil || regResp.StatusCode != http.StatusOK {
		t.Fatalf("register failed: %v", err)
	}
	_ = regResp.Body.Close()

	// Poll briefly for background reachability probe result.
	var okNode bool
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		listResp, err := http.Get(ts.URL + "/api/v1/nodes")
		if err == nil {
			var out struct {
				Nodes []proto.NodePublicView `json:"nodes"`
			}
			_ = json.NewDecoder(listResp.Body).Decode(&out)
			_ = listResp.Body.Close()
			if len(out.Nodes) == 1 && out.Nodes[0].Reachability != nil &&
				out.Nodes[0].Reachability.TCPProbeOK != nil && *out.Nodes[0].Reachability.TCPProbeOK &&
				out.Nodes[0].Reachability.UDPPortOK != nil && *out.Nodes[0].Reachability.UDPPortOK {
				okNode = true
				break
			}
		}
		time.Sleep(25 * time.Millisecond)
	}
	if !okNode {
		t.Fatalf("expected reachability TCP+UDP probe to become true asynchronously")
	}

	// Allocate tunnel and kick via X-Node-Token.
	cKP, _ := wgkey.GenerateKeyPair()
	allocBody, _ := json.Marshal(proto.AllocateTunnelRequest{UserID: "u1", NodeID: "reach-http", GameID: "dst", ClientPublicKey: cKP.PublicKey})
	allocResp, err := http.Post(ts.URL+"/api/v1/tunnels/allocate", "application/json", bytes.NewReader(allocBody))
	if err != nil || allocResp.StatusCode != http.StatusOK {
		t.Fatalf("allocate failed: %v", err)
	}
	var aOut proto.AllocateTunnelResponse
	_ = json.NewDecoder(allocResp.Body).Decode(&aOut)
	_ = allocResp.Body.Close()

	kickReq, _ := http.NewRequest(http.MethodDelete, ts.URL+"/api/v1/tunnels/"+aOut.Tunnel.ID, nil)
	kickReq.Header.Set("X-Node-Token", "ntk_rh_sec")
	kickResp, err := http.DefaultClient.Do(kickReq)
	if err != nil || kickResp.StatusCode != http.StatusOK {
		t.Fatalf("expected 200 kicking tunnel with X-Node-Token, err=%v resp=%v", err, kickResp)
	}
	_ = kickResp.Body.Close()
}

type loopbackUDPResponder struct {
	pc   net.PacketConn
	port uint16
}

func (l *loopbackUDPResponder) Close() error {
	return l.pc.Close()
}

func netListenLoopbackUDP(t *testing.T) (*loopbackUDPResponder, error) {
	t.Helper()
	pc, err := net.ListenPacket("udp4", "127.0.0.1:0")
	if err != nil {
		return nil, err
	}
	port := uint16(pc.LocalAddr().(*net.UDPAddr).Port)
	go func() {
		buf := make([]byte, 256)
		for {
			n, addr, err := pc.ReadFrom(buf)
			if err != nil {
				return
			}
			msg := string(buf[:n])
			if nonce, ok := strings.CutPrefix(msg, "DWRPROBE:"); ok {
				_, _ = pc.WriteTo([]byte("DWRPONG:"+nonce), addr)
			}
		}
	}()
	return &loopbackUDPResponder{pc: pc, port: port}, nil
}

func TestGRPCActivePushHTTP2EndToEnd(t *testing.T) {
	st, err := store.NewSQLiteStore(":memory:")
	if err != nil {
		t.Fatalf("NewSQLiteStore: %v", err)
	}
	defer st.Close()

	now := time.Date(2026, 12, 2, 9, 0, 0, 0, time.UTC)
	alloc := allocator.New(st, allocator.DefaultConfig())
	srv := New(alloc, Options{AdminToken: "adm", NowFn: func() time.Time { return now }})

	grpcSrv := srv.NewGRPCServer()
	defer grpcSrv.Stop()

	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	httpSrv := &http.Server{Handler: srv.HTTPAndGRPCHandler(grpcSrv)}
	go func() { _ = httpSrv.Serve(ln) }()
	defer httpSrv.Close()

	baseURL := "http://" + ln.Addr().String()
	nodeKP, _ := wgkey.GenerateKeyPair()
	regBody, _ := json.Marshal(proto.NodeRegisterRequest{
		NodeID: "push-node", InstanceID: "inst_push", Name: "Push Node", Region: "HK",
		PublicIP: "1.95.127.88", WGPort: 51820, WGPublicKey: nodeKP.PublicKey,
		TunnelCIDR: "10.66.0.0/24", PortRangeStart: 20000, PortRangeEnd: 20010, MaxTunnels: 5, NodeToken: "ntk_push",
	})
	regReq, _ := http.NewRequest(http.MethodPost, baseURL+"/api/v1/nodes/register", bytes.NewReader(regBody))
	regReq.Header.Set("Content-Type", "application/json")
	regReq.Header.Set("Authorization", "Bearer adm")
	regResp, err := http.DefaultClient.Do(regReq)
	if err != nil || regResp.StatusCode != http.StatusOK {
		t.Fatalf("register via h2c HTTP endpoint failed: err=%v resp=%v", err, regResp)
	}
	_ = regResp.Body.Close()

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	events := make(chan pushrpc.NodePushEvent, 8)
	streamDone := make(chan error, 1)
	go func() {
		streamDone <- pushrpc.RunStream(ctx, pushrpc.SubscribeConfig{
			ControlURL: baseURL,
			NodeID:     "push-node",
			InstanceID: "inst_push",
			NodeToken:  "ntk_push",
		}, func(ev pushrpc.NodePushEvent) error {
			events <- ev
			return nil
		})
	}()

	// Expect initial EventSync on connect.
	ev0 := <-events
	if ev0.Type != pushrpc.EventSync {
		t.Fatalf("expected initial sync event, got %+v", ev0)
	}

	// Allocate tunnel via HTTP -> instant gRPC EventSync!
	cKP, _ := wgkey.GenerateKeyPair()
	allocBody, _ := json.Marshal(proto.AllocateTunnelRequest{UserID: "u1", NodeID: "push-node", GameID: "dst", ClientPublicKey: cKP.PublicKey})
	aResp, err := http.Post(baseURL+"/api/v1/tunnels/allocate", "application/json", bytes.NewReader(allocBody))
	if err != nil || aResp.StatusCode != http.StatusOK {
		t.Fatalf("allocate failed: err=%v", err)
	}
	var aOut proto.AllocateTunnelResponse
	_ = json.NewDecoder(aResp.Body).Decode(&aOut)
	_ = aResp.Body.Close()

	ev1 := <-events
	if ev1.Type != pushrpc.EventSync || ev1.Snapshot == nil || len(ev1.Snapshot.Tunnels) != 1 {
		t.Fatalf("expected instant EventSync with 1 tunnel, got %+v", ev1)
	}

	// Explicit node release via HTTP -> instant EventNodeReleased + stream exit; re-subscribing yields ErrInstanceReleased.
	delReq, _ := http.NewRequest(http.MethodDelete, baseURL+"/api/v1/nodes/push-node", nil)
	delReq.Header.Set("Authorization", "Bearer adm")
	delResp, err := http.DefaultClient.Do(delReq)
	if err != nil || delResp.StatusCode != http.StatusOK {
		t.Fatalf("delete node failed: %v", err)
	}
	_ = delResp.Body.Close()

	ev2 := <-events
	if ev2.Type != pushrpc.EventNodeReleased {
		t.Fatalf("expected EventNodeReleased, got %+v", ev2)
	}
	<-streamDone

	if err := pushrpc.RunStream(ctx, pushrpc.SubscribeConfig{
		ControlURL: baseURL,
		NodeID:     "push-node",
		InstanceID: "inst_push",
		NodeToken:  "ntk_push",
	}, nil); !errors.Is(err, pushrpc.ErrInstanceReleased) {
		t.Fatalf("expected ErrInstanceReleased after release, got %v", err)
	}
}

func TestAllowTCPReachabilityAndPortForwardHTTP(t *testing.T) {
	pingSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))
	defer pingSrv.Close()

	// Listen both UDP and TCP loopback Responders on arbitrary ports (use same port if possible, or test netListenLoopbackTCP on UDP port).
	pc, err := netListenLoopbackUDP(t)
	if err != nil {
		t.Fatal(err)
	}
	defer pc.Close()
	ln, err := net.Listen("tcp4", fmt.Sprintf("127.0.0.1:%d", pc.port))
	if err != nil {
		t.Fatalf("listen loopback tcp on udp port %d: %v", pc.port, err)
	}
	defer ln.Close()
	go func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			go func(c net.Conn) {
				defer c.Close()
				buf := make([]byte, 128)
				n, err := c.Read(buf)
				if err != nil {
					return
				}
				msg := strings.TrimRight(string(buf[:n]), "\r\n")
				if nonce, ok := strings.CutPrefix(msg, "DWRPROBE:"); ok {
					_, _ = fmt.Fprintf(c, "DWRPONG:%s\n", nonce)
				}
			}(conn)
		}
	}()

	st, _ := store.NewJSONStore("")
	now := time.Date(2026, 12, 2, 10, 0, 0, 0, time.UTC)
	alloc := allocator.New(st, allocator.DefaultConfig())
	srv := New(alloc, Options{
		AdminToken:              "admin-sec",
		EnableReachabilityProbe: true,
		NowFn:                   func() time.Time { return now },
	})
	ts := httptest.NewServer(srv.Handler())
	defer ts.Close()

	kp, _ := wgkey.GenerateKeyPair()
	regBody, _ := json.Marshal(proto.NodeRegisterRequest{
		NodeID:         "reach-tcp",
		InstanceID:     "inst_rtcp",
		Name:           "Reach TCP",
		Region:         "Local",
		PublicIP:       "203.0.113.10",
		WGPort:         51820,
		WGPublicKey:    kp.PublicKey,
		TunnelCIDR:     "10.66.0.0/24",
		PortRangeStart: 20000,
		PortRangeEnd:   max(pc.port, 20020),
		MaxTunnels:     5,
		AllowTCP:       true,
		ProbeURL:       pingSrv.URL,
		UDPProbePort:   pc.port,
	})
	regReq, _ := http.NewRequest(http.MethodPost, ts.URL+"/api/v1/nodes/register", bytes.NewReader(regBody))
	regReq.Header.Set("Content-Type", "application/json")
	regReq.Header.Set("Authorization", "Bearer admin-sec")
	regResp, err := http.DefaultClient.Do(regReq)
	if err != nil || regResp.StatusCode != http.StatusOK {
		t.Fatalf("register failed: err=%v resp=%v", err, regResp)
	}
	_ = regResp.Body.Close()

	var okTCPPort bool
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		listResp, err := http.Get(ts.URL + "/api/v1/nodes")
		if err == nil {
			var out struct {
				Nodes []proto.NodePublicView `json:"nodes"`
			}
			_ = json.NewDecoder(listResp.Body).Decode(&out)
			_ = listResp.Body.Close()
			if len(out.Nodes) == 1 && out.Nodes[0].AllowTCP && out.Nodes[0].Reachability != nil &&
				out.Nodes[0].Reachability.UDPPortOK != nil && *out.Nodes[0].Reachability.UDPPortOK &&
				out.Nodes[0].Reachability.TCPPortOK != nil && *out.Nodes[0].Reachability.TCPPortOK {
				okTCPPort = true
				break
			}
		}
		time.Sleep(25 * time.Millisecond)
	}
	if !okTCPPort {
		t.Fatalf("expected Reachability.TCPPortOK & UDPPortOK to both become true")
	}

	cKP, _ := wgkey.GenerateKeyPair()
	allocBody, _ := json.Marshal(proto.AllocateTunnelRequest{
		UserID:          "u1",
		NodeID:          "reach-tcp",
		Mode:            proto.TunnelModePortForward,
		ShardCount:      2,
		Protocols:       []string{"tcp", "both"},
		ClientPublicKey: cKP.PublicKey,
	})
	allocResp, err := http.Post(ts.URL+"/api/v1/tunnels/allocate", "application/json", bytes.NewReader(allocBody))
	if err != nil || allocResp.StatusCode != http.StatusOK {
		t.Fatalf("allocate port_forward failed: err=%v resp=%v", err, allocResp)
	}
	var aOut proto.AllocateTunnelResponse
	_ = json.NewDecoder(allocResp.Body).Decode(&aOut)
	_ = allocResp.Body.Close()
	if aOut.Tunnel.Mode != proto.TunnelModePortForward || len(aOut.Tunnel.PortProtocols) != 2 ||
		aOut.Tunnel.PortProtocols[0] != "tcp" || aOut.Tunnel.PortProtocols[1] != "both" {
		t.Fatalf("unexpected HTTP port_forward response: %+v", aOut.Tunnel)
	}

	// Duplicate preferred_ports request from second client returns HTTP 409 port_conflict.
	c2KP, _ := wgkey.GenerateKeyPair()
	dupBody, _ := json.Marshal(proto.AllocateTunnelRequest{
		UserID:          "u2",
		NodeID:          "reach-tcp",
		GameID:          "palworld",
		PreferredPorts:  []uint16{aOut.Tunnel.Ports[0]},
		ClientPublicKey: c2KP.PublicKey,
	})
	dupResp, err := http.Post(ts.URL+"/api/v1/tunnels/allocate", "application/json", bytes.NewReader(dupBody))
	if err != nil {
		t.Fatalf("dup allocate http failed: %v", err)
	}
	_ = dupResp.Body.Close()
	if dupResp.StatusCode != http.StatusConflict {
		t.Fatalf("expected HTTP 409 Conflict for occupied preferred_ports, got %d", dupResp.StatusCode)
	}
}

func TestTunnelHeartbeatAuthAndSourceIPHTTP(t *testing.T) {
	st, _ := store.NewJSONStore("")
	now := time.Date(2026, 12, 2, 15, 0, 0, 0, time.UTC)
	alloc := allocator.New(st, allocator.DefaultConfig())
	srv := New(alloc, Options{
		AdminToken: "admin-sec",
		NowFn:      func() time.Time { return now },
	})
	ts := httptest.NewServer(srv.Handler())
	defer ts.Close()

	nodeKP, _ := wgkey.GenerateKeyPair()
	regBody, _ := json.Marshal(proto.NodeRegisterRequest{
		NodeID: "hb-node", InstanceID: "inst_hb", Name: "HB", Region: "HK",
		PublicIP: "1.95.127.50", WGPort: 51820, WGPublicKey: nodeKP.PublicKey,
		TunnelCIDR: "10.66.0.0/24", PortRangeStart: 20000, PortRangeEnd: 20010, MaxTunnels: 5,
	})
	regReq, _ := http.NewRequest(http.MethodPost, ts.URL+"/api/v1/nodes/register", bytes.NewReader(regBody))
	regReq.Header.Set("Content-Type", "application/json")
	regReq.Header.Set("Authorization", "Bearer admin-sec")
	regResp, err := http.DefaultClient.Do(regReq)
	if err != nil || regResp.StatusCode != http.StatusOK {
		t.Fatalf("register failed: err=%v resp=%v", err, regResp)
	}
	_ = regResp.Body.Close()

	cKP, _ := wgkey.GenerateKeyPair()
	allocBody, _ := json.Marshal(proto.AllocateTunnelRequest{
		UserID: "u1", NodeID: "hb-node", GameID: "dst", ClientPublicKey: cKP.PublicKey,
	})
	allocResp, err := http.Post(ts.URL+"/api/v1/tunnels/allocate", "application/json", bytes.NewReader(allocBody))
	if err != nil || allocResp.StatusCode != http.StatusOK {
		t.Fatalf("allocate failed: err=%v resp=%v", err, allocResp)
	}
	var aOut proto.AllocateTunnelResponse
	_ = json.NewDecoder(allocResp.Body).Decode(&aOut)
	_ = allocResp.Body.Close()

	hbURL := ts.URL + "/api/v1/tunnels/" + aOut.Tunnel.ID + "/heartbeat"

	// 1. Missing X-Tunnel-Token -> 401
	unauthResp, err := http.Post(hbURL, "application/json", strings.NewReader(`{}`))
	if err != nil {
		t.Fatal(err)
	}
	_ = unauthResp.Body.Close()
	if unauthResp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("expected 401 without X-Tunnel-Token, got %d", unauthResp.StatusCode)
	}

	// 2. Wrong X-Tunnel-Token -> 403
	badReq, _ := http.NewRequest(http.MethodPost, hbURL, strings.NewReader(`{}`))
	badReq.Header.Set("X-Tunnel-Token", "ctk_wrong")
	badResp, err := http.DefaultClient.Do(badReq)
	if err != nil {
		t.Fatal(err)
	}
	_ = badResp.Body.Close()
	if badResp.StatusCode != http.StatusForbidden {
		t.Fatalf("expected 403 for wrong X-Tunnel-Token, got %d", badResp.StatusCode)
	}

	// 3. Valid X-Tunnel-Token -> 200
	now = now.Add(30 * time.Second)
	okReq, _ := http.NewRequest(http.MethodPost, hbURL, strings.NewReader(`{"client_rtt_ms": 22}`))
	okReq.Header.Set("Content-Type", "application/json")
	okReq.Header.Set("X-Tunnel-Token", aOut.ControlToken)
	okResp, err := http.DefaultClient.Do(okReq)
	if err != nil {
		t.Fatal(err)
	}
	var hbOut proto.TunnelHeartbeatResponse
	_ = json.NewDecoder(okResp.Body).Decode(&hbOut)
	_ = okResp.Body.Close()
	if okResp.StatusCode != http.StatusOK || !hbOut.ExpiresAt.After(aOut.Tunnel.ExpiresAt) {
		t.Fatalf("expected 200 renewed heartbeat, status=%d resp=%+v", okResp.StatusCode, hbOut)
	}
}

func TestVersionReportingAcrossEndpoints(t *testing.T) {
	st, err := store.NewJSONStore("")
	if err != nil {
		t.Fatalf("NewJSONStore: %v", err)
	}
	now := time.Date(2026, 12, 3, 7, 0, 0, 0, time.UTC)
	alloc := allocator.New(st, allocator.DefaultConfig())
	srv := New(alloc, Options{
		Version:    "v0.1.1",
		AdminToken: "secret-token",
		NowFn:      func() time.Time { return now },
	})
	ts := httptest.NewServer(srv.Handler())
	defer ts.Close()

	// 1. /healthz exposes server version.
	hzResp, err := http.Get(ts.URL + "/healthz")
	if err != nil {
		t.Fatalf("get /healthz: %v", err)
	}
	var hzPayload struct {
		Status  string `json:"status"`
		Version string `json:"version"`
	}
	_ = json.NewDecoder(hzResp.Body).Decode(&hzPayload)
	_ = hzResp.Body.Close()
	if hzResp.StatusCode != http.StatusOK || hzPayload.Status != "ok" || hzPayload.Version != "v0.1.1" {
		t.Fatalf("unexpected /healthz payload: status=%d body=%+v", hzResp.StatusCode, hzPayload)
	}

	// 2. Register node reports agent_version and receives X-DWR-Control-Version header.
	nodeKP, _ := wgkey.GenerateKeyPair()
	regBody, _ := json.Marshal(proto.NodeRegisterRequest{
		NodeID:         "ver-node",
		AgentVersion:   "v0.1.0",
		Name:           "Version Node",
		Region:         "GZ",
		PublicIP:       "203.0.113.77",
		WGPort:         51820,
		WGPublicKey:    nodeKP.PublicKey,
		TunnelCIDR:     "10.66.0.0/24",
		PortRangeStart: 20000,
		PortRangeEnd:   20020,
		MaxTunnels:     5,
	})
	regReq, _ := http.NewRequest(http.MethodPost, ts.URL+"/api/v1/nodes/register", bytes.NewReader(regBody))
	regReq.Header.Set("Content-Type", "application/json")
	regReq.Header.Set("Authorization", "Bearer secret-token")
	regResp, err := http.DefaultClient.Do(regReq)
	if err != nil {
		t.Fatalf("post register: %v", err)
	}
	ctrlHeader := regResp.Header.Get("X-DWR-Control-Version")
	var regOut proto.NodeRecord
	_ = json.NewDecoder(regResp.Body).Decode(&regOut)
	_ = regResp.Body.Close()
	if regResp.StatusCode != http.StatusOK || ctrlHeader != "v0.1.1" || regOut.AgentVersion != "v0.1.0" {
		t.Fatalf("unexpected register response: status=%d header=%q rec=%+v", regResp.StatusCode, ctrlHeader, regOut)
	}

	// 3. /api/v1/nodes exposes control_version + per-node agent_version.
	listResp, err := http.Get(ts.URL + "/api/v1/nodes")
	if err != nil {
		t.Fatalf("get /api/v1/nodes: %v", err)
	}
	var listPayload struct {
		ControlVersion string                 `json:"control_version"`
		Nodes          []proto.NodePublicView `json:"nodes"`
	}
	_ = json.NewDecoder(listResp.Body).Decode(&listPayload)
	_ = listResp.Body.Close()
	if listPayload.ControlVersion != "v0.1.1" || len(listPayload.Nodes) != 1 || listPayload.Nodes[0].AgentVersion != "v0.1.0" {
		t.Fatalf("unexpected /api/v1/nodes payload: %+v", listPayload)
	}

	// 4. /api/v1/tunnels/allocate returns control_version.
	cKP, _ := wgkey.GenerateKeyPair()
	allocBody, _ := json.Marshal(proto.AllocateTunnelRequest{
		UserID: "u1", NodeID: "ver-node", GameID: "dst", ClientPublicKey: cKP.PublicKey,
	})
	allocResp, err := http.Post(ts.URL+"/api/v1/tunnels/allocate", "application/json", bytes.NewReader(allocBody))
	if err != nil {
		t.Fatalf("post allocate: %v", err)
	}
	var allocOut proto.AllocateTunnelResponse
	_ = json.NewDecoder(allocResp.Body).Decode(&allocOut)
	_ = allocResp.Body.Close()
	if allocResp.StatusCode != http.StatusOK || allocOut.ControlVersion != "v0.1.1" {
		t.Fatalf("unexpected allocate response: status=%d body=%+v", allocResp.StatusCode, allocOut)
	}
}

func TestUDPEchoProbeRetriesTransientDrop(t *testing.T) {
	pc, err := net.ListenPacket("udp4", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("ListenPacket: %v", err)
	}
	defer pc.Close()
	port := uint16(pc.LocalAddr().(*net.UDPAddr).Port)

	var seen atomic.Int32
	go func() {
		buf := make([]byte, 256)
		for {
			n, addr, err := pc.ReadFrom(buf)
			if err != nil {
				return
			}
			msg := string(buf[:n])
			nonce, ok := strings.CutPrefix(strings.TrimRight(msg, "\r\n"), "DWRPROBE:")
			if !ok {
				continue
			}
			attempt := seen.Add(1)
			if attempt < 3 {
				continue // simulate cross-border transient UDP packet loss on first 2 probes
			}
			_, _ = pc.WriteTo([]byte("DWRPONG:"+nonce), addr)
		}
	}()

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	if !checkEchoProbe(ctx, "udp4", "127.0.0.1", port) {
		t.Fatalf("expected checkEchoProbe to succeed on 3rd UDP attempt, seen=%d", seen.Load())
	}
	if seen.Load() != 3 {
		t.Fatalf("expected exactly 3 UDP probe attempts, got %d", seen.Load())
	}
}
