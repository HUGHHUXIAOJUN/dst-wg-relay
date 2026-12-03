package allocator

import (
	"errors"
	"testing"
	"time"

	"dst-wg-relay/internal/control/auth"
	"dst-wg-relay/internal/control/store"
	"dst-wg-relay/internal/pkg/gamespec"
	"dst-wg-relay/internal/pkg/proto"
	"dst-wg-relay/internal/pkg/wgkey"
)

func adminCreds(instanceID string) NodeCreds {
	return NodeCreds{
		Actor:      auth.Actor{Authenticated: true, IsAdmin: true, Username: "admin"},
		InstanceID: instanceID,
	}
}

func setupTestAllocator(t *testing.T, now time.Time) *Service {
	t.Helper()
	st, err := store.NewJSONStore("")
	if err != nil {
		t.Fatalf("NewJSONStore: %v", err)
	}
	svc := New(st, Config{
		LeaseTTL:             2 * time.Minute,
		NodeOfflineAfter:     time.Minute,
		MaxTunnelsPerUser:    2,
		MaxTunnelsPerIP:      5,
		HeartbeatIntervalSec: 30,
	})
	nodeKP, err := wgkey.GenerateKeyPair()
	if err != nil {
		t.Fatalf("GenerateKeyPair: %v", err)
	}
	_, err = svc.RegisterNode(proto.NodeRegisterRequest{
		NodeID:         "hk-01",
		InstanceID:     "inst_hk1",
		Name:           "HK Relay",
		Region:         "HK",
		PublicIP:       "203.0.113.10",
		WGPort:         51820,
		WGPublicKey:    nodeKP.PublicKey,
		TunnelCIDR:     "10.66.0.0/24",
		PortRangeStart: 20000,
		PortRangeEnd:   20004,
		MaxTunnels:     5,
	}, adminCreds("inst_hk1"), now)
	if err != nil {
		t.Fatalf("RegisterNode: %v", err)
	}
	return svc
}

func TestAllocateContiguousPortsAndRelease(t *testing.T) {
	now := time.Date(2026, 12, 1, 10, 0, 0, 0, time.UTC)
	svc := setupTestAllocator(t, now)

	c1, _ := wgkey.GenerateKeyPair()
	c2, _ := wgkey.GenerateKeyPair()
	c3, _ := wgkey.GenerateKeyPair()

	resp1, err := svc.AllocateTunnel(proto.AllocateTunnelRequest{
		UserID:          "alice",
		NodeID:          "hk-01",
		GameID:          "dst",
		ShardCount:      2,
		ClientPublicKey: c1.PublicKey,
	}, auth.Actor{}, "1.1.1.1", now)
	if err != nil {
		t.Fatalf("AllocateTunnel #1: %v", err)
	}
	if len(resp1.Tunnel.Ports) != 2 || resp1.Tunnel.Ports[0] != 20000 || resp1.Tunnel.Ports[1] != 20001 {
		t.Fatalf("unexpected ports for #1: %v", resp1.Tunnel.Ports)
	}

	resp2, err := svc.AllocateTunnel(proto.AllocateTunnelRequest{
		UserID:          "bob",
		NodeID:          "hk-01",
		GameID:          "dst",
		ShardCount:      2,
		ClientPublicKey: c2.PublicKey,
	}, auth.Actor{}, "1.1.1.2", now)
	if err != nil {
		t.Fatalf("AllocateTunnel #2: %v", err)
	}
	if resp2.Tunnel.Ports[0] != 20002 || resp2.Tunnel.Ports[1] != 20003 {
		t.Fatalf("unexpected ports for #2: %v", resp2.Tunnel.Ports)
	}

	_, err = svc.AllocateTunnel(proto.AllocateTunnelRequest{
		UserID:          "charlie",
		NodeID:          "hk-01",
		GameID:          "dst",
		ShardCount:      2,
		ClientPublicKey: c3.PublicKey,
	}, auth.Actor{}, "1.1.1.3", now)
	if !errors.Is(err, ErrNodeCapacityFull) {
		t.Fatalf("expected ErrNodeCapacityFull, got %v", err)
	}

	// Stranger cannot release Alice's tunnel; Alice's own ControlToken can.
	if err := svc.ReleaseTunnel(resp1.Tunnel.ID, auth.Actor{}, "wrong-secret"); !errors.Is(err, ErrForbidden) {
		t.Fatalf("expected ErrForbidden for wrong token, got %v", err)
	}
	if err := svc.ReleaseTunnel(resp1.Tunnel.ID, auth.Actor{}, resp1.ControlToken); err != nil {
		t.Fatalf("ReleaseTunnel with ControlToken: %v", err)
	}

	resp3, err := svc.AllocateTunnel(proto.AllocateTunnelRequest{
		UserID:          "charlie",
		NodeID:          "hk-01",
		GameID:          "dst",
		ShardCount:      2,
		ClientPublicKey: c3.PublicKey,
	}, auth.Actor{}, "1.1.1.3", now)
	if err != nil {
		t.Fatalf("AllocateTunnel after release: %v", err)
	}
	if resp3.Tunnel.Ports[0] != 20000 || resp3.Tunnel.Ports[1] != 20001 {
		t.Fatalf("expected reused ports [20000 20001], got %v", resp3.Tunnel.Ports)
	}
}

func TestIdempotentReconnectAndIPQuota(t *testing.T) {
	now := time.Date(2026, 12, 1, 10, 0, 0, 0, time.UTC)
	st, _ := store.NewJSONStore("")
	svc := New(st, Config{
		LeaseTTL:          3 * time.Minute,
		NodeOfflineAfter:  time.Minute,
		MaxTunnelsPerUser: 5,
		MaxTunnelsPerIP:   2,
	})
	nodeKP, _ := wgkey.GenerateKeyPair()
	_, _ = svc.RegisterNode(proto.NodeRegisterRequest{
		NodeID:         "hk-01",
		InstanceID:     "inst_1",
		Name:           "HK",
		Region:         "HK",
		PublicIP:       "203.0.113.10",
		WGPort:         51820,
		WGPublicKey:    nodeKP.PublicKey,
		TunnelCIDR:     "10.66.0.0/24",
		PortRangeStart: 20000,
		PortRangeEnd:   20020,
		MaxTunnels:     10,
	}, adminCreds("inst_1"), now)

	c1, _ := wgkey.GenerateKeyPair()
	first, err := svc.AllocateTunnel(proto.AllocateTunnelRequest{
		UserID:          "alice",
		NodeID:          "hk-01",
		GameID:          "dst",
		SessionKey:      "dst:Cluster_1",
		ShardCount:      2,
		ClientPublicKey: c1.PublicKey,
	}, auth.Actor{}, "9.9.9.9", now)
	if err != nil {
		t.Fatalf("Allocate #1: %v", err)
	}

	// Simulate crash-restart reconnect with same persistent key & session key: reuses exact same tunnel ID & ports!
	reconnect, err := svc.AllocateTunnel(proto.AllocateTunnelRequest{
		UserID:          "alice",
		NodeID:          "hk-01",
		GameID:          "dst",
		SessionKey:      "dst:Cluster_1",
		ShardCount:      2,
		ClientPublicKey: c1.PublicKey,
	}, auth.Actor{}, "9.9.9.9", now.Add(15*time.Second))
	if err != nil {
		t.Fatalf("Reconnect: %v", err)
	}
	if reconnect.Tunnel.ID != first.Tunnel.ID || reconnect.Tunnel.Ports[0] != first.Tunnel.Ports[0] {
		t.Fatalf("expected idempotent lease reuse, got %+v vs %+v", reconnect.Tunnel, first.Tunnel)
	}

	// Second distinct session from same public IP succeeds (IP count = 2)
	c2, _ := wgkey.GenerateKeyPair()
	if _, err := svc.AllocateTunnel(proto.AllocateTunnelRequest{
		UserID:          "fake-user-2",
		NodeID:          "hk-01",
		GameID:          "dst",
		SessionKey:      "dst:Cluster_2",
		ShardCount:      1,
		ClientPublicKey: c2.PublicKey,
	}, auth.Actor{}, "9.9.9.9", now); err != nil {
		t.Fatalf("Second IP allocation: %v", err)
	}

	// Third distinct key from same IP is blocked by MaxTunnelsPerIP=2 even with forged user_id & key!
	c3, _ := wgkey.GenerateKeyPair()
	_, err = svc.AllocateTunnel(proto.AllocateTunnelRequest{
		UserID:          "fake-user-3",
		NodeID:          "hk-01",
		GameID:          "dst",
		SessionKey:      "dst:Cluster_3",
		ShardCount:      1,
		ClientPublicKey: c3.PublicKey,
	}, auth.Actor{}, "9.9.9.9", now)
	if !errors.Is(err, ErrQuotaExceeded) {
		t.Fatalf("expected ErrQuotaExceeded for same IP 3rd tunnel, got %v", err)
	}
}

func TestPrivateNodesExplicitRelease410AndEviction(t *testing.T) {
	now := time.Date(2026, 12, 1, 10, 0, 0, 0, time.UTC)
	st, _ := store.NewJSONStore("")
	svc := New(st, Config{
		LeaseTTL:          20 * time.Minute,
		NodeOfflineAfter:  time.Minute,
		NodeEvictAfter:    5 * time.Minute,
		MaxTunnelsPerUser: 2,
		MaxTunnelsPerIP:   5,
	})

	aliceActor := auth.Actor{Authenticated: true, Username: "alice"}
	bobActor := auth.Actor{Authenticated: true, Username: "bob"}

	nodeKP, _ := wgkey.GenerateKeyPair()
	req := proto.NodeRegisterRequest{
		NodeID:         "alice-priv",
		InstanceID:     "inst_a1",
		Name:           "Alice Private",
		Region:         "SH",
		PublicIP:       "203.0.113.20",
		WGPort:         51820,
		WGPublicKey:    nodeKP.PublicKey,
		TunnelCIDR:     "10.66.0.0/24",
		PortRangeStart: 20000,
		PortRangeEnd:   20010,
		MaxTunnels:     5,
		RateLimitMbps:  20,
		IsPrivate:      true,
		NodeToken:      "ntk_alice_secret",
	}
	if _, err := svc.RegisterNode(req, NodeCreds{Actor: aliceActor, InstanceID: "inst_a1"}, now); err != nil {
		t.Fatalf("RegisterNode: %v", err)
	}

	// Anonymous & Bob cannot see Alice's private node; Alice sees it with CanManage=true.
	if pubList := svc.ListNodes(auth.Actor{}, "public", now); len(pubList) != 0 {
		t.Fatalf("expected 0 public nodes, got %+v", pubList)
	}
	if bobList := svc.ListNodes(bobActor, "usable", now); len(bobList) != 0 {
		t.Fatalf("expected Bob to see 0 nodes, got %+v", bobList)
	}
	aliceList := svc.ListNodes(aliceActor, "mine", now)
	if len(aliceList) != 1 || !aliceList[0].IsPrivate || !aliceList[0].CanManage {
		t.Fatalf("expected Alice to see her manageable private node, got %+v", aliceList)
	}

	// Bob cannot allocate tunnel on Alice's private node; Alice can.
	c1, _ := wgkey.GenerateKeyPair()
	if _, err := svc.AllocateTunnel(proto.AllocateTunnelRequest{
		UserID:          "bob",
		NodeID:          "alice-priv",
		GameID:          "dst",
		ShardCount:      1,
		ClientPublicKey: c1.PublicKey,
	}, bobActor, "2.2.2.2", now); !errors.Is(err, ErrForbidden) {
		t.Fatalf("expected ErrForbidden on Bob allocating Alice private node, got %v", err)
	}
	if _, err := svc.AllocateTunnel(proto.AllocateTunnelRequest{
		UserID:          "alice",
		NodeID:          "alice-priv",
		GameID:          "dst",
		ShardCount:      1,
		ClientPublicKey: c1.PublicKey,
	}, aliceActor, "2.2.2.3", now); err != nil {
		t.Fatalf("Alice allocate on private node: %v", err)
	}

	// Private node rooms hidden from public ListTunnels
	if pubTuns := svc.ListTunnels(auth.Actor{}, "", "", now); len(pubTuns) != 0 {
		t.Fatalf("expected private node tunnels hidden from guest, got %d", len(pubTuns))
	}
	if aliceTuns := svc.ListTunnels(aliceActor, "", "", now); len(aliceTuns) != 1 {
		t.Fatalf("expected Alice to see her private node tunnel, got %d", len(aliceTuns))
	}

	// Explicit release by Alice kicks tunnels AND marks inst_a1 as 410 Gone
	kicked, err := svc.DeleteNode("alice-priv", NodeCreds{Actor: aliceActor}, true, now)
	if err != nil || kicked != 1 {
		t.Fatalf("DeleteNode: kicked=%d err=%v", kicked, err)
	}
	if _, err := svc.GetNodeSnapshot("alice-priv", NodeCreds{NodeToken: "ntk_alice_secret", InstanceID: "inst_a1"}, now); !errors.Is(err, ErrInstanceReleased) {
		t.Fatalf("expected ErrInstanceReleased for old instance_id, got %v", err)
	}

	// Restarting with a new InstanceID registers cleanly
	req.InstanceID = "inst_a2"
	if _, err := svc.RegisterNode(req, NodeCreds{Actor: aliceActor, InstanceID: "inst_a2"}, now.Add(time.Minute)); err != nil {
		t.Fatalf("Re-register with new instance_id: %v", err)
	}

	// Auto-eviction after NodeEvictAfter deletes node & allows re-register even with same InstanceID
	tEvict := now.Add(10 * time.Minute)
	_, evicted := svc.SweepExpired(tEvict)
	if evicted != 1 {
		t.Fatalf("expected 1 evicted node, got %d", evicted)
	}
	if _, err := svc.RegisterNode(req, NodeCreds{Actor: aliceActor, InstanceID: "inst_a2"}, tEvict.Add(time.Minute)); err != nil {
		t.Fatalf("expected auto-evicted node to recover cleanly on restart: %v", err)
	}
}

func TestAllocateTunnelExcludePorts(t *testing.T) {
	st, err := store.NewJSONStore("")
	if err != nil {
		t.Fatalf("NewJSONStore: %v", err)
	}
	svc := New(st, DefaultConfig())
	now := time.Date(2026, 12, 1, 12, 0, 0, 0, time.UTC)
	admin := auth.Actor{Authenticated: true, IsAdmin: true, Username: "admin"}

	nodeKP, _ := wgkey.GenerateKeyPair()
	if _, err := svc.RegisterNode(proto.NodeRegisterRequest{
		NodeID:         "n1",
		Name:           "Node 1",
		Region:         "CN",
		PublicIP:       "1.95.127.5",
		WGPort:         51820,
		WGPublicKey:    nodeKP.PublicKey,
		TunnelCIDR:     "10.66.0.0/24",
		PortRangeStart: 20000,
		PortRangeEnd:   20010,
		MaxTunnels:     5,
	}, NodeCreds{Actor: admin}, now); err != nil {
		t.Fatalf("RegisterNode: %v", err)
	}

	cKP, _ := wgkey.GenerateKeyPair()
	resp, err := svc.AllocateTunnel(proto.AllocateTunnelRequest{
		UserID:          "u1",
		NodeID:          "n1",
		GameID:          "dst",
		SessionKey:      "dst:Cluster_1",
		ShardCount:      2,
		ClientPublicKey: cKP.PublicKey,
		ExcludePorts:    []uint16{20000},
	}, auth.Actor{}, "1.1.1.1", now)
	if err != nil {
		t.Fatalf("AllocateTunnel with ExcludePorts: %v", err)
	}
	if len(resp.Tunnel.Ports) != 2 || resp.Tunnel.Ports[0] != 20001 || resp.Tunnel.Ports[1] != 20002 {
		t.Fatalf("expected [20001 20002], got %v", resp.Tunnel.Ports)
	}

	// Reconnecting with a newly excluded port skips the old conflicted lease
	resp2, err := svc.AllocateTunnel(proto.AllocateTunnelRequest{
		UserID:          "u1",
		NodeID:          "n1",
		GameID:          "dst",
		SessionKey:      "dst:Cluster_1",
		ShardCount:      2,
		ClientPublicKey: cKP.PublicKey,
		ExcludePorts:    []uint16{20000, 20002},
	}, auth.Actor{}, "1.1.1.1", now.Add(5*time.Second))
	if err != nil {
		t.Fatalf("AllocateTunnel retry with ExcludePorts: %v", err)
	}
	if resp2.Tunnel.Ports[0] != 20003 || resp2.Tunnel.Ports[1] != 20004 {
		t.Fatalf("expected [20003 20004], got %v", resp2.Tunnel.Ports)
	}
}

func TestPerNodeCustomTemplatesIsolation(t *testing.T) {
	st, _ := store.NewJSONStore("")
	svc := New(st, DefaultConfig())
	now := time.Date(2026, 12, 2, 1, 0, 0, 0, time.UTC)

	kpA, _ := wgkey.GenerateKeyPair()
	kpB, _ := wgkey.GenerateKeyPair()
	_, err := svc.RegisterNode(proto.NodeRegisterRequest{
		NodeID:                 "node-a",
		Name:                   "Node A",
		Region:                 "GZ",
		PublicIP:               "203.0.113.10",
		WGPort:                 51820,
		WGPublicKey:            kpA.PublicKey,
		TunnelCIDR:             "10.66.0.0/24",
		PortRangeStart:         20000,
		PortRangeEnd:           20020,
		MaxTunnels:             5,
		CustomTemplatesEnabled: true,
		CustomTemplatesNote:    "节点A单独放行 Terraria",
		CustomGames: []gamespec.Spec{
			{ID: "dst", Name: "evil override"},
			{ID: "terraria", Name: "Terraria", ProcessNames: []string{"TerrariaServer.exe"}, DefaultShardCount: 1, MaxShardCount: 2, AllowedDomainSuffixes: []string{".terraria.org"}, AllowedCIDRs: []string{"1.2.3.4"}},
		},
	}, adminCreds("inst_a"), now)
	if err != nil {
		t.Fatalf("RegisterNode A: %v", err)
	}
	_, err = svc.RegisterNode(proto.NodeRegisterRequest{
		NodeID:         "node-b",
		Name:           "Node B",
		Region:         "SH",
		PublicIP:       "203.0.113.11",
		WGPort:         51820,
		WGPublicKey:    kpB.PublicKey,
		TunnelCIDR:     "10.67.0.0/24",
		PortRangeStart: 20100,
		PortRangeEnd:   20120,
		MaxTunnels:     5,
	}, adminCreds("inst_b"), now)
	if err != nil {
		t.Fatalf("RegisterNode B: %v", err)
	}

	if len(svc.Games()) != 2 {
		t.Fatalf("default Games() must stay isolated from node custom games, got %d", len(svc.Games()))
	}
	mergedA, customA, noteA, enabledA, err := svc.GamesForNode("node-a", now)
	if err != nil || !enabledA || len(customA) != 1 || len(mergedA) != 3 || noteA != "节点A单独放行 Terraria" {
		t.Fatalf("unexpected GamesForNode(node-a): merged=%d custom=%d enabled=%v note=%q err=%v", len(mergedA), len(customA), enabledA, noteA, err)
	}
	mergedB, customB, _, enabledB, err := svc.GamesForNode("node-b", now)
	if err != nil || enabledB || len(customB) != 0 || len(mergedB) != 2 {
		t.Fatalf("node-b must not inherit node-a custom templates: merged=%d custom=%d enabled=%v err=%v", len(mergedB), len(customB), enabledB, err)
	}

	cKP, _ := wgkey.GenerateKeyPair()
	allocA, err := svc.AllocateTunnel(proto.AllocateTunnelRequest{
		UserID: "u1", NodeID: "node-a", GameID: "terraria", ClientPublicKey: cKP.PublicKey,
	}, auth.Actor{}, "1.1.1.1", now)
	if err != nil || allocA.GameSpec.ID != "terraria" || len(allocA.GameSpec.ProcessNames) != 1 {
		t.Fatalf("expected custom template allocation on node-a, got err=%v spec=%+v", err, allocA.GameSpec)
	}

	if _, err := svc.AllocateTunnel(proto.AllocateTunnelRequest{
		UserID: "u1", NodeID: "node-b", GameID: "terraria", ClientPublicKey: cKP.PublicKey,
	}, auth.Actor{}, "1.1.1.1", now); !errors.Is(err, ErrUnsupportedGame) {
		t.Fatalf("expected ErrUnsupportedGame allocating node-a template on node-b, got %v", err)
	}
}

func TestTrafficQuotaBreachResetAndOfflineCleanup(t *testing.T) {
	st, _ := store.NewJSONStore("")
	svc := New(st, Config{
		LeaseTTL:          5 * time.Minute,
		NodeOfflineAfter:  time.Minute,
		NodeEvictAfter:    10 * time.Minute,
		MaxTunnelsPerUser: 5,
		MaxTunnelsPerIP:   5,
	})
	now := time.Date(2026, 12, 2, 2, 0, 0, 0, time.UTC)

	nodeKP, _ := wgkey.GenerateKeyPair()
	_, err := svc.RegisterNode(proto.NodeRegisterRequest{
		NodeID:                   "n1",
		InstanceID:               "inst_1",
		Name:                     "Node 1",
		Region:                   "CN",
		PublicIP:                 "1.95.127.5",
		WGPort:                   51820,
		WGPublicKey:              nodeKP.PublicKey,
		TunnelCIDR:               "10.66.0.0/24",
		PortRangeStart:           20000,
		PortRangeEnd:             20010,
		MaxTunnels:               5,
		MonthlyTrafficLimitBytes: 1000,
		TrafficMode:              "proc",
	}, adminCreds("inst_1"), now)
	if err != nil {
		t.Fatal(err)
	}

	cKP, _ := wgkey.GenerateKeyPair()
	if _, err := svc.AllocateTunnel(proto.AllocateTunnelRequest{
		UserID: "u1", NodeID: "n1", GameID: "dst", ClientPublicKey: cKP.PublicKey,
	}, auth.Actor{}, "1.1.1.1", now); err != nil {
		t.Fatal(err)
	}

	// Traffic breach heartbeat clears all tunnels and marks status=traffic_exceeded.
	hbRec, err := svc.HeartbeatNode("n1", proto.NodeHeartbeatRequest{
		InstanceID:      "inst_1",
		TrafficExceeded: true,
		Traffic:         &proto.NodeTrafficStats{MonthRxBytes: 600, MonthTxBytes: 500, LimitBytes: 1000, Exceeded: true},
	}, adminCreds("inst_1"), now.Add(5*time.Second))
	if err != nil {
		t.Fatal(err)
	}
	if !hbRec.TrafficExceeded || hbRec.Status != proto.NodeStatusTrafficExceeded || hbRec.ActiveTunnels != 0 {
		t.Fatalf("expected exceeded node with 0 tunnels, got %+v", hbRec)
	}

	cKP2, _ := wgkey.GenerateKeyPair()
	if _, err := svc.AllocateTunnel(proto.AllocateTunnelRequest{
		UserID: "u2", NodeID: "n1", GameID: "dst", ClientPublicKey: cKP2.PublicKey,
	}, auth.Actor{}, "2.2.2.2", now.Add(6*time.Second)); !errors.Is(err, ErrNodeTrafficExceeded) {
		t.Fatalf("expected ErrNodeTrafficExceeded, got %v", err)
	}

	// Admin triggers ResetNodeTraffic while node is reachable -> reset_scheduled.
	resetResp, err := svc.ResetNodeTraffic("n1", adminCreds(""), now.Add(10*time.Second))
	if err != nil || resetResp.Action != "reset_scheduled" || resetResp.TrafficResetSeq != 1 {
		t.Fatalf("unexpected resetResp: %+v err=%v", resetResp, err)
	}

	// Agent applies reset_seq=1 and reports TrafficExceeded=false -> node returns to online!
	hbOK, err := svc.HeartbeatNode("n1", proto.NodeHeartbeatRequest{
		InstanceID:             "inst_1",
		TrafficExceeded:        false,
		AppliedTrafficResetSeq: 1,
		Traffic:                &proto.NodeTrafficStats{MonthRxBytes: 0, MonthTxBytes: 0, LimitBytes: 1000, Exceeded: false},
	}, adminCreds("inst_1"), now.Add(15*time.Second))
	if err != nil {
		t.Fatal(err)
	}
	if hbOK.TrafficExceeded || hbOK.TrafficResetPending || hbOK.Status != proto.NodeStatusOnline {
		t.Fatalf("expected node restored online after ACK, got %+v", hbOK)
	}
	if _, err := svc.AllocateTunnel(proto.AllocateTunnelRequest{
		UserID: "u2", NodeID: "n1", GameID: "dst", ClientPublicKey: cKP2.PublicKey,
	}, auth.Actor{}, "2.2.2.2", now.Add(16*time.Second)); err != nil {
		t.Fatalf("expected allocation restored after traffic reset: %v", err)
	}

	// If node stops heartbeating (unreachable past NodeOfflineAfter), ResetNodeTraffic cleans it up immediately!
	offlineTime := now.Add(3 * time.Minute)
	cleanResp, err := svc.ResetNodeTraffic("n1", adminCreds(""), offlineTime)
	if err != nil || cleanResp.Action != "cleaned_offline_node" || cleanResp.CleanedTunnels != 1 {
		t.Fatalf("expected cleaned_offline_node with 1 cleaned tunnel, got %+v err=%v", cleanResp, err)
	}
	if nodes := svc.ListNodes(auth.Actor{IsAdmin: true, Authenticated: true}, "usable", offlineTime); len(nodes) != 0 {
		t.Fatalf("expected cleaned node removed, got %+v", nodes)
	}
}

func TestReachabilitySummaryAndNodeTokenTunnelKick(t *testing.T) {
	st, _ := store.NewJSONStore("")
	svc := New(st, DefaultConfig())
	now := time.Date(2026, 12, 2, 4, 0, 0, 0, time.UTC)

	nodeKP, _ := wgkey.GenerateKeyPair()
	rec, err := svc.RegisterNode(proto.NodeRegisterRequest{
		NodeID:         "n-reach",
		InstanceID:     "inst_reach",
		Name:           "Reach Node",
		Region:         "GZ",
		PublicIP:       "1.95.127.5",
		WGPort:         51820,
		WGPublicKey:    nodeKP.PublicKey,
		TunnelCIDR:     "10.66.0.0/24",
		PortRangeStart: 20000,
		PortRangeEnd:   20002,
		MaxTunnels:     5,
		NodeToken:      "ntk_reach_secret",
		UDPProbePort:   20002,
	}, adminCreds("inst_reach"), now)
	if err != nil {
		t.Fatalf("RegisterNode: %v", err)
	}
	if rec.Reachability == nil || rec.Reachability.Status != "unknown" {
		t.Fatalf("expected initial unknown reachability, got %+v", rec.Reachability)
	}

	// Allocated tunnel must skip UDPProbePort (20002) and get 20000-20001.
	cKP, _ := wgkey.GenerateKeyPair()
	allocResp, err := svc.AllocateTunnel(proto.AllocateTunnelRequest{
		UserID: "u1", NodeID: "n-reach", GameID: "dst", ShardCount: 2, ClientPublicKey: cKP.PublicKey,
	}, auth.Actor{}, "9.9.9.9", now)
	if err != nil {
		t.Fatalf("AllocateTunnel: %v", err)
	}
	if allocResp.Tunnel.Ports[0] != 20000 || allocResp.Tunnel.Ports[1] != 20001 {
		t.Fatalf("expected ports [20000 20001] avoiding udp probe port 20002, got %v", allocResp.Tunnel.Ports)
	}

	// External probe sets TCP & UDP true -> ok.
	tTrue := true
	fFalse := false
	if err := svc.UpdateNodeReachability("n-reach", "inst_reach", &tTrue, &tTrue, nil, now.Add(time.Second)); err != nil {
		t.Fatalf("UpdateNodeReachability: %v", err)
	}
	// If WG handshake fails/stalls on heartbeat -> status degrades to warning.
	hbWarn, err := svc.HeartbeatNode("n-reach", proto.NodeHeartbeatRequest{
		InstanceID:    "inst_reach",
		WGHandshakeOK: &fFalse,
	}, adminCreds("inst_reach"), now.Add(5*time.Second))
	if err != nil {
		t.Fatalf("HeartbeatNode warn: %v", err)
	}
	if hbWarn.Reachability == nil || hbWarn.Reachability.Status != "warning" {
		t.Fatalf("expected warning when WGHandshakeOK=false, got %+v", hbWarn.Reachability)
	}

	// Host firewall diagnostic warning overrides external ok -> status="warning", and clears cleanly.
	tFalseCheck := false
	tTrueCheck := true
	hbHostWarn, err := svc.HeartbeatNode("n-reach", proto.NodeHeartbeatRequest{
		InstanceID:    "inst_reach",
		WGHandshakeOK: &tTrue,
		HostCheckOK:   &tFalseCheck,
		HostWarnings:  []string{"本机 FORWARD 链拦截了 wg0<->ens3 转发流量"},
	}, adminCreds("inst_reach"), now.Add(6*time.Second))
	if err != nil {
		t.Fatalf("HeartbeatNode host warning: %v", err)
	}
	if hbHostWarn.Reachability == nil || hbHostWarn.Reachability.Status != "warning" || len(hbHostWarn.Reachability.HostWarnings) != 1 {
		t.Fatalf("expected warning status with host_warnings, got %+v", hbHostWarn.Reachability)
	}
	hbHostOK, err := svc.HeartbeatNode("n-reach", proto.NodeHeartbeatRequest{
		InstanceID:   "inst_reach",
		HostCheckOK:  &tTrueCheck,
		HostWarnings: nil,
	}, adminCreds("inst_reach"), now.Add(7*time.Second))
	if err != nil {
		t.Fatalf("HeartbeatNode host ok: %v", err)
	}
	if hbHostOK.Reachability == nil || hbHostOK.Reachability.Status != "ok" || len(hbHostOK.Reachability.HostWarnings) != 0 {
		t.Fatalf("expected cleared host_warnings -> ok, got %+v", hbHostOK.Reachability)
	}

	// Relay node itself can kick tunnel using its X-Node-Token (wrong token rejected).
	if err := svc.ReleaseTunnelWithNodeToken(allocResp.Tunnel.ID, NodeCreds{NodeToken: "wrong"}, ""); !errors.Is(err, ErrForbidden) {
		t.Fatalf("expected ErrForbidden for wrong node token, got %v", err)
	}
	if err := svc.ReleaseTunnelWithNodeToken(allocResp.Tunnel.ID, NodeCreds{NodeToken: "ntk_reach_secret"}, ""); err != nil {
		t.Fatalf("expected ReleaseTunnelWithNodeToken to succeed, got %v", err)
	}
}

func TestDuplicateNodeAndConflictRules(t *testing.T) {
	st, _ := store.NewJSONStore("")
	svc := New(st, DefaultConfig())
	now := time.Date(2026, 12, 2, 6, 0, 0, 0, time.UTC)

	alice := auth.Actor{Authenticated: true, Username: "alice"}
	charlie := auth.Actor{Authenticated: true, Username: "charlie"}

	kp1, _ := wgkey.GenerateKeyPair()
	kp2, _ := wgkey.GenerateKeyPair()

	// Alice registers node "b".
	_, err := svc.RegisterNode(proto.NodeRegisterRequest{
		NodeID: "b", InstanceID: "inst_a1", Name: "Node B", Region: "HK",
		PublicIP: "1.95.127.5", WGPort: 51820, WGPublicKey: kp1.PublicKey,
		TunnelCIDR: "10.66.0.0/24", PortRangeStart: 20000, PortRangeEnd: 20010, MaxTunnels: 5, NodeToken: "ntk_a",
	}, NodeCreds{Actor: alice, InstanceID: "inst_a1"}, now)
	if err != nil {
		t.Fatalf("Alice RegisterNode b: %v", err)
	}

	// Charlie trying to register node "b" is rejected (403 Forbidden).
	if _, err := svc.RegisterNode(proto.NodeRegisterRequest{
		NodeID: "b", InstanceID: "inst_c1", Name: "Charlie B", Region: "HK",
		PublicIP: "1.95.127.9", WGPort: 51820, WGPublicKey: kp2.PublicKey,
		TunnelCIDR: "10.67.0.0/24", PortRangeStart: 20100, PortRangeEnd: 20110, MaxTunnels: 5, NodeToken: "ntk_c",
	}, NodeCreds{Actor: charlie, InstanceID: "inst_c1"}, now); !errors.Is(err, ErrForbidden) {
		t.Fatalf("expected ErrForbidden when Charlie tries registering Alice's node_id b, got %v", err)
	}

	// Charlie trying to register a DIFFERENT node_id "b-copy" pointing to Alice's same IP:WGPort or WGPublicKey -> 409 Conflict.
	if _, err := svc.RegisterNode(proto.NodeRegisterRequest{
		NodeID: "b-copy", InstanceID: "inst_c2", Name: "Copy B", Region: "HK",
		PublicIP: "1.95.127.5", WGPort: 51820, WGPublicKey: kp2.PublicKey,
		TunnelCIDR: "10.67.0.0/24", PortRangeStart: 20100, PortRangeEnd: 20110, MaxTunnels: 5, NodeToken: "ntk_c2",
	}, NodeCreds{Actor: charlie, InstanceID: "inst_c2"}, now); !errors.Is(err, ErrNodeConflict) {
		t.Fatalf("expected ErrNodeConflict for duplicate IP:WGPort, got %v", err)
	}
	if _, err := svc.RegisterNode(proto.NodeRegisterRequest{
		NodeID: "b-copy", InstanceID: "inst_c3", Name: "Copy Key", Region: "HK",
		PublicIP: "1.95.127.9", WGPort: 51820, WGPublicKey: kp1.PublicKey,
		TunnelCIDR: "10.67.0.0/24", PortRangeStart: 20100, PortRangeEnd: 20110, MaxTunnels: 5, NodeToken: "ntk_c3",
	}, NodeCreds{Actor: charlie, InstanceID: "inst_c3"}, now); !errors.Is(err, ErrNodeConflict) {
		t.Fatalf("expected ErrNodeConflict for duplicate WGPublicKey, got %v", err)
	}

	// Same host IP with a DIFFERENT WG port + key (multi-instance) is allowed!
	if _, err := svc.RegisterNode(proto.NodeRegisterRequest{
		NodeID: "b-inst2", InstanceID: "inst_a2", Name: "Node B Inst2", Region: "HK",
		PublicIP: "1.95.127.5", WGPort: 51821, WGPublicKey: kp2.PublicKey,
		TunnelCIDR: "10.68.0.0/24", PortRangeStart: 20200, PortRangeEnd: 20210, MaxTunnels: 5, NodeToken: "ntk_a2",
	}, NodeCreds{Actor: alice, InstanceID: "inst_a2"}, now); err != nil {
		t.Fatalf("expected separate WGPort/key multi-instance on same IP to succeed, got %v", err)
	}
}

func TestAllocatorEventSinkLifecycle(t *testing.T) {
	st, _ := store.NewJSONStore("")
	svc := New(st, DefaultConfig())
	now := time.Date(2026, 12, 2, 7, 0, 0, 0, time.UTC)

	var got []NodeEvent
	svc.SetEventSink(func(ev NodeEvent) {
		got = append(got, ev)
	})

	nodeKP, _ := wgkey.GenerateKeyPair()
	_, err := svc.RegisterNode(proto.NodeRegisterRequest{
		NodeID: "n-ev", InstanceID: "inst_ev", Name: "Event Node", Region: "HK",
		PublicIP: "1.95.127.10", WGPort: 51820, WGPublicKey: nodeKP.PublicKey,
		TunnelCIDR: "10.66.0.0/24", PortRangeStart: 20000, PortRangeEnd: 20010, MaxTunnels: 5,
	}, adminCreds("inst_ev"), now)
	if err != nil {
		t.Fatal(err)
	}

	cKP, _ := wgkey.GenerateKeyPair()
	alloc, err := svc.AllocateTunnel(proto.AllocateTunnelRequest{
		UserID: "u1", NodeID: "n-ev", GameID: "dst", ShardCount: 1, ClientPublicKey: cKP.PublicKey,
	}, auth.Actor{}, "9.9.9.9", now)
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 1 || got[0].Type != EventSync || got[0].Snapshot == nil || len(got[0].Snapshot.Tunnels) != 1 {
		t.Fatalf("expected EventSync with 1 tunnel, got %+v", got)
	}

	if err := svc.ReleaseTunnelWithNodeTokenAt(alloc.Tunnel.ID, adminCreds(""), "", now.Add(time.Second)); err != nil {
		t.Fatal(err)
	}
	if len(got) != 2 || got[1].Type != EventTunnelStopped || got[1].TunnelID != alloc.Tunnel.ID {
		t.Fatalf("expected EventTunnelStopped, got %+v", got)
	}

	if _, err := svc.ResetNodeTraffic("n-ev", adminCreds(""), now.Add(2*time.Second)); err != nil {
		t.Fatal(err)
	}
	if len(got) != 3 || got[2].Type != EventTrafficReset || got[2].TrafficResetSeq != 1 {
		t.Fatalf("expected EventTrafficReset seq 1, got %+v", got)
	}

	if _, err := svc.DeleteNode("n-ev", adminCreds(""), true, now.Add(3*time.Second)); err != nil {
		t.Fatal(err)
	}
	if len(got) != 4 || got[3].Type != EventNodeReleased || got[3].InstanceID != "inst_ev" {
		t.Fatalf("expected EventNodeReleased, got %+v", got)
	}

	if err := svc.RevokeNode("n-ev", "expired"); err != nil {
		t.Fatal(err)
	}
	if len(got) != 5 || got[4].Type != EventNodeRevoked {
		t.Fatalf("expected EventNodeRevoked, got %+v", got)
	}
}

func TestPortForwardModeAndAllowTCPGating(t *testing.T) {
	st, _ := store.NewJSONStore("")
	svc := New(st, DefaultConfig())
	now := time.Date(2026, 12, 2, 9, 0, 0, 0, time.UTC)

	kpUDP, _ := wgkey.GenerateKeyPair()
	if _, err := svc.RegisterNode(proto.NodeRegisterRequest{
		NodeID: "n-udp-only", InstanceID: "inst_u", Name: "UDP Only", Region: "HK",
		PublicIP: "1.95.127.11", WGPort: 51820, WGPublicKey: kpUDP.PublicKey,
		TunnelCIDR: "10.66.0.0/24", PortRangeStart: 20000, PortRangeEnd: 20010, MaxTunnels: 5,
		AllowTCP: false,
	}, adminCreds("inst_u"), now); err != nil {
		t.Fatal(err)
	}

	kpBoth, _ := wgkey.GenerateKeyPair()
	if _, err := svc.RegisterNode(proto.NodeRegisterRequest{
		NodeID: "n-tcp-ok", InstanceID: "inst_t", Name: "TCP+UDP", Region: "HK",
		PublicIP: "1.95.127.12", WGPort: 51820, WGPublicKey: kpBoth.PublicKey,
		TunnelCIDR: "10.67.0.0/24", PortRangeStart: 21000, PortRangeEnd: 21010, MaxTunnels: 5,
		AllowTCP: true,
	}, adminCreds("inst_t"), now); err != nil {
		t.Fatal(err)
	}

	cKP, _ := wgkey.GenerateKeyPair()
	// Requesting TCP on a node without AllowTCP must be rejected cleanly.
	if _, err := svc.AllocateTunnel(proto.AllocateTunnelRequest{
		UserID: "u1", NodeID: "n-udp-only", Mode: proto.TunnelModePortForward,
		ShardCount: 1, Protocols: []string{"tcp"}, ClientPublicKey: cKP.PublicKey,
	}, auth.Actor{}, "9.9.9.9", now); !errors.Is(err, ErrInvalidArgument) {
		t.Fatalf("expected ErrInvalidArgument when AllowTCP=false, got %v", err)
	}

	// UDP port_forward on UDP-only node works.
	udpLease, err := svc.AllocateTunnel(proto.AllocateTunnelRequest{
		UserID: "u1", NodeID: "n-udp-only", Mode: proto.TunnelModePortForward,
		ShardCount: 1, Protocols: []string{"udp"}, ClientPublicKey: cKP.PublicKey, SessionKey: "udp-svc",
	}, auth.Actor{}, "9.9.9.9", now)
	if err != nil {
		t.Fatalf("expected UDP port_forward to succeed: %v", err)
	}
	if udpLease.Tunnel.Mode != proto.TunnelModePortForward || len(udpLease.Tunnel.PortProtocols) != 1 || udpLease.Tunnel.PortProtocols[0] != "udp" {
		t.Fatalf("unexpected udp port_forward lease: %+v", udpLease.Tunnel)
	}

	// Mixed TCP + BOTH port_forward on AllowTCP node works & supports reconnect or protocol-change replacement.
	mixLease, err := svc.AllocateTunnel(proto.AllocateTunnelRequest{
		UserID: "u1", NodeID: "n-tcp-ok", Mode: proto.TunnelModePortForward,
		ShardCount: 2, Protocols: []string{"tcp", "both"}, ClientPublicKey: cKP.PublicKey, SessionKey: "web-and-api",
	}, auth.Actor{}, "9.9.9.9", now)
	if err != nil {
		t.Fatalf("expected mixed port_forward to succeed: %v", err)
	}
	if len(mixLease.Tunnel.Ports) != 2 || len(mixLease.Tunnel.PortProtocols) != 2 ||
		mixLease.Tunnel.PortProtocols[0] != "tcp" || mixLease.Tunnel.PortProtocols[1] != "both" {
		t.Fatalf("unexpected mixed lease: %+v", mixLease.Tunnel)
	}

	// Reconnecting with the same protocol slice reuses the same tunnel ID & ports.
	reconn, err := svc.AllocateTunnel(proto.AllocateTunnelRequest{
		UserID: "u1", NodeID: "n-tcp-ok", Mode: proto.TunnelModePortForward,
		ShardCount: 2, Protocols: []string{"tcp", "both"}, ClientPublicKey: cKP.PublicKey, SessionKey: "web-and-api",
	}, auth.Actor{}, "9.9.9.9", now.Add(time.Second))
	if err != nil || reconn.Tunnel.ID != mixLease.Tunnel.ID {
		t.Fatalf("expected idempotent reconnect reuse, got id=%s want=%s err=%v", reconn.Tunnel.ID, mixLease.Tunnel.ID, err)
	}

	// Changing protocols on the same session key allocates a fresh lease cleanly.
	replaced, err := svc.AllocateTunnel(proto.AllocateTunnelRequest{
		UserID: "u1", NodeID: "n-tcp-ok", Mode: proto.TunnelModePortForward,
		ShardCount: 2, Protocols: []string{"both", "tcp"}, ClientPublicKey: cKP.PublicKey, SessionKey: "web-and-api",
	}, auth.Actor{}, "9.9.9.9", now.Add(2*time.Second))
	if err != nil || replaced.Tunnel.ID == mixLease.Tunnel.ID {
		t.Fatalf("expected protocol change to replace lease, got same id=%s err=%v", replaced.Tunnel.ID, err)
	}
}

func TestPreferredPortsAndCustomGameNodeConstraints(t *testing.T) {
	st, _ := store.NewJSONStore("")
	svc := New(st, DefaultConfig())
	now := time.Date(2026, 12, 2, 13, 0, 0, 0, time.UTC)

	kp1, _ := wgkey.GenerateKeyPair()
	if _, err := svc.RegisterNode(proto.NodeRegisterRequest{
		NodeID: "n-plain", InstanceID: "inst_p", Name: "Plain Node", Region: "HK",
		PublicIP: "1.95.127.20", WGPort: 20050, WGPublicKey: kp1.PublicKey,
		TunnelCIDR: "10.66.0.0/24", PortRangeStart: 20000, PortRangeEnd: 20100, MaxTunnels: 10,
		UDPProbePort: 20100, AllowTCP: false,
	}, adminCreds("inst_p"), now); err != nil {
		t.Fatal(err)
	}

	kp2, _ := wgkey.GenerateKeyPair()
	if _, err := svc.RegisterNode(proto.NodeRegisterRequest{
		NodeID: "n-custom", InstanceID: "inst_c", Name: "Custom Game Node", Region: "HK",
		PublicIP: "1.95.127.21", WGPort: 51820, WGPublicKey: kp2.PublicKey,
		TunnelCIDR: "10.67.0.0/24", PortRangeStart: 20000, PortRangeEnd: 20100, MaxTunnels: 10,
		UDPProbePort: 20100, AllowTCP: true,
		CustomGames: []gamespec.Spec{{
			ID:                    "mc",
			Name:                  "Minecraft Java",
			DefaultPorts:          []uint16{25565},
			Protocol:              "tcp",
			AllowedDomainSuffixes: []string{".mojang.com"},
		}},
	}, adminCreds("inst_c"), now); err != nil {
		t.Fatal(err)
	}

	c1KP, _ := wgkey.GenerateKeyPair()
	c2KP, _ := wgkey.GenerateKeyPair()

	// 1. Custom game ID "mc" rejected on node that hasn't configured/enabled it.
	if _, err := svc.AllocateTunnel(proto.AllocateTunnelRequest{
		UserID: "u1", NodeID: "n-plain", GameID: "mc", ClientPublicKey: c1KP.PublicKey,
	}, auth.Actor{}, "9.9.9.1", now); !errors.Is(err, ErrUnsupportedGame) {
		t.Fatalf("expected ErrUnsupportedGame on n-plain, got %v", err)
	}

	// 2. Out-of-range / probe-port / WGPort preferred ports are rejected on n-plain.
	for _, badPort := range []uint16{80, 20100, 20050} {
		if _, err := svc.AllocateTunnel(proto.AllocateTunnelRequest{
			UserID: "u1", NodeID: "n-plain", GameID: "palworld",
			PreferredPorts: []uint16{badPort}, ClientPublicKey: c1KP.PublicKey,
		}, auth.Actor{}, "9.9.9.1", now); !errors.Is(err, ErrInvalidArgument) {
			t.Fatalf("expected ErrInvalidArgument for preferred port %d, got %v", badPort, err)
		}
	}

	// 3. Preferred port succeeds on n-custom & returns node-defined custom game spec.
	alloc1, err := svc.AllocateTunnel(proto.AllocateTunnelRequest{
		UserID: "u1", NodeID: "n-custom", GameID: "mc",
		PreferredPorts: []uint16{20025}, ClientPublicKey: c1KP.PublicKey,
	}, auth.Actor{}, "9.9.9.1", now)
	if err != nil {
		t.Fatalf("AllocateTunnel mc preferred port failed: %v", err)
	}
	if len(alloc1.Tunnel.Ports) != 1 || alloc1.Tunnel.Ports[0] != 20025 ||
		len(alloc1.GameSpec.DefaultPorts) != 1 || alloc1.GameSpec.DefaultPorts[0] != 25565 {
		t.Fatalf("unexpected custom game lease/spec: %+v / %+v", alloc1.Tunnel, alloc1.GameSpec)
	}

	// 4. Another client requesting already-occupied preferred port 20025 receives ErrPortConflict.
	if _, err := svc.AllocateTunnel(proto.AllocateTunnelRequest{
		UserID: "u2", NodeID: "n-custom", GameID: "mc",
		PreferredPorts: []uint16{20025}, ClientPublicKey: c2KP.PublicKey,
	}, auth.Actor{}, "9.9.9.2", now); !errors.Is(err, ErrPortConflict) {
		t.Fatalf("expected ErrPortConflict for occupied preferred port 20025, got %v", err)
	}

	// 5. Same client switching preferred port replaces old lease with new port cleanly.
	allocSwitched, err := svc.AllocateTunnel(proto.AllocateTunnelRequest{
		UserID: "u1", NodeID: "n-custom", GameID: "mc",
		PreferredPorts: []uint16{20026}, ClientPublicKey: c1KP.PublicKey,
	}, auth.Actor{}, "9.9.9.1", now.Add(time.Second))
	if err != nil || len(allocSwitched.Tunnel.Ports) != 1 || allocSwitched.Tunnel.Ports[0] != 20026 {
		t.Fatalf("expected preferred port switch to 20026, got %+v err=%v", allocSwitched.Tunnel, err)
	}
}

func TestSocks5EgressGatewayGatingAndZeroPorts(t *testing.T) {
	st, _ := store.NewJSONStore("")
	svc := New(st, DefaultConfig())
	now := time.Date(2026, 12, 2, 13, 30, 0, 0, time.UTC)

	kpNo, _ := wgkey.GenerateKeyPair()
	if _, err := svc.RegisterNode(proto.NodeRegisterRequest{
		NodeID: "n-no-egress", InstanceID: "inst_ne", Name: "Game Only", Region: "HK",
		PublicIP: "1.95.127.30", WGPort: 51820, WGPublicKey: kpNo.PublicKey,
		TunnelCIDR: "10.66.0.0/24", PortRangeStart: 20000, PortRangeEnd: 20010, MaxTunnels: 5,
		AllowEgress: false,
	}, adminCreds("inst_ne"), now); err != nil {
		t.Fatal(err)
	}

	kpYes, _ := wgkey.GenerateKeyPair()
	if _, err := svc.RegisterNode(proto.NodeRegisterRequest{
		NodeID: "n-egress", InstanceID: "inst_ye", Name: "Private Egress", Region: "HK",
		PublicIP: "1.95.127.31", WGPort: 51820, WGPublicKey: kpYes.PublicKey,
		TunnelCIDR: "10.67.0.0/24", PortRangeStart: 20000, PortRangeEnd: 20010, MaxTunnels: 5,
		AllowEgress: true, IsPrivate: true,
	}, adminCreds("inst_ye"), now); err != nil {
		t.Fatal(err)
	}

	cKP, _ := wgkey.GenerateKeyPair()
	// Egress mode rejected when node AllowEgress=false.
	if _, err := svc.AllocateTunnel(proto.AllocateTunnelRequest{
		UserID: "u1", NodeID: "n-no-egress", Mode: proto.TunnelModeSocks5Gateway,
		ClientPublicKey: cKP.PublicKey,
	}, auth.Actor{}, "9.9.9.9", now); !errors.Is(err, ErrInvalidArgument) {
		t.Fatalf("expected ErrInvalidArgument when AllowEgress=false, got %v", err)
	}

	// Egress mode allowed when node AllowEgress=true, allocating WG IP without consuming any DNAT public ports.
	res, err := svc.AllocateTunnel(proto.AllocateTunnelRequest{
		UserID: "u1", NodeID: "n-egress", Mode: "socks5", SessionKey: "socks5:127.0.0.1:10808",
		ClientPublicKey: cKP.PublicKey,
	}, adminCreds("inst_ye").Actor, "9.9.9.9", now)
	if err != nil {
		t.Fatalf("expected socks5 egress tunnel allocation to succeed: %v", err)
	}
	if res.Tunnel.Mode != proto.TunnelModeSocks5Gateway || len(res.Tunnel.Ports) != 0 || res.Tunnel.ClientWGIP == "" {
		t.Fatalf("unexpected socks5_gateway lease: %+v", res.Tunnel)
	}
}

func TestRenewTunnelAuthAndSourceIP(t *testing.T) {
	st, _ := store.NewJSONStore("")
	svc := New(st, DefaultConfig())
	now := time.Date(2026, 12, 2, 14, 0, 0, 0, time.UTC)

	nodeKP, _ := wgkey.GenerateKeyPair()
	if _, err := svc.RegisterNode(proto.NodeRegisterRequest{
		NodeID: "n-hb", InstanceID: "inst_hb", Name: "HB Node", Region: "HK",
		PublicIP: "1.95.127.40", WGPort: 51820, WGPublicKey: nodeKP.PublicKey,
		TunnelCIDR: "10.66.0.0/24", PortRangeStart: 20000, PortRangeEnd: 20010, MaxTunnels: 5,
		NodeToken: "ntk_hb_secret",
	}, adminCreds("inst_hb"), now); err != nil {
		t.Fatal(err)
	}

	cKP, _ := wgkey.GenerateKeyPair()
	allocResp, err := svc.AllocateTunnel(proto.AllocateTunnelRequest{
		UserID: "u1", NodeID: "n-hb", GameID: "dst", ClientPublicKey: cKP.PublicKey,
	}, auth.Actor{}, "198.51.100.1", now)
	if err != nil {
		t.Fatal(err)
	}

	// Missing credentials -> ErrUnauthorized; wrong token -> ErrForbidden.
	if _, err := svc.RenewTunnel(allocResp.Tunnel.ID, proto.TunnelHeartbeatRequest{}, NodeCreds{}, "", "198.51.100.2", now.Add(10*time.Second)); !errors.Is(err, ErrUnauthorized) {
		t.Fatalf("expected ErrUnauthorized for unauthenticated heartbeat, got %v", err)
	}
	if _, err := svc.RenewTunnel(allocResp.Tunnel.ID, proto.TunnelHeartbeatRequest{}, NodeCreds{}, "wrong-token", "198.51.100.2", now.Add(10*time.Second)); !errors.Is(err, ErrForbidden) {
		t.Fatalf("expected ErrForbidden for wrong X-Tunnel-Token, got %v", err)
	}

	// Valid X-Tunnel-Token renews lease, updates SourceIP, and records ClientRTTMS.
	rtt := 28
	hbResp, err := svc.RenewTunnel(allocResp.Tunnel.ID, proto.TunnelHeartbeatRequest{ClientRTTMS: &rtt}, NodeCreds{}, allocResp.ControlToken, "198.51.100.99", now.Add(30*time.Second))
	if err != nil {
		t.Fatalf("expected RenewTunnel with valid X-Tunnel-Token to succeed: %v", err)
	}
	if !hbResp.ExpiresAt.After(allocResp.Tunnel.ExpiresAt) {
		t.Fatalf("expected renewed ExpiresAt > original: %v vs %v", hbResp.ExpiresAt, allocResp.Tunnel.ExpiresAt)
	}
	snap := st.Snapshot()
	stored := snap.Tunnels[allocResp.Tunnel.ID]
	if stored.SourceIP != "198.51.100.99" || stored.RelayToHostMS == nil || *stored.RelayToHostMS != 28 {
		t.Fatalf("expected SourceIP refreshed and RTT recorded, got %+v", stored)
	}

	// Node token / admin can also renew without clobbering client's SourceIP.
	if _, err := svc.RenewTunnel(allocResp.Tunnel.ID, proto.TunnelHeartbeatRequest{}, NodeCreds{NodeToken: "ntk_hb_secret"}, "", "10.0.0.1", now.Add(40*time.Second)); err != nil {
		t.Fatalf("expected RenewTunnel with X-Node-Token to succeed: %v", err)
	}
	if gotIP := st.Snapshot().Tunnels[allocResp.Tunnel.ID].SourceIP; gotIP != "198.51.100.99" {
		t.Fatalf("expected node token renewal to preserve client SourceIP, got %q", gotIP)
	}
}
