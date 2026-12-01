package allocator

import (
	"errors"
	"testing"
	"time"

	"dst-wg-relay/internal/control/auth"
	"dst-wg-relay/internal/control/store"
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
