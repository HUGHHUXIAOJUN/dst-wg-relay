package allocator

import (
	"errors"
	"testing"
	"time"

	"dst-wg-relay/internal/control/store"
	"dst-wg-relay/internal/pkg/proto"
	"dst-wg-relay/internal/pkg/wgkey"
)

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
		HeartbeatIntervalSec: 30,
	})
	nodeKP, err := wgkey.GenerateKeyPair()
	if err != nil {
		t.Fatalf("GenerateKeyPair: %v", err)
	}
	_, err = svc.RegisterNode(proto.NodeRegisterRequest{
		NodeID:         "hk-01",
		Name:           "HK Relay",
		Region:         "HK",
		PublicIP:       "203.0.113.10",
		WGPort:         51820,
		WGPublicKey:    nodeKP.PublicKey,
		TunnelCIDR:     "10.66.0.0/24",
		PortRangeStart: 20000,
		PortRangeEnd:   20004,
		MaxTunnels:     5,
	}, now)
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

	// Alice takes 2 ports: 20000, 20001
	resp1, err := svc.AllocateTunnel(proto.AllocateTunnelRequest{
		UserID:          "alice",
		NodeID:          "hk-01",
		GameID:          "dst",
		ShardCount:      2,
		ClientPublicKey: c1.PublicKey,
	}, now)
	if err != nil {
		t.Fatalf("AllocateTunnel #1: %v", err)
	}
	if len(resp1.Tunnel.Ports) != 2 || resp1.Tunnel.Ports[0] != 20000 || resp1.Tunnel.Ports[1] != 20001 {
		t.Fatalf("unexpected ports for #1: %v", resp1.Tunnel.Ports)
	}
	if resp1.Tunnel.ClientWGIP != "10.66.0.2" || resp1.Tunnel.ServerWGIP != "10.66.0.1" {
		t.Fatalf("unexpected WG IPs: client=%s server=%s", resp1.Tunnel.ClientWGIP, resp1.Tunnel.ServerWGIP)
	}

	// Bob takes 2 ports: 20002, 20003
	resp2, err := svc.AllocateTunnel(proto.AllocateTunnelRequest{
		UserID:          "bob",
		NodeID:          "hk-01",
		GameID:          "dst",
		ShardCount:      2,
		ClientPublicKey: c2.PublicKey,
	}, now)
	if err != nil {
		t.Fatalf("AllocateTunnel #2: %v", err)
	}
	if resp2.Tunnel.Ports[0] != 20002 || resp2.Tunnel.Ports[1] != 20003 {
		t.Fatalf("unexpected ports for #2: %v", resp2.Tunnel.Ports)
	}

	// Charlie requests 2 ports when only 20004 remains -> ErrNodeCapacityFull
	_, err = svc.AllocateTunnel(proto.AllocateTunnelRequest{
		UserID:          "charlie",
		NodeID:          "hk-01",
		GameID:          "dst",
		ShardCount:      2,
		ClientPublicKey: c3.PublicKey,
	}, now)
	if !errors.Is(err, ErrNodeCapacityFull) {
		t.Fatalf("expected ErrNodeCapacityFull, got %v", err)
	}

	// Release Alice -> Charlie can reuse 20000, 20001
	if err := svc.ReleaseTunnel(resp1.Tunnel.ID); err != nil {
		t.Fatalf("ReleaseTunnel: %v", err)
	}
	resp3, err := svc.AllocateTunnel(proto.AllocateTunnelRequest{
		UserID:          "charlie",
		NodeID:          "hk-01",
		GameID:          "dst",
		ShardCount:      2,
		ClientPublicKey: c3.PublicKey,
	}, now)
	if err != nil {
		t.Fatalf("AllocateTunnel after release: %v", err)
	}
	if resp3.Tunnel.Ports[0] != 20000 || resp3.Tunnel.Ports[1] != 20001 {
		t.Fatalf("expected reused ports [20000 20001], got %v", resp3.Tunnel.Ports)
	}
}

func TestLeaseExpirationAndQuota(t *testing.T) {
	now := time.Date(2026, 12, 1, 10, 0, 0, 0, time.UTC)
	svc := setupTestAllocator(t, now)

	c1, _ := wgkey.GenerateKeyPair()
	c2, _ := wgkey.GenerateKeyPair()
	c3, _ := wgkey.GenerateKeyPair()

	for i, pub := range []string{c1.PublicKey, c2.PublicKey} {
		if _, err := svc.AllocateTunnel(proto.AllocateTunnelRequest{
			UserID:          "alice",
			NodeID:          "hk-01",
			GameID:          "dst",
			ShardCount:      1,
			ClientPublicKey: pub,
		}, now); err != nil {
			t.Fatalf("Allocate #%d: %v", i, err)
		}
	}

	// Third tunnel for same user blocked by MaxTunnelsPerUser=2
	_, err := svc.AllocateTunnel(proto.AllocateTunnelRequest{
		UserID:          "alice",
		NodeID:          "hk-01",
		GameID:          "dst",
		ShardCount:      1,
		ClientPublicKey: c3.PublicKey,
	}, now)
	if !errors.Is(err, ErrQuotaExceeded) {
		t.Fatalf("expected ErrQuotaExceeded, got %v", err)
	}

	// Renew node heartbeat so node remains online past TTL, then expire Alice's tunnels
	later := now.Add(3 * time.Minute)
	_, err = svc.HeartbeatNode("hk-01", proto.NodeHeartbeatRequest{ActivePeers: 2}, later)
	if err != nil {
		t.Fatalf("HeartbeatNode: %v", err)
	}

	if _, err := svc.AllocateTunnel(proto.AllocateTunnelRequest{
		UserID:          "alice",
		NodeID:          "hk-01",
		GameID:          "dst",
		ShardCount:      1,
		ClientPublicKey: c3.PublicKey,
	}, later); err != nil {
		t.Fatalf("expected allocation to succeed after old leases expired: %v", err)
	}
}

func TestNodeEvictionOrphanCleanupAndRevoke(t *testing.T) {
	now := time.Date(2026, 12, 1, 10, 0, 0, 0, time.UTC)
	st, err := store.NewJSONStore("")
	if err != nil {
		t.Fatalf("NewJSONStore: %v", err)
	}
	svc := New(st, Config{
		LeaseTTL:          20 * time.Minute,
		NodeOfflineAfter:  1 * time.Minute,
		NodeEvictAfter:    5 * time.Minute,
		MaxTunnelsPerUser: 2,
	})

	nodeKP, _ := wgkey.GenerateKeyPair()
	nodeReq := proto.NodeRegisterRequest{
		NodeID:         "temp-01",
		Name:           "Temp Volunteer Node",
		Region:         "SH",
		PublicIP:       "203.0.113.20",
		WGPort:         51820,
		WGPublicKey:    nodeKP.PublicKey,
		TunnelCIDR:     "10.66.0.0/24",
		PortRangeStart: 20000,
		PortRangeEnd:   20010,
		MaxTunnels:     5,
	}
	if _, err := svc.RegisterNode(nodeReq, now); err != nil {
		t.Fatalf("RegisterNode: %v", err)
	}

	c1, _ := wgkey.GenerateKeyPair()
	if _, err := svc.AllocateTunnel(proto.AllocateTunnelRequest{
		UserID:          "alice",
		NodeID:          "temp-01",
		GameID:          "dst",
		ShardCount:      2,
		ClientPublicKey: c1.PublicKey,
	}, now); err != nil {
		t.Fatalf("AllocateTunnel: %v", err)
	}

	// After 2m (> NodeOfflineAfter=1m, < NodeEvictAfter=5m): node stays visible as offline,
	// while orphan tunnels are immediately hidden from ListTunnels.
	tOffline := now.Add(2 * time.Minute)
	if visible := svc.ListTunnels("", "", tOffline); len(visible) != 0 {
		t.Fatalf("expected orphan tunnels hidden when node offline, got %d", len(visible))
	}
	if nodes := svc.ListNodes(tOffline); len(nodes) != 1 || nodes[0].Online {
		t.Fatalf("expected 1 offline node at +2m, got %+v", nodes)
	}

	// After 6m (> NodeEvictAfter=5m): SweepExpired evicts dead node AND its orphan tunnel.
	tEvict := now.Add(6 * time.Minute)
	sweptTunnels, evictedNodes := svc.SweepExpired(tEvict)
	if evictedNodes != 1 || sweptTunnels != 1 {
		t.Fatalf("expected 1 evicted node and 1 orphan tunnel, got tunnels=%d nodes=%d", sweptTunnels, evictedNodes)
	}
	if nodes := svc.ListNodes(tEvict); len(nodes) != 0 {
		t.Fatalf("expected 0 nodes after eviction, got %+v", nodes)
	}

	// Maintenance recovery: un-revoked node can cleanly re-register hours later.
	tRecover := now.Add(2 * time.Hour)
	if _, err := svc.RegisterNode(nodeReq, tRecover); err != nil {
		t.Fatalf("expected maintenance re-register to succeed: %v", err)
	}

	// Decommissioned / expired node revoked by admin: immediately deleted & blocked from re-registering.
	if err := svc.RevokeNode("temp-01", "server expired"); err != nil {
		t.Fatalf("RevokeNode: %v", err)
	}
	if _, err := svc.RegisterNode(nodeReq, tRecover.Add(time.Minute)); !errors.Is(err, ErrNodeRevoked) {
		t.Fatalf("expected ErrNodeRevoked after revocation, got %v", err)
	}

	if err := svc.UnrevokeNode("temp-01"); err != nil {
		t.Fatalf("UnrevokeNode: %v", err)
	}
	if _, err := svc.RegisterNode(nodeReq, tRecover.Add(2*time.Minute)); err != nil {
		t.Fatalf("expected re-register after unrevoke to succeed: %v", err)
	}
}
