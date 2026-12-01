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
