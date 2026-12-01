package server

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"dst-wg-relay/internal/control/allocator"
	"dst-wg-relay/internal/control/store"
	"dst-wg-relay/internal/pkg/proto"
	"dst-wg-relay/internal/pkg/wgkey"
)

func TestControlPlaneEndToEndHTTP(t *testing.T) {
	st, err := store.NewJSONStore("")
	if err != nil {
		t.Fatalf("NewJSONStore: %v", err)
	}
	now := time.Date(2026, 12, 1, 10, 0, 0, 0, time.UTC)
	alloc := allocator.New(st, allocator.DefaultConfig())
	srv := New(alloc, Options{
		AdminToken: "secret-token",
		NowFn:      func() time.Time { return now },
	})
	ts := httptest.NewServer(srv.Handler())
	defer ts.Close()

	nodeKP, _ := wgkey.GenerateKeyPair()
	regBody, _ := json.Marshal(proto.NodeRegisterRequest{
		NodeID:         "hk-1",
		Name:           "HK Node",
		Region:         "HK",
		PublicIP:       "203.0.113.10",
		WGPort:         51820,
		WGPublicKey:    nodeKP.PublicKey,
		TunnelCIDR:     "10.66.0.0/16",
		PortRangeStart: 20000,
		PortRangeEnd:   20020,
		MaxTunnels:     10,
		ProbeURL:       "https://hk-1.example.com/ping",
	})

	// Unauthorized node registration rejected
	resp, err := http.Post(ts.URL+"/api/v1/nodes/register", "application/json", bytes.NewReader(regBody))
	if err != nil {
		t.Fatalf("post register unauth: %v", err)
	}
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("expected 401 without token, got %d", resp.StatusCode)
	}

	// Authorized node registration succeeds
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

	// Client allocates a 2-shard DST tunnel
	clientKP, _ := wgkey.GenerateKeyPair()
	allocBody, _ := json.Marshal(proto.AllocateTunnelRequest{
		UserID:          "player-1",
		NodeID:          "hk-1",
		GameID:          "dst",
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
	if err := json.NewDecoder(resp.Body).Decode(&allocResp); err != nil {
		t.Fatalf("decode allocResp: %v", err)
	}
	if len(allocResp.Tunnel.Ports) != 2 || allocResp.Tunnel.Ports[0] != 20000 {
		t.Fatalf("unexpected ports: %v", allocResp.Tunnel.Ports)
	}

	// Relay pulls node snapshot and sees 1 active tunnel
	snapReq, _ := http.NewRequest(http.MethodGet, ts.URL+"/api/v1/nodes/hk-1/snapshot", nil)
	snapReq.Header.Set("Authorization", "Bearer secret-token")
	snapHTTP, err := http.DefaultClient.Do(snapReq)
	if err != nil {
		t.Fatalf("snapshot: %v", err)
	}
	defer snapHTTP.Body.Close()
	var snap proto.NodeSnapshotResponse
	if err := json.NewDecoder(snapHTTP.Body).Decode(&snap); err != nil {
		t.Fatalf("decode snapshot: %v", err)
	}
	if len(snap.Tunnels) != 1 || snap.Tunnels[0].ID != allocResp.Tunnel.ID {
		t.Fatalf("unexpected snapshot tunnels: %+v", snap.Tunnels)
	}

	// Relay reports measured RTT from relay -> host inside the tunnel
	hbBody, _ := json.Marshal(proto.NodeHeartbeatRequest{
		ActivePeers: 1,
		TunnelLatencies: map[string]int{
			allocResp.Tunnel.ID: 34,
		},
	})
	hbReq, _ := http.NewRequest(http.MethodPost, ts.URL+"/api/v1/nodes/hk-1/heartbeat", bytes.NewReader(hbBody))
	hbReq.Header.Set("Content-Type", "application/json")
	hbReq.Header.Set("Authorization", "Bearer secret-token")
	hbHTTP, err := http.DefaultClient.Do(hbReq)
	if err != nil {
		t.Fatalf("node heartbeat: %v", err)
	}
	_ = hbHTTP.Body.Close()
	if hbHTTP.StatusCode != http.StatusOK {
		t.Fatalf("expected 200 on node heartbeat, got %d", hbHTTP.StatusCode)
	}

	// Verify /api/v1/tunnels reflects RelayToHostMS and /api/v1/nodes exposes ProbeURL
	tunHTTP, err := http.Get(ts.URL + "/api/v1/tunnels")
	if err != nil {
		t.Fatalf("list tunnels: %v", err)
	}
	defer tunHTTP.Body.Close()
	var tunList struct {
		Tunnels []proto.TunnelLease `json:"tunnels"`
	}
	if err := json.NewDecoder(tunHTTP.Body).Decode(&tunList); err != nil {
		t.Fatalf("decode tunnels: %v", err)
	}
	if len(tunList.Tunnels) != 1 || tunList.Tunnels[0].RelayToHostMS == nil || *tunList.Tunnels[0].RelayToHostMS != 34 {
		t.Fatalf("expected RelayToHostMS=34, got %+v", tunList.Tunnels)
	}

	nodesHTTP, err := http.Get(ts.URL + "/api/v1/nodes")
	if err != nil {
		t.Fatalf("list nodes: %v", err)
	}
	defer nodesHTTP.Body.Close()
	var nodesList struct {
		Nodes []proto.NodePublicView `json:"nodes"`
	}
	if err := json.NewDecoder(nodesHTTP.Body).Decode(&nodesList); err != nil {
		t.Fatalf("decode nodes: %v", err)
	}
	if len(nodesList.Nodes) != 1 || nodesList.Nodes[0].ProbeURL != "https://hk-1.example.com/ping" {
		t.Fatalf("expected ProbeURL preserved, got %+v", nodesList.Nodes)
	}

	// Revoke node -> deletes node + returns 403 Forbidden if expired agent tries to register again
	revReq, _ := http.NewRequest(http.MethodPost, ts.URL+"/api/v1/nodes/hk-1/revoke", bytes.NewReader([]byte(`{"reason":"expired"}`)))
	revReq.Header.Set("Authorization", "Bearer secret-token")
	revHTTP, err := http.DefaultClient.Do(revReq)
	if err != nil {
		t.Fatalf("revoke node: %v", err)
	}
	_ = revHTTP.Body.Close()
	if revHTTP.StatusCode != http.StatusOK {
		t.Fatalf("expected 200 on revoke, got %d", revHTTP.StatusCode)
	}

	reRegReq, _ := http.NewRequest(http.MethodPost, ts.URL+"/api/v1/nodes/register", bytes.NewReader(regBody))
	reRegReq.Header.Set("Content-Type", "application/json")
	reRegReq.Header.Set("Authorization", "Bearer secret-token")
	reRegHTTP, err := http.DefaultClient.Do(reRegReq)
	if err != nil {
		t.Fatalf("re-register revoked node: %v", err)
	}
	_ = reRegHTTP.Body.Close()
	if reRegHTTP.StatusCode != http.StatusForbidden {
		t.Fatalf("expected 403 Forbidden for revoked node, got %d", reRegHTTP.StatusCode)
	}
}
