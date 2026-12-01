package server

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"dst-wg-relay/internal/control/allocator"
	"dst-wg-relay/internal/control/auth"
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
