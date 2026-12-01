// Package tunnel manages client lease registration, heartbeat renewal, and the
// data-plane tunnel engine abstraction.
package tunnel

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"strings"
	"time"

	"dst-wg-relay/internal/pkg/gamespec"
	"dst-wg-relay/internal/pkg/proto"
	"dst-wg-relay/internal/pkg/wgkey"
)

// Engine runs the local WireGuard + process split-tunneling data plane.
type Engine interface {
	Name() string
	Start(ctx context.Context, lease proto.TunnelLease, privateKey string, spec gamespec.Spec) error
}

// DryRunEngine logs the generated WireGuard & split-tunnel plan without touching OS drivers.
// Milestone 2 will add a WireGuardGo+WinDivert implementation satisfying Engine.
type DryRunEngine struct {
	Logger *slog.Logger
}

func (d *DryRunEngine) Name() string { return "dry-run" }

func (d *DryRunEngine) Start(ctx context.Context, lease proto.TunnelLease, _ string, spec gamespec.Spec) error {
	d.Logger.Info("[dry-run] tunnel engine started",
		"tunnel_id", lease.ID,
		"client_wg_ip", lease.ClientWGIP,
		"endpoint", fmt.Sprintf("%s:%d", lease.NodePublicIP, lease.NodeWGPort),
		"allocated_ports", lease.Ports,
		"dns_redirect", lease.DNSServer,
		"target_processes", spec.ProcessNames,
	)
	<-ctx.Done()
	d.Logger.Info("[dry-run] tunnel engine stopped", "tunnel_id", lease.ID)
	return nil
}

// Session manages one client tunnel lease lifecycle against the Control Plane.
type Session struct {
	ControlURL string
	UserID     string
	NodeID     string
	Game       gamespec.Spec
	ShardCount int
	Engine     Engine
	Logger     *slog.Logger

	httpClient *http.Client
	keyPair    wgkey.KeyPair
	lease      proto.TunnelLease
	hbInterval time.Duration
}

// Acquire generates a local X25519 keypair and allocates a tunnel lease from Control Plane.
func (s *Session) Acquire(ctx context.Context) (proto.TunnelLease, error) {
	s.httpClient = &http.Client{Timeout: 8 * time.Second}
	kp, err := wgkey.GenerateKeyPair()
	if err != nil {
		return proto.TunnelLease{}, err
	}
	s.keyPair = kp

	nodeID := s.NodeID
	if nodeID == "" {
		picked, err := s.pickFirstOnlineNode(ctx)
		if err != nil {
			return proto.TunnelLease{}, err
		}
		nodeID = picked
	}

	reqPayload := proto.AllocateTunnelRequest{
		UserID:          s.UserID,
		NodeID:          nodeID,
		GameID:          s.Game.ID,
		ShardCount:      s.ShardCount,
		ClientPublicKey: kp.PublicKey,
	}
	var resp proto.AllocateTunnelResponse
	if err := s.doJSON(ctx, http.MethodPost, "/api/v1/tunnels/allocate", reqPayload, &resp); err != nil {
		return proto.TunnelLease{}, err
	}
	s.lease = resp.Tunnel
	s.hbInterval = time.Duration(resp.HeartbeatIntervalSec) * time.Second
	if s.hbInterval <= 0 {
		s.hbInterval = 30 * time.Second
	}
	return s.lease, nil
}

// Run blocks while maintaining Control Plane heartbeats and running the tunnel Engine until ctx ends.
func (s *Session) Run(ctx context.Context) error {
	defer func() {
		releaseCtx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
		defer cancel()
		_ = s.doJSON(releaseCtx, http.MethodDelete, "/api/v1/tunnels/"+s.lease.ID, nil, nil)
		s.Logger.Info("released tunnel lease", "tunnel_id", s.lease.ID)
	}()

	errCh := make(chan error, 1)
	go func() {
		errCh <- s.Engine.Start(ctx, s.lease, s.keyPair.PrivateKey, s.Game)
	}()

	ticker := time.NewTicker(s.hbInterval)
	defer ticker.Stop()

	for {
		select {
		case err := <-errCh:
			return err
		case <-ctx.Done():
			return nil
		case <-ticker.C:
			if err := s.doJSON(ctx, http.MethodPost, "/api/v1/tunnels/"+s.lease.ID+"/heartbeat", nil, nil); err != nil {
				s.Logger.Warn("tunnel heartbeat failed", "tunnel_id", s.lease.ID, "err", err)
			}
		}
	}
}

func (s *Session) pickFirstOnlineNode(ctx context.Context) (string, error) {
	var resp struct {
		Nodes []proto.NodePublicView `json:"nodes"`
	}
	if err := s.doJSON(ctx, http.MethodGet, "/api/v1/nodes", nil, &resp); err != nil {
		return "", err
	}
	for _, n := range resp.Nodes {
		if n.Online {
			return n.NodeID, nil
		}
	}
	return "", fmt.Errorf("no online relay nodes registered")
}

func (s *Session) doJSON(ctx context.Context, method, path string, reqBody, respBody any) error {
	var bodyReader io.Reader
	if reqBody != nil {
		raw, err := json.Marshal(reqBody)
		if err != nil {
			return err
		}
		bodyReader = bytes.NewReader(raw)
	}
	url := strings.TrimRight(s.ControlURL, "/") + path
	req, err := http.NewRequestWithContext(ctx, method, url, bodyReader)
	if err != nil {
		return err
	}
	if reqBody != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	resp, err := s.httpClient.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode >= 300 {
		rawErr, _ := io.ReadAll(io.LimitReader(resp.Body, 4096))
		return fmt.Errorf("api %s %s -> %d: %s", method, path, resp.StatusCode, strings.TrimSpace(string(rawErr)))
	}
	if respBody != nil {
		return json.NewDecoder(resp.Body).Decode(respBody)
	}
	return nil
}
