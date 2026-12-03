// Package tunnel manages client lease registration, persistent device keypair reuse,
// heartbeat renewal, and the data-plane tunnel engine abstraction.
package tunnel

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"strings"
	"sync"
	"time"

	"dst-wg-relay/internal/pkg/gamespec"
	"dst-wg-relay/internal/pkg/proto"
	"dst-wg-relay/internal/pkg/wgkey"
)

var (
	// ErrLeaseEvicted indicates the server deleted the tunnel or released the hosting relay node.
	ErrLeaseEvicted = errors.New("tunnel lease closed or relay node was released")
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
	var localPorts []uint16
	if !spec.RequirePortAlign && len(spec.DefaultPorts) > 0 {
		n := min(len(spec.DefaultPorts), len(lease.Ports))
		localPorts = spec.DefaultPorts[:n]
	}
	d.Logger.Info("[dry-run] tunnel engine started",
		"tunnel_id", lease.ID,
		"mode", lease.Mode,
		"client_wg_ip", lease.ClientWGIP,
		"endpoint", fmt.Sprintf("%s:%d", lease.NodePublicIP, lease.NodeWGPort),
		"allocated_ports", lease.Ports,
		"local_ports", localPorts,
		"require_port_align", spec.RequirePortAlign,
		"port_protocols", lease.PortProtocols,
		"dns_redirect", lease.DNSServer,
		"target_processes", spec.ProcessNames,
	)
	<-ctx.Done()
	d.Logger.Info("[dry-run] tunnel engine stopped", "tunnel_id", lease.ID)
	return nil
}

// ClientStatus exposes live client state for `host-client status`.
type ClientStatus struct {
	TunnelID          string          `json:"tunnel_id"`
	NodeID            string          `json:"node_id"`
	ControlVersion    string          `json:"control_version,omitempty"`
	GameID            string          `json:"game_id"`
	Mode              string          `json:"mode,omitempty"`
	SessionKey        string          `json:"session_key"`
	PublicConnectAddr string          `json:"public_connect_addr"`
	Socks5Addr        string          `json:"socks5_addr,omitempty"`
	Ports             []uint16        `json:"ports"`
	LocalPorts        []uint16        `json:"local_ports,omitempty"`
	PortProtocols     []string        `json:"port_protocols,omitempty"`
	Forwards          []ForwardTarget `json:"forwards,omitempty"`
	ClientWGIP        string          `json:"client_wg_ip"`
	PublicKey         string          `json:"client_public_key"`
	Engine            string          `json:"engine"`
	ExpiresAt         time.Time       `json:"expires_at"`
	LastHeartbeatAt   time.Time       `json:"last_heartbeat_at"`
	LastError         string          `json:"last_error,omitempty"`
}

// Session manages one client tunnel lease lifecycle against the Control Plane.
type Session struct {
	ControlURL           string
	AuthToken            string // Optional token (required when connecting to a private relay node)
	UserID               string
	NodeID               string
	Game                 gamespec.Spec
	Mode                 string
	Protocols            []string
	PreferredPorts       []uint16
	LocalPorts           []uint16
	ProcessNamesOverride []string
	Forwards             []ForwardTarget
	Socks5ListenAddr     string
	SessionKey           string
	ShardCount           int
	ExcludePorts         []uint16
	KeyPair              wgkey.KeyPair // Optional persistent X25519 keys for 3.2 idempotent reconnect
	Engine               Engine
	Logger               *slog.Logger

	httpClient   *http.Client
	lease        proto.TunnelLease
	controlToken string
	hbInterval   time.Duration

	statusMu sync.RWMutex
	status   ClientStatus
}

// StatusSnapshot returns current live lease status for CLI/UI reporting.
func (s *Session) StatusSnapshot() ClientStatus {
	s.statusMu.RLock()
	defer s.statusMu.RUnlock()
	cp := s.status
	cp.Ports = append([]uint16(nil), s.status.Ports...)
	cp.LocalPorts = append([]uint16(nil), s.status.LocalPorts...)
	cp.PortProtocols = append([]string(nil), s.status.PortProtocols...)
	cp.Forwards = append([]ForwardTarget(nil), s.status.Forwards...)
	return cp
}

// Acquire reuses or generates a local X25519 keypair and allocates (or renews) a tunnel lease.
func (s *Session) Acquire(ctx context.Context) (proto.TunnelLease, error) {
	s.httpClient = &http.Client{Timeout: 8 * time.Second}
	if s.KeyPair.PrivateKey == "" || s.KeyPair.PublicKey == "" {
		kp, err := wgkey.GenerateKeyPair()
		if err != nil {
			return proto.TunnelLease{}, err
		}
		s.KeyPair = kp
	}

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
		Mode:            s.Mode,
		SessionKey:      s.SessionKey,
		ShardCount:      s.ShardCount,
		Protocols:       append([]string(nil), s.Protocols...),
		PreferredPorts:  append([]uint16(nil), s.PreferredPorts...),
		ClientPublicKey: s.KeyPair.PublicKey,
		ExcludePorts:    s.ExcludePorts,
	}
	var resp proto.AllocateTunnelResponse
	if err := s.doJSON(ctx, http.MethodPost, "/api/v1/tunnels/allocate", reqPayload, &resp, nil); err != nil {
		return proto.TunnelLease{}, err
	}
	s.lease = resp.Tunnel
	if resp.GameSpec.ID != "" {
		s.Game = gamespec.CloneSpec(resp.GameSpec)
	}
	if len(s.ProcessNamesOverride) > 0 {
		s.Game.ProcessNames = mergeUniqueStrings(s.Game.ProcessNames, s.ProcessNamesOverride)
	}
	var effectiveLocalPorts []uint16
	if len(s.LocalPorts) > 0 {
		n := min(len(s.LocalPorts), len(s.lease.Ports))
		effectiveLocalPorts = append([]uint16(nil), s.LocalPorts[:n]...)
		s.Game.RequirePortAlign = false
		s.Game.DefaultPorts = effectiveLocalPorts
	} else if !s.Game.RequirePortAlign && len(s.Game.DefaultPorts) > 0 {
		n := min(len(s.Game.DefaultPorts), len(s.lease.Ports))
		effectiveLocalPorts = append([]uint16(nil), s.Game.DefaultPorts[:n]...)
	}

	s.controlToken = resp.ControlToken
	s.hbInterval = time.Duration(resp.HeartbeatIntervalSec) * time.Second
	if s.hbInterval <= 0 {
		s.hbInterval = 30 * time.Second
	}

	pubAddr := ""
	if len(s.lease.Ports) > 0 {
		pubAddr = fmt.Sprintf("%s:%d", s.lease.NodePublicIP, s.lease.Ports[0])
	} else if s.Socks5ListenAddr != "" {
		pubAddr = "socks5://" + s.Socks5ListenAddr
	}
	forwardsCopy := append([]ForwardTarget(nil), s.Forwards...)
	for i := range forwardsCopy {
		if i < len(s.lease.Ports) {
			forwardsCopy[i].PublicPort = s.lease.Ports[i]
		}
	}
	s.statusMu.Lock()
	s.status = ClientStatus{
		TunnelID:          s.lease.ID,
		NodeID:            s.lease.NodeID,
		ControlVersion:    strings.TrimSpace(resp.ControlVersion),
		GameID:            s.lease.GameID,
		Mode:              s.lease.Mode,
		SessionKey:        s.lease.SessionKey,
		PublicConnectAddr: pubAddr,
		Socks5Addr:        s.Socks5ListenAddr,
		Ports:             append([]uint16(nil), s.lease.Ports...),
		LocalPorts:        effectiveLocalPorts,
		PortProtocols:     append([]string(nil), s.lease.PortProtocols...),
		Forwards:          forwardsCopy,
		ClientWGIP:        s.lease.ClientWGIP,
		PublicKey:         s.KeyPair.PublicKey,
		Engine:            s.Engine.Name(),
		ExpiresAt:         s.lease.ExpiresAt,
		LastHeartbeatAt:   time.Now().UTC(),
	}
	s.statusMu.Unlock()
	return s.lease, nil
}

func (s *Session) tunnelHeaders() map[string]string {
	if s.controlToken == "" {
		return nil
	}
	return map[string]string{"X-Tunnel-Token": s.controlToken}
}

// Release terminates the active tunnel lease on the Control Plane immediately.
func (s *Session) Release(ctx context.Context) error {
	if s.lease.ID == "" {
		return nil
	}
	return s.doJSON(ctx, http.MethodDelete, "/api/v1/tunnels/"+s.lease.ID, nil, nil, s.tunnelHeaders())
}

// Run blocks while maintaining Control Plane heartbeats and running the tunnel Engine until ctx ends
// or the remote node/tunnel is released (returning ErrLeaseEvicted).
func (s *Session) Run(ctx context.Context) error {
	runCtx, cancelRun := context.WithCancel(ctx)
	defer cancelRun()

	releasedRemotely := false
	defer func() {
		if releasedRemotely {
			return
		}
		releaseCtx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
		defer cancel()
		_ = s.Release(releaseCtx)
		s.Logger.Info("released tunnel lease", "tunnel_id", s.lease.ID)
	}()

	errCh := make(chan error, 1)
	go func() {
		errCh <- s.Engine.Start(runCtx, s.lease, s.KeyPair.PrivateKey, s.Game)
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
			var hbResp proto.TunnelHeartbeatResponse
			err := s.doJSON(runCtx, http.MethodPost, "/api/v1/tunnels/"+s.lease.ID+"/heartbeat", proto.TunnelHeartbeatRequest{}, &hbResp, s.tunnelHeaders())
			if err != nil {
				var ae *httpStatusError
				if errors.As(err, &ae) && (ae.StatusCode == http.StatusNotFound || ae.StatusCode == http.StatusGone) {
					releasedRemotely = true
					s.Logger.Warn("relay node released or tunnel closed remotely; tearing down local tunnel", "tunnel_id", s.lease.ID)
					cancelRun()
					<-errCh
					return ErrLeaseEvicted
				}
				s.statusMu.Lock()
				s.status.LastError = err.Error()
				s.statusMu.Unlock()
				s.Logger.Warn("tunnel heartbeat failed", "tunnel_id", s.lease.ID, "err", err)
				continue
			}
			s.statusMu.Lock()
			s.status.ExpiresAt = hbResp.ExpiresAt
			s.status.LastHeartbeatAt = time.Now().UTC()
			s.status.LastError = ""
			s.statusMu.Unlock()
		}
	}
}

func (s *Session) pickFirstOnlineNode(ctx context.Context) (string, error) {
	var resp struct {
		Nodes []proto.NodePublicView `json:"nodes"`
	}
	if err := s.doJSON(ctx, http.MethodGet, "/api/v1/nodes", nil, &resp, nil); err != nil {
		return "", err
	}
	for _, n := range resp.Nodes {
		if n.Online && !n.TrafficExceeded && n.Status != proto.NodeStatusTrafficExceeded {
			return n.NodeID, nil
		}
	}
	return "", fmt.Errorf("no online relay nodes registered")
}

type httpStatusError struct {
	Method     string
	Path       string
	StatusCode int
	Body       string
}

func (e *httpStatusError) Error() string {
	return fmt.Sprintf("api %s %s -> %d: %s", e.Method, e.Path, e.StatusCode, e.Body)
}

func (s *Session) doJSON(ctx context.Context, method, path string, reqBody, respBody any, extraHeaders map[string]string) error {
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
	if s.AuthToken != "" {
		req.Header.Set("Authorization", "Bearer "+s.AuthToken)
	}
	for k, v := range extraHeaders {
		req.Header.Set(k, v)
	}
	resp, err := s.httpClient.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode >= 300 {
		rawErr, _ := io.ReadAll(io.LimitReader(resp.Body, 4096))
		return &httpStatusError{
			Method:     method,
			Path:       path,
			StatusCode: resp.StatusCode,
			Body:       strings.TrimSpace(string(rawErr)),
		}
	}
	if respBody != nil {
		return json.NewDecoder(resp.Body).Decode(respBody)
	}
	return nil
}

func mergeUniqueStrings(base, extra []string) []string {
	out := make([]string, 0, len(base)+len(extra))
	seen := make(map[string]struct{}, len(base)+len(extra))
	for _, list := range [][]string{base, extra} {
		for _, item := range list {
			v := strings.TrimSpace(item)
			if v == "" {
				continue
			}
			k := strings.ToLower(v)
			if _, ok := seen[k]; ok {
				continue
			}
			seen[k] = struct{}{}
			out = append(out, v)
		}
	}
	return out
}
