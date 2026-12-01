// Package agent coordinates node registration, heartbeat telemetry, snapshot reconciliation,
// idle WireGuard peer eviction, and 410-Gone self-teardown on explicit node release.
package agent

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"maps"
	"net/http"
	"net/netip"
	"strings"
	"sync"
	"time"

	"dst-wg-relay/internal/pkg/gamespec"
	"dst-wg-relay/internal/pkg/proto"
	"dst-wg-relay/internal/relay/dnsproxy"
	"dst-wg-relay/internal/relay/nft"
	"dst-wg-relay/internal/relay/probe"
	"dst-wg-relay/internal/relay/qos"
	"dst-wg-relay/internal/relay/wg"
)

// Config defines relay node runtime behavior and upstream Control Plane address.
type Config struct {
	ControlURL        string
	EnrollToken       string // Admin token or registered user's enroll token
	NodeToken         string // Self-generated unique per-node secret persisted locally
	Node              proto.NodeRegisterRequest
	SyncInterval      time.Duration
	ProbeInterval     time.Duration
	StaleHandshakeTTL time.Duration
	PeerRateMbps      int
	EnableDNSProxy    bool
	DNSListenAddr     string
	UpstreamDNS       string
	ProbeListenAddr   string
	Prober            probe.HostProber
	OnReleased        func() // Called after flushing rules when control plane returns 410 Gone
	Logger            *slog.Logger
}

// RuntimeStatus summarizes current node health for `relay-agent status`.
type RuntimeStatus struct {
	NodeID        string            `json:"node_id"`
	InstanceID    string            `json:"instance_id"`
	IsPrivate     bool              `json:"is_private"`
	RateLimitMbps int               `json:"rate_limit_mbps"`
	Registered    bool              `json:"registered"`
	ActiveTunnels int               `json:"active_tunnels"`
	Tunnels       []TunnelSummary   `json:"tunnels,omitempty"`
	LatenciesMS   map[string]int    `json:"latencies_ms,omitempty"`
	LastSyncAt    time.Time         `json:"last_sync_at"`
	LastError     string            `json:"last_error,omitempty"`
}

// TunnelSummary shows concise live room mapping status on this relay node.
type TunnelSummary struct {
	ID         string   `json:"id"`
	UserID     string   `json:"user_id"`
	GameID     string   `json:"game_id"`
	ClientWGIP string   `json:"client_wg_ip"`
	Ports      []uint16 `json:"ports"`
}

// Agent runs the control loop for one relay server.
type Agent struct {
	cfg            Config
	wgMgr          wg.Manager
	nftMgr         nft.Manager
	qosMgr         qos.Manager
	prober         probe.HostProber
	client         *http.Client
	games          map[string]gamespec.Spec
	lastReg        bool
	regFailures    int
	nextRegAttempt time.Time
	lastProbeAt    time.Time
	latencies      map[string]int

	statusMu sync.RWMutex
	status   RuntimeStatus
}

// New constructs a relay Agent wired to wg, nft, qos, and latency probe backends.
func New(cfg Config, wgMgr wg.Manager, nftMgr nft.Manager, qosMgr qos.Manager) *Agent {
	if cfg.SyncInterval <= 0 {
		cfg.SyncInterval = 5 * time.Second
	}
	if cfg.ProbeInterval <= 0 {
		cfg.ProbeInterval = 15 * time.Second
	}
	if cfg.StaleHandshakeTTL <= 0 {
		cfg.StaleHandshakeTTL = 5 * time.Minute
	}
	if cfg.PeerRateMbps <= 0 {
		cfg.PeerRateMbps = 10
	}
	cfg.Node.RateLimitMbps = cfg.PeerRateMbps
	if cfg.Node.NodeToken == "" && cfg.NodeToken != "" {
		cfg.Node.NodeToken = cfg.NodeToken
	}

	return &Agent{
		cfg:       cfg,
		wgMgr:     wgMgr,
		nftMgr:    nftMgr,
		qosMgr:    qosMgr,
		prober:    cfg.Prober,
		client:    &http.Client{Timeout: 8 * time.Second},
		games:     gamespec.DefaultRegistry(),
		latencies: make(map[string]int),
		status: RuntimeStatus{
			NodeID:        cfg.Node.NodeID,
			InstanceID:    cfg.Node.InstanceID,
			IsPrivate:     cfg.Node.IsPrivate,
			RateLimitMbps: cfg.PeerRateMbps,
		},
	}
}

// StatusSnapshot returns a thread-safe copy of the agent's current live state.
func (a *Agent) StatusSnapshot() RuntimeStatus {
	a.statusMu.RLock()
	defer a.statusMu.RUnlock()
	cp := a.status
	cp.LatenciesMS = maps.Clone(a.status.LatenciesMS)
	if len(a.status.Tunnels) > 0 {
		cp.Tunnels = append([]TunnelSummary(nil), a.status.Tunnels...)
	}
	return cp
}

// Run starts base firewall rules, optional DNS whitelist proxy, /ping probe server,
// and periodic reconciliation until ctx cancels, node is revoked, or portal releases the instance.
func (a *Agent) Run(ctx context.Context) error {
	if err := a.nftMgr.EnsureBase(ctx); err != nil {
		return fmt.Errorf("ensure base nftables: %w", err)
	}

	if a.cfg.EnableDNSProxy {
		listen := a.cfg.DNSListenAddr
		if listen == "" {
			prefix, err := netip.ParsePrefix(a.cfg.Node.TunnelCIDR)
			if err != nil {
				return fmt.Errorf("parse tunnel_cidr for dns listener: %w", err)
			}
			listen = fmt.Sprintf("%s:53", prefix.Masked().Addr().Next().String())
		}
		dnsSrv := dnsproxy.New(dnsproxy.Config{
			ListenAddr:   listen,
			UpstreamAddr: a.cfg.UpstreamDNS,
			IsAllowed:    a.isDomainAllowedByAnyGame,
			OnResolved: func(c context.Context, _ string, ips []netip.Addr, ttl time.Duration) error {
				return a.nftMgr.AllowEgressIPs(c, ips, ttl)
			},
			Logger: a.cfg.Logger,
		})
		go func() {
			if err := dnsSrv.ListenAndServe(ctx); err != nil && ctx.Err() == nil {
				a.cfg.Logger.Error("dns proxy stopped", "err", err)
			}
		}()
	}

	if a.cfg.ProbeListenAddr != "" {
		go func() {
			if err := probe.ServeHTTPPing(ctx, a.cfg.ProbeListenAddr, a.cfg.Node.NodeID, a.cfg.Logger); err != nil && ctx.Err() == nil {
				a.cfg.Logger.Error("browser probe endpoint stopped", "err", err)
			}
		}()
	}

	if err := a.registerWithRetry(ctx); err != nil {
		if ctx.Err() != nil {
			return nil
		}
		if isReleasedError(err) {
			a.handleExplicitRelease()
			return nil
		}
		return err
	}
	defer a.deregisterOnShutdown()

	ticker := time.NewTicker(a.cfg.SyncInterval)
	defer ticker.Stop()

	for {
		if err := a.ReconcileOnce(ctx); err != nil && ctx.Err() == nil {
			if isReleasedError(err) {
				a.handleExplicitRelease()
				return nil
			}
			if isFatalAuthError(err) {
				a.setStatusError(err.Error())
				a.cfg.Logger.Error("node credentials rejected or revoked; stopping relay-agent", "err", err)
				return err
			}
			a.setStatusError(err.Error())
			a.cfg.Logger.Warn("relay reconcile cycle failed", "err", err)
		}
		select {
		case <-ctx.Done():
			a.cleanupDataPlane()
			return nil
		case <-ticker.C:
		}
	}
}

// ReconcileOnce sends node heartbeat, pulls active tunnels snapshot, and reconciles local data plane.
func (a *Agent) ReconcileOnce(ctx context.Context) error {
	if !a.lastReg {
		now := time.Now()
		if !a.nextRegAttempt.IsZero() && now.Before(a.nextRegAttempt) {
			return nil
		}
		if err := a.registerNode(ctx); err != nil {
			a.regFailures++
			backoff := retryBackoff(a.regFailures)
			a.nextRegAttempt = now.Add(backoff)
			if isFatalAuthError(err) || isReleasedError(err) {
				return err
			}
			return fmt.Errorf("%w (next retry in %s)", err, backoff)
		}
	}

	stats, err := a.wgMgr.ListPeerStats(ctx)
	if err != nil {
		return fmt.Errorf("read peer stats: %w", err)
	}

	snap, err := a.fetchSnapshot(ctx)
	if err != nil {
		return err
	}

	staleIDs := detectStaleTunnels(snap.Tunnels, stats, time.Now().UTC(), a.cfg.StaleHandshakeTTL)
	latencies := a.measureTunnelLatencies(ctx, snap.Tunnels, staleIDs, time.Now().UTC())
	if err := a.sendHeartbeat(ctx, len(stats), staleIDs, latencies); err != nil {
		return err
	}

	staleSet := make(map[string]struct{}, len(staleIDs))
	for _, id := range staleIDs {
		staleSet[id] = struct{}{}
	}

	peers := make([]wg.PeerSpec, 0, len(snap.Tunnels))
	mappings := make([]nft.PortMapping, 0, len(snap.Tunnels)*2)
	clientIPs := make([]string, 0, len(snap.Tunnels))
	summaries := make([]TunnelSummary, 0, len(snap.Tunnels))

	for _, tun := range snap.Tunnels {
		if _, isStale := staleSet[tun.ID]; isStale {
			continue
		}
		peers = append(peers, wg.PeerSpec{
			PublicKey: tun.ClientPublicKey,
			AllowedIP: tun.ClientWGIP,
			TunnelID:  tun.ID,
		})
		clientIPs = append(clientIPs, tun.ClientWGIP)
		summaries = append(summaries, TunnelSummary{
			ID:         tun.ID,
			UserID:     tun.UserID,
			GameID:     tun.GameID,
			ClientWGIP: tun.ClientWGIP,
			Ports:      append([]uint16(nil), tun.Ports...),
		})
		for _, p := range tun.Ports {
			mappings = append(mappings, nft.PortMapping{
				PublicPort: p,
				TargetIP:   tun.ClientWGIP,
				TargetPort: p,
			})
		}
	}

	if err := a.wgMgr.SyncPeers(ctx, peers); err != nil {
		return fmt.Errorf("sync wg peers: %w", err)
	}
	if err := a.nftMgr.SyncPortMappings(ctx, mappings); err != nil {
		return fmt.Errorf("sync nft mappings: %w", err)
	}
	if err := a.qosMgr.SyncPeerLimits(ctx, clientIPs, a.cfg.PeerRateMbps); err != nil {
		return fmt.Errorf("sync qos limits: %w", err)
	}

	a.statusMu.Lock()
	a.status.Registered = a.lastReg
	a.status.ActiveTunnels = len(summaries)
	a.status.Tunnels = summaries
	a.status.LatenciesMS = maps.Clone(latencies)
	a.status.LastSyncAt = time.Now().UTC()
	a.status.LastError = ""
	a.statusMu.Unlock()
	return nil
}

func (a *Agent) handleExplicitRelease() {
	a.cfg.Logger.Warn("node was released from control plane; clearing relay forwarding, disabling autostart, and exiting",
		"node_id", a.cfg.Node.NodeID, "instance_id", a.cfg.Node.InstanceID)
	a.lastReg = false
	a.cleanupDataPlane()
	if a.cfg.OnReleased != nil {
		a.cfg.OnReleased()
	}
}

func (a *Agent) cleanupDataPlane() {
	cleanCtx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	_ = a.nftMgr.SyncPortMappings(cleanCtx, nil)
	_ = a.wgMgr.SyncPeers(cleanCtx, nil)
	_ = a.qosMgr.SyncPeerLimits(cleanCtx, nil, 0)
}

func (a *Agent) setStatusError(msg string) {
	a.statusMu.Lock()
	a.status.Registered = a.lastReg
	a.status.LastError = msg
	a.statusMu.Unlock()
}

func (a *Agent) isDomainAllowedByAnyGame(fqdn string) bool {
	for _, spec := range a.games {
		if spec.MatchesDomain(fqdn) {
			return true
		}
	}
	return false
}

func detectStaleTunnels(tunnels []proto.TunnelLease, stats map[string]wg.PeerStats, now time.Time, staleTTL time.Duration) []string {
	var stale []string
	for _, tun := range tunnels {
		if now.Sub(tun.CreatedAt) < staleTTL {
			continue
		}
		st, ok := stats[tun.ClientPublicKey]
		if !ok {
			continue
		}
		if st.LatestHandshake.IsZero() || now.Sub(st.LatestHandshake) > staleTTL {
			stale = append(stale, tun.ID)
		}
	}
	return stale
}

func (a *Agent) registerWithRetry(ctx context.Context) error {
	for attempt := 0; ; attempt++ {
		if err := a.registerNode(ctx); err == nil {
			return nil
		} else {
			if isFatalAuthError(err) || isReleasedError(err) {
				return err
			}
			backoff := retryBackoff(attempt + 1)
			a.setStatusError(err.Error())
			a.cfg.Logger.Warn("failed to register node, backing off", "retry_in", backoff.String(), "err", err)
			select {
			case <-ctx.Done():
				return ctx.Err()
			case <-time.After(backoff):
			}
		}
	}
}

func (a *Agent) registerNode(ctx context.Context) error {
	if err := a.doJSON(ctx, http.MethodPost, "/api/v1/nodes/register", a.cfg.Node, nil, nil); err != nil {
		return err
	}
	a.lastReg = true
	a.regFailures = 0
	a.nextRegAttempt = time.Time{}
	a.statusMu.Lock()
	a.status.Registered = true
	a.status.LastError = ""
	a.statusMu.Unlock()
	a.cfg.Logger.Info("registered node with control plane", "node_id", a.cfg.Node.NodeID, "private", a.cfg.Node.IsPrivate)
	return nil
}

func (a *Agent) deregisterOnShutdown() {
	if !a.lastReg {
		return
	}
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	path := fmt.Sprintf("/api/v1/nodes/%s", a.cfg.Node.NodeID)
	headers := map[string]string{"X-Relay-Graceful": "1"}
	if err := a.doJSON(ctx, http.MethodDelete, path, nil, nil, headers); err != nil {
		if !isReleasedError(err) {
			a.cfg.Logger.Warn("graceful node deregister failed", "node_id", a.cfg.Node.NodeID, "err", err)
		}
		return
	}
	a.lastReg = false
	a.cfg.Logger.Info("gracefully deregistered node from control plane", "node_id", a.cfg.Node.NodeID)
}

func (a *Agent) measureTunnelLatencies(ctx context.Context, tunnels []proto.TunnelLease, staleIDs []string, now time.Time) map[string]int {
	if a.prober == nil || len(tunnels) == 0 {
		return nil
	}
	if !a.lastProbeAt.IsZero() && now.Sub(a.lastProbeAt) < a.cfg.ProbeInterval {
		return a.latencies
	}

	staleSet := make(map[string]struct{}, len(staleIDs))
	for _, id := range staleIDs {
		staleSet[id] = struct{}{}
	}

	var (
		mu        sync.Mutex
		waitGroup sync.WaitGroup
		next      = make(map[string]int, len(tunnels))
	)
	for _, tun := range tunnels {
		if _, isStale := staleSet[tun.ID]; isStale {
			continue
		}
		waitGroup.Add(1)
		go func(id, ip string) {
			defer waitGroup.Done()
			if ms, ok := a.prober.ProbeHostMS(ctx, ip); ok {
				mu.Lock()
				next[id] = ms
				mu.Unlock()
			}
		}(tun.ID, tun.ClientWGIP)
	}
	waitGroup.Wait()

	a.lastProbeAt = now
	a.latencies = next
	return next
}

func (a *Agent) sendHeartbeat(ctx context.Context, activePeers int, staleIDs []string, latencies map[string]int) error {
	path := fmt.Sprintf("/api/v1/nodes/%s/heartbeat", a.cfg.Node.NodeID)
	return a.doJSON(ctx, http.MethodPost, path, proto.NodeHeartbeatRequest{
		InstanceID:      a.cfg.Node.InstanceID,
		ActivePeers:     activePeers,
		StaleTunnelIDs:  staleIDs,
		TunnelLatencies: latencies,
	}, nil, nil)
}

func (a *Agent) fetchSnapshot(ctx context.Context) (proto.NodeSnapshotResponse, error) {
	var snap proto.NodeSnapshotResponse
	path := fmt.Sprintf("/api/v1/nodes/%s/snapshot", a.cfg.Node.NodeID)
	err := a.doJSON(ctx, http.MethodGet, path, nil, &snap, nil)
	return snap, err
}

func (a *Agent) doJSON(ctx context.Context, method, path string, reqBody any, respBody any, extraHeaders map[string]string) error {
	var bodyReader io.Reader
	if reqBody != nil {
		raw, err := json.Marshal(reqBody)
		if err != nil {
			return err
		}
		bodyReader = bytes.NewReader(raw)
	}
	url := strings.TrimRight(a.cfg.ControlURL, "/") + path
	req, err := http.NewRequestWithContext(ctx, method, url, bodyReader)
	if err != nil {
		return err
	}
	if reqBody != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	if a.cfg.EnrollToken != "" {
		req.Header.Set("Authorization", "Bearer "+a.cfg.EnrollToken)
	}
	if a.cfg.NodeToken != "" {
		req.Header.Set("X-Node-Token", a.cfg.NodeToken)
	}
	if a.cfg.Node.InstanceID != "" {
		req.Header.Set("X-Relay-Instance", a.cfg.Node.InstanceID)
	}
	for k, v := range extraHeaders {
		req.Header.Set(k, v)
	}

	resp, err := a.client.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()

	if resp.StatusCode >= 300 {
		rawErr, _ := io.ReadAll(io.LimitReader(resp.Body, 4096))
		if resp.StatusCode == http.StatusNotFound {
			a.lastReg = false
		}
		return &apiError{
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

func retryBackoff(attempt int) time.Duration {
	if attempt <= 1 {
		return 3 * time.Second
	}
	shift := min(attempt-1, 5)
	d := (3 * time.Second) << shift
	if d > 60*time.Second {
		return 60 * time.Second
	}
	return d
}

type apiError struct {
	Method     string
	Path       string
	StatusCode int
	Body       string
}

func (e *apiError) Error() string {
	return fmt.Sprintf("control plane %s %s -> %d: %s", e.Method, e.Path, e.StatusCode, e.Body)
}

func isFatalAuthError(err error) bool {
	var ae *apiError
	if errors.As(err, &ae) {
		return ae.StatusCode == http.StatusUnauthorized || ae.StatusCode == http.StatusForbidden
	}
	return false
}

func isReleasedError(err error) bool {
	var ae *apiError
	if errors.As(err, &ae) {
		return ae.StatusCode == http.StatusGone
	}
	return false
}
