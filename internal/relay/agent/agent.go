// Package agent coordinates node registration, heartbeat telemetry, snapshot reconciliation,
// and idle WireGuard peer eviction on a relay host.
package agent

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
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
	AdminToken        string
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
	Logger            *slog.Logger
}

// Agent runs the control loop for one relay server.
type Agent struct {
	cfg         Config
	wgMgr       wg.Manager
	nftMgr      nft.Manager
	qosMgr      qos.Manager
	prober      probe.HostProber
	client      *http.Client
	games       map[string]gamespec.Spec
	lastReg     bool
	lastProbeAt time.Time
	latencies   map[string]int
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
	return &Agent{
		cfg:       cfg,
		wgMgr:     wgMgr,
		nftMgr:    nftMgr,
		qosMgr:    qosMgr,
		prober:    cfg.Prober,
		client:    &http.Client{Timeout: 8 * time.Second},
		games:     gamespec.DefaultRegistry(),
		latencies: make(map[string]int),
	}
}

// Run starts base firewall rules, optional DNS whitelist proxy, and periodic reconciliation.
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

	if err := a.registerWithRetry(ctx); err != nil && ctx.Err() != nil {
		return nil
	}

	ticker := time.NewTicker(a.cfg.SyncInterval)
	defer ticker.Stop()

	for {
		if err := a.ReconcileOnce(ctx); err != nil && ctx.Err() == nil {
			a.cfg.Logger.Warn("relay reconcile cycle failed", "err", err)
		}
		select {
		case <-ctx.Done():
			return nil
		case <-ticker.C:
		}
	}
}

// ReconcileOnce sends node heartbeat, pulls active tunnels snapshot, and reconciles local data plane.
func (a *Agent) ReconcileOnce(ctx context.Context) error {
	if !a.lastReg {
		if err := a.registerNode(ctx); err != nil {
			return err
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

	// Filter out stale tunnels immediately so local nft/wg cleanup occurs in the same tick.
	staleSet := make(map[string]struct{}, len(staleIDs))
	for _, id := range staleIDs {
		staleSet[id] = struct{}{}
	}

	peers := make([]wg.PeerSpec, 0, len(snap.Tunnels))
	mappings := make([]nft.PortMapping, 0, len(snap.Tunnels)*2)
	clientIPs := make([]string, 0, len(snap.Tunnels))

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
	return nil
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
		// Give freshly created tunnels a grace period before checking WG handshakes.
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
	for {
		if err := a.registerNode(ctx); err == nil {
			return nil
		} else {
			a.cfg.Logger.Warn("failed to register node, retrying...", "err", err)
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(3 * time.Second):
		}
	}
}

func (a *Agent) registerNode(ctx context.Context) error {
	if err := a.doJSON(ctx, http.MethodPost, "/api/v1/nodes/register", a.cfg.Node, nil); err != nil {
		return err
	}
	a.lastReg = true
	a.cfg.Logger.Info("registered node with control plane", "node_id", a.cfg.Node.NodeID)
	return nil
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
		ActivePeers:     activePeers,
		StaleTunnelIDs:  staleIDs,
		TunnelLatencies: latencies,
	}, nil)
}

func (a *Agent) fetchSnapshot(ctx context.Context) (proto.NodeSnapshotResponse, error) {
	var snap proto.NodeSnapshotResponse
	path := fmt.Sprintf("/api/v1/nodes/%s/snapshot", a.cfg.Node.NodeID)
	err := a.doJSON(ctx, http.MethodGet, path, nil, &snap)
	return snap, err
}

func (a *Agent) doJSON(ctx context.Context, method, path string, reqBody any, respBody any) error {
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
	if a.cfg.AdminToken != "" {
		req.Header.Set("Authorization", "Bearer "+a.cfg.AdminToken)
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
		return fmt.Errorf("control plane %s %s -> %d: %s", method, path, resp.StatusCode, strings.TrimSpace(string(rawErr)))
	}
	if respBody != nil {
		return json.NewDecoder(resp.Body).Decode(respBody)
	}
	return nil
}
