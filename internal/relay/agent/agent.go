// Package agent coordinates node registration, heartbeat telemetry, snapshot reconciliation,
// idle/offline tunnel cleanup, traffic quota enforcement, custom template loading, and 410-Gone teardown.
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
	"slices"
	"strings"
	"sync"
	"time"

	"dst-wg-relay/internal/pkg/buildinfo"
	"dst-wg-relay/internal/pkg/gamespec"
	"dst-wg-relay/internal/pkg/proto"
	"dst-wg-relay/internal/pkg/pushrpc"
	"dst-wg-relay/internal/relay/dnsproxy"
	"dst-wg-relay/internal/relay/nft"
	"dst-wg-relay/internal/relay/probe"
	"dst-wg-relay/internal/relay/qos"
	"dst-wg-relay/internal/relay/traffic"
	"dst-wg-relay/internal/relay/wg"

	"google.golang.org/grpc"
)

const (
	idleMinDataDeltaBytes    = 512
	wgHandshakeWarnThreshold = 25 * time.Second
)

// Config defines relay node runtime behavior and upstream Control Plane address.
type Config struct {
	ControlURL        string
	EnrollToken       string // Admin token or registered user's enroll token
	NodeToken         string // Self-generated unique per-node secret persisted locally
	Node              proto.NodeRegisterRequest
	SyncInterval      time.Duration
	ProbeInterval     time.Duration
	StaleHandshakeTTL time.Duration // Backward-compatible alias for ClientOfflineTTL
	ClientOfflineTTL  time.Duration // Always-on offline/exited client detection TTL (default 3m)
	IdleTimeout       time.Duration // Optional no-business-traffic idle kick (0 = never)
	PeerRateMbps      int
	DisableQoS        bool // Explicitly disables per-peer tc rate limiting when true (e.g., --rate-mbps 0)
	EnableDNSProxy    bool
	DNSListenAddr     string
	UpstreamDNS       string
	ProbeListenAddr   string
	Prober            probe.HostProber
	TrafficTracker    *traffic.Tracker
	TemplateLoader    *TemplateLoader
	EnableGRPCPush    bool
	GRPCAddr          string
	GRPCDialOpts      []grpc.DialOption
	OnReleased        func() // Called after flushing rules when control plane returns 410 Gone
	Logger            *slog.Logger
}

// RuntimeStatus summarizes current node health for `relay-agent status`.
type RuntimeStatus struct {
	ControlURL             string                  `json:"control_url,omitempty"`
	AgentVersion           string                  `json:"agent_version,omitempty"`
	ControlVersion         string                  `json:"control_version,omitempty"`
	NodeID                 string                  `json:"node_id"`
	InstanceID             string                  `json:"instance_id"`
	IsPrivate              bool                    `json:"is_private"`
	AllowTCP               bool                    `json:"allow_tcp"`
	AllowEgress            bool                    `json:"allow_egress"`
	RateLimitMbps          int                     `json:"rate_limit_mbps"`
	IdleTimeoutSec         int                     `json:"idle_timeout_sec"`
	CustomTemplatesEnabled bool                    `json:"custom_templates_enabled"`
	TrafficExceeded        bool                    `json:"traffic_exceeded"`
	Traffic                *proto.NodeTrafficStats `json:"traffic,omitempty"`
	WGHandshakeOK          *bool                   `json:"wg_handshake_ok,omitempty"`
	HostWarnings           []string                `json:"host_warnings,omitempty"`
	Registered             bool                    `json:"registered"`
	ActiveTunnels          int                     `json:"active_tunnels"`
	Tunnels                []TunnelSummary         `json:"tunnels,omitempty"`
	LatenciesMS            map[string]int          `json:"latencies_ms,omitempty"`
	LastSyncAt             time.Time               `json:"last_sync_at"`
	LastError              string                  `json:"last_error,omitempty"`
}

// TunnelSummary shows concise live room mapping status on this relay node.
type TunnelSummary struct {
	ID            string   `json:"id"`
	UserID        string   `json:"user_id"`
	GameID        string   `json:"game_id"`
	Mode          string   `json:"mode,omitempty"`
	ClientWGIP    string   `json:"client_wg_ip"`
	Ports         []uint16 `json:"ports"`
	PortProtocols []string `json:"port_protocols,omitempty"`
}

type peerActivity struct {
	lastBytes    uint64
	lastActiveAt time.Time
}

// Agent runs the control loop for one relay server.
type Agent struct {
	cfg             Config
	wgMgr           wg.Manager
	nftMgr          nft.Manager
	qosMgr          qos.Manager
	prober          probe.HostProber
	client          *http.Client
	games           map[string]gamespec.Spec
	lastReg         bool
	regFailures     int
	nextRegAttempt  time.Time
	lastProbeAt        time.Time
	lastHostCheckAt    time.Time
	hostCheckOK        *bool
	hostWarnings       []string
	latencies          map[string]int
	peerActivity       map[string]peerActivity
	trafficExceeded    bool
	hasSeenWGHandshake bool

	statusMu sync.RWMutex
	status   RuntimeStatus
}

// New constructs a relay Agent wired to wg, nft, qos, traffic tracker, template loader, and latency probe backends.
func New(cfg Config, wgMgr wg.Manager, nftMgr nft.Manager, qosMgr qos.Manager) *Agent {
	if cfg.SyncInterval <= 0 {
		cfg.SyncInterval = 5 * time.Second
	}
	if cfg.ProbeInterval <= 0 {
		cfg.ProbeInterval = 15 * time.Second
	}
	if cfg.ClientOfflineTTL <= 0 {
		if cfg.StaleHandshakeTTL > 0 {
			cfg.ClientOfflineTTL = cfg.StaleHandshakeTTL
		} else {
			cfg.ClientOfflineTTL = 3 * time.Minute
		}
	}
	if cfg.IdleTimeout < 0 {
		cfg.IdleTimeout = 0
	}
	if cfg.DisableQoS || cfg.PeerRateMbps < 0 {
		cfg.PeerRateMbps = 0
	} else if cfg.PeerRateMbps == 0 {
		cfg.PeerRateMbps = 10
	}
	if cfg.Logger == nil {
		cfg.Logger = slog.Default()
	}

	cfg.Node.RateLimitMbps = cfg.PeerRateMbps
	cfg.Node.IdleTimeoutSec = int(cfg.IdleTimeout.Seconds())
	cfg.Node.ClientOfflineTTLSec = int(cfg.ClientOfflineTTL.Seconds())
	if cfg.Node.NodeToken == "" && cfg.NodeToken != "" {
		cfg.Node.NodeToken = cfg.NodeToken
	}
	if strings.TrimSpace(cfg.Node.AgentVersion) == "" {
		cfg.Node.AgentVersion = buildinfo.Current()
	}

	if cfg.TemplateLoader != nil {
		enabled, note, custom, _ := cfg.TemplateLoader.Snapshot()
		cfg.Node.CustomTemplatesEnabled = enabled
		cfg.Node.CustomTemplatesNote = note
		cfg.Node.CustomGames = custom
	}

	return &Agent{
		cfg:          cfg,
		wgMgr:        wgMgr,
		nftMgr:       nftMgr,
		qosMgr:       qosMgr,
		prober:       cfg.Prober,
		client:       &http.Client{Timeout: 8 * time.Second},
		games:        gamespec.DefaultRegistry(),
		latencies:    make(map[string]int),
		peerActivity: make(map[string]peerActivity),
		status: RuntimeStatus{
			ControlURL:             cfg.ControlURL,
			AgentVersion:           cfg.Node.AgentVersion,
			NodeID:                 cfg.Node.NodeID,
			InstanceID:             cfg.Node.InstanceID,
			IsPrivate:              cfg.Node.IsPrivate,
			RateLimitMbps:          cfg.PeerRateMbps,
			IdleTimeoutSec:         cfg.Node.IdleTimeoutSec,
			CustomTemplatesEnabled: cfg.Node.CustomTemplatesEnabled,
		},
	}
}

// StatusSnapshot returns a thread-safe copy of the agent's current live state.
func (a *Agent) StatusSnapshot() RuntimeStatus {
	a.statusMu.RLock()
	defer a.statusMu.RUnlock()
	cp := a.status
	if a.status.Traffic != nil {
		trCopy := *a.status.Traffic
		cp.Traffic = &trCopy
	}
	if a.status.WGHandshakeOK != nil {
		v := *a.status.WGHandshakeOK
		cp.WGHandshakeOK = &v
	}
	cp.LatenciesMS = maps.Clone(a.status.LatenciesMS)
	if len(a.status.Tunnels) > 0 {
		cp.Tunnels = append([]TunnelSummary(nil), a.status.Tunnels...)
	}
	if len(a.status.HostWarnings) > 0 {
		cp.HostWarnings = append([]string(nil), a.status.HostWarnings...)
	}
	return cp
}

// Run starts base firewall rules, custom static CIDRs, optional DNS whitelist proxy, /ping probe server,
// and periodic reconciliation until ctx cancels, node is revoked, or portal releases the instance.
func (a *Agent) Run(ctx context.Context) error {
	if a.cfg.TemplateLoader != nil {
		if a.cfg.TemplateLoader.ReloadIfDue(ctx, time.Now()) {
			a.refreshTemplateNodeFields()
		}
	}

	if err := a.nftMgr.EnsureBase(ctx); err != nil {
		return fmt.Errorf("ensure base nftables: %w", err)
	}
	a.reconcileHostFirewall(ctx, time.Now().UTC(), true)
	if err := a.syncStaticEgressCIDRs(ctx); err != nil {
		a.cfg.Logger.Warn("initial static egress cidr sync failed", "err", err)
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
			IsAllowed:    a.isDomainAllowed,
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

	pushCtx, pushCancel := context.WithCancel(ctx)
	defer pushCancel()
	pushCh := make(chan pushrpc.NodePushEvent, 32)
	if a.cfg.EnableGRPCPush {
		go a.runGRPCSubscriber(pushCtx, pushCh)
	}

	ticker := time.NewTicker(a.cfg.SyncInterval)
	defer ticker.Stop()

	for {
		if err := a.ReconcileOnce(ctx); err != nil && ctx.Err() == nil {
			if isReleasedError(err) {
				a.handleExplicitRelease()
				return nil
			}
			if isFatalAuthError(err) {
				a.lastReg = false
				a.cleanupDataPlane()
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
		case ev := <-pushCh:
			if done, exitErr := a.handlePushEvent(ctx, ev); done {
				return exitErr
			}
		case <-ticker.C:
		}
	}
}

func (a *Agent) handlePushEvent(_ context.Context, ev pushrpc.NodePushEvent) (bool, error) {
	switch ev.Type {
	case pushrpc.EventNodeReleased:
		a.handleExplicitRelease()
		return true, nil
	case pushrpc.EventNodeRevoked:
		err := fmt.Errorf("control plane revoked node via gRPC push: %s", ev.Reason)
		a.lastReg = false
		a.cleanupDataPlane()
		a.setStatusError(err.Error())
		a.cfg.Logger.Error("node revoked via gRPC push; stopping relay-agent", "reason", ev.Reason)
		return true, err
	case pushrpc.EventNodeStopped:
		a.cfg.Logger.Info("node stopped or evicted via gRPC push", "reason", ev.Reason)
		a.lastReg = false
		a.cleanupDataPlane()
		return false, nil
	case pushrpc.EventSync, pushrpc.EventTunnelStopped, pushrpc.EventTrafficReset:
		a.cfg.Logger.Debug("received immediate gRPC push sync", "type", ev.Type, "tunnel_id", ev.TunnelID, "reset_seq", ev.TrafficResetSeq)
		return false, nil
	default:
		return false, nil
	}
}

func (a *Agent) runGRPCSubscriber(ctx context.Context, out chan<- pushrpc.NodePushEvent) {
	subCfg := pushrpc.SubscribeConfig{
		ControlURL:  a.cfg.ControlURL,
		GRPCAddr:    a.cfg.GRPCAddr,
		NodeID:      a.cfg.Node.NodeID,
		InstanceID:  a.cfg.Node.InstanceID,
		EnrollToken: a.cfg.EnrollToken,
		NodeToken:   a.cfg.NodeToken,
		DialOpts:    a.cfg.GRPCDialOpts,
	}
	for attempt := 0; ctx.Err() == nil; attempt++ {
		err := pushrpc.RunStream(ctx, subCfg, func(ev pushrpc.NodePushEvent) error {
			attempt = 0
			if ev.Type == pushrpc.EventNodeReleased || ev.Type == pushrpc.EventNodeRevoked {
				select {
				case out <- ev:
				case <-ctx.Done():
				}
				return nil
			}
			select {
			case out <- ev:
			default:
			}
			return nil
		})
		if ctx.Err() != nil {
			return
		}
		if errors.Is(err, pushrpc.ErrInstanceReleased) {
			select {
			case out <- pushrpc.NodePushEvent{
				Type:       pushrpc.EventNodeReleased,
				NodeID:     a.cfg.Node.NodeID,
				InstanceID: a.cfg.Node.InstanceID,
			}:
			case <-ctx.Done():
			}
			return
		}
		if errors.Is(err, pushrpc.ErrAuthRejected) {
			select {
			case out <- pushrpc.NodePushEvent{
				Type:   pushrpc.EventNodeRevoked,
				NodeID: a.cfg.Node.NodeID,
				Reason: err.Error(),
			}:
			case <-ctx.Done():
			}
			return
		}
		backoff := retryBackoff(attempt + 1)
		a.cfg.Logger.Debug("grpc push stream disconnected, reconnecting", "retry_in", backoff.String(), "err", err)
		select {
		case <-ctx.Done():
			return
		case <-time.After(backoff):
		}
	}
}

// ReconcileOnce reloads custom templates if due, samples traffic limits, sends node heartbeat,
// pulls active tunnels snapshot, and reconciles local data plane.
func (a *Agent) ReconcileOnce(ctx context.Context) error {
	return a.reconcileAt(ctx, time.Now().UTC())
}

func (a *Agent) reconcileAt(ctx context.Context, now time.Time) error {
	a.reconcileHostFirewall(ctx, now, false)
	if a.cfg.TemplateLoader != nil && a.cfg.TemplateLoader.ReloadIfDue(ctx, now) {
		a.refreshTemplateNodeFields()
		if err := a.syncStaticEgressCIDRs(ctx); err != nil {
			a.cfg.Logger.Warn("sync updated static egress cidrs failed", "err", err)
		}
		if a.lastReg {
			if err := a.registerNode(ctx); err != nil {
				a.cfg.Logger.Warn("re-register node after template update failed", "err", err)
			}
		}
	}

	if !a.lastReg {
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

	var (
		trafficPtr      *proto.NodeTrafficStats
		trafficExceeded bool
		appliedResetSeq uint64
	)
	if a.cfg.TrafficTracker != nil {
		appliedResetSeq = a.cfg.TrafficTracker.ResetSeq()
		trStats := a.cfg.TrafficTracker.Sample(ctx, now)
		trafficPtr = &trStats
		trafficExceeded = trStats.Exceeded
	}

	if trafficExceeded {
		if !a.trafficExceeded {
			a.cfg.Logger.Warn("monthly traffic limit exceeded; suspending data plane forwarding until reset",
				"node_id", a.cfg.Node.NodeID,
				"used_bytes", trafficPtr.MonthRxBytes+trafficPtr.MonthTxBytes,
				"limit_bytes", trafficPtr.LimitBytes,
			)
			a.trafficExceeded = true
			a.cleanupDataPlane()
		}
		hbResp, err := a.sendHeartbeat(ctx, 0, nil, nil, nil, trafficPtr, true, appliedResetSeq)
		if err != nil {
			return err
		}
		if a.applyTrafficResetIfNeeded(ctx, hbResp.TrafficResetSeq, now, &trafficPtr, &trafficExceeded, &appliedResetSeq) {
			if _, err := a.sendHeartbeat(ctx, 0, nil, nil, nil, trafficPtr, trafficExceeded, appliedResetSeq); err != nil {
				return err
			}
		}
		if trafficExceeded {
			a.updateStatusSnapshot(nil, nil, nil, trafficPtr, true)
			return nil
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

	if a.applyTrafficResetIfNeeded(ctx, snap.Node.TrafficResetSeq, now, &trafficPtr, &trafficExceeded, &appliedResetSeq) {
		if trafficExceeded {
			a.trafficExceeded = true
			a.cleanupDataPlane()
			_, _ = a.sendHeartbeat(ctx, 0, nil, nil, nil, trafficPtr, true, appliedResetSeq)
			a.updateStatusSnapshot(nil, nil, nil, trafficPtr, true)
			return nil
		}
	}

	staleIDs := a.detectStaleTunnels(snap.Tunnels, stats, now)
	latencies := a.measureTunnelLatencies(ctx, snap.Tunnels, staleIDs, now)
	wgHandshakeOK := a.computeWGHandshakeSignal(snap.Tunnels, stats, now)
	hbResp, err := a.sendHeartbeat(ctx, len(stats), staleIDs, latencies, wgHandshakeOK, trafficPtr, false, appliedResetSeq)
	if err != nil {
		return err
	}
	if a.applyTrafficResetIfNeeded(ctx, hbResp.TrafficResetSeq, now, &trafficPtr, &trafficExceeded, &appliedResetSeq) {
		_, _ = a.sendHeartbeat(ctx, len(stats), nil, latencies, wgHandshakeOK, trafficPtr, trafficExceeded, appliedResetSeq)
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
			ID:            tun.ID,
			UserID:        tun.UserID,
			GameID:        tun.GameID,
			Mode:          tun.Mode,
			ClientWGIP:    tun.ClientWGIP,
			Ports:         append([]uint16(nil), tun.Ports...),
			PortProtocols: append([]string(nil), tun.PortProtocols...),
		})
		for i, p := range tun.Ports {
			protoStr := "udp"
			if i < len(tun.PortProtocols) && tun.PortProtocols[i] != "" {
				protoStr = tun.PortProtocols[i]
			}
			mappings = append(mappings, nft.PortMapping{
				PublicPort: p,
				TargetIP:   tun.ClientWGIP,
				TargetPort: p,
				Protocol:   protoStr,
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

	a.updateStatusSnapshot(summaries, latencies, wgHandshakeOK, trafficPtr, false)
	return nil
}

func (a *Agent) applyTrafficResetIfNeeded(
	ctx context.Context,
	serverResetSeq uint64,
	now time.Time,
	trafficPtr **proto.NodeTrafficStats,
	trafficExceeded *bool,
	appliedResetSeq *uint64,
) bool {
	if a.cfg.TrafficTracker == nil || serverResetSeq == 0 {
		return false
	}
	if !a.cfg.TrafficTracker.ApplyReset(ctx, serverResetSeq, now) {
		return false
	}
	fresh := a.cfg.TrafficTracker.Sample(ctx, now)
	*trafficPtr = &fresh
	*trafficExceeded = fresh.Exceeded
	*appliedResetSeq = a.cfg.TrafficTracker.ResetSeq()
	wasExceeded := a.trafficExceeded
	a.trafficExceeded = fresh.Exceeded
	a.cfg.Logger.Info("applied traffic counter reset from control plane", "reset_seq", *appliedResetSeq)
	if wasExceeded && !a.trafficExceeded {
		_ = a.syncStaticEgressCIDRs(ctx)
	}
	return true
}

func (a *Agent) refreshTemplateNodeFields() {
	if a.cfg.TemplateLoader == nil {
		return
	}
	enabled, note, custom, _ := a.cfg.TemplateLoader.Snapshot()
	a.cfg.Node.CustomTemplatesEnabled = enabled
	a.cfg.Node.CustomTemplatesNote = note
	a.cfg.Node.CustomGames = custom
	a.statusMu.Lock()
	a.status.CustomTemplatesEnabled = enabled
	a.statusMu.Unlock()
}

func (a *Agent) syncStaticEgressCIDRs(ctx context.Context) error {
	if a.cfg.TemplateLoader == nil {
		return nil
	}
	_, _, _, prefixes := a.cfg.TemplateLoader.Snapshot()
	return a.nftMgr.SyncStaticEgressCIDRs(ctx, prefixes)
}

func (a *Agent) updateStatusSnapshot(summaries []TunnelSummary, latencies map[string]int, wgHandshakeOK *bool, trafficStats *proto.NodeTrafficStats, exceeded bool) {
	a.statusMu.Lock()
	a.status.AllowTCP = a.cfg.Node.AllowTCP
	a.status.AllowEgress = a.cfg.Node.AllowEgress
	a.status.Registered = a.lastReg
	a.status.TrafficExceeded = exceeded
	a.status.ActiveTunnels = len(summaries)
	a.status.Tunnels = summaries
	a.status.LatenciesMS = maps.Clone(latencies)
	a.status.HostWarnings = append([]string(nil), a.hostWarnings...)
	if wgHandshakeOK != nil {
		v := *wgHandshakeOK
		a.status.WGHandshakeOK = &v
	}
	if trafficStats != nil {
		cp := *trafficStats
		a.status.Traffic = &cp
	} else {
		a.status.Traffic = nil
	}
	a.status.LastSyncAt = time.Now().UTC()
	a.status.LastError = ""
	a.statusMu.Unlock()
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
	_ = a.nftMgr.SyncStaticEgressCIDRs(cleanCtx, nil)
	if fwMgr, ok := a.nftMgr.(nft.HostFirewallManager); ok {
		fwMgr.CleanupHostForward(cleanCtx)
	}
	_ = a.wgMgr.SyncPeers(cleanCtx, nil)
	_ = a.qosMgr.SyncPeerLimits(cleanCtx, nil, 0)
}

func (a *Agent) setStatusError(msg string) {
	a.statusMu.Lock()
	a.status.Registered = a.lastReg
	a.status.LastError = msg
	a.statusMu.Unlock()
}

func (a *Agent) isDomainAllowed(fqdn string) bool {
	if a.cfg.Node.AllowEgress {
		return strings.TrimSpace(fqdn) != ""
	}
	if a.cfg.TemplateLoader != nil {
		return a.cfg.TemplateLoader.MatchDomain(fqdn)
	}
	return a.isDomainAllowedByAnyGame(fqdn)
}

func (a *Agent) isDomainAllowedByAnyGame(fqdn string) bool {
	for _, spec := range a.games {
		if spec.MatchesDomain(fqdn) {
			return true
		}
	}
	return false
}

func (a *Agent) detectStaleTunnels(tunnels []proto.TunnelLease, stats map[string]wg.PeerStats, now time.Time) []string {
	activeIDs := make(map[string]struct{}, len(tunnels))
	for _, tun := range tunnels {
		activeIDs[tun.ID] = struct{}{}
	}
	for id := range a.peerActivity {
		if _, ok := activeIDs[id]; !ok {
			delete(a.peerActivity, id)
		}
	}

	var stale []string
	for _, tun := range tunnels {
		st, ok := stats[tun.ClientPublicKey]
		// 1. Always-on offline/exited host-client detection via WireGuard handshake TTL.
		if a.cfg.ClientOfflineTTL > 0 && now.Sub(tun.CreatedAt) >= a.cfg.ClientOfflineTTL && ok {
			if st.LatestHandshake.IsZero() || now.Sub(st.LatestHandshake) > a.cfg.ClientOfflineTTL {
				stale = append(stale, tun.ID)
				continue
			}
		}

		// 2. Optional no-business-traffic idle timeout (disabled when IdleTimeout == 0 / "never").
		if ok && a.cfg.IdleTimeout > 0 {
			totalBytes := st.RxBytes + st.TxBytes
			act, seen := a.peerActivity[tun.ID]
			if !seen {
				a.peerActivity[tun.ID] = peerActivity{
					lastBytes:    totalBytes,
					lastActiveAt: now,
				}
				continue
			}
			var delta uint64
			if totalBytes >= act.lastBytes {
				delta = totalBytes - act.lastBytes
			} else {
				delta = totalBytes
			}
			act.lastBytes = totalBytes
			if delta >= idleMinDataDeltaBytes {
				act.lastActiveAt = now
			}
			a.peerActivity[tun.ID] = act
			if now.Sub(act.lastActiveAt) > a.cfg.IdleTimeout {
				stale = append(stale, tun.ID)
			}
		}
	}
	return stale
}

func (a *Agent) computeWGHandshakeSignal(tunnels []proto.TunnelLease, stats map[string]wg.PeerStats, now time.Time) *bool {
	for _, tun := range tunnels {
		if st, ok := stats[tun.ClientPublicKey]; ok && !st.LatestHandshake.IsZero() {
			a.hasSeenWGHandshake = true
			v := true
			return &v
		}
	}
	if a.hasSeenWGHandshake {
		v := true
		return &v
	}
	for _, tun := range tunnels {
		if !tun.CreatedAt.IsZero() && now.Sub(tun.CreatedAt) >= wgHandshakeWarnThreshold {
			v := false
			return &v
		}
	}
	return nil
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
	a.statusMu.RLock()
	ctrlVer := a.status.ControlVersion
	a.statusMu.RUnlock()
	a.cfg.Logger.Info("registered node with control plane",
		"node_id", a.cfg.Node.NodeID,
		"agent_version", a.cfg.Node.AgentVersion,
		"control_version", ctrlVer,
		"region", a.cfg.Node.Region,
		"private", a.cfg.Node.IsPrivate,
		"idle_timeout_sec", a.cfg.Node.IdleTimeoutSec,
		"custom_templates", a.cfg.Node.CustomTemplatesEnabled,
	)
	if ctrlVer != "" && !buildinfo.SameVersion(ctrlVer, a.cfg.Node.AgentVersion) {
		a.cfg.Logger.Warn("relay-agent version differs from control-server; upgrade to match control plane if unexpected behavior occurs",
			"agent_version", a.cfg.Node.AgentVersion,
			"control_version", ctrlVer,
		)
	}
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

func (a *Agent) sendHeartbeat(
	ctx context.Context,
	activePeers int,
	staleIDs []string,
	latencies map[string]int,
	wgHandshakeOK *bool,
	trafficStats *proto.NodeTrafficStats,
	trafficExceeded bool,
	appliedResetSeq uint64,
) (proto.NodeRecord, error) {
	var resp proto.NodeRecord
	path := fmt.Sprintf("/api/v1/nodes/%s/heartbeat", a.cfg.Node.NodeID)
	err := a.doJSON(ctx, http.MethodPost, path, proto.NodeHeartbeatRequest{
		InstanceID:             a.cfg.Node.InstanceID,
		ActivePeers:            activePeers,
		StaleTunnelIDs:         staleIDs,
		TunnelLatencies:        latencies,
		WGHandshakeOK:          wgHandshakeOK,
		HostCheckOK:            a.hostCheckOK,
		HostWarnings:           a.hostWarnings,
		Traffic:                trafficStats,
		TrafficExceeded:        trafficExceeded,
		AppliedTrafficResetSeq: appliedResetSeq,
	}, &resp, nil)
	return resp, err
}

const hostFirewallCheckInterval = 30 * time.Second

func (a *Agent) reconcileHostFirewall(ctx context.Context, now time.Time, force bool) {
	fwMgr, ok := a.nftMgr.(nft.HostFirewallManager)
	if !ok {
		return
	}
	if !force && !a.lastHostCheckAt.IsZero() && now.Sub(a.lastHostCheckAt) < hostFirewallCheckInterval {
		return
	}
	a.lastHostCheckAt = now
	report := fwMgr.EnsureHostForward(ctx)

	if !slices.Equal(a.hostWarnings, report.Warnings) {
		if len(report.Warnings) > 0 {
			a.cfg.Logger.Warn("host firewall / forwarding diagnostics detected issues",
				"node_id", a.cfg.Node.NodeID,
				"warnings", report.Warnings,
			)
		} else if a.hostCheckOK != nil && !*a.hostCheckOK {
			a.cfg.Logger.Info("host firewall / forwarding diagnostics cleared", "node_id", a.cfg.Node.NodeID)
		}
	}

	okVal := len(report.Warnings) == 0
	a.hostCheckOK = &okVal
	a.hostWarnings = append([]string(nil), report.Warnings...)
	a.statusMu.Lock()
	a.status.HostWarnings = append([]string(nil), report.Warnings...)
	a.statusMu.Unlock()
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

	if ctrlVer := strings.TrimSpace(resp.Header.Get("X-DWR-Control-Version")); ctrlVer != "" {
		a.statusMu.Lock()
		a.status.ControlVersion = ctrlVer
		a.statusMu.Unlock()
	}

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
