// Package allocator manages relay node registration, visibility/ownership permissions,
// contiguous port-block allocation, WireGuard tunnel IP allocation, and lease expiration.
package allocator

import (
	"crypto/rand"
	"crypto/subtle"
	"encoding/hex"
	"errors"
	"fmt"
	"net/netip"
	"slices"
	"sort"
	"strings"
	"time"

	"dst-wg-relay/internal/control/auth"
	"dst-wg-relay/internal/control/store"
	"dst-wg-relay/internal/pkg/gamespec"
	"dst-wg-relay/internal/pkg/proto"
	"dst-wg-relay/internal/pkg/wgkey"
)

var (
	ErrNodeNotFound        = errors.New("node not found")
	ErrNodeOffline         = errors.New("node is offline")
	ErrNodeTrafficExceeded = errors.New("node monthly traffic limit exceeded")
	ErrNodeRevoked         = errors.New("node is revoked")
	ErrNodeConflict        = errors.New("node endpoint or wireguard public key already registered")
	ErrInstanceReleased    = errors.New("node instance was explicitly released")
	ErrForbidden           = errors.New("forbidden")
	ErrUnauthorized        = errors.New("unauthorized")
	ErrTunnelNotFound      = errors.New("tunnel not found")
	ErrQuotaExceeded       = errors.New("active tunnel quota exceeded")
	ErrNodeCapacityFull    = errors.New("node tunnel or port capacity exhausted")
	ErrPortConflict        = errors.New("requested public port is unavailable or occupied")
	ErrUnsupportedGame     = errors.New("unsupported game_id")
	ErrInvalidArgument     = errors.New("invalid argument")
)

const releasedInstanceRetention = 24 * time.Hour

// NodeCreds authenticates relay-agent requests using either a user/admin actor or the node's own token.
type NodeCreds struct {
	Actor      auth.Actor
	NodeToken  string
	InstanceID string
}

// Config tunes lease expiration, dead-node eviction, and per-user/per-IP quotas.
type Config struct {
	LeaseTTL         time.Duration
	NodeOfflineAfter time.Duration
	// NodeEvictAfter deletes long-dead nodes (and their orphan tunnels) from active lists;
	// set < 0 to disable automatic eviction. Auto-evicted nodes can re-register when back online.
	NodeEvictAfter       time.Duration
	MaxTunnelsPerUser    int
	MaxTunnelsPerIP      int
	HeartbeatIntervalSec int
}

// DefaultConfig returns sensible defaults for MVP and small community deployments.
func DefaultConfig() Config {
	return Config{
		LeaseTTL:             3 * time.Minute,
		NodeOfflineAfter:     90 * time.Second,
		NodeEvictAfter:       10 * time.Minute,
		MaxTunnelsPerUser:    2,
		MaxTunnelsPerIP:      2,
		HeartbeatIntervalSec: 30,
	}
}

const (
	EventSync          = "sync"
	EventTunnelStopped = "tunnel_stopped"
	EventNodeReleased  = "node_released"
	EventNodeStopped   = "node_stopped"
	EventNodeRevoked   = "node_revoked"
	EventTrafficReset  = "traffic_reset"
)

// NodeEvent describes an immediate state transition emitted for active gRPC control push.
type NodeEvent struct {
	Type            string
	NodeID          string
	InstanceID      string
	TunnelID        string
	TrafficResetSeq uint64
	Reason          string
	Snapshot        *proto.NodeSnapshotResponse
}

// Service executes transactional node and tunnel scheduling logic.
type Service struct {
	store   store.Store
	cfg     Config
	games   map[string]gamespec.Spec
	onEvent func(NodeEvent)
}

// SetEventSink registers a callback invoked after state-changing transactions commit.
func (s *Service) SetEventSink(fn func(NodeEvent)) {
	s.onEvent = fn
}

func (s *Service) emitEvents(events []NodeEvent) {
	if s.onEvent == nil || len(events) == 0 {
		return
	}
	for _, ev := range events {
		s.onEvent(ev)
	}
}

// New creates a new allocator service backed by st.
func New(st store.Store, cfg Config) *Service {
	if cfg.LeaseTTL <= 0 {
		cfg.LeaseTTL = 3 * time.Minute
	}
	if cfg.NodeOfflineAfter <= 0 {
		cfg.NodeOfflineAfter = 90 * time.Second
	}
	if cfg.NodeEvictAfter == 0 {
		cfg.NodeEvictAfter = 10 * time.Minute
	}
	if cfg.MaxTunnelsPerUser <= 0 {
		cfg.MaxTunnelsPerUser = 2
	}
	if cfg.MaxTunnelsPerIP <= 0 {
		cfg.MaxTunnelsPerIP = 2
	}
	if cfg.HeartbeatIntervalSec <= 0 {
		cfg.HeartbeatIntervalSec = 30
	}
	return &Service{
		store: st,
		cfg:   cfg,
		games: gamespec.DefaultRegistry(),
	}
}

// Games returns built-in default game templates sorted by ID.
func (s *Service) Games() []gamespec.Spec {
	return gamespec.SortedList(s.games)
}

// GamesForNode returns built-in templates merged with ONLY the specified node's custom templates.
func (s *Service) GamesForNode(nodeID string, now time.Time) (merged []gamespec.Spec, custom []gamespec.Spec, note string, enabled bool, err error) {
	st := s.store.Snapshot()
	if _, revoked := st.RevokedNodes[nodeID]; revoked {
		return nil, nil, "", false, ErrNodeNotFound
	}
	node, ok := st.Nodes[nodeID]
	if !ok {
		return nil, nil, "", false, ErrNodeNotFound
	}
	if s.cfg.NodeEvictAfter > 0 && now.Sub(node.LastSeenAt) > s.cfg.NodeEvictAfter {
		return nil, nil, "", false, ErrNodeNotFound
	}
	reg, acceptedCustom, _ := gamespec.MergeWithBuiltins(node.CustomGames)
	return gamespec.SortedList(reg), acceptedCustom, node.CustomTemplatesNote, node.CustomTemplatesEnabled, nil
}

// RegisterNode creates or refreshes a relay node registration under actor/node credentials.
func (s *Service) RegisterNode(req proto.NodeRegisterRequest, creds NodeCreds, now time.Time) (proto.NodeRecord, error) {
	if err := req.Validate(); err != nil {
		return proto.NodeRecord{}, fmt.Errorf("%w: %v", ErrInvalidArgument, err)
	}
	instID := req.InstanceID
	if instID == "" {
		instID = creds.InstanceID
	}

	var out proto.NodeRecord
	var purgeEvents []NodeEvent
	err := s.store.Update(func(st *store.State) error {
		purgeEvents = nil
		if instID != "" {
			if _, released := st.ReleasedInstances[instID]; released {
				return ErrInstanceReleased
			}
		}
		if reason, revoked := st.RevokedNodes[req.NodeID]; revoked {
			return fmt.Errorf("%w: %s", ErrNodeRevoked, reason)
		}
		_, _, purgeEvents = purgeExpiredLocked(st, now, s.cfg.NodeOfflineAfter, s.cfg.NodeEvictAfter)

		for otherID, other := range st.Nodes {
			if otherID == req.NodeID {
				continue
			}
			if other.WGPublicKey == req.WGPublicKey {
				return fmt.Errorf("%w: wireguard public key already used by node %s", ErrNodeConflict, otherID)
			}
			if other.PublicIP == req.PublicIP && other.WGPort == req.WGPort {
				return fmt.Errorf("%w: %s:%d already registered by node %s (use separate --wg-port / --wg-iface for multi-instance)", ErrNodeConflict, req.PublicIP, req.WGPort, otherID)
			}
		}

		existing, exists := st.Nodes[req.NodeID]
		ownerUsername := existing.OwnerUsername
		nodeTok := existing.NodeToken

		if exists {
			if !canOperateNode(existing, creds) {
				if !creds.Actor.Authenticated && creds.NodeToken == "" {
					return ErrUnauthorized
				}
				return ErrForbidden
			}
			// Preserve original owner unless admin explicitly takes over when owner was empty.
			if ownerUsername == "" && creds.Actor.Authenticated {
				ownerUsername = creds.Actor.Username
			}
		} else {
			// New node registration requires either admin/enroll/user authentication.
			if !creds.Actor.Authenticated {
				return ErrUnauthorized
			}
			ownerUsername = creds.Actor.Username
			nodeTok = req.NodeToken
			if nodeTok == "" {
				nodeTok = creds.NodeToken
			}
		}
		if req.NodeToken != "" && nodeTok == "" {
			nodeTok = req.NodeToken
		}

		_, acceptedCustomGames, _ := gamespec.MergeWithBuiltins(req.CustomGames)
		var preservedTraffic *proto.NodeTrafficStats
		if exists && existing.TrafficStats != nil {
			cp := *existing.TrafficStats
			preservedTraffic = &cp
		}
		trafficExceeded := exists && existing.TrafficExceeded && req.MonthlyTrafficLimitBytes > 0

		var preservedReach *proto.NodeReachability
		if exists && existing.Reachability != nil && existing.InstanceID == instID {
			preservedReach = existing.Reachability.Clone()
		}

		rec := proto.NodeRecord{
			NodeID:                   req.NodeID,
			InstanceID:               instID,
			AgentVersion:             strings.TrimSpace(req.AgentVersion),
			Name:                     req.Name,
			Region:                   req.Region,
			PublicIP:                 req.PublicIP,
			WGPort:                   req.WGPort,
			WGPublicKey:              req.WGPublicKey,
			TunnelCIDR:               req.TunnelCIDR,
			PortRangeStart:           req.PortRangeStart,
			PortRangeEnd:             req.PortRangeEnd,
			MaxTunnels:               req.MaxTunnels,
			RateLimitMbps:            req.RateLimitMbps,
			AllowTCP:                 req.AllowTCP,
			AllowEgress:              req.AllowEgress,
			IsPrivate:                req.IsPrivate,
			OwnerUsername:            ownerUsername,
			NodeToken:                nodeTok,
			ProbeURL:                 req.ProbeURL,
			UDPProbePort:             req.UDPProbePort,
			Reachability:             computeNodeReachability(preservedReach),
			Online:                   true,
			IdleTimeoutSec:           req.IdleTimeoutSec,
			ClientOfflineTTLSec:      req.ClientOfflineTTLSec,
			TrafficMode:              req.TrafficMode,
			MonthlyTrafficLimitBytes: req.MonthlyTrafficLimitBytes,
			TrafficStats:             preservedTraffic,
			TrafficExceeded:          trafficExceeded,
			TrafficResetSeq:          existing.TrafficResetSeq,
			TrafficResetPending:      existing.TrafficResetPending,
			TrafficResetRequestedAt:  existing.TrafficResetRequestedAt,
			CustomTemplatesEnabled:   req.CustomTemplatesEnabled || len(acceptedCustomGames) > 0 || req.CustomTemplatesNote != "",
			CustomTemplatesNote:      req.CustomTemplatesNote,
			CustomGames:              acceptedCustomGames,
			LastSeenAt:               now.UTC(),
		}
		rec.Status = resolveNodeStatus(rec, now, s.cfg.NodeOfflineAfter)
		st.Nodes[req.NodeID] = rec
		rec.ActiveTunnels = countActiveTunnelsLocked(st, req.NodeID)
		rec.NodeToken = ""
		out = rec.Clone()
		return nil
	})
	if err == nil {
		s.emitEvents(purgeEvents)
	}
	return out, err
}

// HeartbeatNode marks a relay node alive, updates measured relay->host tunnel RTTs,
// and drops any stale tunnels reported by the relay.
func (s *Service) HeartbeatNode(nodeID string, req proto.NodeHeartbeatRequest, creds NodeCreds, now time.Time) (proto.NodeRecord, error) {
	instID := req.InstanceID
	if instID == "" {
		instID = creds.InstanceID
	}

	var out proto.NodeRecord
	var purgeEvents []NodeEvent
	err := s.store.Update(func(st *store.State) error {
		purgeEvents = nil
		if instID != "" {
			if _, released := st.ReleasedInstances[instID]; released {
				return ErrInstanceReleased
			}
		}
		if reason, revoked := st.RevokedNodes[nodeID]; revoked {
			deleteNodeAndTunnelsLocked(st, nodeID)
			return fmt.Errorf("%w: %s", ErrNodeRevoked, reason)
		}
		_, _, purgeEvents = purgeExpiredLocked(st, now, s.cfg.NodeOfflineAfter, s.cfg.NodeEvictAfter)
		rec, ok := st.Nodes[nodeID]
		if !ok {
			return ErrNodeNotFound
		}
		if !canOperateNode(rec, creds) {
			if !creds.Actor.Authenticated && creds.NodeToken == "" {
				return ErrUnauthorized
			}
			return ErrForbidden
		}
		if rec.InstanceID != "" && instID != "" && rec.InstanceID != instID {
			return ErrInstanceReleased
		}

		nowUTC := now.UTC()
		if req.Traffic != nil {
			trCopy := *req.Traffic
			rec.TrafficStats = &trCopy
			if req.Traffic.LimitBytes > 0 {
				rec.MonthlyTrafficLimitBytes = req.Traffic.LimitBytes
			}
		}
		if rec.TrafficResetPending && req.AppliedTrafficResetSeq >= rec.TrafficResetSeq {
			rec.TrafficResetPending = false
			rec.TrafficResetRequestedAt = nil
			rec.TrafficExceeded = req.TrafficExceeded
		} else if !rec.TrafficResetPending {
			rec.TrafficExceeded = req.TrafficExceeded
		}

		if rec.TrafficExceeded || req.TrafficExceeded {
			deleteTunnelsForNodeLocked(st, nodeID)
		} else {
			for _, tunID := range req.StaleTunnelIDs {
				if tun, exists := st.Tunnels[tunID]; exists && tun.NodeID == nodeID {
					delete(st.Tunnels, tunID)
				}
			}
			for tunID, rttMS := range req.TunnelLatencies {
				if rttMS < 0 {
					continue
				}
				if tun, exists := st.Tunnels[tunID]; exists && tun.NodeID == nodeID {
					ms := rttMS
					ts := nowUTC
					tun.RelayToHostMS = &ms
					tun.LatencyUpdatedAt = &ts
					st.Tunnels[tunID] = tun
				}
			}
		}

		rec.LastSeenAt = nowUTC
		rec.Online = true
		if req.WGHandshakeOK != nil || req.HostCheckOK != nil {
			if rec.Reachability == nil {
				rec.Reachability = &proto.NodeReachability{}
			} else {
				rec.Reachability = rec.Reachability.Clone()
			}
			if req.WGHandshakeOK != nil {
				v := *req.WGHandshakeOK
				rec.Reachability.WGHandshakeOK = &v
			}
			if req.HostCheckOK != nil {
				if len(req.HostWarnings) > 0 {
					rec.Reachability.HostWarnings = append([]string(nil), req.HostWarnings...)
				} else {
					rec.Reachability.HostWarnings = nil
				}
			}
		}
		rec.Reachability = computeNodeReachability(rec.Reachability)
		rec.Status = resolveNodeStatus(rec, now, s.cfg.NodeOfflineAfter)
		st.Nodes[nodeID] = rec
		rec.ActiveTunnels = countActiveTunnelsLocked(st, nodeID)
		rec.NodeToken = ""
		out = rec.Clone()
		return nil
	})
	if err == nil {
		s.emitEvents(purgeEvents)
	}
	return out, err
}
// and contiguous relay ports, enforcing private-node access and per-IP/per-user quotas.
func (s *Service) AllocateTunnel(req proto.AllocateTunnelRequest, actor auth.Actor, clientIP string, now time.Time) (proto.AllocateTunnelResponse, error) {
	if req.UserID == "" {
		return proto.AllocateTunnelResponse{}, fmt.Errorf("%w: user_id is required", ErrInvalidArgument)
	}
	if err := wgkey.ValidatePublicKey(req.ClientPublicKey); err != nil {
		return proto.AllocateTunnelResponse{}, fmt.Errorf("%w: invalid client_public_key: %v", ErrInvalidArgument, err)
	}

	var resp proto.AllocateTunnelResponse
	var pendingEvents []NodeEvent
	err := s.store.Update(func(st *store.State) error {
		pendingEvents = nil
		_, _, purgeEvents := purgeExpiredLocked(st, now, s.cfg.NodeOfflineAfter, s.cfg.NodeEvictAfter)
		pendingEvents = append(pendingEvents, purgeEvents...)

		node, ok := st.Nodes[req.NodeID]
		if !ok {
			return ErrNodeNotFound
		}
		if now.Sub(node.LastSeenAt) > s.cfg.NodeOfflineAfter {
			return ErrNodeOffline
		}
		if node.IsPrivate && !canAccessPrivateNode(node, actor) {
			return ErrForbidden
		}
		if node.TrafficExceeded || node.TrafficResetPending {
			return ErrNodeTrafficExceeded
		}

		nodeRegistry, _, _ := gamespec.MergeWithBuiltins(node.CustomGames)
		mode, spec, shards, portProtocols, err := resolveTunnelSpecLocked(req, node, nodeRegistry)
		if err != nil {
			return err
		}
		sessionKey := req.SessionKey
		if sessionKey == "" {
			sessionKey = "default:" + spec.ID
		}

		nowUTC := now.UTC()

		// 3.2 Idempotent reconnect: reuse existing active lease matching same public key + session key.
		for id, existing := range st.Tunnels {
			if existing.Status != proto.TunnelStatusActive || existing.NodeID != node.NodeID {
				continue
			}
			if existing.ClientPublicKey == req.ClientPublicKey && existing.SessionKey == sessionKey {
				preferredMatch := len(req.PreferredPorts) == 0 || slices.Equal(existing.Ports, req.PreferredPorts)
				if len(existing.Ports) == shards && preferredMatch && !portsOverlap(existing.Ports, req.ExcludePorts) &&
					effectiveTunnelMode(existing.Mode) == mode &&
					slices.Equal(effectiveTunnelProtocols(existing), portProtocols) {
					existing.LastHeartbeatAt = nowUTC
					existing.ExpiresAt = nowUTC.Add(s.cfg.LeaseTTL)
					if clientIP != "" {
						existing.SourceIP = clientIP
					}
					st.Tunnels[id] = existing
					resp = proto.AllocateTunnelResponse{
						Tunnel:               sanitizeTunnelPublic(existing),
						GameSpec:             gamespec.CloneSpec(spec),
						ControlToken:         existing.ControlToken,
						HeartbeatIntervalSec: s.cfg.HeartbeatIntervalSec,
					}
					pendingEvents = append(pendingEvents, NodeEvent{
						Type:       EventSync,
						NodeID:     node.NodeID,
						InstanceID: node.InstanceID,
						TunnelID:   existing.ID,
						Snapshot:   buildNodeSnapshotLocked(st, node, now, s.cfg.NodeOfflineAfter),
					})
					return nil
				}
				// Shard count changed for the same session -> replace cleanly.
				delete(st.Tunnels, id)
				break
			}
		}

		userCount := 0
		ipCount := 0
		activeOnNode := 0
		for _, tun := range st.Tunnels {
			if tun.Status != proto.TunnelStatusActive {
				continue
			}
			if tun.UserID == req.UserID {
				userCount++
			}
			if clientIP != "" && tun.SourceIP == clientIP {
				ipCount++
			}
			if tun.NodeID == node.NodeID {
				activeOnNode++
			}
		}
		if userCount >= s.cfg.MaxTunnelsPerUser {
			return ErrQuotaExceeded
		}
		if clientIP != "" && ipCount >= s.cfg.MaxTunnelsPerIP {
			return ErrQuotaExceeded
		}
		if activeOnNode >= node.MaxTunnels {
			return ErrNodeCapacityFull
		}

		serverIP, assignedWGIP, err := allocateTunnelIP(node.TunnelCIDR, st.Tunnels, node.NodeID)
		if err != nil {
			return err
		}
		portExcludes := append([]uint16(nil), req.ExcludePorts...)
		if node.UDPProbePort > 0 {
			portExcludes = append(portExcludes, node.UDPProbePort)
		}
		if node.WGPort > 0 {
			portExcludes = append(portExcludes, node.WGPort)
		}
		var ports []uint16
		if shards > 0 {
			if len(req.PreferredPorts) > 0 {
				ports, err = allocatePreferredPorts(req.PreferredPorts, node, st.Tunnels, req.ExcludePorts)
			} else {
				ports, err = allocateContiguousPorts(node.PortRangeStart, node.PortRangeEnd, shards, st.Tunnels, node.NodeID, portExcludes)
			}
			if err != nil {
				return err
			}
		}

		tunID, err := newPrefixedID("tun_")
		if err != nil {
			return err
		}
		ctrlTok, err := newPrefixedID("ctk_")
		if err != nil {
			return err
		}
		lease := proto.TunnelLease{
			ID:              tunID,
			UserID:          req.UserID,
			NodeID:          node.NodeID,
			GameID:          spec.ID,
			Mode:            mode,
			SessionKey:      sessionKey,
			SourceIP:        clientIP,
			ControlToken:    ctrlTok,
			ClientPublicKey: req.ClientPublicKey,
			ClientWGIP:      assignedWGIP.String(),
			ServerWGIP:      serverIP.String(),
			TunnelCIDR:      node.TunnelCIDR,
			Ports:           ports,
			PortProtocols:   portProtocols,
			NodePublicIP:    node.PublicIP,
			NodeWGPort:      node.WGPort,
			NodePublicKey:   node.WGPublicKey,
			DNSServer:       fmt.Sprintf("%s:53", serverIP.String()),
			Status:          proto.TunnelStatusActive,
			CreatedAt:       nowUTC,
			ExpiresAt:       nowUTC.Add(s.cfg.LeaseTTL),
			LastHeartbeatAt: nowUTC,
		}
		st.Tunnels[tunID] = lease
		resp = proto.AllocateTunnelResponse{
			Tunnel:               sanitizeTunnelPublic(lease),
			GameSpec:             gamespec.CloneSpec(spec),
			ControlToken:         ctrlTok,
			HeartbeatIntervalSec: s.cfg.HeartbeatIntervalSec,
		}
		pendingEvents = append(pendingEvents, NodeEvent{
			Type:       EventSync,
			NodeID:     node.NodeID,
			InstanceID: node.InstanceID,
			TunnelID:   tunID,
			Snapshot:   buildNodeSnapshotLocked(st, node, now, s.cfg.NodeOfflineAfter),
		})
		return nil
	})
	if err == nil {
		s.emitEvents(pendingEvents)
	}
	return resp, err
}

// RenewTunnel extends an active tunnel lease when authorized by X-Tunnel-Token,
// node owner, owning relay-agent X-Node-Token, or admin, and optionally updates
// the client's source IP (for X-Tunnel-Token callers) and measured tunnel RTT.
func (s *Service) RenewTunnel(tunnelID string, req proto.TunnelHeartbeatRequest, creds NodeCreds, clientControlToken, clientIP string, now time.Time) (proto.TunnelHeartbeatResponse, error) {
	var resp proto.TunnelHeartbeatResponse
	var purgeEvents []NodeEvent
	err := s.store.Update(func(st *store.State) error {
		purgeEvents = nil
		_, _, purgeEvents = purgeExpiredLocked(st, now, s.cfg.NodeOfflineAfter, s.cfg.NodeEvictAfter)
		tun, ok := st.Tunnels[tunnelID]
		if !ok {
			return ErrTunnelNotFound
		}
		node, hasNode := st.Nodes[tun.NodeID]
		isClientSecret, authErr := authorizeTunnelOp(tun, node, hasNode, creds, clientControlToken)
		if authErr != nil {
			return authErr
		}
		nowUTC := now.UTC()
		tun.LastHeartbeatAt = nowUTC
		tun.ExpiresAt = nowUTC.Add(s.cfg.LeaseTTL)
		if clientIP != "" && isClientSecret {
			tun.SourceIP = clientIP
		}
		if req.ClientRTTMS != nil && *req.ClientRTTMS >= 0 {
			if tun.RelayToHostMS == nil || tun.LatencyUpdatedAt == nil || nowUTC.Sub(*tun.LatencyUpdatedAt) > time.Minute {
				ms := *req.ClientRTTMS
				ts := nowUTC
				tun.RelayToHostMS = &ms
				tun.LatencyUpdatedAt = &ts
			}
		}
		st.Tunnels[tunnelID] = tun
		resp = proto.TunnelHeartbeatResponse{
			TunnelID:  tun.ID,
			ExpiresAt: tun.ExpiresAt,
		}
		return nil
	})
	if err == nil {
		s.emitEvents(purgeEvents)
	}
	return resp, err
}

// ReleaseTunnel deletes an active tunnel if called by admin, the node owner, or the owning client secret.
func (s *Service) ReleaseTunnel(tunnelID string, actor auth.Actor, clientControlToken string) error {
	return s.ReleaseTunnelWithNodeTokenAt(tunnelID, NodeCreds{Actor: actor}, clientControlToken, time.Time{})
}

// ReleaseTunnelWithNodeToken deletes an active tunnel when authorized by admin, node owner,
// owning relay-agent X-Node-Token, or client X-Tunnel-Token.
func (s *Service) ReleaseTunnelWithNodeToken(tunnelID string, creds NodeCreds, clientControlToken string) error {
	return s.ReleaseTunnelWithNodeTokenAt(tunnelID, creds, clientControlToken, time.Time{})
}

// ReleaseTunnelWithNodeTokenAt deletes an active tunnel at timestamp now and emits a push event.
func (s *Service) ReleaseTunnelWithNodeTokenAt(tunnelID string, creds NodeCreds, clientControlToken string, now time.Time) error {
	var pending []NodeEvent
	err := s.store.Update(func(st *store.State) error {
		pending = nil
		tun, ok := st.Tunnels[tunnelID]
		if !ok {
			return ErrTunnelNotFound
		}
		node, hasNode := st.Nodes[tun.NodeID]
		if _, authErr := authorizeTunnelOp(tun, node, hasNode, creds, clientControlToken); authErr != nil {
			return authErr
		}
		delete(st.Tunnels, tunnelID)
		if hasNode {
			pending = append(pending, NodeEvent{
				Type:       EventTunnelStopped,
				NodeID:     node.NodeID,
				InstanceID: node.InstanceID,
				TunnelID:   tunnelID,
				Reason:     "tunnel released",
				Snapshot:   buildNodeSnapshotLocked(st, node, now, s.cfg.NodeOfflineAfter),
			})
		}
		return nil
	})
	if err == nil {
		s.emitEvents(pending)
	}
	return err
}

func authorizeTunnelOp(tun proto.TunnelLease, node proto.NodeRecord, hasNode bool, creds NodeCreds, clientControlToken string) (isClientSecret bool, err error) {
	actor := creds.Actor
	isNodeOwner := hasNode && actor.Authenticated && node.OwnerUsername != "" && node.OwnerUsername == actor.Username
	isNodeSecret := hasNode && creds.NodeToken != "" && node.NodeToken != "" && subtleEqual(creds.NodeToken, node.NodeToken)
	hasClientSecret := clientControlToken != "" && tun.ControlToken != "" && subtleEqual(clientControlToken, tun.ControlToken)
	if !actor.IsAdmin && !isNodeOwner && !isNodeSecret && !hasClientSecret {
		if !actor.Authenticated && creds.NodeToken == "" && clientControlToken == "" {
			return false, ErrUnauthorized
		}
		return false, ErrForbidden
	}
	return hasClientSecret, nil
}

// UpdateNodeReachability stores external TCP/UDP port probe results measured by Control Plane.
func (s *Service) UpdateNodeReachability(nodeID, expectedInstanceID string, tcpOK, udpOK, tcpPortOK *bool, checkedAt time.Time) error {
	return s.store.Update(func(st *store.State) error {
		rec, ok := st.Nodes[nodeID]
		if !ok {
			return ErrNodeNotFound
		}
		if expectedInstanceID != "" && rec.InstanceID != "" && rec.InstanceID != expectedInstanceID {
			return ErrInstanceReleased
		}
		var next *proto.NodeReachability
		if rec.Reachability != nil {
			next = rec.Reachability.Clone()
		} else {
			next = &proto.NodeReachability{}
		}
		if tcpOK != nil {
			v := *tcpOK
			next.TCPProbeOK = &v
		}
		if udpOK != nil {
			v := *udpOK
			next.UDPPortOK = &v
		}
		if tcpPortOK != nil {
			v := *tcpPortOK
			next.TCPPortOK = &v
		}
		if !checkedAt.IsZero() {
			next.CheckedAt = checkedAt.UTC()
		}
		rec.Reachability = computeNodeReachability(next)
		st.Nodes[nodeID] = rec
		return nil
	})
}

// DeleteNode immediately removes a relay node and kicks all tunnels hosted on it.
// If explicitRelease is true (e.g. triggered from the portal), the active InstanceID is marked
// released (410 Gone) so the running relay-agent stops forwarding and disables autostart.
func (s *Service) DeleteNode(nodeID string, creds NodeCreds, explicitRelease bool, now time.Time) (int, error) {
	kickedTunnels := 0
	var ev *NodeEvent
	err := s.store.Update(func(st *store.State) error {
		ev = nil
		existing, ok := st.Nodes[nodeID]
		if !ok {
			return ErrNodeNotFound
		}
		if !canOperateNode(existing, creds) {
			if !creds.Actor.Authenticated && creds.NodeToken == "" {
				return ErrUnauthorized
			}
			return ErrForbidden
		}
		if explicitRelease && existing.InstanceID != "" {
			if st.ReleasedInstances == nil {
				st.ReleasedInstances = make(map[string]time.Time)
			}
			st.ReleasedInstances[existing.InstanceID] = now.UTC()
		}
		kickedTunnels = deleteNodeAndTunnelsLocked(st, nodeID)
		evType := EventNodeStopped
		reason := "node deregistered"
		if explicitRelease {
			evType = EventNodeReleased
			reason = "node explicitly released"
		}
		ev = &NodeEvent{
			Type:       evType,
			NodeID:     nodeID,
			InstanceID: existing.InstanceID,
			Reason:     reason,
		}
		return nil
	})
	if err == nil && ev != nil {
		s.emitEvents([]NodeEvent{*ev})
	}
	return kickedTunnels, err
}

// RevokeNode blocks a decommissioned/expired node ID from registering again and immediately deletes it.
func (s *Service) RevokeNode(nodeID, reason string) error {
	if nodeID == "" {
		return fmt.Errorf("%w: node_id is required", ErrInvalidArgument)
	}
	if reason == "" {
		reason = "revoked by administrator"
	}
	var ev *NodeEvent
	err := s.store.Update(func(st *store.State) error {
		ev = nil
		var instID string
		if existing, ok := st.Nodes[nodeID]; ok {
			instID = existing.InstanceID
		}
		if st.RevokedNodes == nil {
			st.RevokedNodes = make(map[string]string)
		}
		st.RevokedNodes[nodeID] = reason
		deleteNodeAndTunnelsLocked(st, nodeID)
		ev = &NodeEvent{
			Type:       EventNodeRevoked,
			NodeID:     nodeID,
			InstanceID: instID,
			Reason:     reason,
		}
		return nil
	})
	if err == nil && ev != nil {
		s.emitEvents([]NodeEvent{*ev})
	}
	return err
}

// UnrevokeNode removes nodeID from the revocation list so it can register again.
func (s *Service) UnrevokeNode(nodeID string) error {
	return s.store.Update(func(st *store.State) error {
		delete(st.RevokedNodes, nodeID)
		return nil
	})
}

// ResetNodeTraffic queues a monthly traffic reset if the node is reachable,
// or immediately cleans up an offline/unreachable node and any leftover tunnels.
func (s *Service) ResetNodeTraffic(nodeID string, creds NodeCreds, now time.Time) (proto.ResetNodeTrafficResponse, error) {
	var out proto.ResetNodeTrafficResponse
	var ev *NodeEvent
	err := s.store.Update(func(st *store.State) error {
		ev = nil
		rec, ok := st.Nodes[nodeID]
		if !ok {
			return ErrNodeNotFound
		}
		if !canOperateNode(rec, creds) {
			if !creds.Actor.Authenticated && creds.NodeToken == "" {
				return ErrUnauthorized
			}
			return ErrForbidden
		}

		online := now.Sub(rec.LastSeenAt) <= s.cfg.NodeOfflineAfter
		if !online {
			cleaned := deleteNodeAndTunnelsLocked(st, nodeID)
			out = proto.ResetNodeTrafficResponse{
				Action:         "cleaned_offline_node",
				NodeID:         nodeID,
				CleanedTunnels: cleaned,
				Message:        fmt.Sprintf("节点 %s 当前离线无法连接，已清理节点记录与 %d 个残留房间。", nodeID, cleaned),
			}
			ev = &NodeEvent{
				Type:       EventNodeStopped,
				NodeID:     nodeID,
				InstanceID: rec.InstanceID,
				Reason:     "cleaned offline node",
			}
			return nil
		}

		rec.TrafficResetSeq++
		rec.TrafficResetPending = true
		ts := now.UTC()
		rec.TrafficResetRequestedAt = &ts
		st.Nodes[nodeID] = rec
		out = proto.ResetNodeTrafficResponse{
			Action:          "reset_scheduled",
			NodeID:          nodeID,
			TrafficResetSeq: rec.TrafficResetSeq,
			Message:         fmt.Sprintf("已向节点 %s 下发流量重置指令（序号 #%d），节点将在数秒内恢复可用状态。", nodeID, rec.TrafficResetSeq),
		}
		ev = &NodeEvent{
			Type:            EventTrafficReset,
			NodeID:          nodeID,
			InstanceID:      rec.InstanceID,
			TrafficResetSeq: rec.TrafficResetSeq,
			Snapshot:        buildNodeSnapshotLocked(st, rec, now, s.cfg.NodeOfflineAfter),
		}
		return nil
	})
	if err == nil && ev != nil {
		s.emitEvents([]NodeEvent{*ev})
	}
	return out, err
}

// SweepExpired removes expired tunnel leases and long-offline nodes (along with their orphan tunnels).
func (s *Service) SweepExpired(now time.Time) (int, int) {
	tunnelsRemoved := 0
	nodesEvicted := 0
	var events []NodeEvent
	_ = s.store.Update(func(st *store.State) error {
		tunnelsRemoved, nodesEvicted, events = purgeExpiredLocked(st, now, s.cfg.NodeOfflineAfter, s.cfg.NodeEvictAfter)
		return nil
	})
	s.emitEvents(events)
	return tunnelsRemoved, nodesEvicted
}

// GetNodeSnapshot returns the node record and all currently active tunnels assigned to it.
func (s *Service) GetNodeSnapshot(nodeID string, creds NodeCreds, now time.Time) (proto.NodeSnapshotResponse, error) {
	st := s.store.Snapshot()
	if creds.InstanceID != "" {
		if _, released := st.ReleasedInstances[creds.InstanceID]; released {
			return proto.NodeSnapshotResponse{}, ErrInstanceReleased
		}
	}
	if reason, revoked := st.RevokedNodes[nodeID]; revoked {
		return proto.NodeSnapshotResponse{}, fmt.Errorf("%w: %s", ErrNodeRevoked, reason)
	}
	node, ok := st.Nodes[nodeID]
	if !ok {
		return proto.NodeSnapshotResponse{}, ErrNodeNotFound
	}
	if !canOperateNode(node, creds) {
		if !creds.Actor.Authenticated && creds.NodeToken == "" {
			return proto.NodeSnapshotResponse{}, ErrUnauthorized
		}
		return proto.NodeSnapshotResponse{}, ErrForbidden
	}
	if node.InstanceID != "" && creds.InstanceID != "" && node.InstanceID != creds.InstanceID {
		return proto.NodeSnapshotResponse{}, ErrInstanceReleased
	}
	if s.cfg.NodeEvictAfter > 0 && now.Sub(node.LastSeenAt) > s.cfg.NodeEvictAfter {
		return proto.NodeSnapshotResponse{}, ErrNodeNotFound
	}
	return *buildNodeSnapshotLocked(&st, node, now, s.cfg.NodeOfflineAfter), nil
}

func buildNodeSnapshotLocked(st *store.State, node proto.NodeRecord, now time.Time, offlineAfter time.Duration) *proto.NodeSnapshotResponse {
	if !now.IsZero() {
		node.Online = now.Sub(node.LastSeenAt) <= offlineAfter
		node.Status = resolveNodeStatus(node, now, offlineAfter)
	}
	node.NodeToken = ""

	tunnels := make([]proto.TunnelLease, 0)
	for _, tun := range st.Tunnels {
		if tun.NodeID == node.NodeID && tun.Status == proto.TunnelStatusActive && (now.IsZero() || tun.ExpiresAt.After(now)) {
			tunnels = append(tunnels, sanitizeTunnelPublic(tun))
		}
	}
	sort.Slice(tunnels, func(i, j int) bool { return tunnels[i].ID < tunnels[j].ID })
	node.ActiveTunnels = len(tunnels)

	genAt := now.UTC()
	if now.IsZero() {
		genAt = time.Now().UTC()
	}
	return &proto.NodeSnapshotResponse{
		Node:        node.Clone(),
		Tunnels:     tunnels,
		GeneratedAt: genAt,
	}
}

// ListNodes returns nodes according to visibility scope ("public", "mine", or default "usable").
func (s *Service) ListNodes(actor auth.Actor, scope string, now time.Time) []proto.NodePublicView {
	st := s.store.Snapshot()
	activeByNode := make(map[string]int, len(st.Nodes))
	for _, tun := range st.Tunnels {
		if tun.Status == proto.TunnelStatusActive && tun.ExpiresAt.After(now) {
			activeByNode[tun.NodeID]++
		}
	}
	out := make([]proto.NodePublicView, 0, len(st.Nodes))
	for _, node := range st.Nodes {
		if _, revoked := st.RevokedNodes[node.NodeID]; revoked {
			continue
		}
		if s.cfg.NodeEvictAfter > 0 && now.Sub(node.LastSeenAt) > s.cfg.NodeEvictAfter {
			continue
		}

		isMine := actor.Authenticated && node.OwnerUsername != "" && node.OwnerUsername == actor.Username
		canManage := actor.IsAdmin || isMine
		switch scope {
		case "public":
			if node.IsPrivate {
				continue
			}
		case "mine":
			if !isMine && !(actor.IsAdmin && actor.Username == "admin") {
				continue
			}
		default:
			// Default view: unauthenticated sees only public nodes;
			// logged-in user sees public nodes + their own private nodes; admin sees all.
			if node.IsPrivate && !canManage {
				continue
			}
		}

		online := now.Sub(node.LastSeenAt) <= s.cfg.NodeOfflineAfter
		status := resolveNodeStatus(node, now, s.cfg.NodeOfflineAfter)
		active := 0
		if online {
			active = activeByNode[node.NodeID]
		}
		cloned := node.Clone()
		out = append(out, proto.NodePublicView{
			NodeID:                   cloned.NodeID,
			AgentVersion:             cloned.AgentVersion,
			Name:                     cloned.Name,
			Region:                   cloned.Region,
			PublicIP:                 cloned.PublicIP,
			PortRangeStart:           cloned.PortRangeStart,
			PortRangeEnd:             cloned.PortRangeEnd,
			MaxTunnels:               cloned.MaxTunnels,
			RateLimitMbps:            cloned.RateLimitMbps,
			AllowTCP:                 cloned.AllowTCP,
			AllowEgress:              cloned.AllowEgress,
			IsPrivate:                cloned.IsPrivate,
			OwnerUsername:            cloned.OwnerUsername,
			CanManage:                canManage,
			ProbeURL:                 cloned.ProbeURL,
			Reachability:             cloned.Reachability,
			ActiveTunnels:            active,
			Online:                   online,
			Status:                   status,
			IdleTimeoutSec:           cloned.IdleTimeoutSec,
			ClientOfflineTTLSec:      cloned.ClientOfflineTTLSec,
			TrafficMode:              cloned.TrafficMode,
			MonthlyTrafficLimitBytes: cloned.MonthlyTrafficLimitBytes,
			TrafficStats:             cloned.TrafficStats,
			TrafficExceeded:          cloned.TrafficExceeded,
			TrafficResetPending:      cloned.TrafficResetPending,
			CustomTemplatesEnabled:   cloned.CustomTemplatesEnabled,
			CustomTemplatesNote:      cloned.CustomTemplatesNote,
			CustomGames:              cloned.CustomGames,
			LastSeenAt:               cloned.LastSeenAt,
		})
	}
	sort.Slice(out, func(i, j int) bool { return out[i].NodeID < out[j].NodeID })
	return out
}

// ListTunnels filters active tunnels hosted on currently online nodes, hiding private-node rooms from outsiders.
func (s *Service) ListTunnels(actor auth.Actor, nodeID, userID string, now time.Time) []proto.TunnelLease {
	st := s.store.Snapshot()
	out := make([]proto.TunnelLease, 0)
	for _, tun := range st.Tunnels {
		if tun.Status != proto.TunnelStatusActive || !tun.ExpiresAt.After(now) {
			continue
		}
		node, nodeExists := st.Nodes[tun.NodeID]
		if !nodeExists || now.Sub(node.LastSeenAt) > s.cfg.NodeOfflineAfter {
			continue
		}
		if node.IsPrivate && !canAccessPrivateNode(node, actor) {
			continue
		}
		if nodeID != "" && tun.NodeID != nodeID {
			continue
		}
		if userID != "" && tun.UserID != userID {
			continue
		}
		out = append(out, sanitizeTunnelPublic(tun))
	}
	sort.Slice(out, func(i, j int) bool { return out[i].CreatedAt.Before(out[j].CreatedAt) })
	return out
}

func canOperateNode(node proto.NodeRecord, creds NodeCreds) bool {
	if creds.Actor.IsAdmin {
		return true
	}
	if creds.Actor.Authenticated && node.OwnerUsername != "" && creds.Actor.Username == node.OwnerUsername {
		return true
	}
	if creds.NodeToken != "" && node.NodeToken != "" && subtleEqual(creds.NodeToken, node.NodeToken) {
		return true
	}
	return false
}

func canAccessPrivateNode(node proto.NodeRecord, actor auth.Actor) bool {
	if actor.IsAdmin {
		return true
	}
	return actor.Authenticated && node.OwnerUsername != "" && actor.Username == node.OwnerUsername
}

func sanitizeTunnelPublic(t proto.TunnelLease) proto.TunnelLease {
	t.ControlToken = ""
	t.SourceIP = ""
	return t
}

func subtleEqual(a, b string) bool {
	if len(a) == 0 || len(a) != len(b) {
		return false
	}
	return subtle.ConstantTimeCompare([]byte(a), []byte(b)) == 1
}

func purgeExpiredLocked(st *store.State, now time.Time, nodeOfflineAfter, nodeEvictAfter time.Duration) (int, int, []NodeEvent) {
	tunnelsRemoved := 0
	expiredTunnelNodes := make(map[string]string)
	for id, tun := range st.Tunnels {
		if !tun.ExpiresAt.After(now) {
			delete(st.Tunnels, id)
			tunnelsRemoved++
			expiredTunnelNodes[tun.NodeID] = id
		}
	}

	nodesEvicted := 0
	var events []NodeEvent
	evictedNodeSet := make(map[string]struct{})
	for nodeID, node := range st.Nodes {
		evictByDeadline := nodeEvictAfter > 0 && now.Sub(node.LastSeenAt) > nodeEvictAfter
		evictUnreachableReset := node.TrafficResetPending &&
			node.TrafficResetRequestedAt != nil &&
			now.Sub(*node.TrafficResetRequestedAt) > nodeOfflineAfter &&
			now.Sub(node.LastSeenAt) > nodeOfflineAfter
		if evictByDeadline || evictUnreachableReset {
			tunnelsRemoved += deleteNodeAndTunnelsLocked(st, nodeID)
			nodesEvicted++
			evictedNodeSet[nodeID] = struct{}{}
			events = append(events, NodeEvent{
				Type:       EventNodeStopped,
				NodeID:     nodeID,
				InstanceID: node.InstanceID,
				Reason:     "node evicted after offline timeout",
			})
		}
	}

	for nodeID, lastTunnelID := range expiredTunnelNodes {
		if _, evicted := evictedNodeSet[nodeID]; evicted {
			continue
		}
		if node, ok := st.Nodes[nodeID]; ok {
			events = append(events, NodeEvent{
				Type:       EventTunnelStopped,
				NodeID:     nodeID,
				InstanceID: node.InstanceID,
				TunnelID:   lastTunnelID,
				Reason:     "tunnel lease expired",
				Snapshot:   buildNodeSnapshotLocked(st, node, now, nodeOfflineAfter),
			})
		}
	}

	for instID, releasedAt := range st.ReleasedInstances {
		if now.Sub(releasedAt) > releasedInstanceRetention {
			delete(st.ReleasedInstances, instID)
		}
	}
	return tunnelsRemoved, nodesEvicted, events
}

func resolveNodeStatus(node proto.NodeRecord, now time.Time, offlineAfter time.Duration) string {
	if now.Sub(node.LastSeenAt) > offlineAfter {
		return proto.NodeStatusOffline
	}
	if node.TrafficExceeded {
		return proto.NodeStatusTrafficExceeded
	}
	return proto.NodeStatusOnline
}

func deleteTunnelsForNodeLocked(st *store.State, nodeID string) int {
	removed := 0
	for id, tun := range st.Tunnels {
		if tun.NodeID == nodeID {
			delete(st.Tunnels, id)
			removed++
		}
	}
	return removed
}

func deleteNodeAndTunnelsLocked(st *store.State, nodeID string) int {
	delete(st.Nodes, nodeID)
	return deleteTunnelsForNodeLocked(st, nodeID)
}

func countActiveTunnelsLocked(st *store.State, nodeID string) int {
	n := 0
	for _, tun := range st.Tunnels {
		if tun.NodeID == nodeID && tun.Status == proto.TunnelStatusActive {
			n++
		}
	}
	return n
}

func allocateTunnelIP(cidr string, existing map[string]proto.TunnelLease, nodeID string) (netip.Addr, netip.Addr, error) {
	prefix, err := netip.ParsePrefix(cidr)
	if err != nil {
		return netip.Addr{}, netip.Addr{}, fmt.Errorf("parse tunnel_cidr: %w", err)
	}
	prefix = prefix.Masked()
	serverIP := prefix.Addr().Next()
	if !prefix.Contains(serverIP) {
		return netip.Addr{}, netip.Addr{}, ErrNodeCapacityFull
	}

	used := make(map[string]struct{})
	for _, tun := range existing {
		if tun.NodeID == nodeID && tun.Status == proto.TunnelStatusActive {
			used[tun.ClientWGIP] = struct{}{}
		}
	}

	for candidate := serverIP.Next(); prefix.Contains(candidate); candidate = candidate.Next() {
		if !prefix.Contains(candidate.Next()) {
			break
		}
		if _, taken := used[candidate.String()]; !taken {
			return serverIP, candidate, nil
		}
	}
	return netip.Addr{}, netip.Addr{}, ErrNodeCapacityFull
}

func allocateContiguousPorts(start, end uint16, count int, existing map[string]proto.TunnelLease, nodeID string, exclude []uint16) ([]uint16, error) {
	used := make(map[uint16]struct{})
	for _, p := range exclude {
		if p > 0 {
			used[p] = struct{}{}
		}
	}
	for _, tun := range existing {
		if tun.NodeID == nodeID && tun.Status == proto.TunnelStatusActive {
			for _, p := range tun.Ports {
				used[p] = struct{}{}
			}
		}
	}

	streak := 0
	var base uint16
	for p := uint32(start); p <= uint32(end); p++ {
		port := uint16(p)
		if _, taken := used[port]; taken {
			streak = 0
			continue
		}
		if streak == 0 {
			base = port
		}
		streak++
		if streak == count {
			out := make([]uint16, count)
			for i := 0; i < count; i++ {
				out[i] = base + uint16(i)
			}
			return out, nil
		}
	}
	return nil, ErrNodeCapacityFull
}

func portsOverlap(ports, exclude []uint16) bool {
	if len(exclude) == 0 {
		return false
	}
	ex := make(map[uint16]struct{}, len(exclude))
	for _, p := range exclude {
		ex[p] = struct{}{}
	}
	for _, p := range ports {
		if _, hit := ex[p]; hit {
			return true
		}
	}
	return false
}

func newPrefixedID(prefix string) (string, error) {
	var raw [8]byte
	if _, err := rand.Read(raw[:]); err != nil {
		return "", fmt.Errorf("generate id: %w", err)
	}
	return prefix + hex.EncodeToString(raw[:]), nil
}

func computeNodeReachability(r *proto.NodeReachability) *proto.NodeReachability {
	var out *proto.NodeReachability
	if r != nil {
		out = r.Clone()
	} else {
		out = &proto.NodeReachability{}
	}

	var warns []string
	warns = append(warns, out.HostWarnings...)
	if out.WGHandshakeOK != nil && !*out.WGHandshakeOK {
		warns = append(warns, "WG端口握手超时(检查51820/udp安全组)")
	}
	if out.UDPPortOK != nil && !*out.UDPPortOK {
		warns = append(warns, "UDP端口池不可达(检查游戏/转发端口安全组)")
	}
	if out.TCPPortOK != nil && !*out.TCPPortOK {
		warns = append(warns, "TCP端口池不可达(检查转发端口段安全组)")
	}
	if out.TCPProbeOK != nil && !*out.TCPProbeOK {
		warns = append(warns, "TCP测速端口不可达(检查probe端口)")
	}
	if len(warns) > 0 {
		out.Status = "warning"
		out.Summary = strings.Join(warns, "；")
		return out
	}

	udpOK := out.UDPPortOK != nil && *out.UDPPortOK
	tcpPortOK := out.TCPPortOK != nil && *out.TCPPortOK
	tcpOK := out.TCPProbeOK != nil && *out.TCPProbeOK
	wgOK := out.WGHandshakeOK != nil && *out.WGHandshakeOK

	switch {
	case wgOK:
		out.Status = "ok"
		out.Summary = "安全组放行正常"
	case udpOK && tcpPortOK:
		out.Status = "ok"
		out.Summary = "UDP+TCP转发端口池可达 (WG待首房验证)"
	case udpOK && tcpOK:
		out.Status = "ok"
		out.Summary = "TCP/UDP入口可达 (WG待首房验证)"
	case udpOK:
		out.Status = "ok"
		out.Summary = "UDP入口可达 (WG待首房验证)"
	case tcpPortOK:
		out.Status = "ok"
		out.Summary = "TCP转发端口池可达 (WG待首房验证)"
	case tcpOK:
		out.Status = "ok"
		out.Summary = "测速TCP端口可达"
	default:
		out.Status = "unknown"
		out.Summary = "待端口可达性检测"
	}
	return out
}

func effectiveTunnelMode(mode string) string {
	switch strings.ToLower(strings.TrimSpace(mode)) {
	case "", proto.TunnelModeGameProcess:
		return proto.TunnelModeGameProcess
	case proto.TunnelModePortForward:
		return proto.TunnelModePortForward
	case proto.TunnelModeSocks5Gateway, "socks5", "egress", "full_egress":
		return proto.TunnelModeSocks5Gateway
	default:
		return strings.ToLower(strings.TrimSpace(mode))
	}
}

func effectiveTunnelProtocols(lease proto.TunnelLease) []string {
	if len(lease.PortProtocols) == len(lease.Ports) && len(lease.Ports) > 0 {
		return lease.PortProtocols
	}
	out := make([]string, len(lease.Ports))
	for i := range out {
		out[i] = "udp"
	}
	return out
}

func normalizePortProtocol(raw string) (string, error) {
	switch strings.ToLower(strings.TrimSpace(raw)) {
	case "", "udp":
		return "udp", nil
	case "tcp":
		return "tcp", nil
	case "both", "tcp+udp", "udp+tcp":
		return "both", nil
	default:
		return "", fmt.Errorf("%w: unsupported protocol %q (want tcp|udp|both)", ErrInvalidArgument, raw)
	}
}

func resolveTunnelSpecLocked(req proto.AllocateTunnelRequest, node proto.NodeRecord, nodeRegistry map[string]gamespec.Spec) (string, gamespec.Spec, int, []string, error) {
	mode := effectiveTunnelMode(req.Mode)
	var spec gamespec.Spec
	shards := req.ShardCount

	switch mode {
	case proto.TunnelModeGameProcess:
		found, ok := nodeRegistry[req.GameID]
		if !ok {
			return "", gamespec.Spec{}, 0, nil, fmt.Errorf("%w: relay node %s has not configured/enabled game %q", ErrUnsupportedGame, node.NodeID, req.GameID)
		}
		spec = found
		if shards <= 0 {
			if len(req.PreferredPorts) > 0 {
				shards = len(req.PreferredPorts)
			} else {
				shards = spec.DefaultShardCount
			}
		}
		if shards > spec.MaxShardCount {
			return "", gamespec.Spec{}, 0, nil, fmt.Errorf("%w: shard_count exceeds max %d for %s", ErrInvalidArgument, spec.MaxShardCount, spec.ID)
		}
	case proto.TunnelModePortForward:
		gameID := strings.TrimSpace(req.GameID)
		if found, ok := nodeRegistry[gameID]; ok {
			spec = found
		} else {
			if gameID == "" || strings.EqualFold(gameID, "port-forward") || strings.EqualFold(gameID, proto.TunnelModePortForward) {
				gameID = "port-forward"
			}
			spec = gamespec.Spec{
				ID:                gameID,
				Name:              "通用端口转发 (TCP/UDP)",
				Description:       "将公网映射端口通过 WireGuard 用户态协议栈转发至本地指定服务。",
				DefaultShardCount: 1,
				MaxShardCount:     8,
				Protocol:          "udp",
				BuiltIn:           true,
			}
		}
		if shards <= 0 {
			switch {
			case len(req.PreferredPorts) > 0:
				shards = len(req.PreferredPorts)
			case len(req.Protocols) > 0:
				shards = len(req.Protocols)
			default:
				shards = 1
			}
		}
		if shards > 8 {
			return "", gamespec.Spec{}, 0, nil, fmt.Errorf("%w: port_forward supports at most 8 ports per tunnel", ErrInvalidArgument)
		}
	case proto.TunnelModeSocks5Gateway:
		if !node.AllowEgress {
			return "", gamespec.Spec{}, 0, nil, fmt.Errorf("%w: relay node %s has not enabled full egress gateway (--allow-egress)", ErrInvalidArgument, node.NodeID)
		}
		if len(req.PreferredPorts) > 0 {
			return "", gamespec.Spec{}, 0, nil, fmt.Errorf("%w: socks5_gateway mode does not reserve public ports (omit --public-ports)", ErrInvalidArgument)
		}
		spec = gamespec.Spec{
			ID:          proto.TunnelModeSocks5Gateway,
			Name:        "SOCKS5 全流量受控出口网关",
			Description: "通过 WireGuard 隧道与 Relay 公网出口代理 TCP+UDP 互联网流量（禁止内网/元数据访问，受节点限速与月配额约束）。",
			Protocol:    "both",
			BuiltIn:     true,
		}
		return mode, spec, 0, nil, nil
	default:
		return "", gamespec.Spec{}, 0, nil, fmt.Errorf("%w: unsupported tunnel mode %q", ErrInvalidArgument, req.Mode)
	}

	if len(req.PreferredPorts) > 0 && len(req.PreferredPorts) != shards {
		return "", gamespec.Spec{}, 0, nil, fmt.Errorf("%w: preferred_ports count %d does not match shard_count %d", ErrInvalidArgument, len(req.PreferredPorts), shards)
	}

	defaultProto, err := normalizePortProtocol(spec.Protocol)
	if err != nil {
		defaultProto = "udp"
	}
	portProtocols := make([]string, shards)
	switch len(req.Protocols) {
	case 0:
		for i := range portProtocols {
			portProtocols[i] = defaultProto
		}
	case 1:
		p, err := normalizePortProtocol(req.Protocols[0])
		if err != nil {
			return "", gamespec.Spec{}, 0, nil, err
		}
		for i := range portProtocols {
			portProtocols[i] = p
		}
	default:
		if len(req.Protocols) != shards {
			return "", gamespec.Spec{}, 0, nil, fmt.Errorf("%w: protocols count %d does not match shard_count %d", ErrInvalidArgument, len(req.Protocols), shards)
		}
		for i, rawP := range req.Protocols {
			p, err := normalizePortProtocol(rawP)
			if err != nil {
				return "", gamespec.Spec{}, 0, nil, err
			}
			portProtocols[i] = p
		}
	}

	for _, p := range portProtocols {
		if (p == "tcp" || p == "both") && !node.AllowTCP {
			return "", gamespec.Spec{}, 0, nil, fmt.Errorf("%w: relay node %s has not enabled TCP forwarding (--allow-tcp)", ErrInvalidArgument, node.NodeID)
		}
	}
	return mode, spec, shards, portProtocols, nil
}

func allocatePreferredPorts(
	preferred []uint16,
	node proto.NodeRecord,
	existing map[string]proto.TunnelLease,
	exclude []uint16,
) ([]uint16, error) {
	seenReq := make(map[uint16]struct{}, len(preferred))
	excluded := make(map[uint16]struct{}, len(exclude))
	for _, ex := range exclude {
		if ex > 0 {
			excluded[ex] = struct{}{}
		}
	}
	occupied := make(map[uint16]struct{})
	for _, tun := range existing {
		if tun.NodeID == node.NodeID && tun.Status == proto.TunnelStatusActive {
			for _, p := range tun.Ports {
				occupied[p] = struct{}{}
			}
		}
	}

	out := make([]uint16, len(preferred))
	for i, p := range preferred {
		if p == 0 {
			return nil, fmt.Errorf("%w: preferred port cannot be 0", ErrInvalidArgument)
		}
		if _, dup := seenReq[p]; dup {
			return nil, fmt.Errorf("%w: duplicate preferred port %d", ErrInvalidArgument, p)
		}
		seenReq[p] = struct{}{}

		if p < node.PortRangeStart || p > node.PortRangeEnd {
			return nil, fmt.Errorf("%w: preferred port %d is outside node %s open range %d-%d",
				ErrInvalidArgument, p, node.NodeID, node.PortRangeStart, node.PortRangeEnd)
		}
		if node.WGPort > 0 && p == node.WGPort {
			return nil, fmt.Errorf("%w: preferred port %d conflicts with node WireGuard listen port", ErrInvalidArgument, p)
		}
		if node.UDPProbePort > 0 && p == node.UDPProbePort {
			return nil, fmt.Errorf("%w: preferred port %d is reserved for node reachability probe", ErrInvalidArgument, p)
		}
		if _, isEx := excluded[p]; isEx {
			return nil, fmt.Errorf("%w: preferred port %d is excluded locally", ErrPortConflict, p)
		}
		if _, used := occupied[p]; used {
			return nil, fmt.Errorf("%w: public port %d is already occupied by another client on node %s",
				ErrPortConflict, p, node.NodeID)
		}
		out[i] = p
	}
	return out, nil
}
