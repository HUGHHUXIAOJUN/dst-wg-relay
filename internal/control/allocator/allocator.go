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
	"sort"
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
	ErrInstanceReleased    = errors.New("node instance was explicitly released")
	ErrForbidden           = errors.New("forbidden")
	ErrUnauthorized        = errors.New("unauthorized")
	ErrTunnelNotFound      = errors.New("tunnel not found")
	ErrQuotaExceeded       = errors.New("active tunnel quota exceeded")
	ErrNodeCapacityFull    = errors.New("node tunnel or port capacity exhausted")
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

// Service executes transactional node and tunnel scheduling logic.
type Service struct {
	store store.Store
	cfg   Config
	games map[string]gamespec.Spec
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
	err := s.store.Update(func(st *store.State) error {
		if instID != "" {
			if _, released := st.ReleasedInstances[instID]; released {
				return ErrInstanceReleased
			}
		}
		if reason, revoked := st.RevokedNodes[req.NodeID]; revoked {
			return fmt.Errorf("%w: %s", ErrNodeRevoked, reason)
		}
		purgeExpiredLocked(st, now, s.cfg.NodeOfflineAfter, s.cfg.NodeEvictAfter)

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

		rec := proto.NodeRecord{
			NodeID:                   req.NodeID,
			InstanceID:               instID,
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
			IsPrivate:                req.IsPrivate,
			OwnerUsername:            ownerUsername,
			NodeToken:                nodeTok,
			ProbeURL:                 req.ProbeURL,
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
	err := s.store.Update(func(st *store.State) error {
		if instID != "" {
			if _, released := st.ReleasedInstances[instID]; released {
				return ErrInstanceReleased
			}
		}
		if reason, revoked := st.RevokedNodes[nodeID]; revoked {
			deleteNodeAndTunnelsLocked(st, nodeID)
			return fmt.Errorf("%w: %s", ErrNodeRevoked, reason)
		}
		purgeExpiredLocked(st, now, s.cfg.NodeOfflineAfter, s.cfg.NodeEvictAfter)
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
		rec.Status = resolveNodeStatus(rec, now, s.cfg.NodeOfflineAfter)
		st.Nodes[nodeID] = rec
		rec.ActiveTunnels = countActiveTunnelsLocked(st, nodeID)
		rec.NodeToken = ""
		out = rec.Clone()
		return nil
	})
	return out, err
}

// AllocateTunnel reserves (or idempotently renews via SessionKey+ClientPublicKey) a client WG IP
// and contiguous relay ports, enforcing private-node access and per-IP/per-user quotas.
func (s *Service) AllocateTunnel(req proto.AllocateTunnelRequest, actor auth.Actor, clientIP string, now time.Time) (proto.AllocateTunnelResponse, error) {
	if req.UserID == "" {
		return proto.AllocateTunnelResponse{}, fmt.Errorf("%w: user_id is required", ErrInvalidArgument)
	}
	if err := wgkey.ValidatePublicKey(req.ClientPublicKey); err != nil {
		return proto.AllocateTunnelResponse{}, fmt.Errorf("%w: invalid client_public_key: %v", ErrInvalidArgument, err)
	}

	var resp proto.AllocateTunnelResponse
	err := s.store.Update(func(st *store.State) error {
		purgeExpiredLocked(st, now, s.cfg.NodeOfflineAfter, s.cfg.NodeEvictAfter)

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
		spec, ok := nodeRegistry[req.GameID]
		if !ok {
			return ErrUnsupportedGame
		}
		shards := req.ShardCount
		if shards <= 0 {
			shards = spec.DefaultShardCount
		}
		if shards > spec.MaxShardCount {
			return fmt.Errorf("%w: shard_count exceeds max %d for %s", ErrInvalidArgument, spec.MaxShardCount, spec.ID)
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
				if len(existing.Ports) == shards && !portsOverlap(existing.Ports, req.ExcludePorts) {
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
		ports, err := allocateContiguousPorts(node.PortRangeStart, node.PortRangeEnd, shards, st.Tunnels, node.NodeID, req.ExcludePorts)
		if err != nil {
			return err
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
			SessionKey:      sessionKey,
			SourceIP:        clientIP,
			ControlToken:    ctrlTok,
			ClientPublicKey: req.ClientPublicKey,
			ClientWGIP:      assignedWGIP.String(),
			ServerWGIP:      serverIP.String(),
			TunnelCIDR:      node.TunnelCIDR,
			Ports:           ports,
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
		return nil
	})
	return resp, err
}

// RenewTunnel extends an active tunnel lease and optionally records host-reported tunnel RTT.
func (s *Service) RenewTunnel(tunnelID string, req proto.TunnelHeartbeatRequest, now time.Time) (proto.TunnelHeartbeatResponse, error) {
	var resp proto.TunnelHeartbeatResponse
	err := s.store.Update(func(st *store.State) error {
		purgeExpiredLocked(st, now, s.cfg.NodeOfflineAfter, s.cfg.NodeEvictAfter)
		tun, ok := st.Tunnels[tunnelID]
		if !ok {
			return ErrTunnelNotFound
		}
		nowUTC := now.UTC()
		tun.LastHeartbeatAt = nowUTC
		tun.ExpiresAt = nowUTC.Add(s.cfg.LeaseTTL)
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
	return resp, err
}

// ReleaseTunnel deletes an active tunnel if called by admin, the node owner, or the owning client secret.
func (s *Service) ReleaseTunnel(tunnelID string, actor auth.Actor, clientControlToken string) error {
	return s.store.Update(func(st *store.State) error {
		tun, ok := st.Tunnels[tunnelID]
		if !ok {
			return ErrTunnelNotFound
		}
		node, hasNode := st.Nodes[tun.NodeID]
		isNodeOwner := hasNode && actor.Authenticated && node.OwnerUsername != "" && node.OwnerUsername == actor.Username
		hasClientSecret := clientControlToken != "" && tun.ControlToken != "" && subtleEqual(clientControlToken, tun.ControlToken)
		if !actor.IsAdmin && !isNodeOwner && !hasClientSecret {
			if !actor.Authenticated && clientControlToken == "" {
				return ErrUnauthorized
			}
			return ErrForbidden
		}
		delete(st.Tunnels, tunnelID)
		return nil
	})
}

// DeleteNode immediately removes a relay node and kicks all tunnels hosted on it.
// If explicitRelease is true (e.g. triggered from the portal), the active InstanceID is marked
// released (410 Gone) so the running relay-agent stops forwarding and disables autostart.
func (s *Service) DeleteNode(nodeID string, creds NodeCreds, explicitRelease bool, now time.Time) (int, error) {
	kickedTunnels := 0
	err := s.store.Update(func(st *store.State) error {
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
		return nil
	})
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
	return s.store.Update(func(st *store.State) error {
		if st.RevokedNodes == nil {
			st.RevokedNodes = make(map[string]string)
		}
		st.RevokedNodes[nodeID] = reason
		deleteNodeAndTunnelsLocked(st, nodeID)
		return nil
	})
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
	err := s.store.Update(func(st *store.State) error {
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
		return nil
	})
	return out, err
}

// SweepExpired removes expired tunnel leases and long-offline nodes (along with their orphan tunnels).
func (s *Service) SweepExpired(now time.Time) (int, int) {
	tunnelsRemoved := 0
	nodesEvicted := 0
	_ = s.store.Update(func(st *store.State) error {
		tunnelsRemoved, nodesEvicted = purgeExpiredLocked(st, now, s.cfg.NodeOfflineAfter, s.cfg.NodeEvictAfter)
		return nil
	})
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
	node.Online = now.Sub(node.LastSeenAt) <= s.cfg.NodeOfflineAfter
	node.Status = resolveNodeStatus(node, now, s.cfg.NodeOfflineAfter)
	node.NodeToken = ""

	tunnels := make([]proto.TunnelLease, 0)
	for _, tun := range st.Tunnels {
		if tun.NodeID == nodeID && tun.Status == proto.TunnelStatusActive && tun.ExpiresAt.After(now) {
			tunnels = append(tunnels, sanitizeTunnelPublic(tun))
		}
	}
	sort.Slice(tunnels, func(i, j int) bool { return tunnels[i].ID < tunnels[j].ID })
	node.ActiveTunnels = len(tunnels)

	return proto.NodeSnapshotResponse{
		Node:        node.Clone(),
		Tunnels:     tunnels,
		GeneratedAt: now.UTC(),
	}, nil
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
			Name:                     cloned.Name,
			Region:                   cloned.Region,
			PublicIP:                 cloned.PublicIP,
			PortRangeStart:           cloned.PortRangeStart,
			PortRangeEnd:             cloned.PortRangeEnd,
			MaxTunnels:               cloned.MaxTunnels,
			RateLimitMbps:            cloned.RateLimitMbps,
			IsPrivate:                cloned.IsPrivate,
			OwnerUsername:            cloned.OwnerUsername,
			CanManage:                canManage,
			ProbeURL:                 cloned.ProbeURL,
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

func purgeExpiredLocked(st *store.State, now time.Time, nodeOfflineAfter, nodeEvictAfter time.Duration) (int, int) {
	tunnelsRemoved := 0
	for id, tun := range st.Tunnels {
		if !tun.ExpiresAt.After(now) {
			delete(st.Tunnels, id)
			tunnelsRemoved++
		}
	}

	nodesEvicted := 0
	for nodeID, node := range st.Nodes {
		evictByDeadline := nodeEvictAfter > 0 && now.Sub(node.LastSeenAt) > nodeEvictAfter
		evictUnreachableReset := node.TrafficResetPending &&
			node.TrafficResetRequestedAt != nil &&
			now.Sub(*node.TrafficResetRequestedAt) > nodeOfflineAfter &&
			now.Sub(node.LastSeenAt) > nodeOfflineAfter
		if evictByDeadline || evictUnreachableReset {
			tunnelsRemoved += deleteNodeAndTunnelsLocked(st, nodeID)
			nodesEvicted++
		}
	}

	for instID, releasedAt := range st.ReleasedInstances {
		if now.Sub(releasedAt) > releasedInstanceRetention {
			delete(st.ReleasedInstances, instID)
		}
	}
	return tunnelsRemoved, nodesEvicted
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
