// Package allocator manages relay node registration, contiguous port-block allocation,
// WireGuard tunnel IP allocation, and lease expiration.
package allocator

import (
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"net/netip"
	"sort"
	"time"

	"dst-wg-relay/internal/control/store"
	"dst-wg-relay/internal/pkg/gamespec"
	"dst-wg-relay/internal/pkg/proto"
	"dst-wg-relay/internal/pkg/wgkey"
)

var (
	ErrNodeNotFound     = errors.New("node not found")
	ErrNodeOffline      = errors.New("node is offline")
	ErrTunnelNotFound   = errors.New("tunnel not found")
	ErrQuotaExceeded    = errors.New("user active tunnel quota exceeded")
	ErrNodeCapacityFull = errors.New("node tunnel or port capacity exhausted")
	ErrUnsupportedGame  = errors.New("unsupported game_id")
	ErrInvalidArgument  = errors.New("invalid argument")
)

// Config tunes lease expiration and per-user quotas.
type Config struct {
	LeaseTTL             time.Duration
	NodeOfflineAfter     time.Duration
	MaxTunnelsPerUser    int
	HeartbeatIntervalSec int
}

// DefaultConfig returns sensible defaults for MVP and small community deployments.
func DefaultConfig() Config {
	return Config{
		LeaseTTL:             3 * time.Minute,
		NodeOfflineAfter:     90 * time.Second,
		MaxTunnelsPerUser:    2,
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
	if cfg.MaxTunnelsPerUser <= 0 {
		cfg.MaxTunnelsPerUser = 2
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

// Games returns all configured game templates sorted by ID.
func (s *Service) Games() []gamespec.Spec {
	out := make([]gamespec.Spec, 0, len(s.games))
	for _, spec := range s.games {
		out = append(out, spec)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].ID < out[j].ID })
	return out
}

// RegisterNode creates or refreshes a relay node registration.
func (s *Service) RegisterNode(req proto.NodeRegisterRequest, now time.Time) (proto.NodeRecord, error) {
	if err := req.Validate(); err != nil {
		return proto.NodeRecord{}, fmt.Errorf("%w: %v", ErrInvalidArgument, err)
	}
	var out proto.NodeRecord
	err := s.store.Update(func(st *store.State) error {
		purgeExpiredLocked(st, now)
		rec := proto.NodeRecord{
			NodeID:         req.NodeID,
			Name:           req.Name,
			Region:         req.Region,
			PublicIP:       req.PublicIP,
			WGPort:         req.WGPort,
			WGPublicKey:    req.WGPublicKey,
			TunnelCIDR:     req.TunnelCIDR,
			PortRangeStart: req.PortRangeStart,
			PortRangeEnd:   req.PortRangeEnd,
			MaxTunnels:     req.MaxTunnels,
			ProbeURL:       req.ProbeURL,
			Online:         true,
			LastSeenAt:     now.UTC(),
		}
		st.Nodes[req.NodeID] = rec
		rec.ActiveTunnels = countActiveTunnelsLocked(st, req.NodeID)
		out = rec
		return nil
	})
	return out, err
}

// HeartbeatNode marks a relay node alive, updates measured relay->host tunnel RTTs,
// and drops any stale tunnels reported by the relay.
func (s *Service) HeartbeatNode(nodeID string, req proto.NodeHeartbeatRequest, now time.Time) (proto.NodeRecord, error) {
	var out proto.NodeRecord
	err := s.store.Update(func(st *store.State) error {
		rec, ok := st.Nodes[nodeID]
		if !ok {
			return ErrNodeNotFound
		}
		for _, tunID := range req.StaleTunnelIDs {
			if tun, exists := st.Tunnels[tunID]; exists && tun.NodeID == nodeID {
				delete(st.Tunnels, tunID)
			}
		}
		nowUTC := now.UTC()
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
		purgeExpiredLocked(st, now)
		rec.LastSeenAt = nowUTC
		rec.Online = true
		st.Nodes[nodeID] = rec
		rec.ActiveTunnels = countActiveTunnelsLocked(st, nodeID)
		out = rec
		return nil
	})
	return out, err
}

// AllocateTunnel reserves a client WG IP and a contiguous block of relay ports.
func (s *Service) AllocateTunnel(req proto.AllocateTunnelRequest, now time.Time) (proto.AllocateTunnelResponse, error) {
	if req.UserID == "" {
		return proto.AllocateTunnelResponse{}, fmt.Errorf("%w: user_id is required", ErrInvalidArgument)
	}
	spec, ok := s.games[req.GameID]
	if !ok {
		return proto.AllocateTunnelResponse{}, ErrUnsupportedGame
	}
	shards := req.ShardCount
	if shards <= 0 {
		shards = spec.DefaultShardCount
	}
	if shards > spec.MaxShardCount {
		return proto.AllocateTunnelResponse{}, fmt.Errorf("%w: shard_count exceeds max %d for %s", ErrInvalidArgument, spec.MaxShardCount, spec.ID)
	}
	if err := wgkey.ValidatePublicKey(req.ClientPublicKey); err != nil {
		return proto.AllocateTunnelResponse{}, fmt.Errorf("%w: invalid client_public_key: %v", ErrInvalidArgument, err)
	}

	var resp proto.AllocateTunnelResponse
	err := s.store.Update(func(st *store.State) error {
		purgeExpiredLocked(st, now)

		node, ok := st.Nodes[req.NodeID]
		if !ok {
			return ErrNodeNotFound
		}
		if now.Sub(node.LastSeenAt) > s.cfg.NodeOfflineAfter {
			return ErrNodeOffline
		}

		userCount := 0
		activeOnNode := 0
		for _, tun := range st.Tunnels {
			if tun.Status != proto.TunnelStatusActive {
				continue
			}
			if tun.UserID == req.UserID {
				userCount++
			}
			if tun.NodeID == node.NodeID {
				activeOnNode++
			}
		}
		if userCount >= s.cfg.MaxTunnelsPerUser {
			return ErrQuotaExceeded
		}
		if activeOnNode >= node.MaxTunnels {
			return ErrNodeCapacityFull
		}

		serverIP, clientIP, err := allocateTunnelIP(node.TunnelCIDR, st.Tunnels, node.NodeID)
		if err != nil {
			return err
		}
		ports, err := allocateContiguousPorts(node.PortRangeStart, node.PortRangeEnd, shards, st.Tunnels, node.NodeID)
		if err != nil {
			return err
		}

		tunID, err := newTunnelID()
		if err != nil {
			return err
		}
		nowUTC := now.UTC()
		lease := proto.TunnelLease{
			ID:              tunID,
			UserID:          req.UserID,
			NodeID:          node.NodeID,
			GameID:          spec.ID,
			ClientPublicKey: req.ClientPublicKey,
			ClientWGIP:      clientIP.String(),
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
			Tunnel:               lease,
			HeartbeatIntervalSec: s.cfg.HeartbeatIntervalSec,
		}
		return nil
	})
	return resp, err
}

// RenewTunnel extends an active tunnel lease and optionally records host-reported tunnel RTT
// if no recent relay-side latency sample exists yet.
func (s *Service) RenewTunnel(tunnelID string, req proto.TunnelHeartbeatRequest, now time.Time) (proto.TunnelHeartbeatResponse, error) {
	var resp proto.TunnelHeartbeatResponse
	err := s.store.Update(func(st *store.State) error {
		purgeExpiredLocked(st, now)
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

// ReleaseTunnel immediately deletes an active tunnel and returns its resources to the pool.
func (s *Service) ReleaseTunnel(tunnelID string) error {
	return s.store.Update(func(st *store.State) error {
		if _, ok := st.Tunnels[tunnelID]; !ok {
			return ErrTunnelNotFound
		}
		delete(st.Tunnels, tunnelID)
		return nil
	})
}

// SweepExpired removes all expired tunnels and returns how many were removed.
func (s *Service) SweepExpired(now time.Time) int {
	removed := 0
	_ = s.store.Update(func(st *store.State) error {
		removed = purgeExpiredLocked(st, now)
		return nil
	})
	return removed
}

// GetNodeSnapshot returns the node record and all currently active tunnels assigned to it.
func (s *Service) GetNodeSnapshot(nodeID string, now time.Time) (proto.NodeSnapshotResponse, error) {
	st := s.store.Snapshot()
	node, ok := st.Nodes[nodeID]
	if !ok {
		return proto.NodeSnapshotResponse{}, ErrNodeNotFound
	}
	node.Online = now.Sub(node.LastSeenAt) <= s.cfg.NodeOfflineAfter

	tunnels := make([]proto.TunnelLease, 0)
	for _, tun := range st.Tunnels {
		if tun.NodeID == nodeID && tun.Status == proto.TunnelStatusActive && tun.ExpiresAt.After(now) {
			tunnels = append(tunnels, tun)
		}
	}
	sort.Slice(tunnels, func(i, j int) bool { return tunnels[i].ID < tunnels[j].ID })
	node.ActiveTunnels = len(tunnels)

	return proto.NodeSnapshotResponse{
		Node:        node,
		Tunnels:     tunnels,
		GeneratedAt: now.UTC(),
	}, nil
}

// ListNodes returns public metadata and live tunnel counts for all registered nodes.
func (s *Service) ListNodes(now time.Time) []proto.NodePublicView {
	st := s.store.Snapshot()
	activeByNode := make(map[string]int, len(st.Nodes))
	for _, tun := range st.Tunnels {
		if tun.Status == proto.TunnelStatusActive && tun.ExpiresAt.After(now) {
			activeByNode[tun.NodeID]++
		}
	}
	out := make([]proto.NodePublicView, 0, len(st.Nodes))
	for _, node := range st.Nodes {
		out = append(out, proto.NodePublicView{
			NodeID:         node.NodeID,
			Name:           node.Name,
			Region:         node.Region,
			PublicIP:       node.PublicIP,
			PortRangeStart: node.PortRangeStart,
			PortRangeEnd:   node.PortRangeEnd,
			MaxTunnels:     node.MaxTunnels,
			ProbeURL:       node.ProbeURL,
			ActiveTunnels:  activeByNode[node.NodeID],
			Online:         now.Sub(node.LastSeenAt) <= s.cfg.NodeOfflineAfter,
			LastSeenAt:     node.LastSeenAt,
		})
	}
	sort.Slice(out, func(i, j int) bool { return out[i].NodeID < out[j].NodeID })
	return out
}

// ListTunnels filters active tunnels by optional nodeID and userID.
func (s *Service) ListTunnels(nodeID, userID string, now time.Time) []proto.TunnelLease {
	st := s.store.Snapshot()
	out := make([]proto.TunnelLease, 0)
	for _, tun := range st.Tunnels {
		if tun.Status != proto.TunnelStatusActive || !tun.ExpiresAt.After(now) {
			continue
		}
		if nodeID != "" && tun.NodeID != nodeID {
			continue
		}
		if userID != "" && tun.UserID != userID {
			continue
		}
		out = append(out, tun)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].CreatedAt.Before(out[j].CreatedAt) })
	return out
}

func purgeExpiredLocked(st *store.State, now time.Time) int {
	removed := 0
	for id, tun := range st.Tunnels {
		if !tun.ExpiresAt.After(now) {
			delete(st.Tunnels, id)
			removed++
		}
	}
	return removed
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
		// Skip the subnet broadcast address (.255 on /24 or last address of prefix).
		if !prefix.Contains(candidate.Next()) {
			break
		}
		if _, taken := used[candidate.String()]; !taken {
			return serverIP, candidate, nil
		}
	}
	return netip.Addr{}, netip.Addr{}, ErrNodeCapacityFull
}

func allocateContiguousPorts(start, end uint16, count int, existing map[string]proto.TunnelLease, nodeID string) ([]uint16, error) {
	used := make(map[uint16]struct{})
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

func newTunnelID() (string, error) {
	var raw [8]byte
	if _, err := rand.Read(raw[:]); err != nil {
		return "", fmt.Errorf("generate tunnel id: %w", err)
	}
	return "tun_" + hex.EncodeToString(raw[:]), nil
}
