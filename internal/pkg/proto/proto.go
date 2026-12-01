// Package proto defines shared JSON DTOs and validation helpers across control-server,
// relay-agent, and host-client.
package proto

import (
	"fmt"
	"net/netip"
	"strings"
	"time"

	"dst-wg-relay/internal/pkg/wgkey"
)

// TunnelStatus describes the lifecycle state of a tunnel lease.
type TunnelStatus string

const (
	TunnelStatusActive   TunnelStatus = "active"
	TunnelStatusReleased TunnelStatus = "released"
)

// AuthRegisterRequest registers a portal account (primarily for node contributors / admins).
type AuthRegisterRequest struct {
	Username string `json:"username"`
	Password string `json:"password"`
}

// AuthLoginRequest signs into the web portal or admin panel.
type AuthLoginRequest struct {
	Username string `json:"username"`
	Password string `json:"password"`
}

// AuthUserView exposes safe account details and the node enrollment token.
type AuthUserView struct {
	Username    string    `json:"username"`
	Role        string    `json:"role"` // "admin" or "user"
	EnrollToken string    `json:"enroll_token,omitempty"`
	CreatedAt   time.Time `json:"created_at"`
}

// AuthResponse returns a bearer session token and the authenticated user profile.
type AuthResponse struct {
	Token string       `json:"token"`
	User  AuthUserView `json:"user"`
}

// NodeRegisterRequest is sent by relay-agent when registering or updating a relay node.
type NodeRegisterRequest struct {
	NodeID         string `json:"node_id"`
	InstanceID     string `json:"instance_id,omitempty"`
	Name           string `json:"name"`
	Region         string `json:"region"`
	PublicIP       string `json:"public_ip"`
	WGPort         uint16 `json:"wg_port"`
	WGPublicKey    string `json:"wg_public_key"`
	TunnelCIDR     string `json:"tunnel_cidr"`
	PortRangeStart uint16 `json:"port_range_start"`
	PortRangeEnd   uint16 `json:"port_range_end"`
	MaxTunnels     int    `json:"max_tunnels"`
	RateLimitMbps  int    `json:"rate_limit_mbps,omitempty"`
	IsPrivate      bool   `json:"is_private,omitempty"`
	NodeToken      string `json:"node_token,omitempty"`
	// ProbeURL is an optional HTTP/HTTPS endpoint exposed on the relay node itself
	// (e.g. https://hk1.example.com/ping) so browsers can measure User -> Relay TCP RTT directly.
	ProbeURL string `json:"probe_url,omitempty"`
}

// Validate checks node registration parameters before persistence.
func (r NodeRegisterRequest) Validate() error {
	if r.NodeID == "" {
		return fmt.Errorf("node_id is required")
	}
	if r.Name == "" {
		return fmt.Errorf("name is required")
	}
	addr, err := netip.ParseAddr(r.PublicIP)
	if err != nil || !addr.Is4() {
		return fmt.Errorf("public_ip must be a valid IPv4 address")
	}
	if r.WGPort == 0 {
		return fmt.Errorf("wg_port must be > 0")
	}
	if err := wgkey.ValidatePublicKey(r.WGPublicKey); err != nil {
		return fmt.Errorf("invalid wg_public_key: %w", err)
	}
	prefix, err := netip.ParsePrefix(r.TunnelCIDR)
	if err != nil || !prefix.Addr().Is4() || prefix.Bits() > 28 {
		return fmt.Errorf("tunnel_cidr must be a valid IPv4 prefix with mask <= /28")
	}
	if r.PortRangeStart == 0 || r.PortRangeEnd < r.PortRangeStart {
		return fmt.Errorf("invalid port range %d-%d", r.PortRangeStart, r.PortRangeEnd)
	}
	if r.MaxTunnels <= 0 {
		return fmt.Errorf("max_tunnels must be > 0")
	}
	if r.ProbeURL != "" && !strings.HasPrefix(r.ProbeURL, "http://") && !strings.HasPrefix(r.ProbeURL, "https://") {
		return fmt.Errorf("probe_url must start with http:// or https://")
	}
	return nil
}

// NodeRecord holds full persisted node metadata inside control-server.
type NodeRecord struct {
	NodeID         string    `json:"node_id"`
	InstanceID     string    `json:"instance_id,omitempty"`
	Name           string    `json:"name"`
	Region         string    `json:"region"`
	PublicIP       string    `json:"public_ip"`
	WGPort         uint16    `json:"wg_port"`
	WGPublicKey    string    `json:"wg_public_key"`
	TunnelCIDR     string    `json:"tunnel_cidr"`
	PortRangeStart uint16    `json:"port_range_start"`
	PortRangeEnd   uint16    `json:"port_range_end"`
	MaxTunnels     int       `json:"max_tunnels"`
	RateLimitMbps  int       `json:"rate_limit_mbps,omitempty"`
	IsPrivate      bool      `json:"is_private,omitempty"`
	OwnerUsername  string    `json:"owner_username,omitempty"`
	NodeToken      string    `json:"node_token,omitempty"`
	ProbeURL       string    `json:"probe_url,omitempty"`
	ActiveTunnels  int       `json:"active_tunnels"`
	Online         bool      `json:"online"`
	LastSeenAt     time.Time `json:"last_seen_at"`
}

// NodePublicView exposes safe node status for the portal and clients without leaking secrets.
type NodePublicView struct {
	NodeID         string    `json:"node_id"`
	Name           string    `json:"name"`
	Region         string    `json:"region"`
	PublicIP       string    `json:"public_ip"`
	PortRangeStart uint16    `json:"port_range_start"`
	PortRangeEnd   uint16    `json:"port_range_end"`
	MaxTunnels     int       `json:"max_tunnels"`
	RateLimitMbps  int       `json:"rate_limit_mbps,omitempty"`
	IsPrivate      bool      `json:"is_private,omitempty"`
	OwnerUsername  string    `json:"owner_username,omitempty"`
	CanManage      bool      `json:"can_manage,omitempty"`
	ProbeURL       string    `json:"probe_url,omitempty"`
	ActiveTunnels  int       `json:"active_tunnels"`
	Online         bool      `json:"online"`
	LastSeenAt     time.Time `json:"last_seen_at"`
}

// NodeHeartbeatRequest reports relay health, stale tunnel IDs, and relay -> host RTT telemetry.
type NodeHeartbeatRequest struct {
	InstanceID      string         `json:"instance_id,omitempty"`
	ActivePeers     int            `json:"active_peers"`
	StaleTunnelIDs  []string       `json:"stale_tunnel_ids,omitempty"`
	TunnelLatencies map[string]int `json:"tunnel_latencies,omitempty"`
}

// TunnelLease represents one allocated game host tunnel and its assigned ports.
type TunnelLease struct {
	ID              string       `json:"id"`
	UserID          string       `json:"user_id"`
	NodeID          string       `json:"node_id"`
	GameID          string       `json:"game_id"`
	SessionKey      string       `json:"session_key,omitempty"`
	SourceIP        string       `json:"source_ip,omitempty"`
	ControlToken    string       `json:"control_token,omitempty"`
	ClientPublicKey string       `json:"client_public_key"`
	ClientWGIP      string       `json:"client_wg_ip"`
	ServerWGIP      string       `json:"server_wg_ip"`
	TunnelCIDR      string       `json:"tunnel_cidr"`
	Ports           []uint16     `json:"ports"`
	NodePublicIP    string       `json:"node_public_ip"`
	NodeWGPort      uint16       `json:"node_wg_port"`
	NodePublicKey   string       `json:"node_public_key"`
	DNSServer       string       `json:"dns_server"`
	Status          TunnelStatus `json:"status"`
	// RelayToHostMS stores the measured RTT (ms) from the relay node to this host inside the tunnel.
	// Kept separate from browser-measured User -> Relay TCP RTT so both hops stay transparent.
	RelayToHostMS    *int       `json:"relay_to_host_ms,omitempty"`
	LatencyUpdatedAt *time.Time `json:"latency_updated_at,omitempty"`
	CreatedAt        time.Time  `json:"created_at"`
	ExpiresAt        time.Time  `json:"expires_at"`
	LastHeartbeatAt  time.Time  `json:"last_heartbeat_at"`
}

// TunnelHeartbeatRequest allows host-client to optionally report its own measured tunnel RTT.
type TunnelHeartbeatRequest struct {
	ClientRTTMS *int `json:"client_rtt_ms,omitempty"`
}

// AllocateTunnelRequest is sent by host-client or portal to reserve ports on a relay node.
type AllocateTunnelRequest struct {
	UserID          string   `json:"user_id"`
	NodeID          string   `json:"node_id"`
	GameID          string   `json:"game_id"`
	SessionKey      string   `json:"session_key,omitempty"`
	ShardCount      int      `json:"shard_count"`
	ClientPublicKey string   `json:"client_public_key"`
	ExcludePorts    []uint16 `json:"exclude_ports,omitempty"`
}

// AllocateTunnelResponse returns the allocated tunnel lease, release secret, and heartbeat period.
type AllocateTunnelResponse struct {
	Tunnel               TunnelLease `json:"tunnel"`
	ControlToken         string      `json:"control_token,omitempty"`
	HeartbeatIntervalSec int         `json:"heartbeat_interval_sec"`
}

// TunnelHeartbeatResponse returns updated lease expiration after renewal.
type TunnelHeartbeatResponse struct {
	TunnelID  string    `json:"tunnel_id"`
	ExpiresAt time.Time `json:"expires_at"`
}

// NodeSnapshotResponse provides the desired active tunnels for a single relay node.
type NodeSnapshotResponse struct {
	Node        NodeRecord    `json:"node"`
	Tunnels     []TunnelLease `json:"tunnels"`
	GeneratedAt time.Time     `json:"generated_at"`
}

// ErrorResponse is the standard JSON error payload returned by HTTP APIs.
type ErrorResponse struct {
	Error   string `json:"error"`
	Message string `json:"message"`
}
