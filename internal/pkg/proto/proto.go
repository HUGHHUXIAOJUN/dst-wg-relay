// Package proto defines shared JSON DTOs and validation helpers across control-server,
// relay-agent, and host-client.
package proto

import (
	"fmt"
	"net/netip"
	"strings"
	"time"

	"dst-wg-relay/internal/pkg/gamespec"
	"dst-wg-relay/internal/pkg/wgkey"
)

// TunnelStatus describes the lifecycle state of a tunnel lease.
type TunnelStatus string

const (
	TunnelStatusActive   TunnelStatus = "active"
	TunnelStatusReleased TunnelStatus = "released"

	TunnelModeGameProcess   = "game_process"
	TunnelModePortForward   = "port_forward"
	TunnelModeSocks5Gateway = "socks5_gateway"
)

// Node runtime states reported to the web portal and used for tunnel scheduling.
const (
	NodeStatusOnline          = "online"
	NodeStatusTrafficExceeded = "traffic_exceeded"
	NodeStatusOffline         = "offline"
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

// NodeTrafficStats reports real-time throughput and cumulative day/month traffic on a relay node.
type NodeTrafficStats struct {
	Source       string    `json:"source,omitempty"` // "auto", "proc", "vnstat", "off"
	Interface    string    `json:"interface,omitempty"`
	Month        string    `json:"month,omitempty"`
	Day          string    `json:"day,omitempty"`
	RxRateBps    uint64    `json:"rx_rate_bps,omitempty"`
	TxRateBps    uint64    `json:"tx_rate_bps,omitempty"`
	DayRxBytes   uint64    `json:"day_rx_bytes,omitempty"`
	DayTxBytes   uint64    `json:"day_tx_bytes,omitempty"`
	MonthRxBytes uint64    `json:"month_rx_bytes,omitempty"`
	MonthTxBytes uint64    `json:"month_tx_bytes,omitempty"`
	LimitBytes   uint64    `json:"limit_bytes,omitempty"`
	Exceeded     bool      `json:"exceeded,omitempty"`
	UpdatedAt    time.Time `json:"updated_at,omitempty"`
}

// NodeReachability summarizes simple external and WireGuard handshake port checks
// so admins and players can spot blocked cloud security groups quickly.
type NodeReachability struct {
	Status        string    `json:"status,omitempty"`          // "ok", "warning", "unknown"
	Summary       string    `json:"summary,omitempty"`         // Short Chinese human-readable summary
	TCPProbeOK    *bool     `json:"tcp_probe_ok,omitempty"`    // Control -> node probe_url HTTP check
	UDPPortOK     *bool     `json:"udp_port_ok,omitempty"`     // Control -> node udp_probe_port echo check
	TCPPortOK     *bool     `json:"tcp_port_ok,omitempty"`     // Control -> node port_end TCP echo check when allow_tcp is true
	WGHandshakeOK *bool     `json:"wg_handshake_ok,omitempty"` // True once WG handshake seen; false if tunnels stall
	HostWarnings  []string  `json:"host_warnings,omitempty"`   // Relay-local firewall / forwarding diagnostic warnings
	CheckedAt     time.Time `json:"checked_at,omitempty"`
}

// Clone deep-copies optional pointer fields on NodeReachability.
func (r *NodeReachability) Clone() *NodeReachability {
	if r == nil {
		return nil
	}
	cp := *r
	if r.TCPProbeOK != nil {
		v := *r.TCPProbeOK
		cp.TCPProbeOK = &v
	}
	if r.UDPPortOK != nil {
		v := *r.UDPPortOK
		cp.UDPPortOK = &v
	}
	if r.TCPPortOK != nil {
		v := *r.TCPPortOK
		cp.TCPPortOK = &v
	}
	if r.WGHandshakeOK != nil {
		v := *r.WGHandshakeOK
		cp.WGHandshakeOK = &v
	}
	if r.HostWarnings != nil {
		cp.HostWarnings = append([]string(nil), r.HostWarnings...)
	}
	return &cp
}

// NodeRegisterRequest is sent by relay-agent when registering or updating a relay node.
type NodeRegisterRequest struct {
	NodeID                   string          `json:"node_id"`
	InstanceID               string          `json:"instance_id,omitempty"`
	AgentVersion             string          `json:"agent_version,omitempty"`
	Name                     string          `json:"name"`
	Region                   string          `json:"region"`
	PublicIP                 string          `json:"public_ip"`
	WGPort                   uint16          `json:"wg_port"`
	WGPublicKey              string          `json:"wg_public_key"`
	TunnelCIDR               string          `json:"tunnel_cidr"`
	PortRangeStart           uint16          `json:"port_range_start"`
	PortRangeEnd             uint16          `json:"port_range_end"`
	MaxTunnels               int             `json:"max_tunnels"`
	RateLimitMbps            int             `json:"rate_limit_mbps"`
	AllowTCP                 bool            `json:"allow_tcp,omitempty"`
	AllowEgress              bool            `json:"allow_egress,omitempty"`
	IsPrivate                bool            `json:"is_private,omitempty"`
	NodeToken                string          `json:"node_token,omitempty"`
	IdleTimeoutSec           int             `json:"idle_timeout_sec,omitempty"` // 0 means never disconnect idle rooms
	ClientOfflineTTLSec      int             `json:"client_offline_ttl_sec,omitempty"`
	TrafficMode              string          `json:"traffic_mode,omitempty"`
	MonthlyTrafficLimitBytes uint64          `json:"monthly_traffic_limit_bytes,omitempty"`
	CustomTemplatesEnabled   bool            `json:"custom_templates_enabled,omitempty"`
	CustomTemplatesNote      string          `json:"custom_templates_note,omitempty"`
	CustomGames              []gamespec.Spec `json:"custom_games,omitempty"`
	// ProbeURL is an optional HTTP/HTTPS endpoint exposed on the relay node itself
	// (e.g. https://hk1.example.com/ping) so browsers can measure User -> Relay TCP RTT directly.
	ProbeURL string `json:"probe_url,omitempty"`
	// UDPProbePort is an optional UDP echo port inside [PortRangeStart, PortRangeEnd]
	// used by Control Plane to verify cloud security group UDP ingress reachability.
	UDPProbePort uint16 `json:"udp_probe_port,omitempty"`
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
	if r.IdleTimeoutSec < 0 {
		return fmt.Errorf("idle_timeout_sec must be >= 0")
	}
	if r.ProbeURL != "" && !strings.HasPrefix(r.ProbeURL, "http://") && !strings.HasPrefix(r.ProbeURL, "https://") {
		return fmt.Errorf("probe_url must start with http:// or https://")
	}
	return nil
}

// NodeRecord holds full persisted node metadata inside control-server.
type NodeRecord struct {
	NodeID                   string            `json:"node_id"`
	InstanceID               string            `json:"instance_id,omitempty"`
	AgentVersion             string            `json:"agent_version,omitempty"`
	Name                     string            `json:"name"`
	Region                   string            `json:"region"`
	PublicIP                 string            `json:"public_ip"`
	WGPort                   uint16            `json:"wg_port"`
	WGPublicKey              string            `json:"wg_public_key"`
	TunnelCIDR               string            `json:"tunnel_cidr"`
	PortRangeStart           uint16            `json:"port_range_start"`
	PortRangeEnd             uint16            `json:"port_range_end"`
	MaxTunnels               int               `json:"max_tunnels"`
	RateLimitMbps            int               `json:"rate_limit_mbps"`
	AllowTCP                 bool              `json:"allow_tcp,omitempty"`
	AllowEgress              bool              `json:"allow_egress,omitempty"`
	IsPrivate                bool              `json:"is_private,omitempty"`
	OwnerUsername            string            `json:"owner_username,omitempty"`
	NodeToken                string            `json:"node_token,omitempty"`
	ProbeURL                 string            `json:"probe_url,omitempty"`
	UDPProbePort             uint16            `json:"udp_probe_port,omitempty"`
	Reachability             *NodeReachability `json:"reachability,omitempty"`
	ActiveTunnels            int               `json:"active_tunnels"`
	Online                   bool              `json:"online"`
	Status                   string            `json:"status,omitempty"`
	IdleTimeoutSec           int               `json:"idle_timeout_sec"`
	ClientOfflineTTLSec      int               `json:"client_offline_ttl_sec,omitempty"`
	TrafficMode              string            `json:"traffic_mode,omitempty"`
	MonthlyTrafficLimitBytes uint64            `json:"monthly_traffic_limit_bytes,omitempty"`
	TrafficStats             *NodeTrafficStats `json:"traffic_stats,omitempty"`
	TrafficExceeded          bool              `json:"traffic_exceeded,omitempty"`
	TrafficResetSeq          uint64            `json:"traffic_reset_seq,omitempty"`
	TrafficResetPending      bool              `json:"traffic_reset_pending,omitempty"`
	TrafficResetRequestedAt  *time.Time        `json:"traffic_reset_requested_at,omitempty"`
	CustomTemplatesEnabled   bool              `json:"custom_templates_enabled,omitempty"`
	CustomTemplatesNote      string            `json:"custom_templates_note,omitempty"`
	CustomGames              []gamespec.Spec   `json:"custom_games,omitempty"`
	LastSeenAt               time.Time         `json:"last_seen_at"`
}

// Clone deep-copies mutable slices/pointers on NodeRecord.
func (n NodeRecord) Clone() NodeRecord {
	if n.TrafficStats != nil {
		cp := *n.TrafficStats
		n.TrafficStats = &cp
	}
	if n.Reachability != nil {
		n.Reachability = n.Reachability.Clone()
	}
	if n.TrafficResetRequestedAt != nil {
		ts := *n.TrafficResetRequestedAt
		n.TrafficResetRequestedAt = &ts
	}
	if n.CustomGames != nil {
		cg := make([]gamespec.Spec, len(n.CustomGames))
		for i, g := range n.CustomGames {
			cg[i] = gamespec.CloneSpec(g)
		}
		n.CustomGames = cg
	}
	return n
}

// NodePublicView exposes safe node status for the portal and clients without leaking secrets.
type NodePublicView struct {
	NodeID                   string            `json:"node_id"`
	AgentVersion             string            `json:"agent_version,omitempty"`
	Name                     string            `json:"name"`
	Region                   string            `json:"region"`
	PublicIP                 string            `json:"public_ip"`
	PortRangeStart           uint16            `json:"port_range_start"`
	PortRangeEnd             uint16            `json:"port_range_end"`
	MaxTunnels               int               `json:"max_tunnels"`
	RateLimitMbps            int               `json:"rate_limit_mbps"`
	AllowTCP                 bool              `json:"allow_tcp,omitempty"`
	AllowEgress              bool              `json:"allow_egress,omitempty"`
	IsPrivate                bool              `json:"is_private,omitempty"`
	OwnerUsername            string            `json:"owner_username,omitempty"`
	CanManage                bool              `json:"can_manage,omitempty"`
	ProbeURL                 string            `json:"probe_url,omitempty"`
	Reachability             *NodeReachability `json:"reachability,omitempty"`
	ActiveTunnels            int               `json:"active_tunnels"`
	Online                   bool              `json:"online"`
	Status                   string            `json:"status,omitempty"`
	IdleTimeoutSec           int               `json:"idle_timeout_sec"`
	ClientOfflineTTLSec      int               `json:"client_offline_ttl_sec,omitempty"`
	TrafficMode              string            `json:"traffic_mode,omitempty"`
	MonthlyTrafficLimitBytes uint64            `json:"monthly_traffic_limit_bytes,omitempty"`
	TrafficStats             *NodeTrafficStats `json:"traffic_stats,omitempty"`
	TrafficExceeded          bool              `json:"traffic_exceeded,omitempty"`
	TrafficResetPending      bool              `json:"traffic_reset_pending,omitempty"`
	CustomTemplatesEnabled   bool              `json:"custom_templates_enabled,omitempty"`
	CustomTemplatesNote      string            `json:"custom_templates_note,omitempty"`
	CustomGames              []gamespec.Spec   `json:"custom_games,omitempty"`
	LastSeenAt               time.Time         `json:"last_seen_at"`
}

// NodeHeartbeatRequest reports relay health, traffic telemetry, stale tunnel IDs, and RTTs.
type NodeHeartbeatRequest struct {
	InstanceID             string            `json:"instance_id,omitempty"`
	ActivePeers            int               `json:"active_peers"`
	StaleTunnelIDs         []string          `json:"stale_tunnel_ids,omitempty"`
	TunnelLatencies        map[string]int    `json:"tunnel_latencies,omitempty"`
	WGHandshakeOK          *bool             `json:"wg_handshake_ok,omitempty"`
	HostCheckOK            *bool             `json:"host_check_ok,omitempty"`
	HostWarnings           []string          `json:"host_warnings,omitempty"`
	Traffic                *NodeTrafficStats `json:"traffic,omitempty"`
	TrafficExceeded        bool              `json:"traffic_exceeded,omitempty"`
	AppliedTrafficResetSeq uint64            `json:"applied_traffic_reset_seq,omitempty"`
}

// ResetNodeTrafficResponse reports whether a traffic reset was queued or an offline node was cleaned up.
type ResetNodeTrafficResponse struct {
	Action          string `json:"action"` // "reset_scheduled" or "cleaned_offline_node"
	NodeID          string `json:"node_id"`
	CleanedTunnels  int    `json:"cleaned_tunnels,omitempty"`
	TrafficResetSeq uint64 `json:"traffic_reset_seq,omitempty"`
	Message         string `json:"message"`
}

// TunnelLease represents one allocated game host tunnel and its assigned ports.
type TunnelLease struct {
	ID              string       `json:"id"`
	UserID          string       `json:"user_id"`
	NodeID          string       `json:"node_id"`
	GameID          string       `json:"game_id"`
	Mode            string       `json:"mode,omitempty"`
	SessionKey      string       `json:"session_key,omitempty"`
	SourceIP        string       `json:"source_ip,omitempty"`
	ControlToken    string       `json:"control_token,omitempty"`
	ClientPublicKey string       `json:"client_public_key"`
	ClientWGIP      string       `json:"client_wg_ip"`
	ServerWGIP      string       `json:"server_wg_ip"`
	TunnelCIDR      string       `json:"tunnel_cidr"`
	Ports           []uint16     `json:"ports"`
	PortProtocols   []string     `json:"port_protocols,omitempty"`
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
	Mode            string   `json:"mode,omitempty"`
	SessionKey      string   `json:"session_key,omitempty"`
	ShardCount      int      `json:"shard_count"`
	Protocols       []string `json:"protocols,omitempty"`
	PreferredPorts  []uint16 `json:"preferred_ports,omitempty"`
	ClientPublicKey string   `json:"client_public_key"`
	ExcludePorts    []uint16 `json:"exclude_ports,omitempty"`
}

// AllocateTunnelResponse returns the allocated tunnel lease, resolved game spec, release secret, and heartbeat period.
type AllocateTunnelResponse struct {
	Tunnel               TunnelLease   `json:"tunnel"`
	GameSpec             gamespec.Spec `json:"game_spec,omitempty"`
	ControlToken         string        `json:"control_token,omitempty"`
	ControlVersion       string        `json:"control_version,omitempty"`
	HeartbeatIntervalSec int           `json:"heartbeat_interval_sec"`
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
