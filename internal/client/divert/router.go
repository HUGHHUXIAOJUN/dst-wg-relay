package divert

import (
	"net/netip"
	"sync"
	"time"
)

// OutboundAction tells the platform interceptor whether an outbound packet should
// pass through the local NIC untouched or be forwarded into the WireGuard tunnel.
type OutboundAction uint8

const (
	ActionPass OutboundAction = iota
	ActionTunnel
)

// PacketRoute describes the local Windows interface and destination IP used when
// re-injecting a decrypted inbound packet from WireGuard back to the local socket.
type PacketRoute struct {
	TargetIP netip.Addr
	IfIdx    uint32
	SubIfIdx uint32
}

// RouterConfig configures split-tunnel routing and NAT behavior for one tunnel lease.
type RouterConfig struct {
	ClientWGIP      netip.Addr
	ServerWGIP      netip.Addr
	MatchDomain     func(string) bool
	ServerPorts     []uint16
	LocalPorts      []uint16 // Optional local fixed ports paired 1:1 with ServerPorts for Port-Rewrite NAT
	MaxTCPMSS       uint16
	DefaultLocalIP  netip.Addr
	DefaultIfIdx    uint32
	DefaultSubIfIdx uint32
}

type socketKey struct {
	Proto uint8
	Port  uint16
}

type dnsNATEntry struct {
	origSrcIP netip.Addr
	origDNS   netip.Addr
	ifIdx     uint32
	subIfIdx  uint32
	lastUsed  time.Time
}

type tunnelNATEntry struct {
	route    PacketRoute
	lastUsed time.Time
}

// Router maintains pure-Go process/socket NAT tables and rewrites IPv4 packets
// moving between a platform packet interceptor (e.g. WinDivert) and WireGuard.
type Router struct {
	cfg           RouterConfig
	matchPorts    map[uint16]struct{}
	localToPublic map[uint16]uint16
	publicToLocal map[uint16]uint16

	mu           sync.RWMutex
	targetPIDs   map[uint32]struct{}
	boundSockets map[socketKey]uint32
	flows        map[PacketTuple]uint32
	dnsNAT       map[uint16]dnsNATEntry
	tunnelNAT    map[socketKey]tunnelNATEntry
	defaultRoute PacketRoute
}

// NewRouter constructs a split-tunnel packet router for one active lease.
func NewRouter(cfg RouterConfig) *Router {
	if cfg.MaxTCPMSS == 0 {
		cfg.MaxTCPMSS = 1360
	}
	matchPorts := make(map[uint16]struct{}, max(len(cfg.ServerPorts), len(cfg.LocalPorts)))
	localToPublic := make(map[uint16]uint16)
	publicToLocal := make(map[uint16]uint16)

	for i, pub := range cfg.ServerPorts {
		var loc uint16
		if i < len(cfg.LocalPorts) && cfg.LocalPorts[i] > 0 {
			loc = cfg.LocalPorts[i]
		}
		if loc > 0 {
			matchPorts[loc] = struct{}{}
			if pub > 0 && loc != pub {
				localToPublic[loc] = pub
				publicToLocal[pub] = loc
			}
		} else if pub > 0 {
			matchPorts[pub] = struct{}{}
		}
	}
	for i := len(cfg.ServerPorts); i < len(cfg.LocalPorts); i++ {
		if cfg.LocalPorts[i] > 0 {
			matchPorts[cfg.LocalPorts[i]] = struct{}{}
		}
	}

	return &Router{
		cfg:           cfg,
		matchPorts:    matchPorts,
		localToPublic: localToPublic,
		publicToLocal: publicToLocal,
		targetPIDs:    make(map[uint32]struct{}),
		boundSockets:  make(map[socketKey]uint32),
		flows:         make(map[PacketTuple]uint32),
		dnsNAT:        make(map[uint16]dnsNATEntry),
		tunnelNAT:     make(map[socketKey]tunnelNATEntry),
		defaultRoute: PacketRoute{
			TargetIP: cfg.DefaultLocalIP,
			IfIdx:    cfg.DefaultIfIdx,
			SubIfIdx: cfg.DefaultSubIfIdx,
		},
	}
}

// SetTargetPID records or removes a PID belonging to the target game server executable.
func (r *Router) SetTargetPID(pid uint32, active bool) {
	if pid == 0 {
		return
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	if active {
		r.targetPIDs[pid] = struct{}{}
	} else {
		delete(r.targetPIDs, pid)
	}
}

// SetDefaultRoute updates the fallback local NIC IP and interface indices used for
// unsolicited inbound packets before an outbound packet is observed on a port.
func (r *Router) SetDefaultRoute(localIP netip.Addr, ifIdx, subIfIdx uint32) {
	if !localIP.Is4() || localIP.IsLoopback() {
		return
	}
	r.mu.Lock()
	r.defaultRoute = PacketRoute{
		TargetIP: localIP,
		IfIdx:    ifIdx,
		SubIfIdx: subIfIdx,
	}
	r.mu.Unlock()
}

// SocketEvent records socket bind/connect/close lifecycle for target PIDs.
func (r *Router) SocketEvent(open bool, pid uint32, proto uint8, localPort uint16) {
	if localPort == 0 {
		return
	}
	key := socketKey{Proto: proto, Port: localPort}
	r.mu.Lock()
	defer r.mu.Unlock()
	if open {
		if _, ok := r.targetPIDs[pid]; ok {
			r.boundSockets[key] = pid
		}
		return
	}
	if existingPID, ok := r.boundSockets[key]; ok && (pid == 0 || existingPID == pid) {
		delete(r.boundSockets, key)
	}
}

// FlowEvent records or deletes an active 5-tuple flow belonging to a target PID.
func (r *Router) FlowEvent(established bool, pid uint32, tuple PacketTuple) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if established {
		if _, ok := r.targetPIDs[pid]; ok {
			r.flows[tuple] = pid
		}
		return
	}
	delete(r.flows, tuple)
}

// HandleOutbound inspects and optionally rewrites an outbound IPv4 packet in-place.
// When ActionTunnel is returned, pkt has already been rewritten to use ClientWGIP.
func (r *Router) HandleOutbound(pkt []byte, ifIdx, subIfIdx uint32, now time.Time) (OutboundAction, bool) {
	tuple, err := InspectIPv4Tuple(pkt)
	if err != nil {
		return ActionPass, false
	}

	// Redirect whitelisted DNS queries (including Windows Dnscache / svchost queries)
	// to the relay's DNS proxy so @egress_whitelist stays populated accurately.
	if tuple.Proto == ProtoUDP && tuple.DstPort == 53 {
		if domain, ok := ExtractDNSQueryDomain(pkt); ok && r.cfg.MatchDomain != nil && r.cfg.MatchDomain(domain) {
			r.mu.Lock()
			r.pruneDNSLocked(now)
			r.dnsNAT[tuple.SrcPort] = dnsNATEntry{
				origSrcIP: tuple.SrcIP,
				origDNS:   tuple.DstIP,
				ifIdx:     ifIdx,
				subIfIdx:  subIfIdx,
				lastUsed:  now,
			}
			r.mu.Unlock()

			if err := RewriteIPv4Addrs(pkt, &r.cfg.ClientWGIP, &r.cfg.ServerWGIP); err != nil {
				return ActionPass, false
			}
			return ActionTunnel, true
		}
		return ActionPass, false
	}

	if !r.isTargetOutbound(tuple) {
		return ActionPass, false
	}
	if ShouldBypassIP(tuple.DstIP, r.cfg.ServerWGIP) {
		return ActionPass, false
	}

	key := socketKey{Proto: tuple.Proto, Port: tuple.SrcPort}
	route := PacketRoute{TargetIP: tuple.SrcIP, IfIdx: ifIdx, SubIfIdx: subIfIdx}

	r.mu.Lock()
	r.pruneTunnelNATLocked(now)
	r.tunnelNAT[key] = tunnelNATEntry{route: route, lastUsed: now}
	if !r.defaultRoute.TargetIP.IsValid() && tuple.SrcIP.Is4() && !tuple.SrcIP.IsLoopback() {
		r.defaultRoute = route
	}
	r.mu.Unlock()

	if err := RewriteIPv4Addrs(pkt, &r.cfg.ClientWGIP, nil); err != nil {
		return ActionPass, false
	}
	if wireSrcPort := r.localToPublic[tuple.SrcPort]; wireSrcPort > 0 {
		if err := RewriteTransportPorts(pkt, wireSrcPort, 0); err != nil {
			return ActionPass, false
		}
	}
	if tuple.Proto == ProtoTCP && r.cfg.MaxTCPMSS > 0 {
		ClampTCPMSS(pkt, r.cfg.MaxTCPMSS)
	}
	return ActionTunnel, true
}

// HandleInbound rewrites an inbound IPv4 packet arriving from the WireGuard tunnel
// back to the host's local NIC IP (and local listening port when Port-Rewrite NAT is active).
func (r *Router) HandleInbound(pkt []byte) (route PacketRoute, isDNSReply bool, ok bool) {
	tuple, err := InspectIPv4Tuple(pkt)
	if err != nil || tuple.DstIP != r.cfg.ClientWGIP {
		return PacketRoute{}, false, false
	}

	if tuple.Proto == ProtoUDP && tuple.SrcIP == r.cfg.ServerWGIP && tuple.SrcPort == 53 {
		r.mu.RLock()
		entry, found := r.dnsNAT[tuple.DstPort]
		r.mu.RUnlock()
		if !found || !entry.origSrcIP.IsValid() || !entry.origDNS.IsValid() {
			return PacketRoute{}, false, false
		}
		if err := RewriteIPv4Addrs(pkt, &entry.origDNS, &entry.origSrcIP); err != nil {
			return PacketRoute{}, false, false
		}
		return PacketRoute{
			TargetIP: entry.origSrcIP,
			IfIdx:    entry.ifIdx,
			SubIfIdx: entry.subIfIdx,
		}, true, true
	}

	localDstPort := r.publicToLocal[tuple.DstPort]
	lookupPort := tuple.DstPort
	if localDstPort > 0 {
		lookupPort = localDstPort
	}

	key := socketKey{Proto: tuple.Proto, Port: lookupPort}
	r.mu.RLock()
	if entry, found := r.tunnelNAT[key]; found {
		route = entry.route
	} else {
		route = r.defaultRoute
	}
	r.mu.RUnlock()

	if !route.TargetIP.IsValid() {
		return PacketRoute{}, false, false
	}
	if err := RewriteIPv4Addrs(pkt, nil, &route.TargetIP); err != nil {
		return PacketRoute{}, false, false
	}
	if localDstPort > 0 && localDstPort != tuple.DstPort {
		if err := RewriteTransportPorts(pkt, 0, localDstPort); err != nil {
			return PacketRoute{}, false, false
		}
	}
	return route, false, true
}

func (r *Router) isTargetOutbound(tuple PacketTuple) bool {
	if tuple.Proto == ProtoUDP || tuple.Proto == ProtoTCP {
		if _, ok := r.matchPorts[tuple.SrcPort]; ok {
			return true
		}
	}
	r.mu.RLock()
	defer r.mu.RUnlock()
	if _, ok := r.flows[tuple]; ok {
		return true
	}
	if _, ok := r.boundSockets[socketKey{Proto: tuple.Proto, Port: tuple.SrcPort}]; ok {
		return true
	}
	return false
}

func (r *Router) pruneDNSLocked(now time.Time) {
	if len(r.dnsNAT) < 256 {
		return
	}
	cutoff := now.Add(-2 * time.Minute)
	for k, v := range r.dnsNAT {
		if v.lastUsed.Before(cutoff) {
			delete(r.dnsNAT, k)
		}
	}
}

func (r *Router) pruneTunnelNATLocked(now time.Time) {
	if len(r.tunnelNAT) < 1024 {
		return
	}
	cutoff := now.Add(-10 * time.Minute)
	for k, v := range r.tunnelNAT {
		if _, keepPort := r.matchPorts[k.Port]; keepPort {
			continue
		}
		if v.lastUsed.Before(cutoff) {
			delete(r.tunnelNAT, k)
		}
	}
}
