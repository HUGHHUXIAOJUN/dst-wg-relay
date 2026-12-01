// Package dnsproxy runs a lightweight UDP DNS forwarding filter on the relay's
// tunnel IP (e.g. 10.66.0.1:53). Only game-whitelisted domain suffixes are resolved,
// and resolved IPv4 addresses are passed to nftables before replying to the client.
package dnsproxy

import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/netip"
	"strings"
	"time"
)

const (
	dnsHeaderSize = 12
	maxDNSPacket  = 4096
	rcodeRefused  = 5
)

// DomainAllowFunc determines whether a queried FQDN is permitted to be resolved and whitelisted.
type DomainAllowFunc func(fqdn string) bool

// OnAllowedIPsFunc is called synchronously with resolved IPv4 addresses and TTL before replying to the client.
type OnAllowedIPsFunc func(ctx context.Context, fqdn string, ips []netip.Addr, ttl time.Duration) error

// Config configures the relay's DNS proxy listener and upstream resolver.
type Config struct {
	ListenAddr   string
	UpstreamAddr string
	Timeout      time.Duration
	IsAllowed    DomainAllowFunc
	OnResolved   OnAllowedIPsFunc
	Logger       *slog.Logger
}

// Server serves UDP DNS filtering and dynamic firewall population.
type Server struct {
	cfg Config
}

// New constructs a DNS proxy server.
func New(cfg Config) *Server {
	if cfg.Timeout <= 0 {
		cfg.Timeout = 3 * time.Second
	}
	if cfg.UpstreamAddr == "" {
		cfg.UpstreamAddr = "1.1.1.1:53"
	}
	return &Server{cfg: cfg}
}

// ListenAndServe opens the UDP DNS socket and serves until ctx is canceled.
func (s *Server) ListenAndServe(ctx context.Context) error {
	pc, err := net.ListenPacket("udp4", s.cfg.ListenAddr)
	if err != nil {
		return fmt.Errorf("listen dns udp %s: %w", s.cfg.ListenAddr, err)
	}
	defer pc.Close()

	go func() {
		<-ctx.Done()
		_ = pc.Close()
	}()

	s.cfg.Logger.Info("relay dns whitelist proxy listening", "addr", s.cfg.ListenAddr, "upstream", s.cfg.UpstreamAddr)
	buf := make([]byte, maxDNSPacket)
	for {
		n, remoteAddr, err := pc.ReadFrom(buf)
		if err != nil {
			if ctx.Err() != nil {
				return nil
			}
			s.cfg.Logger.Warn("dns read error", "err", err)
			continue
		}
		pkt := make([]byte, n)
		copy(pkt, buf[:n])
		go s.handleQuery(ctx, pc, remoteAddr, pkt)
	}
}

func (s *Server) handleQuery(ctx context.Context, pc net.PacketConn, clientAddr net.Addr, req []byte) {
	domain, qEnd, err := ParseQueryDomain(req)
	if err != nil {
		return
	}

	if s.cfg.IsAllowed == nil || !s.cfg.IsAllowed(domain) {
		s.cfg.Logger.Debug("blocked non-whitelisted dns query", "domain", domain, "client", clientAddr.String())
		refused := BuildErrorResponse(req, qEnd, rcodeRefused)
		_, _ = pc.WriteTo(refused, clientAddr)
		return
	}

	resp, err := s.forwardUpstream(ctx, req)
	if err != nil {
		s.cfg.Logger.Warn("upstream dns lookup failed", "domain", domain, "err", err)
		return
	}

	ips, ttl := ExtractResolvedIPv4s(resp)
	if len(ips) > 0 && s.cfg.OnResolved != nil {
		if err := s.cfg.OnResolved(ctx, domain, ips, ttl); err != nil {
			s.cfg.Logger.Warn("failed to update egress whitelist from dns", "domain", domain, "err", err)
		}
	}
	_, _ = pc.WriteTo(resp, clientAddr)
}

func (s *Server) forwardUpstream(ctx context.Context, req []byte) ([]byte, error) {
	dialCtx, cancel := context.WithTimeout(ctx, s.cfg.Timeout)
	defer cancel()

	var d net.Dialer
	conn, err := d.DialContext(dialCtx, "udp4", s.cfg.UpstreamAddr)
	if err != nil {
		return nil, err
	}
	defer conn.Close()

	_ = conn.SetDeadline(time.Now().Add(s.cfg.Timeout))
	if _, err := conn.Write(req); err != nil {
		return nil, err
	}
	buf := make([]byte, maxDNSPacket)
	n, err := conn.Read(buf)
	if err != nil {
		return nil, err
	}
	return buf[:n], nil
}

// ParseQueryDomain extracts the first QNAME from a DNS query packet and returns the offset
// immediately after the first Question record (QNAME + QTYPE + QCLASS).
func ParseQueryDomain(pkt []byte) (string, int, error) {
	if len(pkt) < dnsHeaderSize {
		return "", 0, errors.New("dns packet shorter than header")
	}
	qdCount := binary.BigEndian.Uint16(pkt[4:6])
	if qdCount == 0 {
		return "", 0, errors.New("dns query has zero questions")
	}
	domain, nextOff, err := parseDNSName(pkt, dnsHeaderSize)
	if err != nil {
		return "", 0, err
	}
	if nextOff+4 > len(pkt) {
		return "", 0, errors.New("truncated dns question trailer")
	}
	return domain, nextOff + 4, nil
}

// BuildErrorResponse turns a DNS request into a single-question error response (e.g. REFUSED).
func BuildErrorResponse(req []byte, questionEnd int, rcode uint8) []byte {
	if questionEnd > len(req) || questionEnd < dnsHeaderSize {
		questionEnd = dnsHeaderSize
	}
	out := make([]byte, questionEnd)
	copy(out, req[:questionEnd])

	// Preserve ID [0:2], set QR=1 (0x80), keep RD bit [2]&0x01, clear RA/Z/RCODE, set rcode.
	out[2] = 0x80 | (req[2] & 0x01)
	out[3] = rcode & 0x0F
	if questionEnd == dnsHeaderSize {
		binary.BigEndian.PutUint16(out[4:6], 0)
	} else {
		binary.BigEndian.PutUint16(out[4:6], 1)
	}
	binary.BigEndian.PutUint16(out[6:8], 0)
	binary.BigEndian.PutUint16(out[8:10], 0)
	binary.BigEndian.PutUint16(out[10:12], 0)
	return out
}

// ExtractResolvedIPv4s extracts all IPv4 A records and the minimum advertised TTL from a DNS response.
func ExtractResolvedIPv4s(resp []byte) ([]netip.Addr, time.Duration) {
	if len(resp) < dnsHeaderSize {
		return nil, 0
	}
	qdCount := int(binary.BigEndian.Uint16(resp[4:6]))
	anCount := int(binary.BigEndian.Uint16(resp[6:8]))
	off := dnsHeaderSize

	for i := 0; i < qdCount; i++ {
		_, next, err := parseDNSName(resp, off)
		if err != nil || next+4 > len(resp) {
			return nil, 0
		}
		off = next + 4
	}

	var ips []netip.Addr
	var minTTL uint32
	for i := 0; i < anCount; i++ {
		_, next, err := parseDNSName(resp, off)
		if err != nil || next+10 > len(resp) {
			break
		}
		rrType := binary.BigEndian.Uint16(resp[next : next+2])
		rrClass := binary.BigEndian.Uint16(resp[next+2 : next+4])
		ttl := binary.BigEndian.Uint32(resp[next+4 : next+8])
		rdLen := int(binary.BigEndian.Uint16(resp[next+8 : next+10]))
		rdataOff := next + 10
		if rdataOff+rdLen > len(resp) {
			break
		}
		if rrType == 1 && rrClass == 1 && rdLen == 4 {
			var b [4]byte
			copy(b[:], resp[rdataOff:rdataOff+4])
			ips = append(ips, netip.AddrFrom4(b))
			if minTTL == 0 || (ttl > 0 && ttl < minTTL) {
				minTTL = ttl
			}
		}
		off = rdataOff + rdLen
	}
	if minTTL < 60 {
		minTTL = 60
	}
	return ips, time.Duration(minTTL) * time.Second
}

func parseDNSName(msg []byte, offset int) (string, int, error) {
	var labels []string
	jumped := false
	nextOff := offset
	cur := offset
	const maxJumps = 16

	for jumps := 0; jumps <= maxJumps; jumps++ {
		if cur >= len(msg) {
			return "", 0, errors.New("dns name offset out of bounds")
		}
		length := int(msg[cur])
		if length == 0 {
			if !jumped {
				nextOff = cur + 1
			}
			return strings.ToLower(strings.Join(labels, ".")), nextOff, nil
		}
		switch length & 0xC0 {
		case 0xC0:
			if cur+1 >= len(msg) {
				return "", 0, errors.New("truncated dns compression pointer")
			}
			if !jumped {
				nextOff = cur + 2
				jumped = true
			}
			ptr := int(binary.BigEndian.Uint16(msg[cur:cur+2]) & 0x3FFF)
			if ptr >= len(msg) {
				return "", 0, errors.New("dns compression pointer out of bounds")
			}
			cur = ptr
		case 0x00:
			cur++
			if cur+length > len(msg) {
				return "", 0, errors.New("truncated dns label")
			}
			labels = append(labels, string(msg[cur:cur+length]))
			cur += length
		default:
			return "", 0, errors.New("unsupported dns label type")
		}
	}
	return "", 0, errors.New("too many dns pointer jumps")
}
