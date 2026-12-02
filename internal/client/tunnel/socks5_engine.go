package tunnel

import (
	"context"
	"crypto/subtle"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/netip"
	"strings"
	"sync"
	"time"

	"golang.zx2c4.com/wireguard/tun/netstack"

	"dst-wg-relay/internal/pkg/gamespec"
	"dst-wg-relay/internal/pkg/proto"
)

const (
	socks5Ver           byte = 0x05
	socks5AuthNone      byte = 0x00
	socks5AuthUserPass  byte = 0x02
	socks5AuthNoAccept  byte = 0xFF
	socks5CmdConnect    byte = 0x01
	socks5CmdUDPAssoc   byte = 0x03
	socks5AtypIPv4      byte = 0x01
	socks5AtypDomain    byte = 0x03
	socks5AtypIPv6      byte = 0x04
	socks5RepSuccess    byte = 0x00
	socks5RepGeneral    byte = 0x01
	socks5RepNotAllowed byte = 0x02
	socks5RepUnreach    byte = 0x03
	socks5RepCmdUnsupp  byte = 0x07
	socks5RepAddrUnsupp byte = 0x08
)

var (
	blockedEgressPrefixes = []netip.Prefix{
		netip.MustParsePrefix("0.0.0.0/8"),
		netip.MustParsePrefix("10.0.0.0/8"),
		netip.MustParsePrefix("100.64.0.0/10"),
		netip.MustParsePrefix("127.0.0.0/8"),
		netip.MustParsePrefix("169.254.0.0/16"),
		netip.MustParsePrefix("172.16.0.0/12"),
		netip.MustParsePrefix("192.168.0.0/16"),
		netip.MustParsePrefix("224.0.0.0/4"),
	}
)

// Socks5Engine runs a local RFC 1928 SOCKS5 proxy routing all TCP & UDP traffic
// through WireGuard userspace netstack out of an --allow-egress relay node.
type Socks5Engine struct {
	ListenAddr string
	Username   string
	Password   string
	DNSServers []netip.Addr
	Logger     *slog.Logger
}

func (e *Socks5Engine) Name() string { return "wireguard-netstack-socks5" }

func (e *Socks5Engine) Start(ctx context.Context, lease proto.TunnelLease, privateKey string, _ gamespec.Spec) error {
	listenAddr, err := NormalizeListenAddr(e.ListenAddr)
	if err != nil {
		return fmt.Errorf("invalid socks5 listen addr %q: %w", e.ListenAddr, err)
	}
	dnsServers := e.DNSServers
	if len(dnsServers) == 0 {
		dnsServers = []netip.Addr{
			netip.MustParseAddr("1.1.1.1"),
			netip.MustParseAddr("223.5.5.5"),
		}
	}

	dev, tnet, clientWGIP, err := openNetstackWireGuard(lease, privateKey, dnsServers, "[wg-socks5] ")
	if err != nil {
		return err
	}
	defer dev.Close()

	ln, err := net.Listen("tcp4", listenAddr)
	if err != nil {
		return fmt.Errorf("listen socks5 %s: %w", listenAddr, err)
	}
	defer ln.Close()

	if e.Logger != nil {
		e.Logger.Info("SOCKS5 egress gateway active",
			"listen_addr", ln.Addr().String(),
			"node_id", lease.NodeID,
			"client_wg_ip", clientWGIP.String(),
			"dns_servers", dnsServers,
			"auth_enabled", e.Username != "",
		)
	}

	srv := &socks5Server{
		dialer:   &netstackSocks5Dialer{tnet: tnet},
		username: e.Username,
		password: e.Password,
		logger:   e.Logger,
	}
	err = srv.serve(ctx, ln)
	if e.Logger != nil {
		e.Logger.Info("SOCKS5 egress gateway stopped", "tunnel_id", lease.ID)
	}
	return err
}

type socks5Dialer interface {
	ResolveIPv4(ctx context.Context, host string) (netip.Addr, error)
	DialTCP(ctx context.Context, addr netip.AddrPort) (net.Conn, error)
	DialUDP(ctx context.Context, addr netip.AddrPort) (net.Conn, error)
}

type netstackSocks5Dialer struct {
	tnet *netstack.Net
}

func (d *netstackSocks5Dialer) ResolveIPv4(ctx context.Context, host string) (netip.Addr, error) {
	if ip, err := netip.ParseAddr(strings.TrimSpace(host)); err == nil {
		if !ip.Is4() {
			return netip.Addr{}, fmt.Errorf("only IPv4 targets are supported (got %s)", ip)
		}
		return ip, nil
	}
	addrs, err := d.tnet.LookupContextHost(ctx, host)
	if err != nil {
		return netip.Addr{}, err
	}
	for _, s := range addrs {
		if ip, err := netip.ParseAddr(s); err == nil && ip.Is4() {
			return ip, nil
		}
	}
	return netip.Addr{}, fmt.Errorf("no IPv4 DNS record found for %q", host)
}

func (d *netstackSocks5Dialer) DialTCP(ctx context.Context, addr netip.AddrPort) (net.Conn, error) {
	return d.tnet.DialContextTCPAddrPort(ctx, addr)
}

func (d *netstackSocks5Dialer) DialUDP(_ context.Context, addr netip.AddrPort) (net.Conn, error) {
	return d.tnet.DialUDPAddrPort(netip.AddrPort{}, addr)
}

type socks5Server struct {
	dialer       socks5Dialer
	username     string
	password     string
	allowPrivate bool // test-only override when targeting loopback mock servers
	logger       *slog.Logger
}

func (s *socks5Server) serve(ctx context.Context, ln net.Listener) error {
	go func() {
		<-ctx.Done()
		_ = ln.Close()
	}()

	var wg sync.WaitGroup
	defer wg.Wait()

	for {
		conn, err := ln.Accept()
		if err != nil {
			if ctx.Err() != nil || errors.Is(err, net.ErrClosed) {
				return nil
			}
			return err
		}
		wg.Add(1)
		go func(c net.Conn) {
			defer wg.Done()
			s.handleClient(ctx, c)
		}(conn)
	}
}

func (s *socks5Server) handleClient(ctx context.Context, c net.Conn) {
	var closeOnce sync.Once
	closeConn := func() {
		closeOnce.Do(func() { _ = c.Close() })
	}
	defer closeConn()

	stopClose := context.AfterFunc(ctx, closeConn)
	defer stopClose()

	_ = c.SetDeadline(time.Now().Add(15 * time.Second))
	if !s.negotiateAuth(c) {
		return
	}

	var hdr [4]byte
	if _, err := io.ReadFull(c, hdr[:]); err != nil {
		return
	}
	if hdr[0] != socks5Ver {
		return
	}
	cmd, atyp := hdr[1], hdr[3]

	host, port, ok := readSocks5AddrPort(c, atyp)
	if !ok {
		writeSocks5Reply(c, socks5RepAddrUnsupp, netip.AddrPort{})
		return
	}
	_ = c.SetDeadline(time.Time{})

	switch cmd {
	case socks5CmdConnect:
		dialCtx, cancel := context.WithTimeout(ctx, 10*time.Second)
		ip, err := s.resolveSafeIPv4(dialCtx, host)
		if err != nil {
			cancel()
			rep := socks5RepUnreach
			if errors.Is(err, errSocks5BlockedTarget) {
				rep = socks5RepNotAllowed
			}
			writeSocks5Reply(c, rep, netip.AddrPort{})
			return
		}
		remote, err := s.dialer.DialTCP(dialCtx, netip.AddrPortFrom(ip, port))
		cancel()
		if err != nil {
			writeSocks5Reply(c, socks5RepGeneral, netip.AddrPort{})
			return
		}
		writeSocks5Reply(c, socks5RepSuccess, netip.AddrPortFrom(netip.IPv4Unspecified(), 0))
		proxyBidirectionalTCP(ctx, c, remote)

	case socks5CmdUDPAssoc:
		s.handleUDPAssociate(ctx, c)

	default:
		writeSocks5Reply(c, socks5RepCmdUnsupp, netip.AddrPort{})
	}
}

func (s *socks5Server) negotiateAuth(c net.Conn) bool {
	var head [2]byte
	if _, err := io.ReadFull(c, head[:]); err != nil || head[0] != socks5Ver {
		return false
	}
	nMethods := int(head[1])
	if nMethods == 0 {
		_, _ = c.Write([]byte{socks5Ver, socks5AuthNoAccept})
		return false
	}
	methods := make([]byte, nMethods)
	if _, err := io.ReadFull(c, methods); err != nil {
		return false
	}

	needAuth := s.username != "" || s.password != ""
	wantMethod := byte(socks5AuthNone)
	if needAuth {
		wantMethod = socks5AuthUserPass
	}
	supported := false
	for _, m := range methods {
		if m == wantMethod {
			supported = true
			break
		}
	}
	if !supported {
		_, _ = c.Write([]byte{socks5Ver, socks5AuthNoAccept})
		return false
	}
	if _, err := c.Write([]byte{socks5Ver, wantMethod}); err != nil {
		return false
	}
	if !needAuth {
		return true
	}

	// RFC 1929 Username/Password sub-negotiation.
	var verLen [2]byte
	if _, err := io.ReadFull(c, verLen[:]); err != nil || verLen[0] != 0x01 {
		return false
	}
	user := make([]byte, int(verLen[1]))
	if _, err := io.ReadFull(c, user); err != nil {
		return false
	}
	var pLen [1]byte
	if _, err := io.ReadFull(c, pLen[:]); err != nil {
		return false
	}
	pass := make([]byte, int(pLen[0]))
	if _, err := io.ReadFull(c, pass); err != nil {
		return false
	}
	okUser := subtle.ConstantTimeCompare(user, []byte(s.username)) == 1
	okPass := subtle.ConstantTimeCompare(pass, []byte(s.password)) == 1
	if !okUser || !okPass {
		_, _ = c.Write([]byte{0x01, 0x01})
		return false
	}
	_, err := c.Write([]byte{0x01, 0x00})
	return err == nil
}

func readSocks5AddrPort(r io.Reader, atyp byte) (string, uint16, bool) {
	var host string
	switch atyp {
	case socks5AtypIPv4:
		var ip [4]byte
		if _, err := io.ReadFull(r, ip[:]); err != nil {
			return "", 0, false
		}
		host = netip.AddrFrom4(ip).String()
	case socks5AtypDomain:
		var dLen [1]byte
		if _, err := io.ReadFull(r, dLen[:]); err != nil || dLen[0] == 0 {
			return "", 0, false
		}
		buf := make([]byte, int(dLen[0]))
		if _, err := io.ReadFull(r, buf); err != nil {
			return "", 0, false
		}
		host = string(buf)
	case socks5AtypIPv6:
		var ip [16]byte
		if _, err := io.ReadFull(r, ip[:]); err != nil {
			return "", 0, false
		}
		var portBuf [2]byte
		_, _ = io.ReadFull(r, portBuf[:])
		return "", 0, false
	default:
		return "", 0, false
	}
	var portBuf [2]byte
	if _, err := io.ReadFull(r, portBuf[:]); err != nil {
		return "", 0, false
	}
	return host, binary.BigEndian.Uint16(portBuf[:]), true
}

func writeSocks5Reply(w io.Writer, rep byte, bind netip.AddrPort) {
	ip4 := netip.IPv4Unspecified().As4()
	if bind.Addr().Is4() {
		ip4 = bind.Addr().As4()
	}
	resp := [10]byte{
		socks5Ver, rep, 0x00, socks5AtypIPv4,
		ip4[0], ip4[1], ip4[2], ip4[3],
		byte(bind.Port() >> 8), byte(bind.Port()),
	}
	_, _ = w.Write(resp[:])
}

var errSocks5BlockedTarget = errors.New("target IP blocked in egress mode")

func isBlockedEgressIPv4(ip netip.Addr) bool {
	if !ip.Is4() {
		return true
	}
	for _, p := range blockedEgressPrefixes {
		if p.Contains(ip) {
			return true
		}
	}
	return false
}

func (s *socks5Server) resolveSafeIPv4(ctx context.Context, host string) (netip.Addr, error) {
	ip, err := s.dialer.ResolveIPv4(ctx, host)
	if err != nil {
		return netip.Addr{}, err
	}
	if !s.allowPrivate && isBlockedEgressIPv4(ip) {
		return netip.Addr{}, fmt.Errorf("%w: %s", errSocks5BlockedTarget, ip)
	}
	return ip, nil
}

func (s *socks5Server) handleUDPAssociate(ctx context.Context, tcpConn net.Conn) {
	localIP := netip.MustParseAddr("127.0.0.1")
	if ta, ok := tcpConn.LocalAddr().(*net.TCPAddr); ok {
		if parsed, okV4 := netip.AddrFromSlice(ta.IP.To4()); okV4 && !parsed.IsUnspecified() {
			localIP = parsed
		}
	}
	udpLn, err := net.ListenPacket("udp4", net.JoinHostPort(localIP.String(), "0"))
	if err != nil {
		writeSocks5Reply(tcpConn, socks5RepGeneral, netip.AddrPort{})
		return
	}
	defer udpLn.Close()

	bindPort := uint16(udpLn.LocalAddr().(*net.UDPAddr).Port)
	writeSocks5Reply(tcpConn, socks5RepSuccess, netip.AddrPortFrom(localIP, bindPort))

	assocCtx, cancelAssoc := context.WithCancel(ctx)
	defer cancelAssoc()

	// Ensure context cancellation unblocks both the TCP control socket reader and UDP relay socket.
	stopWatch := context.AfterFunc(assocCtx, func() {
		_ = tcpConn.Close()
		_ = udpLn.Close()
	})
	defer stopWatch()

	// Watch TCP control socket: RFC 1928 closes UDP relay once control TCP closes.
	go func() {
		defer cancelAssoc()
		var drain [16]byte
		for {
			if _, err := tcpConn.Read(drain[:]); err != nil {
				_ = udpLn.Close()
				return
			}
		}
	}()

	var clientHost string
	if ta, ok := tcpConn.RemoteAddr().(*net.TCPAddr); ok && ta.IP != nil {
		clientHost = ta.IP.String()
	}

	var (
		mu      sync.Mutex
		remotes = make(map[netip.AddrPort]net.Conn)
		wg      sync.WaitGroup
	)
	defer func() {
		mu.Lock()
		for k, uc := range remotes {
			_ = uc.Close()
			delete(remotes, k)
		}
		mu.Unlock()
		wg.Wait()
	}()

	buf := make([]byte, forwardUDPBufSize)
	for {
		n, cliAddr, err := udpLn.ReadFrom(buf)
		if err != nil {
			return
		}
		if clientHost != "" {
			if ua, ok := cliAddr.(*net.UDPAddr); ok && ua.IP != nil && ua.IP.String() != clientHost {
				continue
			}
		}
		targetHost, targetPort, payload, ok := parseSocks5UDPPacket(buf[:n])
		if !ok || len(payload) == 0 {
			continue
		}

		resCtx, cancelRes := context.WithTimeout(assocCtx, 5*time.Second)
		targetIP, err := s.resolveSafeIPv4(resCtx, targetHost)
		cancelRes()
		if err != nil {
			continue
		}
		targetAP := netip.AddrPortFrom(targetIP, targetPort)

		mu.Lock()
		uc, exists := remotes[targetAP]
		if !exists {
			if len(remotes) >= forwardUDPMaxSessions {
				mu.Unlock()
				continue
			}
			dialCtx, cancelDial := context.WithTimeout(assocCtx, 5*time.Second)
			uc, err = s.dialer.DialUDP(dialCtx, targetAP)
			cancelDial()
			if err != nil {
				mu.Unlock()
				continue
			}
			remotes[targetAP] = uc

			wg.Add(1)
			go func(ap netip.AddrPort, upstream net.Conn, dstCli net.Addr) {
				defer wg.Done()
				replyBuf := make([]byte, forwardUDPBufSize)
				for {
					rn, rErr := upstream.Read(replyBuf[10:])
					if rErr != nil {
						mu.Lock()
						if cur, ok := remotes[ap]; ok && cur == upstream {
							delete(remotes, ap)
						}
						mu.Unlock()
						_ = upstream.Close()
						return
					}
					if rn > 0 {
						ip4 := ap.Addr().As4()
						replyBuf[0], replyBuf[1], replyBuf[2], replyBuf[3] = 0x00, 0x00, 0x00, socks5AtypIPv4
						copy(replyBuf[4:8], ip4[:])
						binary.BigEndian.PutUint16(replyBuf[8:10], ap.Port())
						_, _ = udpLn.WriteTo(replyBuf[:10+rn], dstCli)
					}
				}
			}(targetAP, uc, cliAddr)
		}
		mu.Unlock()

		_, _ = uc.Write(payload)
	}
}

func parseSocks5UDPPacket(pkt []byte) (host string, port uint16, payload []byte, ok bool) {
	if len(pkt) < 10 || pkt[2] != 0x00 { // drop fragmented FRAG != 0
		return "", 0, nil, false
	}
	atyp := pkt[3]
	off := 4
	switch atyp {
	case socks5AtypIPv4:
		if len(pkt) < off+4+2 {
			return "", 0, nil, false
		}
		var ip [4]byte
		copy(ip[:], pkt[off:off+4])
		host = netip.AddrFrom4(ip).String()
		off += 4
	case socks5AtypDomain:
		if len(pkt) < off+1 {
			return "", 0, nil, false
		}
		dLen := int(pkt[off])
		off++
		if dLen == 0 || len(pkt) < off+dLen+2 {
			return "", 0, nil, false
		}
		host = string(pkt[off : off+dLen])
		off += dLen
	default:
		return "", 0, nil, false
	}
	port = binary.BigEndian.Uint16(pkt[off : off+2])
	off += 2
	return host, port, pkt[off:], true
}
