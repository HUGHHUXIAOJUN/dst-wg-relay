package tunnel

import (
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"io"
	"net"
	"net/netip"
	"sync"
	"testing"
	"time"
)

type testSocks5Dialer struct {
	domains map[string]netip.Addr
}

func (d *testSocks5Dialer) ResolveIPv4(_ context.Context, host string) (netip.Addr, error) {
	if ip, err := netip.ParseAddr(host); err == nil {
		return ip, nil
	}
	if mapped, ok := d.domains[host]; ok {
		return mapped, nil
	}
	return netip.Addr{}, errors.New("unknown host")
}

func (d *testSocks5Dialer) DialTCP(ctx context.Context, addr netip.AddrPort) (net.Conn, error) {
	var dl net.Dialer
	return dl.DialContext(ctx, "tcp4", addr.String())
}

func (d *testSocks5Dialer) DialUDP(ctx context.Context, addr netip.AddrPort) (net.Conn, error) {
	var dl net.Dialer
	return dl.DialContext(ctx, "udp4", addr.String())
}

func TestSocks5ConnectAuthAndSSRFGuard(t *testing.T) {
	// Target echo server on loopback (enabled via allowPrivate ONLY after first verifying SSRF blocking).
	echoLn, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer echoLn.Close()
	go func() {
		for {
			c, err := echoLn.Accept()
			if err != nil {
				return
			}
			go func(conn net.Conn) {
				defer conn.Close()
				_, _ = io.Copy(conn, conn)
			}(c)
		}
	}()
	echoPort := uint16(echoLn.Addr().(*net.TCPAddr).Port)

	// 1. Verify strict SSRF block rejects private & cloud metadata IPs before dialing.
	strictLn, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	var wg sync.WaitGroup
	strictSrv := &socks5Server{
		dialer:       &testSocks5Dialer{domains: map[string]netip.Addr{"meta.internal": netip.MustParseAddr("169.254.169.254")}},
		username:     "alice",
		password:     "secret123",
		allowPrivate: false,
	}
	wg.Add(1)
	go func() {
		defer wg.Done()
		_ = strictSrv.serve(ctx, strictLn)
	}()

	// Wrong password must fail auth with 0x01.
	badConn, err := net.Dial("tcp4", strictLn.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	_, _ = badConn.Write([]byte{0x05, 0x01, 0x02})
	var mResp [2]byte
	_, _ = io.ReadFull(badConn, mResp[:])
	if mResp[1] != 0x02 {
		t.Fatalf("expected userpass method 0x02, got %v", mResp)
	}
	_, _ = badConn.Write(append([]byte{0x01, 5}, append([]byte("alice"), append([]byte{5}, []byte("wrong")...)...)...))
	var authResp [2]byte
	_, _ = io.ReadFull(badConn, authResp[:])
	_ = badConn.Close()
	if authResp[1] == 0x00 {
		t.Fatal("expected wrong password to fail RFC 1929 auth")
	}

	// Valid auth + request targeting domain resolving to 169.254.169.254 must return 0x02 NotAllowed.
	c2, err := net.Dial("tcp4", strictLn.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	_, _ = c2.Write([]byte{0x05, 0x01, 0x02})
	_, _ = io.ReadFull(c2, mResp[:])
	_, _ = c2.Write(append([]byte{0x01, 5}, append([]byte("alice"), append([]byte{9}, []byte("secret123")...)...)...))
	_, _ = io.ReadFull(c2, authResp[:])
	if authResp[1] != 0x00 {
		t.Fatalf("expected valid RFC 1929 auth to succeed, got %v", authResp)
	}
	domain := "meta.internal"
	req := append([]byte{0x05, 0x01, 0x00, 0x03, byte(len(domain))}, []byte(domain)...)
	req = append(req, 0, 80)
	_, _ = c2.Write(req)
	var rep [10]byte
	_, _ = io.ReadFull(c2, rep[:])
	_ = c2.Close()
	if rep[1] != socks5RepNotAllowed {
		t.Fatalf("expected SSRF target to return rep=%d, got %d", socks5RepNotAllowed, rep[1])
	}

	// 2. Allow loopback test target to verify full domain CONNECT data relay.
	openLn, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	openSrv := &socks5Server{
		dialer:       &testSocks5Dialer{domains: map[string]netip.Addr{"service.test": netip.MustParseAddr("127.0.0.1")}},
		allowPrivate: true,
	}
	wg.Add(1)
	go func() {
		defer wg.Done()
		_ = openSrv.serve(ctx, openLn)
	}()

	conn, err := net.DialTimeout("tcp4", openLn.Addr().String(), 2*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	_, _ = conn.Write([]byte{0x05, 0x01, 0x00})
	_, _ = io.ReadFull(conn, mResp[:])
	svcHost := "service.test"
	creq := append([]byte{0x05, 0x01, 0x00, 0x03, byte(len(svcHost))}, []byte(svcHost)...)
	creq = binary.BigEndian.AppendUint16(creq, echoPort)
	_, _ = conn.Write(creq)
	_, _ = io.ReadFull(conn, rep[:])
	if rep[1] != socks5RepSuccess {
		t.Fatalf("expected CONNECT success rep=0, got %d", rep[1])
	}
	msg := []byte("socks5-over-wg-hello")
	_, _ = conn.Write(msg)
	if cw, ok := conn.(tcpCloseWriter); ok {
		_ = cw.CloseWrite()
	}
	got, err := io.ReadAll(conn)
	_ = conn.Close()
	if err != nil || !bytes.Equal(got, msg) {
		t.Fatalf("CONNECT echo mismatch: got=%q err=%v", got, err)
	}

	cancel()
	wg.Wait()
}

func TestSocks5UDPAssociateRoundTrip(t *testing.T) {
	echoPC, err := net.ListenPacket("udp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer echoPC.Close()
	go func() {
		buf := make([]byte, 1024)
		for {
			n, addr, err := echoPC.ReadFrom(buf)
			if err != nil {
				return
			}
			_, _ = echoPC.WriteTo(append([]byte("UDP-OK:"), buf[:n]...), addr)
		}
	}()
	echoPort := uint16(echoPC.LocalAddr().(*net.UDPAddr).Port)

	proxyLn, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	var wg sync.WaitGroup
	srv := &socks5Server{
		dialer:       &testSocks5Dialer{},
		allowPrivate: true,
	}
	wg.Add(1)
	go func() {
		defer wg.Done()
		_ = srv.serve(ctx, proxyLn)
	}()

	ctrl, err := net.Dial("tcp4", proxyLn.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer ctrl.Close()

	_, _ = ctrl.Write([]byte{0x05, 0x01, 0x00})
	var mResp [2]byte
	_, _ = io.ReadFull(ctrl, mResp[:])

	// UDP ASSOCIATE 0.0.0.0:0
	_, _ = ctrl.Write([]byte{0x05, socks5CmdUDPAssoc, 0x00, 0x01, 0, 0, 0, 0, 0, 0})
	var rep [10]byte
	_, _ = io.ReadFull(ctrl, rep[:])
	if rep[1] != socks5RepSuccess {
		t.Fatalf("expected UDP ASSOCIATE success, got %d", rep[1])
	}
	bndIP := net.IPv4(rep[4], rep[5], rep[6], rep[7])
	bndPort := binary.BigEndian.Uint16(rep[8:10])

	udpConn, err := net.DialUDP("udp4", nil, &net.UDPAddr{IP: bndIP, Port: int(bndPort)})
	if err != nil {
		t.Fatal(err)
	}
	defer udpConn.Close()
	_ = udpConn.SetDeadline(time.Now().Add(2 * time.Second))

	pkt := []byte{0, 0, 0, socks5AtypIPv4, 127, 0, 0, 1}
	pkt = binary.BigEndian.AppendUint16(pkt, echoPort)
	pkt = append(pkt, []byte("ping-udp")...)
	if _, err := udpConn.Write(pkt); err != nil {
		t.Fatal(err)
	}

	rbuf := make([]byte, 256)
	n, err := udpConn.Read(rbuf)
	if err != nil {
		t.Fatal(err)
	}
	_, rPort, rPayload, ok := parseSocks5UDPPacket(rbuf[:n])
	if !ok || rPort != echoPort || string(rPayload) != "UDP-OK:ping-udp" {
		t.Fatalf("unexpected SOCKS5 UDP response: ok=%v port=%d payload=%q", ok, rPort, string(rPayload))
	}

	cancel()
	wg.Wait()
}
