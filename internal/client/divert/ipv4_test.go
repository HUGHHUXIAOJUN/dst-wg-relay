package divert

import (
	"encoding/binary"
	"net/netip"
	"testing"
)

func udpChecksum(src, dst [4]byte, udpSegment []byte) uint16 {
	pseudo := make([]byte, 12+len(udpSegment))
	copy(pseudo[0:4], src[:])
	copy(pseudo[4:8], dst[:])
	pseudo[9] = ProtoUDP
	binary.BigEndian.PutUint16(pseudo[10:12], uint16(len(udpSegment)))
	copy(pseudo[12:], udpSegment)
	cs := InternetChecksum(pseudo)
	if cs == 0 {
		return 0xFFFF
	}
	return cs
}

func TestShouldBypassIP(t *testing.T) {
	gw := netip.MustParseAddr("10.66.0.1")
	if ShouldBypassIP(netip.MustParseAddr("127.0.0.1"), gw) != true {
		t.Fatal("expected loopback to bypass tunnel")
	}
	if ShouldBypassIP(netip.MustParseAddr("192.168.1.50"), gw) != true {
		t.Fatal("expected RFC1918 LAN to bypass tunnel")
	}
	if ShouldBypassIP(gw, gw) != false {
		t.Fatal("expected relay tunnel DNS/GW IP to enter tunnel")
	}
	if ShouldBypassIP(netip.MustParseAddr("54.12.34.56"), gw) != false {
		t.Fatal("expected public Klei lobby IP to enter tunnel")
	}
}

func TestRewriteIPv4AddrsUpdatesChecksumsAccurately(t *testing.T) {
	payload := []byte("dst-ping")
	totalLen := 20 + 8 + len(payload)
	pkt := make([]byte, totalLen)
	pkt[0] = 0x45
	binary.BigEndian.PutUint16(pkt[2:4], uint16(totalLen))
	pkt[8] = 64
	pkt[9] = ProtoUDP
	copy(pkt[12:16], []byte{192, 168, 1, 10})
	copy(pkt[16:20], []byte{54, 12, 34, 56})
	binary.BigEndian.PutUint16(pkt[10:12], InternetChecksum(pkt[:20]))

	binary.BigEndian.PutUint16(pkt[20:22], 20001)
	binary.BigEndian.PutUint16(pkt[22:24], 443)
	binary.BigEndian.PutUint16(pkt[24:26], uint16(8+len(payload)))
	copy(pkt[28:], payload)
	binary.BigEndian.PutUint16(pkt[26:28], udpChecksum([4]byte{192, 168, 1, 10}, [4]byte{54, 12, 34, 56}, pkt[20:]))

	newSrc := netip.MustParseAddr("10.66.0.2")
	if err := RewriteIPv4Addrs(pkt, &newSrc, nil); err != nil {
		t.Fatalf("RewriteIPv4Addrs: %v", err)
	}

	// Verify IPv4 header checksum recomputes to 0
	if got := InternetChecksum(pkt[:20]); got != 0 {
		t.Fatalf("expected valid IPv4 header checksum after rewrite, got %#04x", got)
	}
	// Verify UDP checksum recomputes cleanly against new source IP
	gotUDP := binary.BigEndian.Uint16(pkt[26:28])
	zeroed := make([]byte, len(pkt[20:]))
	copy(zeroed, pkt[20:])
	zeroed[6], zeroed[7] = 0, 0
	wantUDP := udpChecksum([4]byte{10, 66, 0, 2}, [4]byte{54, 12, 34, 56}, zeroed)
	if gotUDP != wantUDP {
		t.Fatalf("UDP checksum mismatch: got %#04x, want %#04x", gotUDP, wantUDP)
	}
}

func tcpChecksum(src, dst [4]byte, tcpSegment []byte) uint16 {
	pseudo := make([]byte, 12+len(tcpSegment))
	copy(pseudo[0:4], src[:])
	copy(pseudo[4:8], dst[:])
	pseudo[9] = ProtoTCP
	binary.BigEndian.PutUint16(pseudo[10:12], uint16(len(tcpSegment)))
	copy(pseudo[12:], tcpSegment)
	return InternetChecksum(pseudo)
}

func TestClampTCPMSSAndExtractDNS(t *testing.T) {
	// Build IPv4 TCP SYN with MSS=1460 option
	pkt := make([]byte, 20+24)
	pkt[0] = 0x45
	binary.BigEndian.PutUint16(pkt[2:4], uint16(len(pkt)))
	pkt[8] = 64
	pkt[9] = ProtoTCP
	copy(pkt[12:16], []byte{10, 66, 0, 2})
	copy(pkt[16:20], []byte{54, 12, 34, 56})
	binary.BigEndian.PutUint16(pkt[10:12], InternetChecksum(pkt[:20]))

	binary.BigEndian.PutUint16(pkt[20:22], 51000)
	binary.BigEndian.PutUint16(pkt[22:24], 443)
	pkt[32] = 6 << 4 // data offset = 24 bytes
	pkt[33] = 0x02   // SYN
	pkt[40] = 2      // Kind = MSS
	pkt[41] = 4      // Len = 4
	binary.BigEndian.PutUint16(pkt[42:44], 1460)
	binary.BigEndian.PutUint16(pkt[36:38], tcpChecksum([4]byte{10, 66, 0, 2}, [4]byte{54, 12, 34, 56}, pkt[20:]))

	if !ClampTCPMSS(pkt, 1360) {
		t.Fatal("expected ClampTCPMSS to modify SYN MSS 1460 -> 1360")
	}
	if got := binary.BigEndian.Uint16(pkt[42:44]); got != 1360 {
		t.Fatalf("expected MSS=1360, got %d", got)
	}
	gotTCP := binary.BigEndian.Uint16(pkt[36:38])
	zeroed := make([]byte, len(pkt[20:]))
	copy(zeroed, pkt[20:])
	zeroed[16], zeroed[17] = 0, 0
	wantTCP := tcpChecksum([4]byte{10, 66, 0, 2}, [4]byte{54, 12, 34, 56}, zeroed)
	if gotTCP != wantTCP {
		t.Fatalf("TCP checksum mismatch after MSS clamp: got %#04x, want %#04x", gotTCP, wantTCP)
	}
	if ClampTCPMSS(pkt, 1360) {
		t.Fatal("expected second ClampTCPMSS call to be a no-op")
	}

	// Build IPv4 UDP DNS query for lobby-v2-us.klei.com
	qname := []byte{
		11, 'l', 'o', 'b', 'b', 'y', '-', 'v', '2', '-', 'u', 's',
		4, 'k', 'l', 'e', 'i',
		3, 'c', 'o', 'm',
		0,
		0, 1, 0, 1, // QTYPE=A, QCLASS=IN
	}
	dnsLen := 12 + len(qname)
	dnsPkt := make([]byte, 20+8+dnsLen)
	dnsPkt[0] = 0x45
	binary.BigEndian.PutUint16(dnsPkt[2:4], uint16(len(dnsPkt)))
	dnsPkt[9] = ProtoUDP
	copy(dnsPkt[12:16], []byte{192, 168, 1, 10})
	copy(dnsPkt[16:20], []byte{192, 168, 1, 1})
	binary.BigEndian.PutUint16(dnsPkt[20:22], 53000)
	binary.BigEndian.PutUint16(dnsPkt[22:24], 53)
	binary.BigEndian.PutUint16(dnsPkt[24:26], uint16(8+dnsLen))
	binary.BigEndian.PutUint16(dnsPkt[28+4:28+6], 1) // QDCOUNT=1
	copy(dnsPkt[28+12:], qname)

	domain, ok := ExtractDNSQueryDomain(dnsPkt)
	if !ok || domain != "lobby-v2-us.klei.com" {
		t.Fatalf("ExtractDNSQueryDomain got (%q, %v), want lobby-v2-us.klei.com", domain, ok)
	}
}

func TestBuildICMPEchoReply(t *testing.T) {
	localIP := netip.MustParseAddr("10.66.0.2")
	payload := []byte("pingdata")
	req := make([]byte, 20+8+len(payload))
	req[0] = 0x45
	binary.BigEndian.PutUint16(req[2:4], uint16(len(req)))
	req[8] = 64
	req[9] = ProtoICMP
	copy(req[12:16], []byte{10, 66, 0, 1})
	copy(req[16:20], []byte{10, 66, 0, 2})
	binary.BigEndian.PutUint16(req[10:12], InternetChecksum(req[:20]))
	req[20] = 8 // Echo Request
	binary.BigEndian.PutUint16(req[24:26], 0x1234)
	binary.BigEndian.PutUint16(req[26:28], 7)
	copy(req[28:], payload)
	binary.BigEndian.PutUint16(req[22:24], InternetChecksum(req[20:]))

	reply, ok := BuildICMPEchoReply(req, localIP)
	if !ok {
		t.Fatal("expected BuildICMPEchoReply to accept Echo Request to 10.66.0.2")
	}
	if reply[20] != 0 || reply[21] != 0 {
		t.Fatalf("expected Echo Reply type=0 code=0, got %d/%d", reply[20], reply[21])
	}
	if string(reply[28:]) != "pingdata" {
		t.Fatalf("unexpected ICMP payload: %q", string(reply[28:]))
	}
	if got := InternetChecksum(reply[:20]); got != 0 {
		t.Fatalf("invalid reply IP checksum: %#04x", got)
	}
	if got := InternetChecksum(reply[20:]); got != 0 {
		t.Fatalf("invalid reply ICMP checksum: %#04x", got)
	}
	tup, _ := InspectIPv4Tuple(reply)
	if tup.SrcIP != localIP || tup.DstIP != netip.MustParseAddr("10.66.0.1") {
		t.Fatalf("unexpected swapped ICMP addresses: %+v", tup)
	}

	// Non-matching destination IP or Echo Reply itself must be ignored
	if _, ok := BuildICMPEchoReply(req, netip.MustParseAddr("10.66.0.9")); ok {
		t.Fatal("expected mismatched local IP to be ignored")
	}
	if _, ok := BuildICMPEchoReply(reply, localIP); ok {
		t.Fatal("expected Echo Reply type=0 to be ignored")
	}
}

func TestRewriteTransportPortsUpdatesTCPAndUDPChecksums(t *testing.T) {
	// 1. UDP checksum verification after source+dest port rewrite.
	udpPkt := make([]byte, 20+8+4)
	udpPkt[0] = 0x45
	binary.BigEndian.PutUint16(udpPkt[2:4], uint16(len(udpPkt)))
	udpPkt[8] = 64
	udpPkt[9] = ProtoUDP
	src := [4]byte{10, 66, 0, 2}
	dst := [4]byte{198, 51, 100, 99}
	copy(udpPkt[12:16], src[:])
	copy(udpPkt[16:20], dst[:])
	binary.BigEndian.PutUint16(udpPkt[10:12], InternetChecksum(udpPkt[:20]))
	binary.BigEndian.PutUint16(udpPkt[20:22], 8211)
	binary.BigEndian.PutUint16(udpPkt[22:24], 49000)
	binary.BigEndian.PutUint16(udpPkt[24:26], 12)
	copy(udpPkt[28:], []byte("ping"))
	binary.BigEndian.PutUint16(udpPkt[26:28], udpChecksum(src, dst, udpPkt[20:]))

	if err := RewriteTransportPorts(udpPkt, 20005, 51000); err != nil {
		t.Fatalf("RewriteTransportPorts udp: %v", err)
	}
	gotUDP := binary.BigEndian.Uint16(udpPkt[26:28])
	zeroUDP := append([]byte(nil), udpPkt[20:]...)
	zeroUDP[6], zeroUDP[7] = 0, 0
	if wantUDP := udpChecksum(src, dst, zeroUDP); gotUDP != wantUDP {
		t.Fatalf("UDP checksum mismatch after port rewrite: got %#04x want %#04x", gotUDP, wantUDP)
	}

	// 2. TCP checksum verification after port rewrite.
	tcpPkt := make([]byte, 20+20+4)
	tcpPkt[0] = 0x45
	binary.BigEndian.PutUint16(tcpPkt[2:4], uint16(len(tcpPkt)))
	tcpPkt[8] = 64
	tcpPkt[9] = ProtoTCP
	copy(tcpPkt[12:16], src[:])
	copy(tcpPkt[16:20], dst[:])
	binary.BigEndian.PutUint16(tcpPkt[10:12], InternetChecksum(tcpPkt[:20]))
	binary.BigEndian.PutUint16(tcpPkt[20:22], 25565)
	binary.BigEndian.PutUint16(tcpPkt[22:24], 54321)
	tcpPkt[32] = 5 << 4
	tcpPkt[33] = 0x18 // PSH+ACK
	copy(tcpPkt[40:], []byte("mc01"))
	binary.BigEndian.PutUint16(tcpPkt[36:38], tcpChecksum(src, dst, tcpPkt[20:]))

	if err := RewriteTransportPorts(tcpPkt, 20010, 0); err != nil {
		t.Fatalf("RewriteTransportPorts tcp: %v", err)
	}
	if binary.BigEndian.Uint16(tcpPkt[20:22]) != 20010 || binary.BigEndian.Uint16(tcpPkt[22:24]) != 54321 {
		t.Fatalf("unexpected TCP ports after rewrite")
	}
	gotTCP := binary.BigEndian.Uint16(tcpPkt[36:38])
	zeroTCP := append([]byte(nil), tcpPkt[20:]...)
	zeroTCP[16], zeroTCP[17] = 0, 0
	if wantTCP := tcpChecksum(src, dst, zeroTCP); gotTCP != wantTCP {
		t.Fatalf("TCP checksum mismatch after port rewrite: got %#04x want %#04x", gotTCP, wantTCP)
	}
}
