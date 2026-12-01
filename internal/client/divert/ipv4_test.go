package divert

import (
	"encoding/binary"
	"net/netip"
	"testing"
)

func internetChecksum(b []byte) uint16 {
	var sum uint32
	for i := 0; i+1 < len(b); i += 2 {
		sum += uint32(binary.BigEndian.Uint16(b[i : i+2]))
	}
	if len(b)%2 == 1 {
		sum += uint32(b[len(b)-1]) << 8
	}
	for (sum >> 16) != 0 {
		sum = (sum & 0xFFFF) + (sum >> 16)
	}
	return ^uint16(sum)
}

func udpChecksum(src, dst [4]byte, udpSegment []byte) uint16 {
	pseudo := make([]byte, 12+len(udpSegment))
	copy(pseudo[0:4], src[:])
	copy(pseudo[4:8], dst[:])
	pseudo[9] = ProtoUDP
	binary.BigEndian.PutUint16(pseudo[10:12], uint16(len(udpSegment)))
	copy(pseudo[12:], udpSegment)
	cs := internetChecksum(pseudo)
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
	binary.BigEndian.PutUint16(pkt[10:12], internetChecksum(pkt[:20]))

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
	if got := internetChecksum(pkt[:20]); got != 0 {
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
	return internetChecksum(pseudo)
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
	binary.BigEndian.PutUint16(pkt[10:12], internetChecksum(pkt[:20]))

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
