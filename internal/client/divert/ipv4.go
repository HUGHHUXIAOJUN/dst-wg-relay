// Package divert implements zero-allocation IPv4 packet rewriting, RFC 1624 incremental
// checksum updates, and LAN/loopback bypass rules used by the Windows process splitter.
package divert

import (
	"encoding/binary"
	"errors"
	"net/netip"

	"dst-wg-relay/internal/relay/dnsproxy"
)

const (
	ProtoICMP = 1
	ProtoTCP  = 6
	ProtoUDP  = 17
)

var (
	loopbackPrefix  = netip.MustParsePrefix("127.0.0.0/8")
	rfc1918A        = netip.MustParsePrefix("10.0.0.0/8")
	rfc1918B        = netip.MustParsePrefix("172.16.0.0/12")
	rfc1918C        = netip.MustParsePrefix("192.168.0.0/16")
	linkLocalPrefix = netip.MustParsePrefix("169.254.0.0/16")
	multicastPrefix = netip.MustParsePrefix("224.0.0.0/4")
	broadcastAddr   = netip.MustParseAddr("255.255.255.255")
)

// PacketTuple holds decoded IPv4 5-tuple fields for flow matching.
type PacketTuple struct {
	Proto   uint8
	SrcIP   netip.Addr
	DstIP   netip.Addr
	SrcPort uint16
	DstPort uint16
}

// ShouldBypassIP returns true if traffic toward dstIP must stay local instead of entering the WG tunnel.
// serverTunnelIP (e.g. 10.66.0.1 for relay DNS/gateway) is explicitly exempted so it enters the tunnel.
func ShouldBypassIP(dstIP netip.Addr, serverTunnelIP netip.Addr) bool {
	if !dstIP.Is4() {
		return true
	}
	if serverTunnelIP.IsValid() && dstIP == serverTunnelIP {
		return false
	}
	if dstIP == broadcastAddr {
		return true
	}
	for _, pfx := range []netip.Prefix{
		loopbackPrefix,
		rfc1918A,
		rfc1918B,
		rfc1918C,
		linkLocalPrefix,
		multicastPrefix,
	} {
		if pfx.Contains(dstIP) {
			return true
		}
	}
	return false
}

// InspectIPv4Tuple parses IPv4 addresses and TCP/UDP ports without heap allocations.
func InspectIPv4Tuple(pkt []byte) (PacketTuple, error) {
	if len(pkt) < 20 {
		return PacketTuple{}, errors.New("packet shorter than ipv4 header")
	}
	if pkt[0]>>4 != 4 {
		return PacketTuple{}, errors.New("not an ipv4 packet")
	}
	ihl := int(pkt[0]&0x0F) * 4
	if ihl < 20 || len(pkt) < ihl {
		return PacketTuple{}, errors.New("invalid ipv4 ihl")
	}
	var srcBytes, dstBytes [4]byte
	copy(srcBytes[:], pkt[12:16])
	copy(dstBytes[:], pkt[16:20])

	t := PacketTuple{
		Proto: pkt[9],
		SrcIP: netip.AddrFrom4(srcBytes),
		DstIP: netip.AddrFrom4(dstBytes),
	}
	if (t.Proto == ProtoUDP || t.Proto == ProtoTCP) && len(pkt) >= ihl+4 {
		t.SrcPort = binary.BigEndian.Uint16(pkt[ihl : ihl+2])
		t.DstPort = binary.BigEndian.Uint16(pkt[ihl+2 : ihl+4])
	}
	return t, nil
}

// RewriteIPv4Addrs replaces source and/or destination IPv4 addresses in-place and updates
// IPv4 header checksum plus UDP/TCP pseudo-header checksums incrementally.
func RewriteIPv4Addrs(pkt []byte, newSrc, newDst *netip.Addr) error {
	if len(pkt) < 20 || pkt[0]>>4 != 4 {
		return errors.New("invalid ipv4 packet")
	}
	ihl := int(pkt[0]&0x0F) * 4
	if ihl < 20 || len(pkt) < ihl {
		return errors.New("invalid ipv4 ihl")
	}

	proto := pkt[9]
	if newSrc != nil && newSrc.Is4() {
		var oldSrc [4]byte
		copy(oldSrc[:], pkt[12:16])
		ns := newSrc.As4()
		if oldSrc != ns {
			copy(pkt[12:16], ns[:])
			applyChecksumUpdate(pkt, ihl, proto, oldSrc, ns)
		}
	}
	if newDst != nil && newDst.Is4() {
		var oldDst [4]byte
		copy(oldDst[:], pkt[16:20])
		nd := newDst.As4()
		if oldDst != nd {
			copy(pkt[16:20], nd[:])
			applyChecksumUpdate(pkt, ihl, proto, oldDst, nd)
		}
	}
	return nil
}

func applyChecksumUpdate(pkt []byte, ihl int, proto uint8, oldAddr, newAddr [4]byte) {
	ipHC := binary.BigEndian.Uint16(pkt[10:12])
	binary.BigEndian.PutUint16(pkt[10:12], adjustChecksum32(ipHC, oldAddr, newAddr))

	switch proto {
	case ProtoUDP:
		if len(pkt) >= ihl+8 {
			udpHC := binary.BigEndian.Uint16(pkt[ihl+6 : ihl+8])
			// UDP checksum 0x0000 means disabled in IPv4; leave disabled if 0.
			if udpHC != 0 {
				updated := adjustChecksum32(udpHC, oldAddr, newAddr)
				if updated == 0 {
					updated = 0xFFFF
				}
				binary.BigEndian.PutUint16(pkt[ihl+6:ihl+8], updated)
			}
		}
	case ProtoTCP:
		if len(pkt) >= ihl+18 {
			tcpHC := binary.BigEndian.Uint16(pkt[ihl+16 : ihl+18])
			binary.BigEndian.PutUint16(pkt[ihl+16:ihl+18], adjustChecksum32(tcpHC, oldAddr, newAddr))
		}
	}
}

// RewriteTransportPorts replaces TCP/UDP source and/or destination ports in-place (when non-zero)
// and incrementally updates L4 checksums.
func RewriteTransportPorts(pkt []byte, newSrcPort, newDstPort uint16) error {
	if len(pkt) < 20 || pkt[0]>>4 != 4 {
		return errors.New("invalid ipv4 packet")
	}
	ihl := int(pkt[0]&0x0F) * 4
	if ihl < 20 || len(pkt) < ihl {
		return errors.New("invalid ipv4 ihl")
	}
	proto := pkt[9]
	switch proto {
	case ProtoUDP:
		if len(pkt) < ihl+8 {
			return errors.New("packet shorter than udp header")
		}
	case ProtoTCP:
		if len(pkt) < ihl+20 {
			return errors.New("packet shorter than tcp header")
		}
	default:
		return nil
	}

	if newSrcPort > 0 {
		oldSrc := binary.BigEndian.Uint16(pkt[ihl : ihl+2])
		if oldSrc != newSrcPort {
			binary.BigEndian.PutUint16(pkt[ihl:ihl+2], newSrcPort)
			updateL4Checksum16(pkt, ihl, proto, oldSrc, newSrcPort)
		}
	}
	if newDstPort > 0 {
		oldDst := binary.BigEndian.Uint16(pkt[ihl+2 : ihl+4])
		if oldDst != newDstPort {
			binary.BigEndian.PutUint16(pkt[ihl+2:ihl+4], newDstPort)
			updateL4Checksum16(pkt, ihl, proto, oldDst, newDstPort)
		}
	}
	return nil
}

func updateL4Checksum16(pkt []byte, ihl int, proto uint8, oldWord, newWord uint16) {
	switch proto {
	case ProtoUDP:
		if len(pkt) >= ihl+8 {
			udpHC := binary.BigEndian.Uint16(pkt[ihl+6 : ihl+8])
			if udpHC != 0 {
				updated := adjustChecksum16(udpHC, oldWord, newWord)
				if updated == 0 {
					updated = 0xFFFF
				}
				binary.BigEndian.PutUint16(pkt[ihl+6:ihl+8], updated)
			}
		}
	case ProtoTCP:
		if len(pkt) >= ihl+18 {
			tcpHC := binary.BigEndian.Uint16(pkt[ihl+16 : ihl+18])
			binary.BigEndian.PutUint16(pkt[ihl+16:ihl+18], adjustChecksum16(tcpHC, oldWord, newWord))
		}
	}
}

// ExtractDNSQueryDomain extracts the queried domain from an IPv4 UDP DNS query packet.
func ExtractDNSQueryDomain(pkt []byte) (string, bool) {
	if len(pkt) < 20 || pkt[0]>>4 != 4 || pkt[9] != ProtoUDP {
		return "", false
	}
	ihl := int(pkt[0]&0x0F) * 4
	if ihl < 20 || len(pkt) < ihl+8+12 {
		return "", false
	}
	udpPayload := pkt[ihl+8:]
	// QR bit (0x80 at byte 2) must be 0 for a DNS query.
	if (udpPayload[2] & 0x80) != 0 {
		return "", false
	}
	domain, _, err := dnsproxy.ParseQueryDomain(udpPayload)
	if err != nil || domain == "" {
		return "", false
	}
	return domain, true
}

// ClampTCPMSS lowers the TCP MSS option in an IPv4 TCP SYN packet to at most maxMSS
// and updates the TCP checksum incrementally. Returns true if the packet was modified.
func ClampTCPMSS(pkt []byte, maxMSS uint16) bool {
	if maxMSS == 0 || len(pkt) < 20 || pkt[0]>>4 != 4 || pkt[9] != ProtoTCP {
		return false
	}
	ihl := int(pkt[0]&0x0F) * 4
	if ihl < 20 || len(pkt) < ihl+20 {
		return false
	}
	// Check TCP SYN flag (bit 1 of flags byte at offset 13).
	if (pkt[ihl+13] & 0x02) == 0 {
		return false
	}
	dataOff := int(pkt[ihl+12]>>4) * 4
	if dataOff <= 20 || len(pkt) < ihl+dataOff {
		return false
	}
	opts := pkt[ihl+20 : ihl+dataOff]
	for idx := 0; idx < len(opts); {
		kind := opts[idx]
		if kind == 0 {
			break
		}
		if kind == 1 {
			idx++
			continue
		}
		if idx+1 >= len(opts) {
			break
		}
		optLen := int(opts[idx+1])
		if optLen < 2 || idx+optLen > len(opts) {
			break
		}
		if kind == 2 && optLen == 4 {
			curMSS := binary.BigEndian.Uint16(opts[idx+2 : idx+4])
			if curMSS <= maxMSS {
				return false
			}
			binary.BigEndian.PutUint16(opts[idx+2:idx+4], maxMSS)
			tcpHC := binary.BigEndian.Uint16(pkt[ihl+16 : ihl+18])
			binary.BigEndian.PutUint16(pkt[ihl+16:ihl+18], adjustChecksum16(tcpHC, curMSS, maxMSS))
			return true
		}
		idx += optLen
	}
	return false
}

func adjustChecksum16(hc uint16, oldWord, newWord uint16) uint16 {
	sum := uint32(^hc)
	sum += uint32(^oldWord)
	sum += uint32(newWord)
	return foldChecksum(sum)
}

func adjustChecksum32(hc uint16, oldBytes, newBytes [4]byte) uint16 {
	sum := uint32(^hc)
	sum += uint32(^binary.BigEndian.Uint16(oldBytes[0:2]))
	sum += uint32(^binary.BigEndian.Uint16(oldBytes[2:4]))
	sum += uint32(binary.BigEndian.Uint16(newBytes[0:2]))
	sum += uint32(binary.BigEndian.Uint16(newBytes[2:4]))
	return foldChecksum(sum)
}

// BuildICMPEchoReply constructs an ICMPv4 Echo Reply (type 0) when req is an IPv4
// ICMPv4 Echo Request (type 8) addressed to localWGIP. Used so userspace memory TUNs
// answer relay tunnel latency pings without needing an OS virtual adapter.
func BuildICMPEchoReply(req []byte, localWGIP netip.Addr) ([]byte, bool) {
	if len(req) < 28 || req[0]>>4 != 4 || req[9] != ProtoICMP {
		return nil, false
	}
	ihl := int(req[0]&0x0F) * 4
	if ihl < 20 || len(req) < ihl+8 {
		return nil, false
	}
	totalLen := int(binary.BigEndian.Uint16(req[2:4]))
	if totalLen >= ihl+8 && totalLen <= len(req) {
		req = req[:totalLen]
	}
	if localWGIP.Is4() {
		var dst [4]byte
		copy(dst[:], req[16:20])
		if netip.AddrFrom4(dst) != localWGIP {
			return nil, false
		}
	}
	// Only answer ICMP Echo Request (type 8, code 0).
	if req[ihl] != 8 || req[ihl+1] != 0 {
		return nil, false
	}

	reply := make([]byte, len(req))
	copy(reply, req)
	// Swap IPv4 source and destination addresses.
	copy(reply[12:16], req[16:20])
	copy(reply[16:20], req[12:16])
	reply[8] = 64
	reply[10], reply[11] = 0, 0
	binary.BigEndian.PutUint16(reply[10:12], InternetChecksum(reply[:ihl]))

	reply[ihl] = 0 // Echo Reply
	reply[ihl+1] = 0
	reply[ihl+2], reply[ihl+3] = 0, 0
	binary.BigEndian.PutUint16(reply[ihl+2:ihl+4], InternetChecksum(reply[ihl:]))
	return reply, true
}

// InternetChecksum computes RFC 1071 16-bit one's-complement checksum over b.
func InternetChecksum(b []byte) uint16 {
	var sum uint32
	for i := 0; i+1 < len(b); i += 2 {
		sum += uint32(binary.BigEndian.Uint16(b[i : i+2]))
	}
	if len(b)%2 == 1 {
		sum += uint32(b[len(b)-1]) << 8
	}
	return foldChecksum(sum)
}

func foldChecksum(sum uint32) uint16 {
	for (sum >> 16) != 0 {
		sum = (sum & 0xFFFF) + (sum >> 16)
	}
	return ^uint16(sum)
}
