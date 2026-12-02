package divert

import (
	"encoding/binary"
	"net/netip"
	"testing"
	"time"

	"dst-wg-relay/internal/pkg/gamespec"
)

func buildUDPPacket(src, dst [4]byte, srcPort, dstPort uint16, payload []byte) []byte {
	pkt := make([]byte, 20+8+len(payload))
	pkt[0] = 0x45
	binary.BigEndian.PutUint16(pkt[2:4], uint16(len(pkt)))
	pkt[8] = 64
	pkt[9] = ProtoUDP
	copy(pkt[12:16], src[:])
	copy(pkt[16:20], dst[:])
	binary.BigEndian.PutUint16(pkt[10:12], InternetChecksum(pkt[:20]))
	binary.BigEndian.PutUint16(pkt[20:22], srcPort)
	binary.BigEndian.PutUint16(pkt[22:24], dstPort)
	binary.BigEndian.PutUint16(pkt[24:26], uint16(8+len(payload)))
	copy(pkt[28:], payload)
	binary.BigEndian.PutUint16(pkt[26:28], udpChecksum(src, dst, pkt[20:]))
	return pkt
}

func buildDNSQueryPayload(domain string, isResponse bool) []byte {
	var q []byte
	q = make([]byte, 12)
	if isResponse {
		q[2] = 0x81
	}
	binary.BigEndian.PutUint16(q[4:6], 1)
	start := 0
	for i := 0; i <= len(domain); i++ {
		if i == len(domain) || domain[i] == '.' {
			q = append(q, byte(i-start))
			q = append(q, domain[start:i]...)
			start = i + 1
		}
	}
	q = append(q, 0, 0, 1, 0, 1)
	return q
}

func TestRouterDNSAndSplitTunnelRoundtrip(t *testing.T) {
	spec := gamespec.DefaultRegistry()["dst"]
	r := NewRouter(RouterConfig{
		ClientWGIP:     netip.MustParseAddr("10.66.0.2"),
		ServerWGIP:     netip.MustParseAddr("10.66.0.1"),
		MatchDomain:    spec.MatchesDomain,
		ServerPorts:    []uint16{20001, 20002},
		DefaultLocalIP: netip.MustParseAddr("192.168.1.50"),
		DefaultIfIdx:   7,
	})
	now := time.Now()

	// 1. Whitelisted DNS query (even from svchost / unknown PID) enters tunnel -> 10.66.0.1:53
	kleiDNS := buildUDPPacket([4]byte{192, 168, 1, 50}, [4]byte{192, 168, 1, 1}, 55100, 53, buildDNSQueryPayload("lobby-v2-us.klei.com", false))
	act, dirty := r.HandleOutbound(kleiDNS, 7, 0, now)
	if act != ActionTunnel || !dirty {
		t.Fatalf("expected Klei DNS to enter tunnel, got act=%v dirty=%v", act, dirty)
	}
	tup, _ := InspectIPv4Tuple(kleiDNS)
	if tup.SrcIP.String() != "10.66.0.2" || tup.DstIP.String() != "10.66.0.1" {
		t.Fatalf("unexpected rewritten DNS tuple: %+v", tup)
	}

	// DNS reply from 10.66.0.1:53 -> rewritten back to 192.168.1.1:53 -> 192.168.1.50:55100
	dnsResp := buildUDPPacket([4]byte{10, 66, 0, 1}, [4]byte{10, 66, 0, 2}, 53, 55100, buildDNSQueryPayload("lobby-v2-us.klei.com", true))
	route, isDNS, ok := r.HandleInbound(dnsResp)
	if !ok || !isDNS || route.IfIdx != 7 || route.TargetIP.String() != "192.168.1.50" {
		t.Fatalf("unexpected inbound DNS route: route=%+v isDNS=%v ok=%v", route, isDNS, ok)
	}
	inTup, _ := InspectIPv4Tuple(dnsResp)
	if inTup.SrcIP.String() != "192.168.1.1" || inTup.DstIP.String() != "192.168.1.50" {
		t.Fatalf("unexpected restored DNS reply tuple: %+v", inTup)
	}

	// 2. Non-whitelisted DNS query passes straight through local NIC
	otherDNS := buildUDPPacket([4]byte{192, 168, 1, 50}, [4]byte{192, 168, 1, 1}, 55101, 53, buildDNSQueryPayload("www.baidu.com", false))
	if act, _ := r.HandleOutbound(otherDNS, 7, 0, now); act != ActionPass {
		t.Fatalf("expected non-game DNS to bypass tunnel, got %v", act)
	}

	// 3. Unsolicited player UDP arriving from relay DNAT (src=10.66.0.1, dst=10.66.0.2:20001)
	playerIn := buildUDPPacket([4]byte{10, 66, 0, 1}, [4]byte{10, 66, 0, 2}, 41234, 20001, []byte("hello"))
	route, isDNS, ok = r.HandleInbound(playerIn)
	if !ok || isDNS || route.TargetIP.String() != "192.168.1.50" || route.IfIdx != 7 {
		t.Fatalf("unexpected inbound player route: route=%+v isDNS=%v ok=%v", route, isDNS, ok)
	}
	inPlayerTup, _ := InspectIPv4Tuple(playerIn)
	if inPlayerTup.SrcIP.String() != "10.66.0.1" || inPlayerTup.DstIP.String() != "192.168.1.50" {
		t.Fatalf("unexpected inbound player tuple: %+v", inPlayerTup)
	}

	// Server reply on allocated port 20001 -> 10.66.0.1:41234 enters tunnel (exempt from RFC1918 bypass!)
	serverOut := buildUDPPacket([4]byte{192, 168, 1, 50}, [4]byte{10, 66, 0, 1}, 20001, 41234, []byte("world"))
	if act, _ := r.HandleOutbound(serverOut, 7, 0, now); act != ActionTunnel {
		t.Fatalf("expected server reply to 10.66.0.1 to enter tunnel, got %v", act)
	}

	// 4. Untracked process public traffic passes untouched; tracked PID traffic enters tunnel
	r.SetTargetPID(4242, true)
	r.SocketEvent(true, 4242, ProtoTCP, 60123)
	otherProc := buildUDPPacket([4]byte{192, 168, 1, 50}, [4]byte{54, 1, 2, 3}, 60999, 443, []byte("x"))
	if act, _ := r.HandleOutbound(otherProc, 7, 0, now); act != ActionPass {
		t.Fatalf("expected untracked process traffic to pass, got %v", act)
	}
	gameOut := buildUDPPacket([4]byte{192, 168, 1, 50}, [4]byte{54, 1, 2, 3}, 60123, 443, []byte("klei"))
	// Simulate bound UDP socket on 60123
	r.SocketEvent(true, 4242, ProtoUDP, 60123)
	if act, _ := r.HandleOutbound(gameOut, 7, 0, now); act != ActionTunnel {
		t.Fatalf("expected tracked game traffic to enter tunnel, got %v", act)
	}

	// Also verify 5-tuple FlowEvent matching for TCP
	flowTuple := PacketTuple{
		Proto:   ProtoTCP,
		SrcIP:   netip.MustParseAddr("192.168.1.50"),
		DstIP:   netip.MustParseAddr("54.1.2.3"),
		SrcPort: 60124,
		DstPort: 443,
	}
	r.FlowEvent(true, 4242, flowTuple)
	if !r.isTargetOutbound(flowTuple) {
		t.Fatal("expected FlowEvent tuple to match target outbound")
	}
	r.FlowEvent(false, 4242, flowTuple)
	if r.isTargetOutbound(flowTuple) {
		t.Fatal("expected deleted FlowEvent tuple to stop matching")
	}

	// 5. LAN traffic from tracked game socket still bypasses tunnel
	lanOut := buildUDPPacket([4]byte{192, 168, 1, 50}, [4]byte{192, 168, 1, 1}, 20001, 12345, []byte("lan"))
	if act, _ := r.HandleOutbound(lanOut, 7, 0, now); act != ActionPass {
		t.Fatalf("expected LAN traffic to bypass tunnel, got %v", act)
	}
}

func TestRouterPortRewriteNATSymmetric(t *testing.T) {
	spec := gamespec.DefaultRegistry()["palworld"]
	r := NewRouter(RouterConfig{
		ClientWGIP:     netip.MustParseAddr("10.66.0.2"),
		ServerWGIP:     netip.MustParseAddr("10.66.0.1"),
		MatchDomain:    spec.MatchesDomain,
		ServerPorts:    []uint16{20005},
		LocalPorts:     []uint16{8211},
		DefaultLocalIP: netip.MustParseAddr("192.168.1.50"),
		DefaultIfIdx:   7,
	})
	now := time.Now()

	// 1. Visitor arrives via relay public port 20005 -> rewritten to local port 8211 & local NIC IP.
	inPkt := buildUDPPacket([4]byte{198, 51, 100, 99}, [4]byte{10, 66, 0, 2}, 49000, 20005, []byte("pal-join"))
	route, isDNS, ok := r.HandleInbound(inPkt)
	if !ok || isDNS || route.TargetIP.String() != "192.168.1.50" {
		t.Fatalf("unexpected inbound route for rewritten port: route=%+v ok=%v", route, ok)
	}
	inTup, _ := InspectIPv4Tuple(inPkt)
	if inTup.DstIP.String() != "192.168.1.50" || inTup.DstPort != 8211 || inTup.SrcPort != 49000 {
		t.Fatalf("expected inbound rewritten to 192.168.1.50:8211, got %+v", inTup)
	}

	// 2. Game replies from local fixed port 8211 -> rewritten to ClientWGIP:20005.
	outPkt := buildUDPPacket([4]byte{192, 168, 1, 50}, [4]byte{198, 51, 100, 99}, 8211, 49000, []byte("pal-ack"))
	act, dirty := r.HandleOutbound(outPkt, 7, 0, now)
	if act != ActionTunnel || !dirty {
		t.Fatalf("expected local 8211 packet to enter tunnel, got act=%v dirty=%v", act, dirty)
	}
	outTup, _ := InspectIPv4Tuple(outPkt)
	if outTup.SrcIP.String() != "10.66.0.2" || outTup.SrcPort != 20005 || outTup.DstPort != 49000 {
		t.Fatalf("expected outbound rewritten to 10.66.0.2:20005, got %+v", outTup)
	}

	// 3. Unmapped socket on port 20005 from an unrelated process is NOT mistakenly captured when LocalPorts=[8211].
	unrelated := buildUDPPacket([4]byte{192, 168, 1, 50}, [4]byte{198, 51, 100, 99}, 20005, 49001, []byte("other"))
	if act, _ := r.HandleOutbound(unrelated, 7, 0, now); act != ActionPass {
		t.Fatalf("expected unrelated socket on public port 20005 to bypass when mapped from local 8211, got %v", act)
	}
}
