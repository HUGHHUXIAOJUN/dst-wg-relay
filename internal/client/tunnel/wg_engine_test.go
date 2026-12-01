package tunnel

import (
	"encoding/base64"
	"encoding/binary"
	"net/netip"
	"os"
	"strings"
	"testing"

	"dst-wg-relay/internal/client/divert"
)

func TestWireGuardKeyHexAndIPC(t *testing.T) {
	raw := make([]byte, 32)
	for i := range raw {
		raw[i] = byte(i + 1)
	}
	b64 := base64.StdEncoding.EncodeToString(raw)
	hexKey, err := wgBase64ToHex(b64)
	if err != nil {
		t.Fatalf("wgBase64ToHex: %v", err)
	}
	if len(hexKey) != 64 {
		t.Fatalf("expected 64 hex chars, got %d (%q)", len(hexKey), hexKey)
	}

	ipc := buildWireGuardIPC(hexKey, hexKey, "1.95.127.5:51820")
	for _, want := range []string{
		"private_key=" + hexKey,
		"replace_peers=true",
		"public_key=" + hexKey,
		"endpoint=1.95.127.5:51820",
		"allowed_ip=0.0.0.0/0",
		"persistent_keepalive_interval=25",
	} {
		if !strings.Contains(ipc, want) {
			t.Fatalf("IPC config missing %q:\n%s", want, ipc)
		}
	}
}

type fakeInjector struct {
	packets [][]byte
}

func (f *fakeInjector) InjectInbound(pkt []byte) error {
	cp := make([]byte, len(pkt))
	copy(cp, pkt)
	f.packets = append(f.packets, cp)
	return nil
}

func TestMemoryTUNReadWriteAndCloseIdempotent(t *testing.T) {
	clientIP := netip.MustParseAddr("10.66.0.2")
	m := newMemoryTUN(1420, clientIP)
	inj := &fakeInjector{}
	m.SetInjector(inj)

	if err := m.EnqueueOutbound([]byte{0x45, 0x00, 0x00, 0x1c}); err != nil {
		t.Fatalf("EnqueueOutbound: %v", err)
	}
	bufs := [][]byte{make([]byte, 128), make([]byte, 128)}
	sizes := make([]int, 2)
	n, err := m.Read(bufs, sizes, 16)
	if err != nil || n != 1 || sizes[0] != 4 {
		t.Fatalf("Read got n=%d sizes=%v err=%v", n, sizes, err)
	}
	if bufs[0][16] != 0x45 || bufs[0][19] != 0x1c {
		t.Fatalf("unexpected read bytes at offset 16: %v", bufs[0][16:20])
	}

	inBuf := make([]byte, 12)
	copy(inBuf[8:], []byte{1, 2, 3, 4})
	if wn, err := m.Write([][]byte{inBuf}, 8); err != nil || wn != 1 {
		t.Fatalf("Write got wn=%d err=%v", wn, err)
	}
	if len(inj.packets) != 1 || len(inj.packets[0]) != 4 || inj.packets[0][0] != 1 {
		t.Fatalf("unexpected injected packets: %+v", inj.packets)
	}

	// Writing an ICMP Echo Request to clientWGIP must answer directly in memory (not go to WinDivert)
	icmpReq := make([]byte, 8+28)
	pkt := icmpReq[8:]
	pkt[0] = 0x45
	binary.BigEndian.PutUint16(pkt[2:4], 28)
	pkt[8] = 64
	pkt[9] = divert.ProtoICMP
	copy(pkt[12:16], []byte{10, 66, 0, 1})
	copy(pkt[16:20], []byte{10, 66, 0, 2})
	binary.BigEndian.PutUint16(pkt[10:12], divert.InternetChecksum(pkt[:20]))
	pkt[20] = 8
	binary.BigEndian.PutUint16(pkt[22:24], divert.InternetChecksum(pkt[20:]))
	if wn, err := m.Write([][]byte{icmpReq}, 8); err != nil || wn != 1 {
		t.Fatalf("Write ICMP got wn=%d err=%v", wn, err)
	}
	if len(inj.packets) != 1 {
		t.Fatalf("ICMP request should not be forwarded to injector, got %d packets", len(inj.packets))
	}
	n, err = m.Read(bufs, sizes, 0)
	if err != nil || n != 1 || sizes[0] != 28 {
		t.Fatalf("expected ICMP Echo Reply on Read, got n=%d sizes=%v err=%v", n, sizes, err)
	}
	if bufs[0][20] != 0 {
		t.Fatalf("expected ICMP Echo Reply type=0, got %d", bufs[0][20])
	}

	if addr, err := resolveIPv4("1.95.127.5"); err != nil || addr != netip.MustParseAddr("1.95.127.5") {
		t.Fatalf("resolveIPv4 got (%v, %v)", addr, err)
	}

	// Closing twice must not panic
	if err := m.Close(); err != nil {
		t.Fatalf("Close 1: %v", err)
	}
	if err := m.Close(); err != nil {
		t.Fatalf("Close 2: %v", err)
	}
	if _, err := m.Read(bufs, sizes, 16); err != os.ErrClosed {
		t.Fatalf("expected ErrClosed after Close, got %v", err)
	}
}
