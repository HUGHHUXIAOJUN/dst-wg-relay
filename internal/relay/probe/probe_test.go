package probe

import (
	"context"
	"net"
	"testing"
	"time"
)

func TestParsePingRTTMS(t *testing.T) {
	linuxOut := `PING 10.66.0.2 (10.66.0.2) 56(84) bytes of data.
64 bytes from 10.66.0.2: icmp_seq=1 ttl=64 time=23.7 ms

--- 10.66.0.2 ping statistics ---`
	ms, ok := ParsePingRTTMS(linuxOut)
	if !ok || ms != 24 {
		t.Fatalf("expected 24ms, got ms=%d ok=%v", ms, ok)
	}

	subMs := `64 bytes from 10.66.0.2: icmp_seq=1 ttl=64 time<1 ms`
	ms2, ok := ParsePingRTTMS(subMs)
	if !ok || ms2 != 1 {
		t.Fatalf("expected 1ms for sub-ms ping output, got ms=%d ok=%v", ms2, ok)
	}
	if _, ok := ParsePingRTTMS("invalid output"); ok {
		t.Fatal("expected invalid output to fail")
	}
}

func TestDryRunProber(t *testing.T) {
	ms, ok := (DryRunProber{}).ProbeHostMS(context.Background(), "10.66.0.2")
	if !ok || ms <= 0 {
		t.Fatalf("expected positive simulated latency, got ms=%d ok=%v", ms, ok)
	}
}

func TestStartUDPEcho(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	closer, port, err := StartUDPEcho(ctx, "127.0.0.1:0", nil)
	if err != nil {
		t.Fatalf("StartUDPEcho: %v", err)
	}
	defer closer.Close()
	if port == 0 {
		t.Fatal("expected non-zero assigned UDP echo port")
	}

	conn, err := net.DialUDP("udp4", nil, &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: int(port)})
	if err != nil {
		t.Fatalf("DialUDP: %v", err)
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(2 * time.Second))
	if _, err := conn.Write([]byte("DWRPROBE:abc123")); err != nil {
		t.Fatalf("Write: %v", err)
	}
	buf := make([]byte, 64)
	n, err := conn.Read(buf)
	if err != nil {
		t.Fatalf("Read: %v", err)
	}
	if string(buf[:n]) != "DWRPONG:abc123" {
		t.Fatalf("expected DWRPONG:abc123, got %q", string(buf[:n]))
	}
}

func TestStartTCPEcho(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	closer, port, err := StartTCPEcho(ctx, "127.0.0.1:0", nil)
	if err != nil {
		t.Fatalf("StartTCPEcho: %v", err)
	}
	defer closer.Close()
	if port == 0 {
		t.Fatal("expected non-zero assigned TCP echo port")
	}

	conn, err := net.DialTCP("tcp4", nil, &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1), Port: int(port)})
	if err != nil {
		t.Fatalf("DialTCP: %v", err)
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(2 * time.Second))
	if _, err := conn.Write([]byte("DWRPROBE:tcp456\n")); err != nil {
		t.Fatalf("Write: %v", err)
	}
	buf := make([]byte, 64)
	n, err := conn.Read(buf)
	if err != nil {
		t.Fatalf("Read: %v", err)
	}
	if string(buf[:n]) != "DWRPONG:tcp456\n" {
		t.Fatalf("expected DWRPONG:tcp456\\n, got %q", string(buf[:n]))
	}
}
