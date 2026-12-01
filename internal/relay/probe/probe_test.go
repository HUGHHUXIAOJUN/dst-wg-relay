package probe

import (
	"context"
	"testing"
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
