package traffic

import (
	"context"
	"fmt"
	"sync/atomic"
	"testing"
	"time"
)

func TestReadProcNetDevAndVNStatJSON(t *testing.T) {
	procSample := `Inter-|   Receive                                                |  Transmit
 face |bytes    packets errs drop fifo frame compressed multicast|bytes    packets errs drop fifo colls carrier compressed
    lo:   10000     100    0    0    0     0          0         0    10000     100    0    0    0     0       0          0
  eth0: 1234567   10000    0    0    0     0          0         0  7654321   20000    0    0    0     0       0          0
`
	rx, tx, ok := ReadProcNetDev([]byte(procSample), "eth0")
	if !ok || rx != 1234567 || tx != 7654321 {
		t.Fatalf("unexpected ReadProcNetDev output: ok=%v rx=%d tx=%d", ok, rx, tx)
	}

	vnV2 := `{"jsonversion":"2","interfaces":[{"name":"eth0","traffic":{"day":[{"date":{"year":2026,"month":12,"day":2},"rx":1000,"tx":2000}],"month":[{"date":{"year":2026,"month":12},"rx":50000,"tx":60000}]}}]}`
	u2, ok := ParseVNStatJSON([]byte(vnV2), "eth0", "2026-12-02", "2026-12")
	if !ok || u2.DayRx != 1000 || u2.MonthTx != 60000 {
		t.Fatalf("unexpected vnstat v2 parse: ok=%v %+v", ok, u2)
	}

	vnV1 := `{"jsonversion":"1","interfaces":[{"id":"eth0","traffic":{"days":[{"date":{"year":2026,"month":12,"day":2},"rx":2,"tx":3}],"months":[{"date":{"year":2026,"month":12},"rx":10,"tx":20}]}}]}`
	u1, ok := ParseVNStatJSON([]byte(vnV1), "eth0", "2026-12-02", "2026-12")
	if !ok || u1.DayRx != 2048 || u1.MonthTx != 20*1024 {
		t.Fatalf("unexpected vnstat v1 KiB parse: ok=%v %+v", ok, u1)
	}
}

func TestTrackerProcLimitAndReset(t *testing.T) {
	var rx atomic.Uint64
	var tx atomic.Uint64
	rx.Store(1000)
	tx.Store(1000)

	tr, err := New(Config{
		Mode:              ModeProc,
		Interface:         "eth0",
		StateDir:          t.TempDir(),
		IdentityKey:       "relay-test",
		MonthlyLimitBytes: 5000,
		ProcReader: func() ([]byte, error) {
			return []byte(fmt.Sprintf("  eth0: %d 1 0 0 0 0 0 0 %d 1 0 0 0 0 0 0\n", rx.Load(), tx.Load())), nil
		},
	})
	if err != nil {
		t.Fatalf("New tracker: %v", err)
	}

	t0 := time.Date(2026, 12, 2, 10, 0, 0, 0, time.Local)
	s0 := tr.Sample(context.Background(), t0)
	if s0.Exceeded || s0.MonthRxBytes+s0.MonthTxBytes != 0 {
		t.Fatalf("initial baseline sample should start at 0 counted bytes, got %+v", s0)
	}

	// Simulate +3000 rx, +3000 tx over 10s -> 6000 bytes >= 5000 limit!
	rx.Store(4000)
	tx.Store(4000)
	s1 := tr.Sample(context.Background(), t0.Add(10*time.Second))
	if !s1.Exceeded {
		t.Fatalf("expected traffic limit exceeded at 6000 bytes, got %+v", s1)
	}
	if s1.RxRateBps != 300 || s1.TxRateBps != 300 {
		t.Fatalf("expected 300 B/s rates, got rx=%d tx=%d", s1.RxRateBps, s1.TxRateBps)
	}

	// Apply reset from control plane -> must clear month usage immediately.
	if !tr.ApplyReset(context.Background(), 1, t0.Add(12*time.Second)) {
		t.Fatalf("expected ApplyReset(1) to return true")
	}
	if tr.ApplyReset(context.Background(), 1, t0.Add(13*time.Second)) {
		t.Fatalf("duplicate ApplyReset(1) must be ignored")
	}

	s2 := tr.Sample(context.Background(), t0.Add(15*time.Second))
	if s2.Exceeded || s2.MonthRxBytes != 0 || s2.MonthTxBytes != 0 {
		t.Fatalf("expected zeroed month counters after reset, got %+v", s2)
	}

	// Next day rollover clears day bytes cleanly while preserving month bytes.
	rx.Store(4500)
	sSameDay := tr.Sample(context.Background(), t0.Add(20*time.Second))
	if sSameDay.DayRxBytes != 500 || sSameDay.MonthRxBytes != 500 {
		t.Fatalf("expected 500 bytes before day rollover, got %+v", sSameDay)
	}
	sNextDay := tr.Sample(context.Background(), t0.Add(24*time.Hour))
	if sNextDay.DayRxBytes != 0 || sNextDay.MonthRxBytes != 500 {
		t.Fatalf("expected day rollover to clear DayRxBytes and retain MonthRxBytes, got %+v", sNextDay)
	}
}

func TestTrackerVNStatOffsetReset(t *testing.T) {
	var vnMonthRx atomic.Uint64
	vnMonthRx.Store(10000)

	tr, err := New(Config{
		Mode:              ModeAuto,
		Interface:         "eth0",
		MonthlyLimitBytes: 5000,
		ProcReader:        func() ([]byte, error) { return []byte(""), nil },
		VNStatRunner: func(_ context.Context, _ string) ([]byte, error) {
			return []byte(fmt.Sprintf(`{"jsonversion":"2","interfaces":[{"name":"eth0","traffic":{"day":[{"date":{"year":2026,"month":12,"day":2},"rx":%d,"tx":0}],"month":[{"date":{"year":2026,"month":12},"rx":%d,"tx":0}]}}]}`, vnMonthRx.Load(), vnMonthRx.Load())), nil
		},
	})
	if err != nil {
		t.Fatalf("New tracker: %v", err)
	}

	t0 := time.Date(2026, 12, 2, 12, 0, 0, 0, time.Local)
	s0 := tr.Sample(context.Background(), t0)
	if !s0.Exceeded || s0.Source != ModeVNStat {
		t.Fatalf("expected vnstat exceeded initially, got %+v", s0)
	}

	tr.ApplyReset(context.Background(), 2, t0.Add(time.Second))
	s1 := tr.Sample(context.Background(), t0.Add(2*time.Second))
	if s1.Exceeded || s1.MonthRxBytes != 0 {
		t.Fatalf("expected 0 post-reset vnstat usage, got %+v", s1)
	}

	// Add 2000 more bytes after reset -> counted = 2000 < 5000.
	vnMonthRx.Store(12000)
	s2 := tr.Sample(context.Background(), t0.Add(20*time.Second))
	if s2.Exceeded || s2.MonthRxBytes != 2000 {
		t.Fatalf("expected 2000 post-reset bytes, got %+v", s2)
	}
}
