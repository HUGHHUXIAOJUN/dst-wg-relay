// Package traffic measures relay interface throughput and enforces monthly byte caps
// using Linux /proc/net/dev (zero-dependency) and optional vnstat integration.
package traffic

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"time"

	"dst-wg-relay/internal/pkg/proto"
)

const (
	ModeAuto   = "auto"
	ModeProc   = "proc"
	ModeVNStat = "vnstat"
	ModeOff    = "off"
)

// NormalizeMode validates and normalizes --traffic-mode flag values.
func NormalizeMode(raw string) (string, error) {
	v := strings.ToLower(strings.TrimSpace(raw))
	if v == "" {
		return ModeAuto, nil
	}
	switch v {
	case ModeAuto, ModeProc, ModeVNStat, ModeOff:
		return v, nil
	default:
		return "", fmt.Errorf("invalid traffic mode %q (want auto, proc, vnstat, or off)", raw)
	}
}

// Config configures interface byte accounting and optional monthly quota enforcement.
type Config struct {
	Mode              string
	Interface         string
	StateDir          string
	IdentityKey       string
	MonthlyLimitBytes uint64
	ProcReader        func() ([]byte, error)
	VNStatRunner      func(ctx context.Context, iface string) ([]byte, error)
	Logger            *slog.Logger
}

type persistedState struct {
	Month               string `json:"month"`
	Day                 string `json:"day"`
	Interface           string `json:"interface"`
	HasLastRaw          bool   `json:"has_last_raw"`
	LastRawRx           uint64 `json:"last_raw_rx"`
	LastRawTx           uint64 `json:"last_raw_tx"`
	DayRxBytes          uint64 `json:"day_rx_bytes"`
	DayTxBytes          uint64 `json:"day_tx_bytes"`
	MonthRxBytes        uint64 `json:"month_rx_bytes"`
	MonthTxBytes        uint64 `json:"month_tx_bytes"`
	VNStatDayRxOffset   uint64 `json:"vnstat_day_rx_offset,omitempty"`
	VNStatDayTxOffset   uint64 `json:"vnstat_day_tx_offset,omitempty"`
	VNStatMonthRxOffset uint64 `json:"vnstat_month_rx_offset,omitempty"`
	VNStatMonthTxOffset uint64 `json:"vnstat_month_tx_offset,omitempty"`
	ResetSeq            uint64 `json:"reset_seq,omitempty"`
}

// Tracker maintains cumulative daily/monthly traffic counters and instantaneous rates.
type Tracker struct {
	mu           sync.Mutex
	mode         string
	iface        string
	statePath    string
	limitBytes   uint64
	procReader   func() ([]byte, error)
	vnstatRunner func(ctx context.Context, iface string) ([]byte, error)
	logger       *slog.Logger

	state             persistedState
	lastSampleAt      time.Time
	lastSaveAt        time.Time
	lastVNStatFetchAt time.Time
	vnstatCachedOK    bool
	vnstatRaw         vnstatUsage
	vnstatWarned      bool
}

type vnstatUsage struct {
	DayRx   uint64
	DayTx   uint64
	MonthRx uint64
	MonthTx uint64
}

// New constructs a traffic Tracker loading any previously persisted usage from StateDir.
func New(cfg Config) (*Tracker, error) {
	mode, err := NormalizeMode(cfg.Mode)
	if err != nil {
		return nil, err
	}
	iface := strings.TrimSpace(cfg.Interface)
	if iface == "" {
		iface = "eth0"
	}
	procReader := cfg.ProcReader
	if procReader == nil {
		procReader = func() ([]byte, error) {
			return os.ReadFile("/proc/net/dev")
		}
	}
	vnstatRunner := cfg.VNStatRunner
	if vnstatRunner == nil {
		vnstatRunner = runVNStatJSON
	}

	var statePath string
	if strings.TrimSpace(cfg.StateDir) != "" {
		key := sanitizeKey(cfg.IdentityKey)
		if key == "" {
			key = "default"
		}
		statePath = filepath.Join(cfg.StateDir, "traffic-"+key+".json")
	}

	t := &Tracker{
		mode:         mode,
		iface:        iface,
		statePath:    statePath,
		limitBytes:   cfg.MonthlyLimitBytes,
		procReader:   procReader,
		vnstatRunner: vnstatRunner,
		logger:       cfg.Logger,
		state: persistedState{
			Interface: iface,
		},
	}
	t.loadState()
	return t, nil
}

// ResetSeq returns the latest applied traffic reset sequence number.
func (t *Tracker) ResetSeq() uint64 {
	t.mu.Lock()
	defer t.mu.Unlock()
	return t.state.ResetSeq
}

// Sample reads live interface counters, rolls day/month totals, checks quota limits,
// and returns the latest traffic telemetry snapshot.
func (t *Tracker) Sample(ctx context.Context, now time.Time) proto.NodeTrafficStats {
	t.mu.Lock()
	defer t.mu.Unlock()

	nowLocal := now.Local()
	dayKey := nowLocal.Format("2006-01-02")
	monthKey := nowLocal.Format("2006-01")
	rolled := t.rolloverLocked(dayKey, monthKey)

	if t.mode == ModeOff {
		return proto.NodeTrafficStats{
			Source:     ModeOff,
			Interface:  t.iface,
			Month:      monthKey,
			Day:        dayKey,
			LimitBytes: t.limitBytes,
			Exceeded:   false,
			UpdatedAt:  now.UTC(),
		}
	}

	var rxRateBps, txRateBps uint64
	if rawProc, err := t.procReader(); err == nil {
		if rawRx, rawTx, ok := ReadProcNetDev(rawProc, t.iface); ok {
			var dRx, dTx uint64
			if t.state.HasLastRaw && t.state.Interface == t.iface {
				if rawRx >= t.state.LastRawRx {
					dRx = rawRx - t.state.LastRawRx
				} else {
					dRx = rawRx
				}
				if rawTx >= t.state.LastRawTx {
					dTx = rawTx - t.state.LastRawTx
				} else {
					dTx = rawTx
				}
				if !t.lastSampleAt.IsZero() {
					elapsed := now.Sub(t.lastSampleAt).Seconds()
					if elapsed >= 0.5 {
						rxRateBps = uint64(float64(dRx) / elapsed)
						txRateBps = uint64(float64(dTx) / elapsed)
					}
				}
			}
			t.state.HasLastRaw = true
			t.state.Interface = t.iface
			t.state.LastRawRx = rawRx
			t.state.LastRawTx = rawTx
			t.state.DayRxBytes += dRx
			t.state.DayTxBytes += dTx
			t.state.MonthRxBytes += dRx
			t.state.MonthTxBytes += dTx
			t.lastSampleAt = now
		}
	}

	activeSource := ModeProc
	dayRx, dayTx := t.state.DayRxBytes, t.state.DayTxBytes
	monthRx, monthTx := t.state.MonthRxBytes, t.state.MonthTxBytes

	if t.mode == ModeVNStat || t.mode == ModeAuto {
		if usage, ok := t.sampleVNStatLocked(ctx, now, dayKey, monthKey); ok {
			activeSource = ModeVNStat
			dayRx = subClamp(usage.DayRx, t.state.VNStatDayRxOffset)
			dayTx = subClamp(usage.DayTx, t.state.VNStatDayTxOffset)
			monthRx = subClamp(usage.MonthRx, t.state.VNStatMonthRxOffset)
			monthTx = subClamp(usage.MonthTx, t.state.VNStatMonthTxOffset)
		}
	}

	exceeded := t.limitBytes > 0 && (monthRx+monthTx) >= t.limitBytes

	if rolled || t.lastSaveAt.IsZero() || now.Sub(t.lastSaveAt) >= 30*time.Second {
		t.saveStateLocked()
		t.lastSaveAt = now
	}

	return proto.NodeTrafficStats{
		Source:       activeSource,
		Interface:    t.iface,
		Month:        monthKey,
		Day:          dayKey,
		RxRateBps:    rxRateBps,
		TxRateBps:    txRateBps,
		DayRxBytes:   dayRx,
		DayTxBytes:   dayTx,
		MonthRxBytes: monthRx,
		MonthTxBytes: monthTx,
		LimitBytes:   t.limitBytes,
		Exceeded:     exceeded,
		UpdatedAt:    now.UTC(),
	}
}

// ApplyReset zeroes the counted monthly/daily quota (recording baseline offsets for vnstat)
// when resetSeq exceeds the previously applied reset sequence.
func (t *Tracker) ApplyReset(ctx context.Context, resetSeq uint64, now time.Time) bool {
	t.mu.Lock()
	defer t.mu.Unlock()

	if resetSeq == 0 || resetSeq <= t.state.ResetSeq {
		return false
	}

	nowLocal := now.Local()
	dayKey := nowLocal.Format("2006-01-02")
	monthKey := nowLocal.Format("2006-01")
	t.state.Day = dayKey
	t.state.Month = monthKey
	t.state.DayRxBytes = 0
	t.state.DayTxBytes = 0
	t.state.MonthRxBytes = 0
	t.state.MonthTxBytes = 0

	if t.mode == ModeVNStat || t.mode == ModeAuto {
		// Force a fresh vnstat snapshot so baseline offsets capture all prior traffic accurately.
		t.lastVNStatFetchAt = time.Time{}
		if usage, ok := t.sampleVNStatLocked(ctx, now, dayKey, monthKey); ok {
			t.state.VNStatDayRxOffset = usage.DayRx
			t.state.VNStatDayTxOffset = usage.DayTx
			t.state.VNStatMonthRxOffset = usage.MonthRx
			t.state.VNStatMonthTxOffset = usage.MonthTx
		}
	}

	t.state.ResetSeq = resetSeq
	t.saveStateLocked()
	t.lastSaveAt = now
	return true
}

func (t *Tracker) rolloverLocked(dayKey, monthKey string) bool {
	changed := false
	if t.state.Day != "" && t.state.Day != dayKey {
		t.state.DayRxBytes = 0
		t.state.DayTxBytes = 0
		t.state.VNStatDayRxOffset = 0
		t.state.VNStatDayTxOffset = 0
		changed = true
	}
	if t.state.Month != "" && t.state.Month != monthKey {
		t.state.MonthRxBytes = 0
		t.state.MonthTxBytes = 0
		t.state.VNStatMonthRxOffset = 0
		t.state.VNStatMonthTxOffset = 0
		changed = true
	}
	t.state.Day = dayKey
	t.state.Month = monthKey
	return changed
}

func (t *Tracker) sampleVNStatLocked(ctx context.Context, now time.Time, dayKey, monthKey string) (vnstatUsage, bool) {
	if !t.lastVNStatFetchAt.IsZero() && now.Sub(t.lastVNStatFetchAt) < 15*time.Second {
		return t.vnstatRaw, t.vnstatCachedOK
	}
	t.lastVNStatFetchAt = now
	raw, err := t.vnstatRunner(ctx, t.iface)
	if err != nil {
		if t.mode == ModeVNStat && !t.vnstatWarned && t.logger != nil {
			t.vnstatWarned = true
			t.logger.Warn("vnstat query failed, falling back to /proc/net/dev", "iface", t.iface, "err", err)
		}
		t.vnstatCachedOK = false
		return vnstatUsage{}, false
	}
	usage, ok := ParseVNStatJSON(raw, t.iface, dayKey, monthKey)
	if !ok {
		if t.mode == ModeVNStat && !t.vnstatWarned && t.logger != nil {
			t.vnstatWarned = true
			t.logger.Warn("vnstat json parse returned no matching interface data; using /proc/net/dev", "iface", t.iface)
		}
		t.vnstatCachedOK = false
		return vnstatUsage{}, false
	}
	t.vnstatWarned = false
	t.vnstatCachedOK = true
	t.vnstatRaw = usage
	return usage, true
}

func (t *Tracker) loadState() {
	if t.statePath == "" {
		return
	}
	raw, err := os.ReadFile(t.statePath)
	if err != nil {
		return
	}
	var st persistedState
	if err := json.Unmarshal(raw, &st); err == nil {
		if st.Interface == "" {
			st.Interface = t.iface
		}
		t.state = st
	}
}

func (t *Tracker) saveStateLocked() {
	if t.statePath == "" {
		return
	}
	dir := filepath.Dir(t.statePath)
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return
	}
	raw, err := json.MarshalIndent(t.state, "", "  ")
	if err != nil {
		return
	}
	tmp, err := os.CreateTemp(dir, ".traffic-*.tmp")
	if err != nil {
		return
	}
	tmpPath := tmp.Name()
	if _, err := tmp.Write(raw); err != nil {
		_ = tmp.Close()
		_ = os.Remove(tmpPath)
		return
	}
	_ = tmp.Close()
	if err := os.Rename(tmpPath, t.statePath); err != nil {
		_ = os.Remove(tmpPath)
	}
}

// ReadProcNetDev extracts rx and tx byte counters for iface from /proc/net/dev content.
func ReadProcNetDev(raw []byte, iface string) (rxBytes, txBytes uint64, ok bool) {
	scanner := bufio.NewScanner(bytes.NewReader(raw))
	for scanner.Scan() {
		line := strings.TrimSpace(scanner.Text())
		colon := strings.IndexByte(line, ':')
		if colon < 0 {
			continue
		}
		name := strings.TrimSpace(line[:colon])
		if name != iface {
			continue
		}
		fields := strings.Fields(line[colon+1:])
		if len(fields) < 9 {
			return 0, 0, false
		}
		rx, err1 := strconv.ParseUint(fields[0], 10, 64)
		tx, err2 := strconv.ParseUint(fields[8], 10, 64)
		if err1 != nil || err2 != nil {
			return 0, 0, false
		}
		return rx, tx, true
	}
	return 0, 0, false
}

// ParseVNStatJSON parses `vnstat --json` (both v1 KiB format and v2 byte format)
// and extracts cumulative bytes for the given day ("YYYY-MM-DD") and month ("YYYY-MM").
func ParseVNStatJSON(raw []byte, iface, dayKey, monthKey string) (vnstatUsage, bool) {
	var doc struct {
		JSONVersion string `json:"jsonversion"`
		Interfaces  []struct {
			ID      string `json:"id"`
			Name    string `json:"name"`
			Nick    string `json:"nick"`
			Traffic struct {
				Day []struct {
					Date struct {
						Year  int `json:"year"`
						Month int `json:"month"`
						Day   int `json:"day"`
					} `json:"date"`
					Rx uint64 `json:"rx"`
					Tx uint64 `json:"tx"`
				} `json:"day"`
				Days []struct {
					Date struct {
						Year  int `json:"year"`
						Month int `json:"month"`
						Day   int `json:"day"`
					} `json:"date"`
					Rx uint64 `json:"rx"`
					Tx uint64 `json:"tx"`
				} `json:"days"`
				Month []struct {
					Date struct {
						Year  int `json:"year"`
						Month int `json:"month"`
					} `json:"date"`
					Rx uint64 `json:"rx"`
					Tx uint64 `json:"tx"`
				} `json:"month"`
				Months []struct {
					Date struct {
						Year  int `json:"year"`
						Month int `json:"month"`
					} `json:"date"`
					Rx uint64 `json:"rx"`
					Tx uint64 `json:"tx"`
				} `json:"months"`
			} `json:"traffic"`
		} `json:"interfaces"`
	}
	if err := json.Unmarshal(raw, &doc); err != nil || len(doc.Interfaces) == 0 {
		return vnstatUsage{}, false
	}

	unitMul := uint64(1)
	if doc.JSONVersion == "1" {
		unitMul = 1024
	}

	targetIdx := -1
	for i, ifc := range doc.Interfaces {
		if ifc.Name == iface || ifc.ID == iface || ifc.Nick == iface {
			targetIdx = i
			break
		}
	}
	if targetIdx < 0 {
		targetIdx = 0
	}
	ifc := doc.Interfaces[targetIdx]

	var usage vnstatUsage
	found := false
	for _, d := range ifc.Traffic.Day {
		key := fmt.Sprintf("%04d-%02d-%02d", d.Date.Year, d.Date.Month, d.Date.Day)
		if key == dayKey {
			usage.DayRx = d.Rx * unitMul
			usage.DayTx = d.Tx * unitMul
			found = true
		}
	}
	for _, d := range ifc.Traffic.Days {
		key := fmt.Sprintf("%04d-%02d-%02d", d.Date.Year, d.Date.Month, d.Date.Day)
		if key == dayKey {
			usage.DayRx = d.Rx * unitMul
			usage.DayTx = d.Tx * unitMul
			found = true
		}
	}
	for _, m := range ifc.Traffic.Month {
		key := fmt.Sprintf("%04d-%02d", m.Date.Year, m.Date.Month)
		if key == monthKey {
			usage.MonthRx = m.Rx * unitMul
			usage.MonthTx = m.Tx * unitMul
			found = true
		}
	}
	for _, m := range ifc.Traffic.Months {
		key := fmt.Sprintf("%04d-%02d", m.Date.Year, m.Date.Month)
		if key == monthKey {
			usage.MonthRx = m.Rx * unitMul
			usage.MonthTx = m.Tx * unitMul
			found = true
		}
	}
	return usage, found
}

func runVNStatJSON(ctx context.Context, iface string) ([]byte, error) {
	cctx, cancel := context.WithTimeout(ctx, 2*time.Second)
	defer cancel()
	out, err := exec.CommandContext(cctx, "vnstat", "-i", iface, "--json").Output()
	if err == nil {
		return out, nil
	}
	var exitErr *exec.ExitError
	if errors.As(err, &exitErr) {
		return nil, fmt.Errorf("vnstat exit %d: %s", exitErr.ExitCode(), strings.TrimSpace(string(exitErr.Stderr)))
	}
	return nil, err
}

func subClamp(val, offset uint64) uint64 {
	if val <= offset {
		return 0
	}
	return val - offset
}

func sanitizeKey(v string) string {
	v = strings.TrimSpace(v)
	var b strings.Builder
	for i := 0; i < len(v); i++ {
		c := v[i]
		if (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') || c == '-' || c == '_' {
			b.WriteByte(c)
		} else {
			b.WriteByte('_')
		}
	}
	return b.String()
}
