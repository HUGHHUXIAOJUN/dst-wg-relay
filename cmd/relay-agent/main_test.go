package main

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"sync"
	"testing"
	"time"

	"dst-wg-relay/internal/pkg/identity"
	"dst-wg-relay/internal/pkg/proto"
)

func TestInstanceIsolationHelpers(t *testing.T) {
	app, svc := resolveInstanceNames("")
	if app != "relay-agent" || svc != "dst-wg-relay-agent" {
		t.Fatalf("default names mismatch: app=%q svc=%q", app, svc)
	}

	app, svc = resolveInstanceNames(" panel 2 ")
	if app != "relay-agent-panel-2" || svc != "dst-wg-relay-agent-panel-2" {
		t.Fatalf("instance names mismatch: app=%q svc=%q", app, svc)
	}

	if got := resolveNFTTable("", "", "wg0"); got != "dst_relay" {
		t.Fatalf("default wg0 table mismatch: %q", got)
	}
	if got := resolveNFTTable("", "", "wg1"); got != "dst_relay_wg1" {
		t.Fatalf("wg1 table mismatch: %q", got)
	}
	if got := resolveNFTTable("", "panel-2", "wg0"); got != "dst_relay_panel_2" {
		t.Fatalf("instance table mismatch: %q", got)
	}
	if got := resolveNFTTable("custom-tbl", "panel-2", "wg1"); got != "custom_tbl" {
		t.Fatalf("explicit table mismatch: %q", got)
	}

	if got := relayIdentityKey("", "hk-01"); got != "hk-01" {
		t.Fatalf("default identity key mismatch: %q", got)
	}
	if got := relayIdentityKey("panel2", "hk-01"); got != "panel2-hk-01" {
		t.Fatalf("instance identity key mismatch: %q", got)
	}
}

func TestExtractInstanceFlag(t *testing.T) {
	cases := []struct {
		args  []string
		want  string
		found bool
	}{
		{[]string{"--control", "http://x", "--instance", "p2"}, "p2", true},
		{[]string{"--instance=p3", "--private"}, "p3", true},
		{[]string{"-instance", "p4"}, "p4", true},
		{[]string{"-instance=p5"}, "p5", true},
		{[]string{"--control", "http://x", "--", "--instance", "ignored"}, "", false},
		{[]string{"--control", "http://x"}, "", false},
	}
	for _, tc := range cases {
		got, found := extractInstanceFlag(tc.args)
		if got != tc.want || found != tc.found {
			t.Fatalf("extractInstanceFlag(%v) = (%q, %v), want (%q, %v)", tc.args, got, found, tc.want, tc.found)
		}
	}
}

func TestParseIdleTimeoutAndMonthlyLimit(t *testing.T) {
	for _, never := range []string{"", "never", "forever", "0", "off", "NEVER"} {
		d, err := parseIdleTimeout(never)
		if err != nil || d != 0 {
			t.Fatalf("parseIdleTimeout(%q) = (%v, %v), want (0, nil)", never, d, err)
		}
	}
	d, err := parseIdleTimeout("10m")
	if err != nil || d != 10*time.Minute {
		t.Fatalf("parseIdleTimeout(10m) = (%v, %v)", d, err)
	}
	if _, err := parseIdleTimeout("-5m"); err == nil {
		t.Fatalf("expected error for negative idle timeout")
	}

	if b, err := monthlyLimitBytesFromGB(0); err != nil || b != 0 {
		t.Fatalf("expected 0 limit, got %d err=%v", b, err)
	}
	if b, err := monthlyLimitBytesFromGB(1.5); err != nil || b != 1610612736 {
		t.Fatalf("expected 1.5 GiB = 1610612736, got %d err=%v", b, err)
	}
	if _, err := monthlyLimitBytesFromGB(-1); err == nil {
		t.Fatalf("expected error for negative monthly limit")
	}
}

func TestSplitFlagsAndResolveRuntime(t *testing.T) {
	fArgs, pArgs := splitFlagsAndPositionals(
		[]string{"tun_1", "--instance", "p2", "tun_2", "--all"},
		map[string]bool{"instance": true},
	)
	if len(fArgs) != 3 || fArgs[0] != "--instance" || fArgs[1] != "p2" || fArgs[2] != "--all" {
		t.Fatalf("unexpected flagArgs: %v", fArgs)
	}
	if len(pArgs) != 2 || pArgs[0] != "tun_1" || pArgs[1] != "tun_2" {
		t.Fatalf("unexpected posArgs: %v", pArgs)
	}

	dir := t.TempDir()
	appName, _ := resolveInstanceNames("p2")
	rid, err := identity.LoadOrCreateRelay(dir, relayIdentityKey("p2", "node-p2"))
	if err != nil {
		t.Fatal(err)
	}
	if err := identity.SaveRelayRuntime(dir, appName, identity.RelayRuntime{
		NodeID:     "node-p2",
		ControlURL: "https://ctrl.example.com",
		InstanceID: "inst_2",
		Instance:   "p2",
	}); err != nil {
		t.Fatal(err)
	}

	target, pos, err := resolveRelayCLITarget([]string{"tun_abc", "--state-dir", dir, "--instance", "p2"}, nil, nil)
	if err != nil {
		t.Fatalf("resolveRelayCLITarget: %v", err)
	}
	if target.ControlURL != "https://ctrl.example.com" || target.NodeID != "node-p2" || target.NodeToken != rid.NodeToken {
		t.Fatalf("unexpected resolved target: %+v", target)
	}
	if len(pos) != 1 || pos[0] != "tun_abc" {
		t.Fatalf("unexpected positionals: %v", pos)
	}
}

func TestExecuteReleaseAndKickCommands(t *testing.T) {
	var mu sync.Mutex
	var events []string

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		defer mu.Unlock()
		switch {
		case r.Method == http.MethodGet && r.URL.Path == "/api/v1/nodes/n1/snapshot":
			if r.Header.Get("X-Node-Token") != "ntk_1" {
				w.WriteHeader(http.StatusUnauthorized)
				return
			}
			_ = json.NewEncoder(w).Encode(proto.NodeSnapshotResponse{
				Tunnels: []proto.TunnelLease{{ID: "tun_a"}, {ID: "tun_b"}},
			})
		case r.Method == http.MethodDelete && (r.URL.Path == "/api/v1/tunnels/tun_a" || r.URL.Path == "/api/v1/tunnels/tun_b"):
			if r.Header.Get("X-Node-Token") != "ntk_1" {
				w.WriteHeader(http.StatusForbidden)
				return
			}
			events = append(events, "kick:"+r.URL.Path)
			_ = json.NewEncoder(w).Encode(map[string]string{"released": r.URL.Path})
		case r.Method == http.MethodDelete && r.URL.Path == "/api/v1/nodes/n1":
			if r.Header.Get("X-Relay-Graceful") != "" {
				t.Fatalf("cli release must not send X-Relay-Graceful")
			}
			events = append(events, "release:n1")
			_ = json.NewEncoder(w).Encode(map[string]any{"deleted_node": "n1", "kicked_tunnels": 2})
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer srv.Close()

	target := cliTarget{ControlURL: srv.URL, NodeID: "n1", NodeToken: "ntk_1"}
	kicked, err := executeKickTunnels(srv.Client(), target, nil, true)
	if err != nil || len(kicked) != 2 {
		t.Fatalf("executeKickTunnels --all failed: kicked=%v err=%v", kicked, err)
	}
	res, err := executeReleaseNode(srv.Client(), target)
	if err != nil || res.KickedTunnels != 2 {
		t.Fatalf("executeReleaseNode failed: res=%+v err=%v", res, err)
	}

	mu.Lock()
	defer mu.Unlock()
	if len(events) != 3 {
		t.Fatalf("expected 3 events (2 kicks + 1 release), got %v", events)
	}
}
