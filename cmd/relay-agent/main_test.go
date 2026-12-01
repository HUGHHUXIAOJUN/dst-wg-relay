package main

import "testing"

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
