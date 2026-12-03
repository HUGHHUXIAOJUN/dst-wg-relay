package svcctl

import (
	"context"
	"strings"
	"testing"
)

func TestRenderSystemdUnitAndWindowsRunCommand(t *testing.T) {
	unit := RenderSystemdUnit(Spec{
		Name:        RelayServiceName,
		Description: "dst-wg-relay agent",
		ExecPath:    "/opt/dst-wg-relay/relay-agent",
		Args:        []string{"run", "--node-id", "hk 01", "--private"},
		WorkDir:     "/opt/dst-wg-relay",
		Env: map[string]string{
			"DWR_STATE_DIR": "/custom/state dir",
			"DWR_CONFIG":    "/etc/dst-wg-relay/relay-agent.json",
		},
	})
	for _, want := range []string{
		"Description=dst-wg-relay agent",
		"WorkingDirectory=/opt/dst-wg-relay",
		"Environment=DWR_CONFIG=/etc/dst-wg-relay/relay-agent.json",
		`Environment="DWR_STATE_DIR=/custom/state dir"`,
		`ExecStart=/opt/dst-wg-relay/relay-agent run --node-id "hk 01" --private`,
		"Restart=on-failure",
	} {
		if !strings.Contains(unit, want) {
			t.Fatalf("unit missing %q:\n%s", want, unit)
		}
	}

	winCmd := RenderWindowsRunCommand(`C:\Program Files\dst-wg-relay\host-client.exe`, []string{"run", "--game", "dst"})
	wantWin := `"C:\Program Files\dst-wg-relay\host-client.exe" run --game dst`
	if winCmd != wantWin {
		t.Fatalf("unexpected Windows command: got %q, want %q", winCmd, wantWin)
	}
}

func TestCollectServiceEnvAndInspectRuntime(t *testing.T) {
	t.Setenv("DWR_STATE_DIR", "/var/lib/custom-dwr")
	t.Setenv("DWR_CONFIG", "/etc/custom.json")

	env := CollectServiceEnv([]string{"--control", "http://x", "--config=/cli.json"}, map[string]string{
		"state-dir": "DWR_STATE_DIR",
		"config":    "DWR_CONFIG",
	})
	if len(env) != 1 || env["DWR_STATE_DIR"] != "/var/lib/custom-dwr" {
		t.Fatalf("unexpected collected service env: %#v", env)
	}

	gotArgs := AppendMissingEnvFlags([]string{"run", "--config=/cli.json"}, map[string]string{
		"state-dir": "DWR_STATE_DIR",
		"config":    "DWR_CONFIG",
	})
	wantArgs := []string{"run", "--config=/cli.json", "--state-dir", "/var/lib/custom-dwr"}
	if len(gotArgs) != len(wantArgs) {
		t.Fatalf("AppendMissingEnvFlags mismatch: got %v, want %v", gotArgs, wantArgs)
	}
	for i := range wantArgs {
		if gotArgs[i] != wantArgs[i] {
			t.Fatalf("AppendMissingEnvFlags[%d]=%q, want %q (all=%v)", i, gotArgs[i], wantArgs[i], gotArgs)
		}
	}

	if err := validateWindowsAutostartSpec(Spec{Env: map[string]string{"DWR_STATE_DIR": `C:\dwr`}}); err == nil {
		t.Fatal("expected Windows autostart validation to reject non-empty Spec.Env rather than silently dropping it")
	}

	dir := t.TempDir()
	// Missing endpoint + inactive systemd -> running=false
	out, live, err := inspectRuntimeWith(dir, "relay-agent", RelayServiceName,
		func(string) bool { return true },
		func(string) bool { return false },
		"linux", 0,
	)
	if err != nil || live || out["running"] != false || out["state_dir"] != dir {
		t.Fatalf("unexpected inactive inspect result: out=%#v live=%v err=%v", out, live, err)
	}

	// Missing endpoint + active systemd as non-root -> running=true with sudo hint
	out, live, err = inspectRuntimeWith(dir, "relay-agent", RelayServiceName,
		func(string) bool { return true },
		func(string) bool { return true },
		"linux", 1000,
	)
	if err != nil || live || out["running"] != true || out["systemd_active"] != true {
		t.Fatalf("unexpected non-root systemd active result: out=%#v live=%v err=%v", out, live, err)
	}
	if note, _ := out["note"].(string); !strings.Contains(note, "sudo") {
		t.Fatalf("expected sudo hint in note, got %#v", out["note"])
	}

	// Missing endpoint + active systemd as root -> running=true with state_dir mismatch hint
	out, live, err = inspectRuntimeWith(dir, "relay-agent", RelayServiceName,
		func(string) bool { return true },
		func(string) bool { return true },
		"linux", 0,
	)
	if err != nil || live || out["running"] != true || out["systemd_active"] != true {
		t.Fatalf("unexpected root systemd active result: out=%#v live=%v err=%v", out, live, err)
	}
	if note, _ := out["note"].(string); !strings.Contains(note, "state_dir") {
		t.Fatalf("expected state_dir mismatch hint in note, got %#v", out["note"])
	}
}

func TestLocalControlServerStatusAndStop(t *testing.T) {
	dir := t.TempDir()
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	stopped := false
	err := StartLocalControlServer(ctx, dir, "test-app", "tok123", func() any {
		return map[string]any{"node_id": "sh-01", "running": true}
	}, func() {
		stopped = true
		cancel()
	})
	if err != nil {
		t.Fatalf("StartLocalControlServer: %v", err)
	}

	status, running, err := QueryLocalStatus(dir, "test-app")
	if err != nil || !running {
		t.Fatalf("QueryLocalStatus failed: running=%v err=%v", running, err)
	}
	if status["node_id"] != "sh-01" {
		t.Fatalf("unexpected status: %+v", status)
	}

	if err := StopLocalProcess(dir, "test-app"); err != nil {
		t.Fatalf("StopLocalProcess: %v", err)
	}
	<-ctx.Done()
	if !stopped {
		t.Fatal("expected onStop callback to fire")
	}
}
