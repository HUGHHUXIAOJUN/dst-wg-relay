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
	})
	for _, want := range []string{
		"Description=dst-wg-relay agent",
		"WorkingDirectory=/opt/dst-wg-relay",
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
