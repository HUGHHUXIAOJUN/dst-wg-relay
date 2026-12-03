package identity

import (
	"errors"
	"os"
	"path/filepath"
	"reflect"
	"testing"
	"time"
)

func TestResolveDefaultStateDir(t *testing.T) {
	cfgFn := func() (string, error) { return "/home/alice/.config", nil }
	homeFn := func() (string, error) { return "/home/alice", nil }
	errFn := func() (string, error) { return "", errors.New("missing env") }

	if got := resolveDefaultStateDir("linux", 0, errFn, errFn); got != linuxRootStateDir {
		t.Fatalf("linux root without HOME should use %q, got %q", linuxRootStateDir, got)
	}
	if got := resolveDefaultStateDir("linux", 0, cfgFn, homeFn); got != linuxRootStateDir {
		t.Fatalf("linux root with HOME should still use %q, got %q", linuxRootStateDir, got)
	}
	if got := resolveDefaultStateDir("linux", 1000, cfgFn, homeFn); got != filepath.Join("/home/alice/.config", "dst-wg-relay") {
		t.Fatalf("linux non-root with UserConfigDir mismatch: got %q", got)
	}
	if got := resolveDefaultStateDir("linux", 1000, errFn, homeFn); got != filepath.Join("/home/alice", ".dst-wg-relay") {
		t.Fatalf("linux non-root fallback to UserHomeDir mismatch: got %q", got)
	}
	if got := resolveDefaultStateDir("linux", 1000, errFn, errFn); got != filepath.Join(".", ".dst-wg-relay") {
		t.Fatalf("linux non-root fallback to cwd mismatch: got %q", got)
	}
	if got := resolveDefaultStateDir("windows", -1, cfgFn, homeFn); got != filepath.Join("/home/alice/.config", "dst-wg-relay") {
		t.Fatalf("windows state dir mismatch: got %q", got)
	}
	if got := resolveDefaultStateDir("darwin", 0, cfgFn, homeFn); got != filepath.Join("/home/alice/.config", "dst-wg-relay") {
		t.Fatalf("darwin state dir should use UserConfigDir, got %q", got)
	}
}

func TestMigrateLegacyStateGuardsAndCopy(t *testing.T) {
	tmp := t.TempDir()
	oldRootCfg := filepath.Join(tmp, "root-config")
	oldSystemd := filepath.Join(tmp, "systemd-root")
	target := filepath.Join(tmp, "var-lib")
	if err := os.MkdirAll(oldRootCfg, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(oldSystemd, 0o700); err != nil {
		t.Fatal(err)
	}

	// Non-linux or non-root or non-default target never triggers migration.
	if srcs, copied, err := migrateLegacyStateDir(linuxRootStateDir, "windows", 0, []string{oldSystemd}); err != nil || len(srcs) != 0 || len(copied) != 0 {
		t.Fatalf("expected no-op on windows, got srcs=%v copied=%v err=%v", srcs, copied, err)
	}
	if srcs, copied, err := migrateLegacyStateDir(linuxRootStateDir, "linux", 1000, []string{oldSystemd}); err != nil || len(srcs) != 0 || len(copied) != 0 {
		t.Fatalf("expected no-op for non-root, got srcs=%v copied=%v err=%v", srcs, copied, err)
	}
	if srcs, copied, err := migrateLegacyStateDir(filepath.Join(tmp, "custom"), "linux", 0, []string{oldSystemd}); err != nil || len(srcs) != 0 || len(copied) != 0 {
		t.Fatalf("expected no-op for custom state-dir, got srcs=%v copied=%v err=%v", srcs, copied, err)
	}

	// Empty legacy dir does not even create target.
	if _, copied, err := copyMissingPersistentFiles(target, []string{oldRootCfg, oldSystemd}); err != nil || len(copied) != 0 {
		t.Fatalf("expected empty migration, got copied=%v err=%v", copied, err)
	}
	if _, err := os.Stat(target); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("target dir should not be created when nothing is migrated, err=%v", err)
	}

	// Populate legacy files: older relay token in oldRootCfg, newer one + traffic + runtime + endpoint in oldSystemd,
	// plus client-identity only in oldRootCfg.
	oldFile := filepath.Join(oldRootCfg, "relay-n1.json")
	newFile := filepath.Join(oldSystemd, "relay-n1.json")
	if err := os.WriteFile(oldFile, []byte(`{"node_token":"ntk_old"}`), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(oldRootCfg, "client-identity.json"), []byte(`{"device_id":"dev_1"}`), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(newFile, []byte(`{"node_token":"ntk_new"}`), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(oldSystemd, "traffic-n1.json"), []byte(`{"month":"2026-12"}`), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(oldSystemd, "relay-agent.runtime.json"), []byte(`{"node_id":"n1"}`), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(oldSystemd, "relay-agent.endpoint.json"), []byte(`{"pid":123}`), 0o600); err != nil {
		t.Fatal(err)
	}
	older := time.Now().Add(-2 * time.Hour)
	newer := time.Now().Add(-1 * time.Hour)
	_ = os.Chtimes(oldFile, older, older)
	_ = os.Chtimes(newFile, newer, newer)

	// Pre-existing target file must never be overwritten.
	if err := os.MkdirAll(target, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(target, "traffic-n1.json"), []byte(`{"month":"keep"}`), 0o600); err != nil {
		t.Fatal(err)
	}

	srcs, copied, err := copyMissingPersistentFiles(target, []string{oldRootCfg, oldSystemd})
	if err != nil {
		t.Fatalf("copyMissingPersistentFiles: %v", err)
	}
	wantCopied := []string{"client-identity.json", "relay-agent.runtime.json", "relay-n1.json"}
	if !reflect.DeepEqual(copied, wantCopied) {
		t.Fatalf("copied=%v, want %v (srcs=%v)", copied, wantCopied, srcs)
	}
	gotRelay, _ := os.ReadFile(filepath.Join(target, "relay-n1.json"))
	if string(gotRelay) != `{"node_token":"ntk_new"}` {
		t.Fatalf("expected newer relay-n1.json to win, got %s", gotRelay)
	}
	gotTraffic, _ := os.ReadFile(filepath.Join(target, "traffic-n1.json"))
	if string(gotTraffic) != `{"month":"keep"}` {
		t.Fatalf("existing target file should not be overwritten, got %s", gotTraffic)
	}
	if _, err := os.Stat(filepath.Join(target, "relay-agent.endpoint.json")); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("ephemeral endpoint file should not be migrated")
	}

	// Second run is a clean no-op.
	if _, copied2, err := copyMissingPersistentFiles(target, []string{oldRootCfg, oldSystemd}); err != nil || len(copied2) != 0 {
		t.Fatalf("expected idempotent second run, got copied=%v err=%v", copied2, err)
	}
}
