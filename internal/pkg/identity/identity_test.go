package identity

import (
	"errors"
	"path/filepath"
	"testing"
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
