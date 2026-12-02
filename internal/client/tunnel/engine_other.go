//go:build !windows && !linux

package tunnel

import "log/slog"

// NewGameProcessEngine returns the userspace WireGuard engine fallback on unsupported OSes.
func NewGameProcessEngine(_ string, logger *slog.Logger) Engine {
	return &WireGuardEngine{Logger: logger}
}
