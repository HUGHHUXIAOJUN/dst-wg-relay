//go:build windows

package tunnel

import "log/slog"

// NewGameProcessEngine returns the Windows wireguard-go + WinDivert process splitter engine.
func NewGameProcessEngine(_ string, logger *slog.Logger) Engine {
	return &WireGuardEngine{Logger: logger}
}
