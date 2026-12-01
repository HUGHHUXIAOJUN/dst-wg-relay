//go:build !windows

package divert

import (
	"context"
	"errors"
)

func startPlatformSplitter(_ context.Context, _ SplitterOptions, _ PacketSink) (PacketInjector, error) {
	return nil, errors.New("process-level WinDivert splitter is only supported on Windows (on Linux use deploy/client-linux/run-dst-in-netns.sh)")
}
