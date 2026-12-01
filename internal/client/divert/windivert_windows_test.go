//go:build windows

package divert

import (
	"net/netip"
	"os"
	"path/filepath"
	"syscall"
	"testing"
	"unsafe"

	"golang.org/x/sys/windows"
)

func TestBuildAndCompileWinDivertFilters(t *testing.T) {
	filters := []struct {
		filter string
		layer  uint8
	}{
		{buildNetworkFilter(netip.MustParseAddr("1.95.127.5"), 51820), wdLayerNetwork},
		{buildNetworkFilter(netip.Addr{}, 0), wdLayerNetwork},
		{"ip and (tcp or udp)", wdLayerFlow},
		{"ip and (tcp or udp)", wdLayerSocket},
	}

	dllPath := filepath.Join("..", "..", "..", "bin", "WinDivert.dll")
	if _, err := os.Stat(dllPath); err != nil {
		t.Skipf("WinDivert.dll not present at %s, skipping live filter compile", dllPath)
	}
	dll := windows.NewLazyDLL(dllPath)
	if err := dll.Load(); err != nil {
		t.Fatalf("load WinDivert.dll: %v", err)
	}
	compileProc := dll.NewProc("WinDivertHelperCompileFilter")

	for _, tc := range filters {
		cFilter, err := syscall.BytePtrFromString(tc.filter)
		if err != nil {
			t.Fatalf("BytePtrFromString: %v", err)
		}
		var errStrPtr *byte
		var errPos uint32
		r, _, callErr := compileProc.Call(
			uintptr(unsafe.Pointer(cFilter)),
			uintptr(tc.layer),
			0,
			0,
			uintptr(unsafe.Pointer(&errStrPtr)),
			uintptr(unsafe.Pointer(&errPos)),
		)
		if r == 0 {
			t.Fatalf("WinDivertHelperCompileFilter(%q, layer=%d) failed at pos %d: %v", tc.filter, tc.layer, errPos, callErr)
		}
	}
}
