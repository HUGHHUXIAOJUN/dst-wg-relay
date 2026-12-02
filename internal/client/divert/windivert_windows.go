//go:build windows

package divert

import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"syscall"
	"time"
	"unsafe"

	"golang.org/x/sys/windows"
)

const (
	wdLayerNetwork = 0
	wdLayerFlow    = 2
	wdLayerSocket  = 3

	wdEventFlowEstablished = 1
	wdEventFlowDeleted     = 2
	wdEventSocketBind      = 3
	wdEventSocketConnect   = 4
	wdEventSocketClose     = 7

	wdFlagSniff    = 0x0001
	wdFlagRecvOnly = 0x0004

	wdShutdownBoth = 3

	wdParamQueueLength = 0
	wdParamQueueTime   = 1
	wdParamQueueSize   = 2

	wdAddrFlagOutbound    = 1 << 1
	wdAddrFlagIPChecksum  = 1 << 5
	wdAddrFlagTCPChecksum = 1 << 6
	wdAddrFlagUDPChecksum = 1 << 7

	wdInvalidHandle = ^uintptr(0)
)

// winDivertAddress matches WinDivert 2.2 WINDIVERT_ADDRESS (80 bytes on Windows x64/x86).
type winDivertAddress struct {
	Timestamp int64
	Layer     uint8
	Event     uint8
	Flags     uint8
	Reserved1 uint8
	Reserved2 uint32
	Data      [64]byte
}

type winDivertAPI struct {
	dll          *windows.LazyDLL
	openProc     *windows.LazyProc
	recvProc     *windows.LazyProc
	sendProc     *windows.LazyProc
	shutdownProc *windows.LazyProc
	closeProc    *windows.LazyProc
	setParamProc *windows.LazyProc
	calcCSumProc *windows.LazyProc
}

var (
	iphlpapiDLL       = windows.NewLazySystemDLL("iphlpapi.dll")
	procGetBestIface  = iphlpapiDLL.NewProc("GetBestInterface")
	dnsapiDLL         = windows.NewLazySystemDLL("dnsapi.dll")
	procFlushDNSCache = dnsapiDLL.NewProc("DnsFlushResolverCache")
)

func loadWinDivert() (*winDivertAPI, error) {
	candidates := []string{"WinDivert.dll"}
	if exe, err := os.Executable(); err == nil && exe != "" {
		candidates = append([]string{filepath.Join(filepath.Dir(exe), "WinDivert.dll")}, candidates...)
	}
	var lastErr error
	for _, path := range candidates {
		dll := windows.NewLazyDLL(path)
		if err := dll.Load(); err != nil {
			lastErr = err
			continue
		}
		api := &winDivertAPI{
			dll:          dll,
			openProc:     dll.NewProc("WinDivertOpen"),
			recvProc:     dll.NewProc("WinDivertRecv"),
			sendProc:     dll.NewProc("WinDivertSend"),
			shutdownProc: dll.NewProc("WinDivertShutdown"),
			closeProc:    dll.NewProc("WinDivertClose"),
			setParamProc: dll.NewProc("WinDivertSetParam"),
			calcCSumProc: dll.NewProc("WinDivertHelperCalcChecksums"),
		}
		if err := api.openProc.Find(); err != nil {
			lastErr = err
			continue
		}
		return api, nil
	}
	return nil, fmt.Errorf("load WinDivert.dll (place WinDivert.dll and WinDivert64.sys beside host-client.exe): %w", lastErr)
}

func (w *winDivertAPI) open(filter string, layer uint8, priority int16, flags uint64) (uintptr, error) {
	cFilter, err := syscall.BytePtrFromString(filter)
	if err != nil {
		return 0, err
	}
	h, _, callErr := w.openProc.Call(
		uintptr(unsafe.Pointer(cFilter)),
		uintptr(layer),
		uintptr(uint16(priority)),
		uintptr(flags),
	)
	if h == 0 || h == wdInvalidHandle {
		if callErr == windows.ERROR_ACCESS_DENIED {
			return 0, fmt.Errorf("WinDivertOpen denied (run host-client as Administrator): %w", callErr)
		}
		if callErr == windows.ERROR_FILE_NOT_FOUND {
			return 0, fmt.Errorf("WinDivert driver not found (ensure WinDivert64.sys sits next to WinDivert.dll): %w", callErr)
		}
		return 0, fmt.Errorf("WinDivertOpen(%q, layer=%d): %w", filter, layer, callErr)
	}
	return h, nil
}

func (w *winDivertAPI) setParam(handle uintptr, param uint32, val uint64) {
	_, _, _ = w.setParamProc.Call(handle, uintptr(param), uintptr(val))
}

func (w *winDivertAPI) recv(handle uintptr, buf []byte, addr *winDivertAddress) (int, error) {
	var recvLen uint32
	var bufPtr uintptr
	if len(buf) > 0 {
		bufPtr = uintptr(unsafe.Pointer(&buf[0]))
	}
	r, _, err := w.recvProc.Call(
		handle,
		bufPtr,
		uintptr(len(buf)),
		uintptr(unsafe.Pointer(&recvLen)),
		uintptr(unsafe.Pointer(addr)),
	)
	if r == 0 {
		return 0, err
	}
	return int(recvLen), nil
}

func (w *winDivertAPI) send(handle uintptr, pkt []byte, addr *winDivertAddress) error {
	var sendLen uint32
	r, _, err := w.sendProc.Call(
		handle,
		uintptr(unsafe.Pointer(&pkt[0])),
		uintptr(len(pkt)),
		uintptr(unsafe.Pointer(&sendLen)),
		uintptr(unsafe.Pointer(addr)),
	)
	if r == 0 {
		return err
	}
	return nil
}

func (w *winDivertAPI) calcChecksums(pkt []byte, addr *winDivertAddress) {
	var addrPtr uintptr
	if addr != nil {
		addrPtr = uintptr(unsafe.Pointer(addr))
	}
	_, _, _ = w.calcCSumProc.Call(
		uintptr(unsafe.Pointer(&pkt[0])),
		uintptr(len(pkt)),
		addrPtr,
		0,
	)
}

func (w *winDivertAPI) shutdownAndClose(handle uintptr) {
	if handle == 0 || handle == wdInvalidHandle {
		return
	}
	_, _, _ = w.shutdownProc.Call(handle, uintptr(wdShutdownBoth))
	_, _, _ = w.closeProc.Call(handle)
}

type winDivertSplitter struct {
	api       *winDivertAPI
	router    *Router
	sink      PacketSink
	logger    *slog.Logger
	targetSet map[string]struct{}

	netHandle    uintptr
	flowHandle   uintptr
	socketHandle uintptr

	sendMu    sync.Mutex
	pidMu     sync.RWMutex
	pidCache  map[uint32]bool
	closeOnce sync.Once
}

func startPlatformSplitter(ctx context.Context, opts SplitterOptions, sink PacketSink) (PacketInjector, error) {
	if len(opts.ProcessNames) == 0 && len(opts.LocalPorts) == 0 {
		return nil, errors.New("at least one target process name or local port is required")
	}
	api, err := loadWinDivert()
	if err != nil {
		return nil, err
	}

	localIP, ifIdx := detectOutboundRoute(opts.NodePublicIP, opts.NodeWGPort)
	router := NewRouter(RouterConfig{
		ClientWGIP:     opts.ClientWGIP,
		ServerWGIP:     opts.ServerWGIP,
		MatchDomain:    opts.MatchDomain,
		ServerPorts:    opts.ServerPorts,
		LocalPorts:     opts.LocalPorts,
		MaxTCPMSS:      1360,
		DefaultLocalIP: localIP,
		DefaultIfIdx:   ifIdx,
	})

	targetSet := make(map[string]struct{}, len(opts.ProcessNames))
	for _, name := range opts.ProcessNames {
		if clean := strings.ToLower(strings.TrimSpace(name)); clean != "" {
			targetSet[clean] = struct{}{}
		}
	}

	netFilter := buildNetworkFilter(opts.NodePublicIP, opts.NodeWGPort)

	flowHandle, err := api.open("ip and (tcp or udp)", wdLayerFlow, 100, wdFlagSniff|wdFlagRecvOnly)
	if err != nil {
		return nil, err
	}
	socketHandle, err := api.open("ip and (tcp or udp)", wdLayerSocket, 200, wdFlagSniff|wdFlagRecvOnly)
	if err != nil {
		api.shutdownAndClose(flowHandle)
		return nil, err
	}
	netHandle, err := api.open(netFilter, wdLayerNetwork, 0, 0)
	if err != nil {
		api.shutdownAndClose(socketHandle)
		api.shutdownAndClose(flowHandle)
		return nil, err
	}

	api.setParam(netHandle, wdParamQueueLength, 8192)
	api.setParam(netHandle, wdParamQueueSize, 16777216)
	api.setParam(netHandle, wdParamQueueTime, 4000)

	// Flush Windows DNS resolver cache so the next Klei/Steam lookup hits our relay DNS proxy.
	_, _, _ = procFlushDNSCache.Call()

	s := &winDivertSplitter{
		api:          api,
		router:       router,
		sink:         sink,
		logger:       opts.Logger,
		targetSet:    targetSet,
		netHandle:    netHandle,
		flowHandle:   flowHandle,
		socketHandle: socketHandle,
		pidCache:     make(map[uint32]bool),
	}
	if len(targetSet) > 0 {
		s.seedExistingProcesses()
	}

	go s.runSocketLoop(ctx)
	go s.runFlowLoop(ctx)
	go s.runNetworkLoop(ctx)
	go func() {
		<-ctx.Done()
		s.close()
	}()

	if s.logger != nil {
		s.logger.Info("WinDivert split-tunnel interceptor active",
			"local_ip", localIP.String(),
			"if_idx", ifIdx,
			"targets", opts.ProcessNames,
			"local_ports", opts.LocalPorts,
			"server_ports", opts.ServerPorts,
		)
	}
	return s, nil
}

func (s *winDivertSplitter) close() {
	s.closeOnce.Do(func() {
		s.api.shutdownAndClose(s.netHandle)
		s.api.shutdownAndClose(s.socketHandle)
		s.api.shutdownAndClose(s.flowHandle)
	})
}

func (s *winDivertSplitter) InjectInbound(pkt []byte) error {
	if len(pkt) < 20 {
		return nil
	}
	// Make a mutable copy because HandleInbound rewrites destination IP/checksums in-place.
	buf := make([]byte, len(pkt))
	copy(buf, pkt)

	route, _, ok := s.router.HandleInbound(buf)
	if !ok {
		return nil
	}
	var addr winDivertAddress
	addr.Layer = wdLayerNetwork
	binary.LittleEndian.PutUint32(addr.Data[0:4], route.IfIdx)
	binary.LittleEndian.PutUint32(addr.Data[4:8], route.SubIfIdx)
	s.api.calcChecksums(buf, &addr)

	s.sendMu.Lock()
	err := s.api.send(s.netHandle, buf, &addr)
	s.sendMu.Unlock()
	return err
}

func (s *winDivertSplitter) runNetworkLoop(ctx context.Context) {
	buf := make([]byte, 65535)
	var addr winDivertAddress
	for {
		n, err := s.api.recv(s.netHandle, buf, &addr)
		if err != nil {
			if ctx.Err() != nil {
				return
			}
			continue
		}
		if n < 20 {
			continue
		}
		pkt := buf[:n]
		ifIdx := binary.LittleEndian.Uint32(addr.Data[0:4])
		subIfIdx := binary.LittleEndian.Uint32(addr.Data[4:8])

		act, modified := s.router.HandleOutbound(pkt, ifIdx, subIfIdx, time.Now())
		if act == ActionTunnel {
			if modified {
				// Recompute full IP/TCP/UDP checksums to override Windows NIC checksum offload.
				s.api.calcChecksums(pkt, nil)
			}
			out := make([]byte, n)
			copy(out, pkt)
			if err := s.sink(out); err != nil && ctx.Err() == nil && s.logger != nil {
				s.logger.Debug("forward packet into wireguard failed", "err", err)
			}
			continue
		}

		s.sendMu.Lock()
		_ = s.api.send(s.netHandle, pkt, &addr)
		s.sendMu.Unlock()
	}
}

func (s *winDivertSplitter) runFlowLoop(ctx context.Context) {
	var addr winDivertAddress
	for {
		if _, err := s.api.recv(s.flowHandle, nil, &addr); err != nil {
			if ctx.Err() != nil {
				return
			}
			continue
		}
		pid := binary.LittleEndian.Uint32(addr.Data[16:20])
		proto := addr.Data[56]
		localPort := binary.LittleEndian.Uint16(addr.Data[52:54])
		remotePort := binary.LittleEndian.Uint16(addr.Data[54:56])
		localIP, okL := parseWinDivertIPv4(addr.Data[20:36])
		remoteIP, okR := parseWinDivertIPv4(addr.Data[36:52])
		if !okL || !okR {
			continue
		}
		tup := PacketTuple{
			Proto:   proto,
			SrcIP:   localIP,
			DstIP:   remoteIP,
			SrcPort: localPort,
			DstPort: remotePort,
		}
		switch addr.Event {
		case wdEventFlowEstablished:
			if s.isTargetPID(pid) {
				s.router.SetTargetPID(pid, true)
				s.router.FlowEvent(true, pid, tup)
			}
		case wdEventFlowDeleted:
			s.router.FlowEvent(false, pid, tup)
		}
	}
}

func (s *winDivertSplitter) runSocketLoop(ctx context.Context) {
	var addr winDivertAddress
	for {
		if _, err := s.api.recv(s.socketHandle, nil, &addr); err != nil {
			if ctx.Err() != nil {
				return
			}
			continue
		}
		pid := binary.LittleEndian.Uint32(addr.Data[16:20])
		proto := addr.Data[56]
		localPort := binary.LittleEndian.Uint16(addr.Data[52:54])
		switch addr.Event {
		case wdEventSocketBind, wdEventSocketConnect:
			if s.isTargetPID(pid) {
				s.router.SetTargetPID(pid, true)
				s.router.SocketEvent(true, pid, proto, localPort)
			}
		case wdEventSocketClose:
			s.router.SocketEvent(false, pid, proto, localPort)
		}
	}
}

func (s *winDivertSplitter) isTargetPID(pid uint32) bool {
	if pid == 0 {
		return false
	}
	s.pidMu.RLock()
	matched, cached := s.pidCache[pid]
	s.pidMu.RUnlock()
	if cached {
		return matched
	}
	matched = s.lookupProcessMatch(pid)
	s.pidMu.Lock()
	if len(s.pidCache) > 2048 {
		clear(s.pidCache)
	}
	s.pidCache[pid] = matched
	s.pidMu.Unlock()
	return matched
}

func (s *winDivertSplitter) lookupProcessMatch(pid uint32) bool {
	h, err := windows.OpenProcess(windows.PROCESS_QUERY_LIMITED_INFORMATION, false, pid)
	if err != nil {
		return false
	}
	defer windows.CloseHandle(h)

	buf := make([]uint16, 512)
	size := uint32(len(buf))
	if err := windows.QueryFullProcessImageName(h, 0, &buf[0], &size); err != nil {
		return false
	}
	exeName := strings.ToLower(filepath.Base(windows.UTF16ToString(buf[:size])))
	_, ok := s.targetSet[exeName]
	return ok
}

func (s *winDivertSplitter) seedExistingProcesses() {
	snap, err := windows.CreateToolhelp32Snapshot(windows.TH32CS_SNAPPROCESS, 0)
	if err != nil {
		return
	}
	defer windows.CloseHandle(snap)

	var entry windows.ProcessEntry32
	entry.Size = uint32(unsafe.Sizeof(entry))
	if err := windows.Process32First(snap, &entry); err != nil {
		return
	}
	for {
		exeName := strings.ToLower(windows.UTF16ToString(entry.ExeFile[:]))
		if _, ok := s.targetSet[exeName]; ok {
			s.pidMu.Lock()
			s.pidCache[entry.ProcessID] = true
			s.pidMu.Unlock()
			s.router.SetTargetPID(entry.ProcessID, true)
		}
		if err := windows.Process32Next(snap, &entry); err != nil {
			break
		}
	}
}

func parseWinDivertIPv4(raw []byte) (netip.Addr, bool) {
	if len(raw) < 16 {
		return netip.Addr{}, false
	}
	w0 := binary.LittleEndian.Uint32(raw[0:4])
	w1 := binary.LittleEndian.Uint32(raw[4:8])
	w2 := binary.LittleEndian.Uint32(raw[8:12])
	w3 := binary.LittleEndian.Uint32(raw[12:16])
	if w3 == 0 && w2 == 0 && (w1 == 0x0000FFFF || w1 == 0) {
		return netip.AddrFrom4([4]byte{byte(w0 >> 24), byte(w0 >> 16), byte(w0 >> 8), byte(w0)}), true
	}
	return netip.Addr{}, false
}

func buildNetworkFilter(nodeIP netip.Addr, nodeWGPort uint16) string {
	if nodeIP.Is4() && nodeWGPort > 0 {
		return fmt.Sprintf("outbound and ip and not loopback and (tcp or (udp and (ip.DstAddr != %s or udp.DstPort != %d)))",
			nodeIP.String(), nodeWGPort)
	}
	return "outbound and ip and not loopback and (tcp or udp)"
}

func detectOutboundRoute(remoteIP netip.Addr, remotePort uint16) (netip.Addr, uint32) {
	if !remoteIP.Is4() {
		remoteIP = netip.MustParseAddr("1.1.1.1")
	}
	if remotePort == 0 {
		remotePort = 51820
	}
	var localIP netip.Addr
	conn, err := net.DialUDP("udp4", nil, &net.UDPAddr{IP: remoteIP.AsSlice(), Port: int(remotePort)})
	if err == nil {
		if ua, ok := conn.LocalAddr().(*net.UDPAddr); ok {
			if addr, okAddr := netip.AddrFromSlice(ua.IP.To4()); okAddr {
				localIP = addr
			}
		}
		_ = conn.Close()
	}

	b := remoteIP.As4()
	// GetBestInterface takes an IPv4 address in network byte order (uint32 as stored in memory).
	ipNetOrder := binary.LittleEndian.Uint32(b[:])
	var ifIdx uint32
	r, _, _ := procGetBestIface.Call(uintptr(ipNetOrder), uintptr(unsafe.Pointer(&ifIdx)))
	if r != 0 {
		ifIdx = 0
	}
	return localIP, ifIdx
}
