package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"os"
	"os/exec"
	"os/signal"
	"strconv"
	"strings"
	"syscall"
	"time"

	"dst-wg-relay/internal/pkg/buildinfo"
	"dst-wg-relay/internal/pkg/identity"
	"dst-wg-relay/internal/pkg/proto"
	"dst-wg-relay/internal/pkg/svcctl"
	"dst-wg-relay/internal/pkg/wgkey"
	"dst-wg-relay/internal/relay/agent"
	"dst-wg-relay/internal/relay/nft"
	"dst-wg-relay/internal/relay/probe"
	"dst-wg-relay/internal/relay/qos"
	"dst-wg-relay/internal/relay/traffic"
	"dst-wg-relay/internal/relay/wg"
)

const relayAppName = "relay-agent"

func main() {
	args := os.Args[1:]
	if len(args) > 0 && (args[0] == "version" || args[0] == "--version" || args[0] == "-version") {
		fmt.Printf("relay-agent %s\n", buildinfo.Current())
		return
	}
	if len(args) > 0 && !strings.HasPrefix(args[0], "-") {
		switch args[0] {
		case "run":
			runAgent(args[1:])
			return
		case "status":
			handleStatusCmd(args[1:])
			return
		case "stop":
			handleStopCmd(args[1:])
			return
		case "restart":
			handleRestartCmd(args[1:])
			return
		case "release":
			handleReleaseCmd(args[1:])
			return
		case "kick":
			handleKickCmd(args[1:])
			return
		case "service":
			handleServiceCmd(args[1:])
			return
		case "help", "-h", "--help":
			printUsage()
			return
		default:
			fmt.Fprintf(os.Stderr, "unknown subcommand %q\n", args[0])
			printUsage()
			os.Exit(2)
		}
	}
	// Default compatibility mode: `relay-agent --flags...` behaves identically to `relay-agent run --flags...`
	runAgent(args)
}

func runAgent(args []string) {
	fs := flag.NewFlagSet("run", flag.ExitOnError)
	configPathFlag := fs.String("config", envOr("DWR_CONFIG", ""), "Optional JSON config path (auto-loads relay-agent.json / /etc/dst-wg-relay/relay-agent.json)")
	instance := fs.String("instance", envOr("DWR_INSTANCE", ""), "Optional instance name for multi-panel isolation on one host")
	nftTable := fs.String("nft-table", envOr("DWR_NFT_TABLE", ""), "Override nftables table name (auto-derived per instance/wg-iface when empty)")
	controlURL := fs.String("control", envOr("DWR_CONTROL_URL", "http://127.0.0.1:8080"), "Control plane base URL")
	enrollToken := fs.String("enroll-token", envOr("DWR_ENROLL_TOKEN", envOr("DWR_ADMIN_TOKEN", "dev-admin-secret")), "Node enrollment token or admin token")
	adminToken := fs.String("admin-token", "", "Alias for --enroll-token")
	stateDir := fs.String("state-dir", envOr("DWR_STATE_DIR", identity.DefaultStateDir()), "Directory for node secret and runtime status")
	nodeID := fs.String("node-id", envOr("DWR_NODE_ID", "relay-01"), "Unique relay node ID")
	nodeName := fs.String("name", envOr("DWR_NODE_NAME", "公益测试节点 01"), "Display name")
	region := fs.String("region", envOr("DWR_REGION", "auto"), "Region / ISP tag (use 'auto' to auto-detect from public IP)")
	publicIP := fs.String("public-ip", envOr("DWR_PUBLIC_IP", "203.0.113.10"), "Node public IPv4 address")
	publicIface := fs.String("public-iface", envOr("DWR_PUBLIC_IFACE", "auto"), "Public network interface name (auto detects default route iface)")
	wgIface := fs.String("wg-iface", envOr("DWR_WG_IFACE", "wg0"), "WireGuard interface name")
	wgPort := fs.Uint("wg-port", 51820, "WireGuard UDP listen port")
	wgPubKey := fs.String("wg-pubkey", envOr("DWR_WG_PUBKEY", ""), "WireGuard interface public key (auto-read in Linux or generated in dry-run if empty)")
	tunnelCIDR := fs.String("tunnel-cidr", "10.66.0.0/16", "Tunnel subnet CIDR")
	portStart := fs.Uint("port-start", 20000, "First allocatable public UDP port")
	portEnd := fs.Uint("port-end", 21000, "Last allocatable public UDP port")
	maxTunnels := fs.Int("max-tunnels", 100, "Maximum concurrent tunnels on this node")
	rateMbps := fs.Int("rate-mbps", 10, "Per-tunnel bandwidth cap in Mbps (0 disables tc)")
	peerUDPPPS := fs.Int("peer-udp-pps", 5000, "Per-peer outbound UDP packets/sec cap (inbound allows 2x; 0 disables flood guard)")
	peerUDPBurst := fs.Int("peer-udp-burst", 2000, "Per-peer outbound UDP burst packets before rate limit drops (inbound allows 2x)")
	isPrivate := fs.Bool("private", false, "Register as a private node (visible only to its owner)")
	allowTCP := fs.Bool("allow-tcp", envBool("DWR_ALLOW_TCP", false), "Enable TCP DNAT port forwarding for Web/backend/custom TCP services (opt-in; keep false for pure UDP game relay)")
	allowEgress := fs.Bool("allow-egress", envBool("DWR_ALLOW_EGRESS", false), "Enable full outbound internet gateway for SOCKS5 clients (blocks cloud metadata & RFC1918; use --private for personal gateways)")
	enableDNS := fs.Bool("dns-proxy", false, "Start relay whitelist DNS proxy on <server_wg_ip>:53")
	dnsListen := fs.String("dns-listen", "", "Override DNS listen address (default <server_wg_ip>:53)")
	upstreamDNS := fs.String("upstream-dns", "1.1.1.1:53", "Upstream recursive DNS server")
	probeListen := fs.String("probe-listen", envOr("DWR_PROBE_LISTEN", ":18080"), "HTTP /ping listen addr for browser TCP RTT probes (empty disables)")
	probeURL := fs.String("probe-url", envOr("DWR_PROBE_URL", ""), "Public HTTP/HTTPS /ping URL advertised to web portal")
	udpProbe := fs.Bool("udp-probe", true, "Listen on port-end (when port-end > portStart) for Control Plane UDP security-group reachability probes")
	grpcPush := fs.Bool("grpc-push", true, "Subscribe to Control Plane gRPC stream for millisecond-level tunnel/node updates")
	grpcAddr := fs.String("grpc-addr", envOr("DWR_GRPC_ADDR", ""), "Optional explicit gRPC push target host:port (defaults to --control host/port)")
	syncInterval := fs.Duration("sync-interval", 5*time.Second, "Reconciliation polling interval")
	idleTimeoutFlag := fs.String("idle-timeout", envOr("DWR_IDLE_TIMEOUT", "never"), "Auto-disconnect idle rooms with no data traffic (e.g. 10m, 1h, or never/0)")
	clientOfflineTTL := fs.Duration("client-offline-ttl", 3*time.Minute, "Always-on exited/offline host-client cleanup TTL via WireGuard handshake")
	trafficMode := fs.String("traffic-mode", envOr("DWR_TRAFFIC_MODE", "auto"), "Traffic monitor source: auto, proc, vnstat, or off")
	trafficIface := fs.String("traffic-iface", envOr("DWR_TRAFFIC_IFACE", ""), "Network interface to monitor traffic on (defaults to --public-iface)")
	monthlyLimitGB := fs.Float64("monthly-limit-gb", 0, "Monthly total traffic cap in GiB (0 disables quota cut-off)")
	customTmplFile := fs.String("custom-templates-file", envOr("DWR_CUSTOM_TEMPLATES_FILE", ""), "Optional local JSON file adding extra game/service templates for this node")
	customTmplURL := fs.String("custom-templates-url", envOr("DWR_CUSTOM_TEMPLATES_URL", ""), "Optional HTTP/HTTPS JSON URL periodically loading extra templates for this node")
	customTmplRefresh := fs.Duration("custom-templates-refresh", 10*time.Minute, "Refresh interval for --custom-templates-url")
	customTmplNote := fs.String("custom-templates-note", envOr("DWR_CUSTOM_TEMPLATES_NOTE", ""), "Note explaining extra allowed games/services/IPs on this node")
	dryRun := fs.Bool("dry-run", false, "Simulate wg/nftables/tc without Linux root privileges")
	_ = fs.Parse(args)

	logger := slog.New(slog.NewTextHandler(os.Stdout, &slog.HandlerOptions{Level: slog.LevelInfo}))
	logger.Info("starting relay-agent", "version", buildinfo.Current())

	exePath, _ := os.Executable()
	workDir, _ := os.Getwd()
	cfgPath, hasCfg, err := resolveRelayConfigPath(*configPathFlag, *instance, exePath, workDir)
	if err != nil {
		logger.Error("invalid --config relay preset", "err", err)
		os.Exit(2)
	}
	if hasCfg {
		cfg, tooPermissive, err := loadRelayConfig(cfgPath)
		if err != nil {
			logger.Error("failed to load relay preset config", "path", cfgPath, "err", err)
			os.Exit(2)
		}
		if tooPermissive && cfg.EnrollToken != "" {
			logger.Warn("relay config contains enroll_token and is readable by group/others; recommend chmod 600", "path", cfgPath)
		}
		if err := applyRelayConfig(fs, &cfg, relayFlagRefs{
			instance:          instance,
			nftTable:          nftTable,
			controlURL:        controlURL,
			enrollToken:       enrollToken,
			adminToken:        adminToken,
			stateDir:          stateDir,
			nodeID:            nodeID,
			nodeName:          nodeName,
			region:            region,
			publicIP:          publicIP,
			publicIface:       publicIface,
			wgIface:           wgIface,
			wgPort:            wgPort,
			wgPubKey:          wgPubKey,
			tunnelCIDR:        tunnelCIDR,
			portStart:         portStart,
			portEnd:           portEnd,
			maxTunnels:        maxTunnels,
			rateMbps:          rateMbps,
			peerUDPPPS:        peerUDPPPS,
			peerUDPBurst:      peerUDPBurst,
			isPrivate:         isPrivate,
			allowTCP:          allowTCP,
			allowEgress:       allowEgress,
			enableDNS:         enableDNS,
			dnsListen:         dnsListen,
			upstreamDNS:       upstreamDNS,
			probeListen:       probeListen,
			probeURL:          probeURL,
			udpProbe:          udpProbe,
			grpcPush:          grpcPush,
			grpcAddr:          grpcAddr,
			syncInterval:      syncInterval,
			idleTimeoutFlag:   idleTimeoutFlag,
			clientOfflineTTL:  clientOfflineTTL,
			trafficMode:       trafficMode,
			trafficIface:      trafficIface,
			monthlyLimitGB:    monthlyLimitGB,
			customTmplFile:    customTmplFile,
			customTmplURL:     customTmplURL,
			customTmplRefresh: customTmplRefresh,
			customTmplNote:    customTmplNote,
			dryRun:            dryRun,
		}); err != nil {
			logger.Error("apply relay preset config failed", "path", cfgPath, "err", err)
			os.Exit(2)
		}
		logger.Info("loaded relay preset config", "path", cfgPath)
	}

	instName := sanitizeInstance(*instance)
	appName, serviceName := resolveInstanceNames(instName)

	token := strings.TrimSpace(*adminToken)
	if token == "" {
		token = strings.TrimSpace(*enrollToken)
	}

	idleTimeout, err := parseIdleTimeout(*idleTimeoutFlag)
	if err != nil {
		logger.Error("invalid --idle-timeout value", "value", *idleTimeoutFlag, "err", err)
		os.Exit(2)
	}
	limitBytes, err := monthlyLimitBytesFromGB(*monthlyLimitGB)
	if err != nil {
		logger.Error("invalid --monthly-limit-gb value", "value", *monthlyLimitGB, "err", err)
		os.Exit(2)
	}
	if *rateMbps < 0 {
		logger.Error("invalid --rate-mbps value (must be >= 0)", "value", *rateMbps)
		os.Exit(2)
	}
	if srcs, copied, migErr := identity.MigrateLegacyLinuxRootState(*stateDir); migErr != nil {
		logger.Warn("failed to migrate legacy state files", "state_dir", *stateDir, "err", migErr)
	} else if len(copied) > 0 {
		logger.Info("migrated legacy state files to new default state_dir", "from", srcs, "to", *stateDir, "files", copied)
	}
	regionCtx, regionCancel := context.WithTimeout(context.Background(), 8*time.Second)
	resolvedRegion := agent.ResolveRegion(regionCtx, *region, *publicIP, *dryRun, nil)
	regionCancel()

	resolvedPublicIface := nft.ResolvePublicInterface(context.Background(), *publicIface, *dryRun)
	if strings.EqualFold(strings.TrimSpace(*publicIface), "auto") || strings.TrimSpace(*publicIface) == "" {
		logger.Info("resolved public network interface", "public_iface", resolvedPublicIface)
	}

	monIface := strings.TrimSpace(*trafficIface)
	if monIface == "" {
		monIface = resolvedPublicIface
	}
	normalizedTrafficMode, err := traffic.NormalizeMode(*trafficMode)
	if err != nil {
		logger.Error("invalid --traffic-mode value", "value", *trafficMode, "err", err)
		os.Exit(2)
	}
	var trafficTracker *traffic.Tracker
	if *dryRun {
		trafficTracker, err = traffic.New(traffic.Config{
			Mode:              normalizedTrafficMode,
			Interface:         monIface,
			StateDir:          *stateDir,
			IdentityKey:       relayIdentityKey(instName, *nodeID),
			MonthlyLimitBytes: limitBytes,
			ProcReader:        func() ([]byte, error) { return nil, os.ErrNotExist },
			Logger:            logger,
		})
	} else {
		trafficTracker, err = traffic.New(traffic.Config{
			Mode:              normalizedTrafficMode,
			Interface:         monIface,
			StateDir:          *stateDir,
			IdentityKey:       relayIdentityKey(instName, *nodeID),
			MonthlyLimitBytes: limitBytes,
			Logger:            logger,
		})
	}
	if err != nil {
		logger.Error("init traffic tracker failed", "err", err)
		os.Exit(1)
	}
	tmplLoader := agent.NewTemplateLoader(*customTmplFile, *customTmplURL, *customTmplNote, *customTmplRefresh, logger)
	tmplLoader.Reload(context.Background(), time.Now(), true)

	relayID, err := identity.LoadOrCreateRelay(*stateDir, relayIdentityKey(instName, *nodeID))
	if err != nil {
		logger.Error("load relay identity failed", "err", err)
		os.Exit(1)
	}
	instanceID, err := identity.RandomHex("inst_", 8)
	if err != nil {
		logger.Error("generate instance id failed", "err", err)
		os.Exit(1)
	}

	pubKey := strings.TrimSpace(*wgPubKey)
	if pubKey == "" {
		if *dryRun {
			kp, err := wgkey.GenerateKeyPair()
			if err != nil {
				logger.Error("generate dry-run wg key", "err", err)
				os.Exit(1)
			}
			pubKey = kp.PublicKey
			logger.Info("[dry-run] generated ephemeral node wg public key", "public_key", pubKey)
		} else {
			detected, err := readWGPublicKey(*wgIface)
			if err != nil {
				logger.Error("failed to detect wg public key; pass --wg-pubkey explicitly", "iface", *wgIface, "err", err)
				os.Exit(1)
			}
			pubKey = detected
		}
	}

	var (
		wgMgr      wg.Manager
		nftMgr     nft.Manager
		qosMgr     qos.Manager
		hostProber probe.HostProber
	)
	var probeTCPPort uint16
	if *probeListen != "" {
		if _, portStr, err := net.SplitHostPort(*probeListen); err == nil {
			if pNum, convErr := strconv.Atoi(portStr); convErr == nil && pNum > 0 && pNum <= 65535 {
				probeTCPPort = uint16(pNum)
			}
		}
	}
	nftCfg := nft.Config{
		TableName:       resolveNFTTable(*nftTable, instName, *wgIface),
		PublicIface:     resolvedPublicIface,
		WGIface:         *wgIface,
		WGPort:          uint16(*wgPort),
		ProbePort:       probeTCPPort,
		PortStart:       uint16(*portStart),
		PortEnd:         uint16(*portEnd),
		AllowTCP:        *allowTCP,
		AllowEgress:     *allowEgress,
		PeerUDPPPSLimit: *peerUDPPPS,
		PeerUDPBurst:    *peerUDPBurst,
	}
	if *dryRun {
		wgMgr = wg.NewDryRunManager(logger)
		nftMgr = nft.NewDryRunManager(nftCfg, logger)
		qosMgr = qos.NewDryRunManager(logger)
		hostProber = probe.DryRunProber{}
	} else {
		wgMgr = wg.NewCLIManager(*wgIface, logger)
		nftMgr = nft.NewCLIManager(nftCfg, logger)
		qosMgr = qos.NewTCManager(*wgIface, logger)
		hostProber = probe.ICMPPingProber{Timeout: time.Second}
	}

	resolvedProbeURL := strings.TrimSpace(*probeURL)
	if resolvedProbeURL == "" && *probeListen != "" {
		_, port, err := net.SplitHostPort(*probeListen)
		if err == nil && port != "" {
			host := *publicIP
			if *dryRun && host == "203.0.113.10" {
				host = "127.0.0.1"
			}
			resolvedProbeURL = fmt.Sprintf("http://%s:%s/ping", host, port)
		}
	}

	ctx, cancel := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer cancel()

	var probeUDPPort uint16
	if *udpProbe && *portEnd > *portStart {
		probeAddr := fmt.Sprintf(":%d", *portEnd)
		closer, boundPort, udpErr := probe.StartUDPEcho(ctx, probeAddr, logger)
		if udpErr != nil {
			logger.Warn("failed to bind udp reachability probe port; disabling udp check", "addr", probeAddr, "err", udpErr)
		} else {
			defer closer.Close()
			probeUDPPort = boundPort
		}
		if *allowTCP {
			tcpCloser, _, tcpErr := probe.StartTCPEcho(ctx, probeAddr, logger)
			if tcpErr != nil {
				logger.Warn("failed to bind tcp reachability probe port; check firewall/port conflict", "addr", probeAddr, "err", tcpErr)
			} else {
				defer tcpCloser.Close()
			}
		}
	}

	if rtErr := identity.SaveRelayRuntime(*stateDir, appName, identity.RelayRuntime{
		NodeID:     *nodeID,
		ControlURL: *controlURL,
		InstanceID: instanceID,
		Instance:   instName,
	}); rtErr != nil {
		logger.Warn("save relay runtime metadata failed", "err", rtErr)
	}

	ag := agent.New(agent.Config{
		ControlURL:  *controlURL,
		EnrollToken: token,
		NodeToken:   relayID.NodeToken,
		Node: proto.NodeRegisterRequest{
			NodeID:                   *nodeID,
			InstanceID:               instanceID,
			AgentVersion:             buildinfo.Current(),
			Name:                     *nodeName,
			Region:                   resolvedRegion,
			PublicIP:                 *publicIP,
			WGPort:                   uint16(*wgPort),
			WGPublicKey:              pubKey,
			TunnelCIDR:               *tunnelCIDR,
			PortRangeStart:           uint16(*portStart),
			PortRangeEnd:             uint16(*portEnd),
			MaxTunnels:               *maxTunnels,
			RateLimitMbps:            *rateMbps,
			AllowTCP:                 *allowTCP,
			AllowEgress:              *allowEgress,
			IsPrivate:                *isPrivate,
			NodeToken:                relayID.NodeToken,
			TrafficMode:              normalizedTrafficMode,
			MonthlyTrafficLimitBytes: limitBytes,
			ProbeURL:                 resolvedProbeURL,
			UDPProbePort:             probeUDPPort,
		},
		SyncInterval:     *syncInterval,
		ClientOfflineTTL: *clientOfflineTTL,
		IdleTimeout:      idleTimeout,
		PeerRateMbps:     *rateMbps,
		DisableQoS:       *rateMbps == 0,
		EnableDNSProxy:   *enableDNS,
		DNSListenAddr:    *dnsListen,
		UpstreamDNS:      *upstreamDNS,
		ProbeListenAddr:  *probeListen,
		Prober:           hostProber,
		TrafficTracker:   trafficTracker,
		TemplateLoader:   tmplLoader,
		EnableGRPCPush:   *grpcPush,
		GRPCAddr:         strings.TrimSpace(*grpcAddr),
		OnReleased: func() {
			if err := svcctl.DisableAutostart(serviceName); err != nil {
				logger.Warn("failed to disable boot autostart automatically (may require root or not installed)", "service", serviceName, "err", err)
			} else {
				logger.Info("disabled boot autostart for relay-agent", "service", serviceName)
			}
		},
		Logger: logger,
	}, wgMgr, nftMgr, qosMgr)

	localTok, _ := identity.RandomHex("loc_", 8)
	if err := svcctl.StartLocalControlServer(ctx, *stateDir, appName, localTok, func() any {
		st := ag.StatusSnapshot()
		return map[string]any{
			"running":           true,
			"version":           buildinfo.Current(),
			"instance":          instName,
			"service_name":      serviceName,
			"wg_iface":          *wgIface,
			"nft_table":         nftCfg.TableName,
			"autostart_enabled": svcctl.IsAutostartEnabled(serviceName),
			"status":            st,
		}
	}, cancel); err != nil {
		logger.Warn("local status server failed to start", "err", err)
	}

	if err := ag.Run(ctx); err != nil {
		logger.Error("relay-agent exited with error", "err", err)
		os.Exit(1)
	}
	logger.Info("relay-agent stopped cleanly")
}

func handleStatusCmd(args []string) {
	fs := flag.NewFlagSet("status", flag.ExitOnError)
	stateDir := fs.String("state-dir", envOr("DWR_STATE_DIR", identity.DefaultStateDir()), "State directory")
	instance := fs.String("instance", envOr("DWR_INSTANCE", ""), "Optional instance name for multi-panel isolation")
	_ = fs.Parse(args)

	instName := sanitizeInstance(*instance)
	appName, serviceName := resolveInstanceNames(instName)
	payload, liveEndpoint, err := svcctl.InspectRuntime(*stateDir, appName, serviceName)
	if err != nil {
		fmt.Fprintf(os.Stderr, "status query error: %v\n", err)
		os.Exit(1)
	}
	if !liveEndpoint || instName != "" {
		payload["instance"] = instName
	}
	raw, _ := json.MarshalIndent(payload, "", "  ")
	fmt.Println(string(raw))
}

func handleStopCmd(args []string) {
	fs := flag.NewFlagSet("stop", flag.ExitOnError)
	stateDir := fs.String("state-dir", envOr("DWR_STATE_DIR", identity.DefaultStateDir()), "State directory")
	instance := fs.String("instance", envOr("DWR_INSTANCE", ""), "Optional instance name for multi-panel isolation")
	_ = fs.Parse(args)

	appName, serviceName := resolveInstanceNames(*instance)
	if err := svcctl.StopLocalProcess(*stateDir, appName); err != nil {
		if sysErr := svcctl.ControlService(serviceName, "stop"); sysErr == nil {
			fmt.Println("stopped systemd service", serviceName)
			return
		}
		fmt.Fprintf(os.Stderr, "stop failed: %v\n", err)
		os.Exit(1)
	}
	fmt.Println("relay-agent stopping cleanly")
}

func handleRestartCmd(args []string) {
	_, serviceName := resolveInstanceNames(parseInstanceFlag("restart", args))
	if err := svcctl.ControlService(serviceName, "restart"); err != nil {
		fmt.Fprintf(os.Stderr, "restart failed: %v\n", err)
		os.Exit(1)
	}
	fmt.Println("restarted service", serviceName)
}

type cliTarget struct {
	ControlURL  string
	NodeID      string
	EnrollToken string
	NodeToken   string
	Instance    string
	AppName     string
	ServiceName string
	StateDir    string
	Running     bool
	TunnelIDs   []string
}

func resolveRelayCLITarget(args []string, extraFlags func(*flag.FlagSet), extraValueFlags map[string]bool) (cliTarget, []string, error) {
	valFlags := map[string]bool{
		"instance":     true,
		"state-dir":    true,
		"control":      true,
		"node-id":      true,
		"enroll-token": true,
		"admin-token":  true,
	}
	for k, v := range extraValueFlags {
		valFlags[k] = v
	}
	flagArgs, posArgs := splitFlagsAndPositionals(args, valFlags)

	fs := flag.NewFlagSet("cli", flag.ContinueOnError)
	instance := fs.String("instance", envOr("DWR_INSTANCE", ""), "Optional instance name for multi-panel isolation")
	stateDir := fs.String("state-dir", envOr("DWR_STATE_DIR", identity.DefaultStateDir()), "State directory")
	controlFlag := fs.String("control", envOr("DWR_CONTROL_URL", ""), "Control plane base URL (defaults to running/saved node control URL)")
	nodeIDFlag := fs.String("node-id", envOr("DWR_NODE_ID", ""), "Relay node ID (defaults to running/saved node ID)")
	enrollFlag := fs.String("enroll-token", envOr("DWR_ENROLL_TOKEN", envOr("DWR_ADMIN_TOKEN", "")), "Optional enroll/admin token")
	adminFlag := fs.String("admin-token", "", "Alias for --enroll-token")
	if extraFlags != nil {
		extraFlags(fs)
	}
	if err := fs.Parse(flagArgs); err != nil {
		return cliTarget{}, nil, err
	}

	instName := sanitizeInstance(*instance)
	appName, serviceName := resolveInstanceNames(instName)

	target := cliTarget{
		ControlURL:  strings.TrimSpace(*controlFlag),
		NodeID:      strings.TrimSpace(*nodeIDFlag),
		EnrollToken: strings.TrimSpace(*adminFlag),
		Instance:    instName,
		AppName:     appName,
		ServiceName: serviceName,
		StateDir:    *stateDir,
	}
	if target.EnrollToken == "" {
		target.EnrollToken = strings.TrimSpace(*enrollFlag)
	}

	if payload, running, err := svcctl.QueryLocalStatus(*stateDir, appName); err == nil && running {
		target.Running = true
		if stMap, ok := payload["status"].(map[string]any); ok {
			if target.ControlURL == "" {
				if v, ok := stMap["control_url"].(string); ok {
					target.ControlURL = strings.TrimSpace(v)
				}
			}
			if target.NodeID == "" {
				if v, ok := stMap["node_id"].(string); ok {
					target.NodeID = strings.TrimSpace(v)
				}
			}
			if rawTuns, ok := stMap["tunnels"].([]any); ok {
				for _, item := range rawTuns {
					if tm, ok := item.(map[string]any); ok {
						if tid, ok := tm["id"].(string); ok && tid != "" {
							target.TunnelIDs = append(target.TunnelIDs, tid)
						}
					}
				}
			}
		}
	}

	_, _, _ = identity.MigrateLegacyLinuxRootState(*stateDir)

	if target.ControlURL == "" || target.NodeID == "" {
		if rt, err := identity.LoadRelayRuntime(*stateDir, appName); err == nil {
			if target.ControlURL == "" {
				target.ControlURL = strings.TrimSpace(rt.ControlURL)
			}
			if target.NodeID == "" {
				target.NodeID = strings.TrimSpace(rt.NodeID)
			}
		}
	}

	if target.NodeID != "" {
		if rid, err := identity.LoadRelay(*stateDir, relayIdentityKey(instName, target.NodeID)); err == nil {
			target.NodeToken = rid.NodeToken
		}
	}
	return target, append(posArgs, fs.Args()...), nil
}

func handleReleaseCmd(args []string) {
	target, _, err := resolveRelayCLITarget(args, nil, nil)
	if err != nil {
		if errors.Is(err, flag.ErrHelp) {
			os.Exit(0)
		}
		fmt.Fprintf(os.Stderr, "release parse error: %v\n", err)
		os.Exit(2)
	}
	if target.ControlURL == "" || target.NodeID == "" {
		fmt.Fprintln(os.Stderr, "cannot auto-detect --control and --node-id (pass them explicitly or run from a configured relay host)")
		os.Exit(2)
	}

	res, err := executeReleaseNode(nil, target)
	if err != nil {
		fmt.Fprintf(os.Stderr, "release failed: %v\n", err)
		os.Exit(1)
	}
	fmt.Println(res.Message)

	if err := svcctl.StopLocalProcess(target.StateDir, target.AppName); err != nil {
		_ = svcctl.ControlService(target.ServiceName, "stop")
	}
	if svcctl.IsAutostartEnabled(target.ServiceName) {
		if err := svcctl.DisableAutostart(target.ServiceName); err != nil {
			fmt.Fprintf(os.Stderr, "warning: could not disable boot autostart for %s (may need sudo): %v\n", target.ServiceName, err)
		} else {
			fmt.Println("disabled boot autostart for", target.ServiceName)
		}
	}
}

func handleKickCmd(args []string) {
	var (
		tunnelFlag string
		allFlag    bool
	)
	target, posArgs, err := resolveRelayCLITarget(args, func(fs *flag.FlagSet) {
		fs.StringVar(&tunnelFlag, "tunnel", "", "Tunnel ID to kick")
		fs.BoolVar(&allFlag, "all", false, "Kick all active rooms/tunnels currently hosted on this node")
	}, map[string]bool{"tunnel": true})
	if err != nil {
		if errors.Is(err, flag.ErrHelp) {
			os.Exit(0)
		}
		fmt.Fprintf(os.Stderr, "kick parse error: %v\n", err)
		os.Exit(2)
	}
	if target.ControlURL == "" || (allFlag && target.NodeID == "") {
		fmt.Fprintln(os.Stderr, "cannot auto-detect --control / --node-id (pass them explicitly or start relay-agent first)")
		os.Exit(2)
	}

	tunnelIDs := collectUniqueStrings(tunnelFlag, posArgs)
	if !allFlag && len(tunnelIDs) == 0 {
		if len(target.TunnelIDs) > 0 {
			fmt.Fprintf(os.Stderr, "active tunnels on %s: %s\n", target.NodeID, strings.Join(target.TunnelIDs, ", "))
		}
		fmt.Fprintln(os.Stderr, "usage: relay-agent kick <tunnel_id>... | --all [--instance name]")
		os.Exit(2)
	}

	kicked, err := executeKickTunnels(nil, target, tunnelIDs, allFlag)
	if err != nil {
		fmt.Fprintf(os.Stderr, "kick failed: %v\n", err)
		os.Exit(1)
	}
	if len(kicked) == 0 {
		fmt.Printf("no active rooms/tunnels found on node %s\n", target.NodeID)
		return
	}
	fmt.Printf("kicked %d tunnel(s): %s\n", len(kicked), strings.Join(kicked, ", "))
}

type releaseCLIResult struct {
	AlreadyReleased bool
	KickedTunnels   int
	Message         string
}

func executeReleaseNode(client *http.Client, target cliTarget) (releaseCLIResult, error) {
	url := fmt.Sprintf("%s/api/v1/nodes/%s", strings.TrimRight(target.ControlURL, "/"), target.NodeID)
	status, body, err := doRelayControlRequest(client, http.MethodDelete, url, target, nil)
	if err != nil {
		return releaseCLIResult{}, err
	}
	if status == http.StatusNotFound || status == http.StatusGone {
		return releaseCLIResult{
			AlreadyReleased: true,
			Message:         fmt.Sprintf("node %s already absent/released on control plane; cleaning up local agent", target.NodeID),
		}, nil
	}
	if status >= 300 {
		return releaseCLIResult{}, fmt.Errorf("control plane DELETE %s -> HTTP %d: %s", url, status, strings.TrimSpace(string(body)))
	}
	var resp struct {
		DeletedNode   string `json:"deleted_node"`
		KickedTunnels int    `json:"kicked_tunnels"`
	}
	_ = json.Unmarshal(body, &resp)
	return releaseCLIResult{
		KickedTunnels: resp.KickedTunnels,
		Message:       fmt.Sprintf("released node %s on control plane (kicked %d room(s))", target.NodeID, resp.KickedTunnels),
	}, nil
}

func executeKickTunnels(client *http.Client, target cliTarget, tunnelIDs []string, kickAll bool) ([]string, error) {
	targets := append([]string(nil), tunnelIDs...)
	if kickAll {
		snapURL := fmt.Sprintf("%s/api/v1/nodes/%s/snapshot", strings.TrimRight(target.ControlURL, "/"), target.NodeID)
		status, body, err := doRelayControlRequest(client, http.MethodGet, snapURL, target, nil)
		if err != nil {
			return nil, err
		}
		if status >= 300 {
			return nil, fmt.Errorf("fetch node snapshot -> HTTP %d: %s", status, strings.TrimSpace(string(body)))
		}
		var snap proto.NodeSnapshotResponse
		if err := json.Unmarshal(body, &snap); err != nil {
			return nil, fmt.Errorf("parse snapshot response: %w", err)
		}
		for _, tun := range snap.Tunnels {
			if tun.ID != "" {
				targets = append(targets, tun.ID)
			}
		}
		targets = collectUniqueStrings("", targets)
	}

	kicked := make([]string, 0, len(targets))
	for _, tid := range targets {
		delURL := fmt.Sprintf("%s/api/v1/tunnels/%s", strings.TrimRight(target.ControlURL, "/"), tid)
		status, body, err := doRelayControlRequest(client, http.MethodDelete, delURL, target, nil)
		if err != nil {
			return kicked, err
		}
		if status >= 300 {
			return kicked, fmt.Errorf("kick tunnel %s -> HTTP %d: %s", tid, status, strings.TrimSpace(string(body)))
		}
		kicked = append(kicked, tid)
	}
	return kicked, nil
}

func doRelayControlRequest(client *http.Client, method, url string, target cliTarget, reqBody any) (int, []byte, error) {
	if client == nil {
		client = &http.Client{Timeout: 8 * time.Second}
	}
	var bodyReader io.Reader
	if reqBody != nil {
		raw, err := json.Marshal(reqBody)
		if err != nil {
			return 0, nil, err
		}
		bodyReader = bytes.NewReader(raw)
	}
	req, err := http.NewRequest(method, url, bodyReader)
	if err != nil {
		return 0, nil, err
	}
	if reqBody != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	if target.EnrollToken != "" {
		req.Header.Set("Authorization", "Bearer "+target.EnrollToken)
	}
	if target.NodeToken != "" {
		req.Header.Set("X-Node-Token", target.NodeToken)
	}
	resp, err := client.Do(req)
	if err != nil {
		return 0, nil, err
	}
	defer resp.Body.Close()
	raw, _ := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	return resp.StatusCode, raw, nil
}

func splitFlagsAndPositionals(args []string, valueFlags map[string]bool) (flagArgs, posArgs []string) {
	for i := 0; i < len(args); i++ {
		a := args[i]
		if a == "--" {
			posArgs = append(posArgs, args[i+1:]...)
			break
		}
		if strings.HasPrefix(a, "-") && len(a) > 1 {
			name := strings.TrimLeft(a, "-")
			hasEq := false
			if eq := strings.IndexByte(name, '='); eq >= 0 {
				name = name[:eq]
				hasEq = true
			}
			flagArgs = append(flagArgs, a)
			if !hasEq && valueFlags[name] && i+1 < len(args) {
				i++
				flagArgs = append(flagArgs, args[i])
			}
			continue
		}
		posArgs = append(posArgs, a)
	}
	return flagArgs, posArgs
}

func collectUniqueStrings(first string, rest []string) []string {
	var out []string
	seen := make(map[string]struct{}, 1+len(rest))
	add := func(v string) {
		v = strings.TrimSpace(v)
		if v == "" {
			return
		}
		if _, ok := seen[v]; ok {
			return
		}
		seen[v] = struct{}{}
		out = append(out, v)
	}
	add(first)
	for _, r := range rest {
		add(r)
	}
	return out
}

func handleServiceCmd(args []string) {
	if len(args) == 0 {
		printUsage()
		os.Exit(2)
	}
	action := args[0]
	switch action {
	case "install":
		exe, err := os.Executable()
		if err != nil {
			fmt.Fprintf(os.Stderr, "resolve executable: %v\n", err)
			os.Exit(1)
		}
		instFlag, hasInstFlag := extractInstanceFlag(args[1:])
		if !hasInstFlag {
			instFlag = os.Getenv("DWR_INSTANCE")
		}
		instName := sanitizeInstance(instFlag)
		_, serviceName := resolveInstanceNames(instName)
		runArgs := append([]string{"run"}, args[1:]...)
		if !hasInstFlag && instName != "" {
			runArgs = append(runArgs, "--instance", instName)
		}
		runArgs = svcctl.AppendMissingEnvFlags(runArgs, map[string]string{
			"state-dir": "DWR_STATE_DIR",
			"config":    "DWR_CONFIG",
		})
		desc := "dst-wg-relay Relay Node Agent"
		if instName != "" {
			desc += " (" + instName + ")"
		}
		if err := svcctl.InstallAutostart(svcctl.Spec{
			Name:        serviceName,
			Description: desc,
			ExecPath:    exe,
			Args:        runArgs,
		}); err != nil {
			fmt.Fprintf(os.Stderr, "install service failed: %v\n", err)
			os.Exit(1)
		}
		fmt.Println("installed and enabled boot autostart for", serviceName)
	case "uninstall":
		_, serviceName := resolveInstanceNames(parseInstanceFlag("service uninstall", args[1:]))
		if err := svcctl.UninstallAutostart(serviceName); err != nil {
			fmt.Fprintf(os.Stderr, "uninstall failed: %v\n", err)
			os.Exit(1)
		}
		fmt.Println("stopped and removed boot autostart for", serviceName)
	case "start", "stop", "restart":
		_, serviceName := resolveInstanceNames(parseInstanceFlag("service "+action, args[1:]))
		if err := svcctl.ControlService(serviceName, action); err != nil {
			fmt.Fprintf(os.Stderr, "service %s failed: %v\n", action, err)
			os.Exit(1)
		}
		fmt.Printf("service %s %s succeeded\n", serviceName, action)
	case "status":
		handleStatusCmd(args[1:])
	default:
		fmt.Fprintf(os.Stderr, "unknown service action %q\n", action)
		os.Exit(2)
	}
}

func printUsage() {
	fmt.Print(`Usage:
  relay-agent [run] [flags]             Start relay agent (auto-loads relay-agent.json or /etc/dst-wg-relay/relay-agent.json; supports --config, --private, --allow-tcp, --allow-egress, --instance)
  relay-agent status [--instance name]  Show live running status and autostart state
  relay-agent stop | restart [--instance name]
  relay-agent release [--instance name] [--control URL --node-id ID --enroll-token TOKEN]
                                        Release node on control plane, kick all rooms, stop agent & disable autostart
  relay-agent kick <tunnel_id>... | --all [--instance name] [--control URL --node-id ID]
                                        Kick specified room(s) or all rooms hosted by this node
  relay-agent service install [flags]   Install systemd (Linux) or Run autostart (Windows)
  relay-agent service start|stop|restart|uninstall|status [--instance name]
  relay-agent version                   Print build version and exit
`)
}

func sanitizeInstance(v string) string {
	v = strings.TrimSpace(v)
	if v == "" {
		return ""
	}
	var b strings.Builder
	for i := 0; i < len(v); i++ {
		c := v[i]
		if (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') || c == '-' || c == '_' {
			b.WriteByte(c)
		} else {
			b.WriteByte('-')
		}
	}
	return strings.Trim(b.String(), "-")
}

func resolveInstanceNames(instance string) (appName, serviceName string) {
	inst := sanitizeInstance(instance)
	if inst == "" {
		return relayAppName, svcctl.RelayServiceName
	}
	return relayAppName + "-" + inst, svcctl.RelayServiceName + "-" + inst
}

func resolveNFTTable(explicit, instance, wgIface string) string {
	if strings.TrimSpace(explicit) != "" {
		return nft.SanitizeTableName(explicit)
	}
	if inst := sanitizeInstance(instance); inst != "" {
		return nft.SanitizeTableName("dst_relay_" + inst)
	}
	if wg := strings.TrimSpace(wgIface); wg != "" && wg != "wg0" {
		return nft.SanitizeTableName("dst_relay_" + wg)
	}
	return "dst_relay"
}

func relayIdentityKey(instance, nodeID string) string {
	if inst := sanitizeInstance(instance); inst != "" {
		return inst + "-" + nodeID
	}
	return nodeID
}

func parseInstanceFlag(cmd string, args []string) string {
	fs := flag.NewFlagSet(cmd, flag.ExitOnError)
	instance := fs.String("instance", envOr("DWR_INSTANCE", ""), "Optional instance name for multi-panel isolation")
	_ = fs.Parse(args)
	return *instance
}

func extractInstanceFlag(args []string) (string, bool) {
	for i := 0; i < len(args); i++ {
		a := args[i]
		if a == "--" {
			break
		}
		if a == "--instance" || a == "-instance" {
			if i+1 < len(args) {
				return args[i+1], true
			}
			return "", true
		}
		if strings.HasPrefix(a, "--instance=") {
			return strings.TrimPrefix(a, "--instance="), true
		}
		if strings.HasPrefix(a, "-instance=") {
			return strings.TrimPrefix(a, "-instance="), true
		}
	}
	return "", false
}

func readWGPublicKey(iface string) (string, error) {
	out, err := exec.Command("wg", "show", iface, "public-key").Output()
	if err != nil {
		return "", fmt.Errorf("wg show %s public-key: %w", iface, err)
	}
	return strings.TrimSpace(string(out)), nil
}

func envOr(key, fallback string) string {
	if v := os.Getenv(key); v != "" {
		return v
	}
	return fallback
}

func envBool(key string, fallback bool) bool {
	v := strings.TrimSpace(strings.ToLower(os.Getenv(key)))
	switch v {
	case "1", "true", "yes", "on":
		return true
	case "0", "false", "no", "off":
		return false
	default:
		return fallback
	}
}

func parseIdleTimeout(raw string) (time.Duration, error) {
	v := strings.ToLower(strings.TrimSpace(raw))
	switch v {
	case "", "0", "0s", "0m", "never", "forever", "none", "off":
		return 0, nil
	}
	d, err := time.ParseDuration(v)
	if err != nil {
		return 0, err
	}
	if d < 0 {
		return 0, fmt.Errorf("idle timeout must be >= 0 or 'never'")
	}
	return d, nil
}

func monthlyLimitBytesFromGB(gb float64) (uint64, error) {
	if gb < 0 {
		return 0, fmt.Errorf("monthly limit must be >= 0")
	}
	if gb == 0 {
		return 0, nil
	}
	const bytesPerGiB = 1024 * 1024 * 1024
	return uint64(gb * bytesPerGiB), nil
}
