package main

import (
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"log/slog"
	"net"
	"os"
	"os/exec"
	"os/signal"
	"strings"
	"syscall"
	"time"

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
	publicIface := fs.String("public-iface", envOr("DWR_PUBLIC_IFACE", "eth0"), "Public network interface name")
	wgIface := fs.String("wg-iface", envOr("DWR_WG_IFACE", "wg0"), "WireGuard interface name")
	wgPort := fs.Uint("wg-port", 51820, "WireGuard UDP listen port")
	wgPubKey := fs.String("wg-pubkey", envOr("DWR_WG_PUBKEY", ""), "WireGuard interface public key (auto-read in Linux or generated in dry-run if empty)")
	tunnelCIDR := fs.String("tunnel-cidr", "10.66.0.0/16", "Tunnel subnet CIDR")
	portStart := fs.Uint("port-start", 20000, "First allocatable public UDP port")
	portEnd := fs.Uint("port-end", 21000, "Last allocatable public UDP port")
	maxTunnels := fs.Int("max-tunnels", 100, "Maximum concurrent tunnels on this node")
	rateMbps := fs.Int("rate-mbps", 10, "Per-tunnel bandwidth cap in Mbps (0 disables tc)")
	isPrivate := fs.Bool("private", false, "Register as a private node (visible only to its owner)")
	enableDNS := fs.Bool("dns-proxy", false, "Start relay whitelist DNS proxy on <server_wg_ip>:53")
	dnsListen := fs.String("dns-listen", "", "Override DNS listen address (default <server_wg_ip>:53)")
	upstreamDNS := fs.String("upstream-dns", "1.1.1.1:53", "Upstream recursive DNS server")
	probeListen := fs.String("probe-listen", envOr("DWR_PROBE_LISTEN", ":18080"), "HTTP /ping listen addr for browser TCP RTT probes (empty disables)")
	probeURL := fs.String("probe-url", envOr("DWR_PROBE_URL", ""), "Public HTTP/HTTPS /ping URL advertised to web portal")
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

	instName := sanitizeInstance(*instance)
	appName, serviceName := resolveInstanceNames(instName)

	token := strings.TrimSpace(*adminToken)
	if token == "" {
		token = strings.TrimSpace(*enrollToken)
	}

	logger := slog.New(slog.NewTextHandler(os.Stdout, &slog.HandlerOptions{Level: slog.LevelInfo}))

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
	resolvedRegion := agent.ResolveRegion(context.Background(), *region, *publicIP, *dryRun, nil)

	monIface := strings.TrimSpace(*trafficIface)
	if monIface == "" {
		monIface = *publicIface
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
	nftCfg := nft.Config{
		TableName:   resolveNFTTable(*nftTable, instName, *wgIface),
		PublicIface: *publicIface,
		WGIface:     *wgIface,
		WGPort:      uint16(*wgPort),
		PortStart:   uint16(*portStart),
		PortEnd:     uint16(*portEnd),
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

	ag := agent.New(agent.Config{
		ControlURL:  *controlURL,
		EnrollToken: token,
		NodeToken:   relayID.NodeToken,
		Node: proto.NodeRegisterRequest{
			NodeID:                   *nodeID,
			InstanceID:               instanceID,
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
			IsPrivate:                *isPrivate,
			NodeToken:                relayID.NodeToken,
			TrafficMode:              normalizedTrafficMode,
			MonthlyTrafficLimitBytes: limitBytes,
			ProbeURL:                 resolvedProbeURL,
		},
		SyncInterval:     *syncInterval,
		ClientOfflineTTL: *clientOfflineTTL,
		IdleTimeout:      idleTimeout,
		PeerRateMbps:     *rateMbps,
		EnableDNSProxy:   *enableDNS,
		DNSListenAddr:    *dnsListen,
		UpstreamDNS:      *upstreamDNS,
		ProbeListenAddr:  *probeListen,
		Prober:           hostProber,
		TrafficTracker:   trafficTracker,
		TemplateLoader:   tmplLoader,
		OnReleased: func() {
			if err := svcctl.DisableAutostart(serviceName); err != nil {
				logger.Warn("failed to disable boot autostart automatically (may require root or not installed)", "service", serviceName, "err", err)
			} else {
				logger.Info("disabled boot autostart for relay-agent", "service", serviceName)
			}
		},
		Logger: logger,
	}, wgMgr, nftMgr, qosMgr)

	ctx, cancel := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer cancel()

	localTok, _ := identity.RandomHex("loc_", 8)
	if err := svcctl.StartLocalControlServer(ctx, *stateDir, appName, localTok, func() any {
		st := ag.StatusSnapshot()
		return map[string]any{
			"running":           true,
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
	autostart := svcctl.IsAutostartEnabled(serviceName)
	payload, running, err := svcctl.QueryLocalStatus(*stateDir, appName)
	if err != nil {
		fmt.Fprintf(os.Stderr, "status query error: %v\n", err)
		os.Exit(1)
	}
	if !running {
		out := map[string]any{
			"running":           false,
			"instance":          instName,
			"service_name":      serviceName,
			"autostart_enabled": autostart,
		}
		raw, _ := json.MarshalIndent(out, "", "  ")
		fmt.Println(string(raw))
		return
	}
	payload["autostart_enabled"] = autostart
	payload["service_name"] = serviceName
	if instName != "" {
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
  relay-agent [run] [flags]             Start relay agent (supports --private, --enroll-token, --instance, etc.)
  relay-agent status [--instance name]  Show live running status and autostart state
  relay-agent stop | restart [--instance name]
  relay-agent service install [flags]   Install systemd (Linux) or Run autostart (Windows)
  relay-agent service start|stop|restart|uninstall|status [--instance name]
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
