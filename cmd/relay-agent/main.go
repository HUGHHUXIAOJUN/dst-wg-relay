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
			if err := svcctl.ControlService(svcctl.RelayServiceName, "restart"); err != nil {
				fmt.Fprintf(os.Stderr, "restart failed: %v\n", err)
				os.Exit(1)
			}
			fmt.Println("relay-agent service restarted")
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
	controlURL := fs.String("control", envOr("DWR_CONTROL_URL", "http://127.0.0.1:8080"), "Control plane base URL")
	enrollToken := fs.String("enroll-token", envOr("DWR_ENROLL_TOKEN", envOr("DWR_ADMIN_TOKEN", "dev-admin-secret")), "Node enrollment token or admin token")
	adminToken := fs.String("admin-token", "", "Alias for --enroll-token")
	stateDir := fs.String("state-dir", envOr("DWR_STATE_DIR", identity.DefaultStateDir()), "Directory for node secret and runtime status")
	nodeID := fs.String("node-id", envOr("DWR_NODE_ID", "relay-01"), "Unique relay node ID")
	nodeName := fs.String("name", envOr("DWR_NODE_NAME", "公益测试节点 01"), "Display name")
	region := fs.String("region", envOr("DWR_REGION", "HK-BGP"), "Region / ISP tag")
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
	dryRun := fs.Bool("dry-run", false, "Simulate wg/nftables/tc without Linux root privileges")
	_ = fs.Parse(args)

	token := strings.TrimSpace(*adminToken)
	if token == "" {
		token = strings.TrimSpace(*enrollToken)
	}

	logger := slog.New(slog.NewTextHandler(os.Stdout, &slog.HandlerOptions{Level: slog.LevelInfo}))

	relayID, err := identity.LoadOrCreateRelay(*stateDir, *nodeID)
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
		TableName:   "dst_relay",
		PublicIface: *publicIface,
		WGIface:     *wgIface,
		WGPort:      uint16(*wgPort),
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
			NodeID:         *nodeID,
			InstanceID:     instanceID,
			Name:           *nodeName,
			Region:         *region,
			PublicIP:       *publicIP,
			WGPort:         uint16(*wgPort),
			WGPublicKey:    pubKey,
			TunnelCIDR:     *tunnelCIDR,
			PortRangeStart: uint16(*portStart),
			PortRangeEnd:   uint16(*portEnd),
			MaxTunnels:     *maxTunnels,
			RateLimitMbps:  *rateMbps,
			IsPrivate:      *isPrivate,
			NodeToken:      relayID.NodeToken,
			ProbeURL:       resolvedProbeURL,
		},
		SyncInterval:    *syncInterval,
		PeerRateMbps:    *rateMbps,
		EnableDNSProxy:  *enableDNS,
		DNSListenAddr:   *dnsListen,
		UpstreamDNS:     *upstreamDNS,
		ProbeListenAddr: *probeListen,
		Prober:          hostProber,
		OnReleased: func() {
			if err := svcctl.DisableAutostart(svcctl.RelayServiceName); err != nil {
				logger.Warn("failed to disable boot autostart automatically (may require root or not installed)", "err", err)
			} else {
				logger.Info("disabled boot autostart for relay-agent")
			}
		},
		Logger: logger,
	}, wgMgr, nftMgr, qosMgr)

	ctx, cancel := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer cancel()

	localTok, _ := identity.RandomHex("loc_", 8)
	if err := svcctl.StartLocalControlServer(ctx, *stateDir, relayAppName, localTok, func() any {
		st := ag.StatusSnapshot()
		return map[string]any{
			"running":           true,
			"autostart_enabled": svcctl.IsAutostartEnabled(svcctl.RelayServiceName),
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
	_ = fs.Parse(args)

	autostart := svcctl.IsAutostartEnabled(svcctl.RelayServiceName)
	payload, running, err := svcctl.QueryLocalStatus(*stateDir, relayAppName)
	if err != nil {
		fmt.Fprintf(os.Stderr, "status query error: %v\n", err)
		os.Exit(1)
	}
	if !running {
		out := map[string]any{
			"running":           false,
			"autostart_enabled": autostart,
		}
		raw, _ := json.MarshalIndent(out, "", "  ")
		fmt.Println(string(raw))
		return
	}
	payload["autostart_enabled"] = autostart
	raw, _ := json.MarshalIndent(payload, "", "  ")
	fmt.Println(string(raw))
}

func handleStopCmd(args []string) {
	fs := flag.NewFlagSet("stop", flag.ExitOnError)
	stateDir := fs.String("state-dir", envOr("DWR_STATE_DIR", identity.DefaultStateDir()), "State directory")
	_ = fs.Parse(args)

	if err := svcctl.StopLocalProcess(*stateDir, relayAppName); err != nil {
		if sysErr := svcctl.ControlService(svcctl.RelayServiceName, "stop"); sysErr == nil {
			fmt.Println("stopped relay-agent systemd service")
			return
		}
		fmt.Fprintf(os.Stderr, "stop failed: %v\n", err)
		os.Exit(1)
	}
	fmt.Println("relay-agent stopping cleanly")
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
		runArgs := append([]string{"run"}, args[1:]...)
		if err := svcctl.InstallAutostart(svcctl.Spec{
			Name:        svcctl.RelayServiceName,
			Description: "dst-wg-relay Relay Node Agent",
			ExecPath:    exe,
			Args:        runArgs,
		}); err != nil {
			fmt.Fprintf(os.Stderr, "install service failed: %v\n", err)
			os.Exit(1)
		}
		fmt.Println("installed and enabled boot autostart for", svcctl.RelayServiceName)
	case "uninstall":
		if err := svcctl.UninstallAutostart(svcctl.RelayServiceName); err != nil {
			fmt.Fprintf(os.Stderr, "uninstall failed: %v\n", err)
			os.Exit(1)
		}
		fmt.Println("stopped and removed boot autostart for", svcctl.RelayServiceName)
	case "start", "stop", "restart":
		if err := svcctl.ControlService(svcctl.RelayServiceName, action); err != nil {
			fmt.Fprintf(os.Stderr, "service %s failed: %v\n", action, err)
			os.Exit(1)
		}
		fmt.Printf("service %s %s succeeded\n", svcctl.RelayServiceName, action)
	case "status":
		handleStatusCmd(args[1:])
	default:
		fmt.Fprintf(os.Stderr, "unknown service action %q\n", action)
		os.Exit(2)
	}
}

func printUsage() {
	fmt.Print(`Usage:
  relay-agent [run] [flags]             Start relay agent (supports --private, --enroll-token, etc.)
  relay-agent status                    Show live running status and autostart state
  relay-agent stop | restart            Stop or restart relay agent
  relay-agent service install [flags]   Install systemd (Linux) or Run autostart (Windows)
  relay-agent service start|stop|restart|uninstall|status
`)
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
