package main

import (
	"context"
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

	"dst-wg-relay/internal/pkg/proto"
	"dst-wg-relay/internal/pkg/wgkey"
	"dst-wg-relay/internal/relay/agent"
	"dst-wg-relay/internal/relay/nft"
	"dst-wg-relay/internal/relay/probe"
	"dst-wg-relay/internal/relay/qos"
	"dst-wg-relay/internal/relay/wg"
)

func main() {
	controlURL := flag.String("control", envOr("DWR_CONTROL_URL", "http://127.0.0.1:8080"), "Control plane base URL")
	adminToken := flag.String("admin-token", envOr("DWR_ADMIN_TOKEN", "dev-admin-secret"), "Relay/Admin bearer token")
	nodeID := flag.String("node-id", envOr("DWR_NODE_ID", "relay-01"), "Unique relay node ID")
	nodeName := flag.String("name", envOr("DWR_NODE_NAME", "公益测试节点 01"), "Display name")
	region := flag.String("region", envOr("DWR_REGION", "HK-BGP"), "Region / ISP tag")
	publicIP := flag.String("public-ip", envOr("DWR_PUBLIC_IP", "203.0.113.10"), "Node public IPv4 address")
	publicIface := flag.String("public-iface", envOr("DWR_PUBLIC_IFACE", "eth0"), "Public network interface name")
	wgIface := flag.String("wg-iface", envOr("DWR_WG_IFACE", "wg0"), "WireGuard interface name")
	wgPort := flag.Uint("wg-port", 51820, "WireGuard UDP listen port")
	wgPubKey := flag.String("wg-pubkey", envOr("DWR_WG_PUBKEY", ""), "WireGuard interface public key (auto-read in Linux or generated in dry-run if empty)")
	tunnelCIDR := flag.String("tunnel-cidr", "10.66.0.0/16", "Tunnel subnet CIDR")
	portStart := flag.Uint("port-start", 20000, "First allocatable public UDP port")
	portEnd := flag.Uint("port-end", 21000, "Last allocatable public UDP port")
	maxTunnels := flag.Int("max-tunnels", 100, "Maximum concurrent tunnels on this node")
	rateMbps := flag.Int("rate-mbps", 10, "Per-tunnel bandwidth cap in Mbps (0 disables tc)")
	enableDNS := flag.Bool("dns-proxy", false, "Start relay whitelist DNS proxy on <server_wg_ip>:53")
	dnsListen := flag.String("dns-listen", "", "Override DNS listen address (default <server_wg_ip>:53)")
	upstreamDNS := flag.String("upstream-dns", "1.1.1.1:53", "Upstream recursive DNS server")
	probeListen := flag.String("probe-listen", envOr("DWR_PROBE_LISTEN", ":18080"), "HTTP /ping listen addr for browser TCP RTT probes (empty disables)")
	probeURL := flag.String("probe-url", envOr("DWR_PROBE_URL", ""), "Public HTTP/HTTPS /ping URL advertised to web portal (auto-derived if empty)")
	syncInterval := flag.Duration("sync-interval", 5*time.Second, "Reconciliation polling interval")
	dryRun := flag.Bool("dry-run", false, "Simulate wg/nftables/tc without Linux root privileges")
	flag.Parse()

	logger := slog.New(slog.NewTextHandler(os.Stdout, &slog.HandlerOptions{Level: slog.LevelInfo}))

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
		ControlURL: *controlURL,
		AdminToken: *adminToken,
		Node: proto.NodeRegisterRequest{
			NodeID:         *nodeID,
			Name:           *nodeName,
			Region:         *region,
			PublicIP:       *publicIP,
			WGPort:         uint16(*wgPort),
			WGPublicKey:    pubKey,
			TunnelCIDR:     *tunnelCIDR,
			PortRangeStart: uint16(*portStart),
			PortRangeEnd:   uint16(*portEnd),
			MaxTunnels:     *maxTunnels,
			ProbeURL:       resolvedProbeURL,
		},
		SyncInterval:    *syncInterval,
		PeerRateMbps:    *rateMbps,
		EnableDNSProxy:  *enableDNS,
		DNSListenAddr:   *dnsListen,
		UpstreamDNS:     *upstreamDNS,
		ProbeListenAddr: *probeListen,
		Prober:          hostProber,
		Logger:          logger,
	}, wgMgr, nftMgr, qosMgr)

	ctx, cancel := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer cancel()

	if err := ag.Run(ctx); err != nil {
		logger.Error("relay-agent exited with error", "err", err)
		os.Exit(1)
	}
	logger.Info("relay-agent stopped cleanly")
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
