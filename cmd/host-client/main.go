package main

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"log/slog"
	"net"
	"net/netip"
	"os"
	"os/signal"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"time"

	"dst-wg-relay/internal/client/game/dst"
	"dst-wg-relay/internal/client/tunnel"
	"dst-wg-relay/internal/pkg/buildinfo"
	"dst-wg-relay/internal/pkg/gamespec"
	"dst-wg-relay/internal/pkg/identity"
	"dst-wg-relay/internal/pkg/proto"
	"dst-wg-relay/internal/pkg/svcctl"
)

const clientAppName = "host-client"

func main() {
	args := os.Args[1:]
	if len(args) > 0 && (args[0] == "version" || args[0] == "--version" || args[0] == "-version") {
		fmt.Printf("host-client %s\n", buildinfo.Current())
		return
	}
	if len(args) > 0 && !strings.HasPrefix(args[0], "-") {
		switch args[0] {
		case "run":
			runClient(args[1:])
			return
		case "status":
			handleStatusCmd(args[1:])
			return
		case "stop":
			handleStopCmd(args[1:])
			return
		case "restart":
			if err := svcctl.ControlService(svcctl.ClientServiceName, "restart"); err != nil {
				fmt.Fprintf(os.Stderr, "restart failed: %v\n", err)
				os.Exit(1)
			}
			fmt.Println("host-client service restarted")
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
	runClient(args)
}

func runClient(args []string) {
	fs := flag.NewFlagSet("run", flag.ExitOnError)
	configPathFlag := fs.String("config", envOr("DWR_CONFIG", ""), "Optional JSON preset config (auto-loads host-client.json beside exe or in cwd)")
	controlURL := fs.String("control", envOr("DWR_CONTROL_URL", "http://127.0.0.1:8080"), "Control plane base URL")
	authToken := fs.String("token", envOr("DWR_TOKEN", ""), "Optional user/enroll token (required when connecting to a private relay node)")
	stateDir := fs.String("state-dir", envOr("DWR_STATE_DIR", identity.DefaultStateDir()), "Directory for persistent device key and status files")
	userID := fs.String("user", envOr("DWR_USER", defaultUserID()), "User ID / host identifier")
	nodeID := fs.String("node", envOr("DWR_NODE", ""), "Preferred relay node ID (empty picks first online node)")
	netnsName := fs.String("netns", envOr("DWR_NETNS", "dstns"), "Linux network namespace name for isolated game hosting (Linux game mode)")
	gameID := fs.String("game", envOr("DWR_GAME", "dst"), "Game profile ID (see /api/v1/games; ignored when --forward is set)")
	sessionFlag := fs.String("session", envOr("DWR_SESSION", ""), "Optional persistent session key for port reuse across reconnects")
	shards := fs.Int("shards", 0, "Number of ports/shards to request (0 uses game default or discovered cluster count)")
	clusterDir := fs.String("cluster-dir", envOr("DWR_CLUSTER_DIR", ""), "Optional path to a specific DST Cluster folder (e.g. .../Cluster_1) to align ports automatically")
	restoreOnExit := fs.Bool("restore-on-exit", true, "Restore original DST server.ini ports when host-client exits")
	socks5Listen := fs.String("socks5", envOr("DWR_SOCKS5", ""), "Run local RFC1928 SOCKS5 egress gateway (e.g. 127.0.0.1:10808 or :10808; requires relay --allow-egress)")
	socks5Auth := fs.String("socks5-auth", envOr("DWR_SOCKS5_AUTH", ""), "Optional user:password authentication for local SOCKS5 gateway")
	egressDNS := fs.String("egress-dns", envOr("DWR_EGRESS_DNS", "1.1.1.1,223.5.5.5"), "Comma-separated IPv4 DNS resolvers queried inside WireGuard for SOCKS5 domains")
	dryRun := fs.Bool("dry-run", false, "Run control lease + config alignment without installing kernel/userspace packet driver")
	var (
		forwardSpecs  stringListFlag
		localPortArg  stringListFlag
		publicPortArg stringListFlag
		protoArg      stringListFlag
		procNameArg   stringListFlag
	)
	fs.Var(&forwardSpecs, "forward", "Expose local TCP/UDP service via relay public port (repeatable, e.g. 127.0.0.1:2888, tcp:localhost:8080, udp:127.0.0.1:7777, both:8080)")
	fs.Var(&localPortArg, "local-ports", "Local game listening ports for Port-Rewrite NAT (e.g. 8211 or 25565,25575; overrides game defaults)")
	fs.Var(&publicPortArg, "public-ports", "Optional preferred public ports on the relay node (strictly validated against node range and active leases)")
	fs.Var(&protoArg, "proto", "Optional per-port protocol override in game mode (udp|tcp|both; TCP requires relay --allow-tcp)")
	fs.Var(&procNameArg, "process-names", "Optional extra executable names for WinDivert process split-tunneling (e.g. PalServer.exe,java.exe)")
	_ = fs.Parse(args)

	logger := slog.New(slog.NewTextHandler(os.Stdout, &slog.HandlerOptions{Level: slog.LevelInfo}))
	logger.Info("starting host-client", "version", buildinfo.Current())

	exePath, _ := os.Executable()
	workDir, _ := os.Getwd()
	cfgPath, hasCfg, err := resolveConfigPath(*configPathFlag, exePath, workDir)
	if err != nil {
		logger.Error("invalid --config preset file", "err", err)
		os.Exit(2)
	}
	var loadedCfg *ClientConfig
	if hasCfg {
		parsedCfg, err := loadClientConfig(cfgPath)
		if err != nil {
			logger.Error("failed to load preset config", "path", cfgPath, "err", err)
			os.Exit(2)
		}
		loadedCfg = &parsedCfg
		logger.Info("loaded client preset config", "path", cfgPath)
	}

	applyConfigPrecedence(
		fs,
		loadedCfg,
		controlURL,
		authToken,
		stateDir,
		userID,
		nodeID,
		netnsName,
		gameID,
		sessionFlag,
		shards,
		clusterDir,
		restoreOnExit,
		socks5Listen,
		socks5Auth,
		egressDNS,
		dryRun,
		&forwardSpecs,
		&localPortArg,
		&publicPortArg,
		&protoArg,
		&procNameArg,
	)

	forwardTargets, err := tunnel.ParseForwardSpecs(forwardSpecs)
	if err != nil {
		logger.Error("invalid --forward argument", "err", err)
		os.Exit(2)
	}
	localPorts, err := parsePortList(localPortArg)
	if err != nil {
		logger.Error("invalid --local-ports argument", "err", err)
		os.Exit(2)
	}
	publicPorts, err := parsePortList(publicPortArg)
	if err != nil {
		logger.Error("invalid --public-ports argument", "err", err)
		os.Exit(2)
	}
	socks5Raw := strings.TrimSpace(*socks5Listen)
	if socks5Raw != "" && (len(forwardTargets) > 0 || len(localPorts) > 0 || len(publicPorts) > 0 || strings.TrimSpace(*clusterDir) != "") {
		logger.Error("--socks5 cannot be combined with --forward, --local-ports, --public-ports, or --cluster-dir")
		os.Exit(2)
	}
	if len(forwardTargets) > 0 && len(localPorts) > 0 {
		logger.Error("--forward and --local-ports cannot be mixed; use --forward for standalone service exposure or --local-ports for game process split-tunnel NAT")
		os.Exit(2)
	}
	if len(forwardTargets) > 0 && strings.TrimSpace(*clusterDir) != "" {
		logger.Error("--forward and --cluster-dir cannot be combined in the same run; launch separate sessions if both are needed")
		os.Exit(2)
	}
	if len(localPorts) > 0 && strings.TrimSpace(*clusterDir) != "" {
		logger.Error("--local-ports and --cluster-dir cannot be combined because DST cluster mode aligns server.ini directly")
		os.Exit(2)
	}

	var (
		normSocks5Addr string
		socksUser      string
		socksPass      string
		egressDNSAddrs []netip.Addr
	)
	if socks5Raw != "" {
		normSocks5Addr, err = tunnel.NormalizeListenAddr(socks5Raw)
		if err != nil {
			logger.Error("invalid --socks5 listen address", "err", err)
			os.Exit(2)
		}
		if authRaw := strings.TrimSpace(*socks5Auth); authRaw != "" {
			u, p, hasColon := strings.Cut(authRaw, ":")
			if !hasColon || u == "" {
				logger.Error("invalid --socks5-auth (expected user:password)")
				os.Exit(2)
			}
			socksUser, socksPass = u, p
		}
		egressDNSAddrs, err = parseIPv4List(*egressDNS)
		if err != nil {
			logger.Error("invalid --egress-dns value", "err", err)
			os.Exit(2)
		}
	}

	if srcs, copied, migErr := identity.MigrateLegacyLinuxRootState(*stateDir); migErr != nil {
		logger.Warn("failed to migrate legacy client state files", "state_dir", *stateDir, "err", migErr)
	} else if len(copied) > 0 {
		logger.Info("migrated legacy client state files to new default state_dir", "from", srcs, "to", *stateDir, "files", copied)
	}

	clientID, err := identity.LoadOrCreateClient(*stateDir)
	if err != nil {
		logger.Error("load persistent client identity failed", "err", err)
		os.Exit(1)
	}

	var (
		spec          gamespec.Spec
		mode          = proto.TunnelModeGameProcess
		protocols     []string
		targetCluster *dst.Cluster
		shardCount    = *shards
		sessionKey    = strings.TrimSpace(*sessionFlag)
	)

	if normSocks5Addr != "" {
		mode = proto.TunnelModeSocks5Gateway
		spec = gamespec.Spec{
			ID:       proto.TunnelModeSocks5Gateway,
			Protocol: "both",
		}
		shardCount = 0
		if sessionKey == "" {
			sessionKey = "socks5:" + normSocks5Addr
		}
	} else if len(forwardTargets) > 0 {
		mode = proto.TunnelModePortForward
		spec = gamespec.Spec{
			ID:                "port-forward",
			DefaultShardCount: len(forwardTargets),
			MaxShardCount:     8,
		}
		if len(publicPorts) > 0 && len(publicPorts) != len(forwardTargets) {
			logger.Error("--public-ports count must match --forward count", "public_ports", len(publicPorts), "forwards", len(forwardTargets))
			os.Exit(2)
		}
		shardCount = len(forwardTargets)
		protocols = make([]string, len(forwardTargets))
		for i, ft := range forwardTargets {
			protocols[i] = ft.Protocol
		}
		if sessionKey == "" {
			sessionKey = buildForwardSessionKey(forwardTargets)
		}
	} else {
		registry := gamespec.DefaultRegistry()
		var ok bool
		spec, ok = registry[strings.TrimSpace(*gameID)]
		if !ok {
			// Allow node-scoped custom game templates resolved by control-server during AllocateTunnel.
			spec = gamespec.Spec{ID: strings.TrimSpace(*gameID)}
		}
		if sessionKey == "" {
			sessionKey = "default:" + spec.ID
		}
		if spec.ID == "dst" && *clusterDir != "" {
			parent := filepath.Dir(*clusterDir)
			targetName := filepath.Base(*clusterDir)
			clusters, err := dst.DiscoverClusters(parent)
			if err != nil {
				logger.Error("scan dst cluster dir failed", "dir", *clusterDir, "err", err)
				os.Exit(1)
			}
			for i := range clusters {
				if clusters[i].Name == targetName {
					targetCluster = &clusters[i]
					break
				}
			}
			if targetCluster == nil {
				logger.Error("cluster.ini or shards not found inside cluster-dir", "dir", *clusterDir)
				os.Exit(1)
			}
			if strings.TrimSpace(*sessionFlag) == "" {
				sessionKey = "dst:" + targetCluster.Name
			}
			logger.Info("discovered DST cluster", "cluster", targetCluster.Name, "display_name", targetCluster.ClusterDisplayName, "shards", len(targetCluster.Shards))
			if shardCount <= 0 {
				shardCount = len(targetCluster.Shards)
			}
		}
		if len(localPorts) > 0 {
			if shardCount > 0 && shardCount != len(localPorts) {
				logger.Error("--shards does not match --local-ports count", "shards", shardCount, "local_ports", len(localPorts))
				os.Exit(2)
			}
			shardCount = len(localPorts)
		}
		if len(publicPorts) > 0 {
			if shardCount > 0 && len(publicPorts) != shardCount {
				logger.Error("--public-ports count does not match shard/local-port count", "public_ports", len(publicPorts), "shards", shardCount)
				os.Exit(2)
			}
			if shardCount <= 0 {
				shardCount = len(publicPorts)
			}
		}
		if shardCount <= 0 {
			shardCount = spec.DefaultShardCount
		}
		if len(protoArg) > 0 {
			protocols = append([]string(nil), protoArg...)
		}
	}

	var engine tunnel.Engine
	switch {
	case *dryRun:
		engine = &tunnel.DryRunEngine{Logger: logger}
	case mode == proto.TunnelModeSocks5Gateway:
		engine = &tunnel.Socks5Engine{
			ListenAddr: normSocks5Addr,
			Username:   socksUser,
			Password:   socksPass,
			DNSServers: egressDNSAddrs,
			Logger:     logger,
		}
	case mode == proto.TunnelModePortForward:
		engine = &tunnel.ForwardEngine{Targets: forwardTargets, Logger: logger}
	default:
		engine = tunnel.NewGameProcessEngine(*netnsName, logger)
	}

	ctx, cancel := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer cancel()

	sess := &tunnel.Session{
		ControlURL:           *controlURL,
		AuthToken:            strings.TrimSpace(*authToken),
		UserID:               *userID,
		NodeID:               *nodeID,
		Game:                 spec,
		Mode:                 mode,
		Protocols:            protocols,
		PreferredPorts:       publicPorts,
		LocalPorts:           localPorts,
		ProcessNamesOverride: append([]string(nil), procNameArg...),
		Forwards:             forwardTargets,
		Socks5ListenAddr:     normSocks5Addr,
		SessionKey:           sessionKey,
		ShardCount:           shardCount,
		KeyPair:              clientID.KeyPair,
		Engine:               engine,
		Logger:               logger,
	}

	probeLocal := !*dryRun && mode == proto.TunnelModeGameProcess
	lease, err := acquireWithPortProbe(ctx, sess, probeLocal, targetCluster, logger)
	if err != nil {
		logger.Error("failed to acquire relay tunnel (check node custom game templates / open port range / --allow-tcp / --allow-egress / port conflicts)", "err", err)
		os.Exit(1)
	}

	stSnap := sess.StatusSnapshot()
	pubConnect := stSnap.PublicConnectAddr
	if len(lease.Ports) > 0 {
		pubConnect = fmt.Sprintf("%s:%d", lease.NodePublicIP, lease.Ports[0])
	}
	logger.Info("relay tunnel allocated",
		"tunnel_id", lease.ID,
		"mode", lease.Mode,
		"node_id", lease.NodeID,
		"client_version", buildinfo.Current(),
		"control_version", stSnap.ControlVersion,
		"public_connect_addr", pubConnect,
		"all_ports", lease.Ports,
		"local_ports", stSnap.LocalPorts,
		"port_protocols", lease.PortProtocols,
		"socks5_addr", stSnap.Socks5Addr,
		"client_wg_ip", lease.ClientWGIP,
		"session_key", sessionKey,
	)
	if stSnap.ControlVersion != "" && !buildinfo.SameVersion(stSnap.ControlVersion, buildinfo.Current()) {
		logger.Warn("host-client version differs from control-server; download the matching release from the web portal if unexpected behavior occurs",
			"client_version", buildinfo.Current(),
			"control_version", stSnap.ControlVersion,
		)
	}
	for i, p := range lease.Ports {
		protoLabel := "udp"
		if i < len(lease.PortProtocols) && lease.PortProtocols[i] != "" {
			protoLabel = lease.PortProtocols[i]
		}
		if i < len(forwardTargets) {
			logger.Info("service port-forward ready",
				"protocol", protoLabel,
				"public_addr", fmt.Sprintf("%s:%d", lease.NodePublicIP, p),
				"local_addr", forwardTargets[i].LocalAddr,
			)
		} else if i < len(stSnap.LocalPorts) && stSnap.LocalPorts[i] > 0 {
			logger.Info("game port-rewrite NAT ready",
				"game_id", lease.GameID,
				"protocol", protoLabel,
				"public_addr", fmt.Sprintf("%s:%d", lease.NodePublicIP, p),
				"local_port", stSnap.LocalPorts[i],
			)
		}
	}

	if targetCluster != nil {
		changes, err := dst.AlignShardPorts(*targetCluster, lease.Ports)
		if err != nil {
			logger.Error("failed to align DST server.ini ports", "err", err)
			os.Exit(1)
		}
		for _, ch := range changes {
			logger.Info("aligned DST shard port", "shard", ch.ShardName, "old_port", ch.OldPort, "new_port", ch.NewPort)
		}
	}
	if err := runSessionWithCleanup(ctx, cancel, sess, *stateDir, clientID, targetCluster, *restoreOnExit, logger); err != nil {
		logger.Error("tunnel session exited with error", "err", err)
		os.Exit(1)
	}
}

func runSessionWithCleanup(
	ctx context.Context,
	cancel context.CancelFunc,
	sess *tunnel.Session,
	stateDir string,
	clientID identity.ClientIdentity,
	targetCluster *dst.Cluster,
	restoreOnExit bool,
	logger *slog.Logger,
) error {
	if targetCluster != nil && restoreOnExit {
		defer func() {
			if err := dst.RestoreShardPorts(*targetCluster); err != nil {
				logger.Warn("failed to restore DST server.ini ports", "err", err)
			} else {
				logger.Info("restored original DST shard ports", "cluster", targetCluster.Name)
			}
		}()
	}

	localTok, _ := identity.RandomHex("loc_", 8)
	if err := svcctl.StartLocalControlServer(ctx, stateDir, clientAppName, localTok, func() any {
		return map[string]any{
			"running":           true,
			"version":           buildinfo.Current(),
			"autostart_enabled": svcctl.IsAutostartEnabled(svcctl.ClientServiceName),
			"device_id":         clientID.DeviceID,
			"session":           sess.StatusSnapshot(),
		}
	}, cancel); err != nil {
		logger.Warn("local status server failed to start", "err", err)
	}

	if err := sess.Run(ctx); err != nil {
		if errors.Is(err, tunnel.ErrLeaseEvicted) {
			logger.Warn("stopped because relay node was released or tunnel was closed remotely")
			return nil
		}
		return err
	}
	return nil
}

func handleStatusCmd(args []string) {
	fs := flag.NewFlagSet("status", flag.ExitOnError)
	stateDir := fs.String("state-dir", envOr("DWR_STATE_DIR", identity.DefaultStateDir()), "State directory")
	_ = fs.Parse(args)

	payload, liveEndpoint, err := svcctl.InspectRuntime(*stateDir, clientAppName, svcctl.ClientServiceName)
	if err != nil {
		fmt.Fprintf(os.Stderr, "status query error: %v\n", err)
		os.Exit(1)
	}
	running, _ := payload["running"].(bool)
	if !liveEndpoint && !running {
		_, _, _ = identity.MigrateLegacyLinuxRootState(*stateDir)
		if id, idErr := identity.LoadOrCreateClient(*stateDir); idErr == nil {
			payload["device_id"] = id.DeviceID
			payload["client_public_key"] = id.KeyPair.PublicKey
		}
	}
	raw, _ := json.MarshalIndent(payload, "", "  ")
	fmt.Println(string(raw))
}

func handleStopCmd(args []string) {
	fs := flag.NewFlagSet("stop", flag.ExitOnError)
	stateDir := fs.String("state-dir", envOr("DWR_STATE_DIR", identity.DefaultStateDir()), "State directory")
	_ = fs.Parse(args)

	if err := svcctl.StopLocalProcess(*stateDir, clientAppName); err != nil {
		if sysErr := svcctl.ControlService(svcctl.ClientServiceName, "stop"); sysErr == nil {
			fmt.Println("stopped host-client service")
			return
		}
		fmt.Fprintf(os.Stderr, "stop failed: %v\n", err)
		os.Exit(1)
	}
	fmt.Println("host-client stopping cleanly")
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
		runArgs := svcctl.AppendMissingEnvFlags(append([]string{"run"}, args[1:]...), map[string]string{
			"state-dir": "DWR_STATE_DIR",
			"config":    "DWR_CONFIG",
		})
		if err := svcctl.InstallAutostart(svcctl.Spec{
			Name:        svcctl.ClientServiceName,
			Description: "dst-wg-relay Host Client",
			ExecPath:    exe,
			Args:        runArgs,
		}); err != nil {
			fmt.Fprintf(os.Stderr, "install autostart failed: %v\n", err)
			os.Exit(1)
		}
		fmt.Println("installed boot autostart for", svcctl.ClientServiceName)
	case "uninstall":
		if err := svcctl.UninstallAutostart(svcctl.ClientServiceName); err != nil {
			fmt.Fprintf(os.Stderr, "uninstall failed: %v\n", err)
			os.Exit(1)
		}
		fmt.Println("removed boot autostart for", svcctl.ClientServiceName)
	case "start", "stop", "restart":
		if err := svcctl.ControlService(svcctl.ClientServiceName, action); err != nil {
			fmt.Fprintf(os.Stderr, "service %s failed: %v\n", action, err)
			os.Exit(1)
		}
		fmt.Printf("service %s %s succeeded\n", svcctl.ClientServiceName, action)
	case "status":
		handleStatusCmd(args[1:])
	default:
		fmt.Fprintf(os.Stderr, "unknown service action %q\n", action)
		os.Exit(2)
	}
}

func printUsage() {
	fmt.Print(`Usage:
  host-client [run] [flags]             Connect to relay (supports auto-loading host-client.json or --config)
                                        Examples:
                                          host-client --config host-client.json
                                          host-client --cluster-dir ".../Cluster_1"
                                          host-client --game palworld --node my-relay
                                          host-client --game mc --local-ports 25565 --public-ports 20025 --proto tcp --process-names java.exe
                                          host-client --forward 127.0.0.1:2888 --node my-relay
                                          host-client --socks5 127.0.0.1:10808 --node my-egress --token <TOKEN>
  host-client status                    Show live tunnel status, public IP:port, and autostart state
  host-client stop | restart            Stop or restart host client
  host-client service install [flags]   Enable boot autostart (systemd on Linux, HKCU Run on Windows)
  host-client service start|stop|restart|uninstall|status
  host-client version                   Print build version and exit
`)
}

func defaultUserID() string {
	host, err := os.Hostname()
	if err != nil || host == "" {
		return "local-host"
	}
	return "host-" + host
}

func acquireWithPortProbe(ctx context.Context, sess *tunnel.Session, probeLocal bool, cluster *dst.Cluster, logger *slog.Logger) (proto.TunnelLease, error) {
	// If user explicitly requested specific public ports or Port-Rewrite NAT local ports, skip auto-reroll.
	skipReroll := !probeLocal || len(sess.PreferredPorts) > 0 || len(sess.LocalPorts) > 0
	const maxAttempts = 4
	for attempt := 0; attempt < maxAttempts; attempt++ {
		lease, err := sess.Acquire(ctx)
		if err != nil {
			return proto.TunnelLease{}, err
		}
		st := sess.StatusSnapshot()
		if skipReroll || len(st.LocalPorts) > 0 || !sess.Game.RequirePortAlign {
			return lease, nil
		}
		busy := checkUDPPortsBusy(lease.Ports, cluster)
		if len(busy) == 0 {
			return lease, nil
		}
		logger.Warn("allocated UDP port(s) already in use locally, requesting next block", "busy_ports", busy)
		sess.ExcludePorts = append(sess.ExcludePorts, busy...)
		relCtx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
		_ = sess.Release(relCtx)
		cancel()
	}
	return sess.Acquire(ctx)
}

func checkUDPPortsBusy(ports []uint16, cluster *dst.Cluster) []uint16 {
	var busy []uint16
	for _, p := range ports {
		if clusterHasAlignedPort(cluster, p) {
			continue
		}
		ln, err := net.ListenPacket("udp4", fmt.Sprintf("0.0.0.0:%d", p))
		if err != nil {
			busy = append(busy, p)
			continue
		}
		_ = ln.Close()
	}
	return busy
}

func clusterHasAlignedPort(cluster *dst.Cluster, port uint16) bool {
	if cluster == nil {
		return false
	}
	for _, s := range cluster.Shards {
		if s.BackupExists && s.CurrentPort == port {
			return true
		}
	}
	return false
}

func envOr(key, fallback string) string {
	if v := os.Getenv(key); v != "" {
		return v
	}
	return fallback
}

type stringListFlag []string

func (s *stringListFlag) String() string {
	return strings.Join(*s, ",")
}

func (s *stringListFlag) Set(val string) error {
	for _, part := range strings.Split(val, ",") {
		part = strings.TrimSpace(part)
		if part != "" {
			*s = append(*s, part)
		}
	}
	return nil
}

func buildForwardSessionKey(targets []tunnel.ForwardTarget) string {
	var parts []string
	for _, t := range targets {
		parts = append(parts, t.Protocol+":"+t.LocalAddr)
	}
	sum := sha256.Sum256([]byte(strings.Join(parts, ",")))
	return "fwd:" + hex.EncodeToString(sum[:8])
}

func parsePortList(items []string) ([]uint16, error) {
	if len(items) == 0 {
		return nil, nil
	}
	out := make([]uint16, 0, len(items))
	seen := make(map[uint16]struct{}, len(items))
	for _, raw := range items {
		val, err := strconv.Atoi(strings.TrimSpace(raw))
		if err != nil || val < 1 || val > 65535 {
			return nil, fmt.Errorf("invalid port %q (must be 1..65535)", raw)
		}
		p := uint16(val)
		if _, dup := seen[p]; dup {
			return nil, fmt.Errorf("duplicate port %d", p)
		}
		seen[p] = struct{}{}
		out = append(out, p)
	}
	return out, nil
}

func parseIPv4List(raw string) ([]netip.Addr, error) {
	var out []netip.Addr
	for _, part := range strings.Split(raw, ",") {
		part = strings.TrimSpace(part)
		if part == "" {
			continue
		}
		addr, err := netip.ParseAddr(part)
		if err != nil || !addr.Is4() {
			return nil, fmt.Errorf("invalid IPv4 DNS address %q", part)
		}
		out = append(out, addr)
	}
	return out, nil
}
