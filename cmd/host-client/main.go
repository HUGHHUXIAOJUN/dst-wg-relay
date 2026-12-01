package main

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"log/slog"
	"net"
	"os"
	"os/signal"
	"path/filepath"
	"strings"
	"syscall"
	"time"

	"dst-wg-relay/internal/client/game/dst"
	"dst-wg-relay/internal/client/tunnel"
	"dst-wg-relay/internal/pkg/gamespec"
	"dst-wg-relay/internal/pkg/identity"
	"dst-wg-relay/internal/pkg/proto"
	"dst-wg-relay/internal/pkg/svcctl"
)

const clientAppName = "host-client"

func main() {
	args := os.Args[1:]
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
	controlURL := fs.String("control", envOr("DWR_CONTROL_URL", "http://127.0.0.1:8080"), "Control plane base URL")
	authToken := fs.String("token", envOr("DWR_TOKEN", ""), "Optional user/enroll token (required when connecting to a private relay node)")
	stateDir := fs.String("state-dir", envOr("DWR_STATE_DIR", identity.DefaultStateDir()), "Directory for persistent device key and status files")
	userID := fs.String("user", defaultUserID(), "User ID / host identifier")
	nodeID := fs.String("node", "", "Preferred relay node ID (empty picks first online node)")
	gameID := fs.String("game", "dst", "Game profile ID (see /api/v1/games)")
	shards := fs.Int("shards", 0, "Number of ports/shards to request (0 uses game default or discovered cluster count)")
	clusterDir := fs.String("cluster-dir", "", "Optional path to a specific DST Cluster folder (e.g. .../Cluster_1) to align ports automatically")
	restoreOnExit := fs.Bool("restore-on-exit", true, "Restore original DST server.ini ports when host-client exits")
	dryRun := fs.Bool("dry-run", false, "Run control lease + config alignment without installing kernel/userspace packet driver")
	_ = fs.Parse(args)

	logger := slog.New(slog.NewTextHandler(os.Stdout, &slog.HandlerOptions{Level: slog.LevelInfo}))

	registry := gamespec.DefaultRegistry()
	spec, ok := registry[strings.TrimSpace(*gameID)]
	if !ok {
		// Allow node-scoped custom game templates resolved by control-server during AllocateTunnel.
		spec = gamespec.Spec{ID: strings.TrimSpace(*gameID)}
	}

	clientID, err := identity.LoadOrCreateClient(*stateDir)
	if err != nil {
		logger.Error("load persistent client identity failed", "err", err)
		os.Exit(1)
	}

	var targetCluster *dst.Cluster
	shardCount := *shards
	sessionKey := "default:" + spec.ID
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
		sessionKey = "dst:" + targetCluster.Name
		logger.Info("discovered DST cluster", "cluster", targetCluster.Name, "display_name", targetCluster.ClusterDisplayName, "shards", len(targetCluster.Shards))
		if shardCount <= 0 {
			shardCount = len(targetCluster.Shards)
		}
	}
	if shardCount <= 0 {
		shardCount = spec.DefaultShardCount
	}

	var engine tunnel.Engine
	if *dryRun {
		engine = &tunnel.DryRunEngine{Logger: logger}
	} else {
		engine = &tunnel.WireGuardEngine{Logger: logger}
	}

	ctx, cancel := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer cancel()

	sess := &tunnel.Session{
		ControlURL: *controlURL,
		AuthToken:  strings.TrimSpace(*authToken),
		UserID:     *userID,
		NodeID:     *nodeID,
		Game:       spec,
		SessionKey: sessionKey,
		ShardCount: shardCount,
		KeyPair:    clientID.KeyPair,
		Engine:     engine,
		Logger:     logger,
	}

	lease, err := acquireWithPortProbe(ctx, sess, !*dryRun, targetCluster, logger)
	if err != nil {
		logger.Error("failed to acquire relay tunnel", "err", err)
		os.Exit(1)
	}

	logger.Info("relay tunnel allocated",
		"tunnel_id", lease.ID,
		"node_id", lease.NodeID,
		"public_connect_addr", fmt.Sprintf("%s:%d", lease.NodePublicIP, lease.Ports[0]),
		"all_ports", lease.Ports,
		"client_wg_ip", lease.ClientWGIP,
		"session_key", sessionKey,
	)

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

	autostart := svcctl.IsAutostartEnabled(svcctl.ClientServiceName)
	payload, running, err := svcctl.QueryLocalStatus(*stateDir, clientAppName)
	if err != nil {
		fmt.Fprintf(os.Stderr, "status query error: %v\n", err)
		os.Exit(1)
	}
	if !running {
		out := map[string]any{
			"running":           false,
			"autostart_enabled": autostart,
		}
		if id, idErr := identity.LoadOrCreateClient(*stateDir); idErr == nil {
			out["device_id"] = id.DeviceID
			out["client_public_key"] = id.KeyPair.PublicKey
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
		runArgs := append([]string{"run"}, args[1:]...)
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
  host-client [run] [flags]             Connect to relay and align DST shard ports
  host-client status                    Show live tunnel status, public IP:port, and autostart state
  host-client stop | restart            Stop or restart host client
  host-client service install [flags]   Enable boot autostart (systemd on Linux, HKCU Run on Windows)
  host-client service start|stop|restart|uninstall|status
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
	const maxAttempts = 4
	for attempt := 0; attempt < maxAttempts; attempt++ {
		lease, err := sess.Acquire(ctx)
		if err != nil {
			return proto.TunnelLease{}, err
		}
		if !probeLocal {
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
