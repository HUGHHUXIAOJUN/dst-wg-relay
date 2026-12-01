package main

import (
	"context"
	"flag"
	"fmt"
	"log/slog"
	"os"
	"os/signal"
	"path/filepath"
	"syscall"

	"dst-wg-relay/internal/client/game/dst"
	"dst-wg-relay/internal/client/tunnel"
	"dst-wg-relay/internal/pkg/gamespec"
)

func main() {
	controlURL := flag.String("control", "http://127.0.0.1:8080", "Control plane base URL")
	userID := flag.String("user", defaultUserID(), "User ID / host identifier")
	nodeID := flag.String("node", "", "Preferred relay node ID (empty picks first online node)")
	gameID := flag.String("game", "dst", "Game profile ID (see /api/v1/games)")
	shards := flag.Int("shards", 0, "Number of ports/shards to request (0 uses game default or discovered cluster count)")
	clusterDir := flag.String("cluster-dir", "", "Optional path to a specific DST Cluster folder (e.g. .../Cluster_1) to align ports automatically")
	restoreOnExit := flag.Bool("restore-on-exit", true, "Restore original DST server.ini ports when host-client exits")
	dryRun := flag.Bool("dry-run", false, "Run control lease + config alignment without installing kernel/userspace packet driver")
	flag.Parse()

	logger := slog.New(slog.NewTextHandler(os.Stdout, &slog.HandlerOptions{Level: slog.LevelInfo}))

	registry := gamespec.DefaultRegistry()
	spec, ok := registry[*gameID]
	if !ok {
		logger.Error("unknown game profile", "game", *gameID)
		os.Exit(1)
	}

	var targetCluster *dst.Cluster
	shardCount := *shards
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
		logger.Info("discovered DST cluster", "cluster", targetCluster.Name, "display_name", targetCluster.ClusterDisplayName, "shards", len(targetCluster.Shards))
		if shardCount <= 0 {
			shardCount = len(targetCluster.Shards)
		}
	}
	if shardCount <= 0 {
		shardCount = spec.DefaultShardCount
	}

	if !*dryRun {
		logger.Error("native WireGuard+WinDivert data-plane engine is scheduled for Milestone 2 (see docs/HANDOFF.md); re-run with --dry-run to verify lease allocation and DST port alignment")
		os.Exit(2)
	}

	ctx, cancel := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer cancel()

	sess := &tunnel.Session{
		ControlURL: *controlURL,
		UserID:     *userID,
		NodeID:     *nodeID,
		Game:       spec,
		ShardCount: shardCount,
		Engine:     &tunnel.DryRunEngine{Logger: logger},
		Logger:     logger,
	}

	lease, err := sess.Acquire(ctx)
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
		if *restoreOnExit {
			defer func() {
				if err := dst.RestoreShardPorts(*targetCluster); err != nil {
					logger.Warn("failed to restore DST server.ini ports", "err", err)
				} else {
					logger.Info("restored original DST shard ports", "cluster", targetCluster.Name)
				}
			}()
		}
	}

	if err := sess.Run(ctx); err != nil {
		logger.Error("tunnel session exited with error", "err", err)
		os.Exit(1)
	}
}

func defaultUserID() string {
	host, err := os.Hostname()
	if err != nil || host == "" {
		return "local-host"
	}
	return "host-" + host
}
