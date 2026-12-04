package main

import (
	"context"
	"flag"
	"fmt"
	"io"
	"io/fs"
	"log/slog"
	"net"
	"net/http"
	"os"
	"os/signal"
	"path/filepath"
	"strings"
	"syscall"
	"time"

	"dst-wg-relay/internal/control/allocator"
	"dst-wg-relay/internal/control/auth"
	"dst-wg-relay/internal/control/server"
	"dst-wg-relay/internal/control/store"
	"dst-wg-relay/internal/pkg/buildinfo"
	"dst-wg-relay/internal/pkg/jsoncfg"
)

func main() {
	if len(os.Args) == 2 && os.Args[1] == "version" {
		fmt.Printf("control-server %s\n", buildinfo.Current())
		return
	}
	versionFlag := flag.Bool("version", false, "Print version and exit")
	configPathFlag := flag.String("config", envOr("DWR_CONFIG", ""), "Optional JSON config path (auto-loads control-server.json / /etc/dst-wg-relay/control-server.json)")
	listen := flag.String("listen", envOr("DWR_LISTEN", ":8080"), "HTTP + HTTP/2 h2c (gRPC push) listen address")
	grpcListen := flag.String("grpc-listen", envOr("DWR_GRPC_LISTEN", ""), "Optional dedicated TCP listen address for pure gRPC push (e.g. :9090)")
	dataPath := flag.String("data", envOr("DWR_DATA", "./data/control.db"), "State file path (.db/.sqlite uses SQLite WAL; .json uses JSON; empty uses memory)")
	migrateJSON := flag.String("migrate-json", envOr("DWR_MIGRATE_JSON", ""), "Optional legacy JSON file to auto-import into an empty SQLite database")
	adminToken := flag.String("admin-token", envOr("DWR_ADMIN_TOKEN", "dev-admin-secret"), "Admin bearer token for management and official nodes")
	webDir := flag.String("web-dir", envOr("DWR_WEB_DIR", "./web/portal/dist"), "Optional built web portal directory to serve")
	trustProxy := flag.Bool("trust-proxy", jsoncfg.EnvBool("DWR_TRUST_PROXY", false), "Trust X-Forwarded-For / X-Real-IP headers from reverse proxy for client IP quota")
	reachabilityProbe := flag.Bool("reachability-probe", jsoncfg.EnvBool("DWR_REACHABILITY_PROBE", true), "Probe registered relay nodes externally for TCP/UDP security-group reachability")
	leaseTTL := flag.Duration("lease-ttl", 3*time.Minute, "Tunnel lease expiration without client heartbeat")
	nodeOfflineAfter := flag.Duration("node-offline-after", 90*time.Second, "Duration without node heartbeat before marking offline")
	nodeEvictAfter := flag.Duration("node-evict-after", 10*time.Minute, "Duration without node heartbeat before evicting dead node and orphan tunnels (<0 disables)")
	maxPerUser := flag.Int("max-tunnels-per-user", 2, "Maximum concurrent active tunnels per user")
	maxPerIP := flag.Int("max-tunnels-per-ip", 2, "Maximum concurrent active tunnels per source public IP")
	flag.Parse()
	if *versionFlag {
		fmt.Printf("control-server %s\n", buildinfo.Current())
		return
	}

	logger := slog.New(slog.NewTextHandler(os.Stdout, &slog.HandlerOptions{Level: slog.LevelInfo}))

	exePath, _ := os.Executable()
	workDir, _ := os.Getwd()
	cfgPath, hasCfg, err := resolveControlConfigPath(*configPathFlag, exePath, workDir)
	if err != nil {
		logger.Error("invalid --config control preset", "err", err)
		os.Exit(2)
	}
	if hasCfg {
		parsedCfg, tooPermissive, err := loadControlConfig(cfgPath)
		if err != nil {
			logger.Error("failed to load control config", "path", cfgPath, "err", err)
			os.Exit(2)
		}
		if tooPermissive && parsedCfg.AdminToken != "" {
			logger.Warn("control config contains admin_token and is readable by group/others; recommend chmod 600", "path", cfgPath)
		}
		if err := applyControlConfig(flag.CommandLine, &parsedCfg, controlFlagRefs{
			listen:            listen,
			grpcListen:        grpcListen,
			dataPath:          dataPath,
			migrateJSON:       migrateJSON,
			adminToken:        adminToken,
			webDir:            webDir,
			trustProxy:        trustProxy,
			reachabilityProbe: reachabilityProbe,
			leaseTTL:          leaseTTL,
			nodeOfflineAfter:  nodeOfflineAfter,
			nodeEvictAfter:    nodeEvictAfter,
			maxPerUser:        maxPerUser,
			maxPerIP:          maxPerIP,
		}); err != nil {
			logger.Error("apply control config failed", "path", cfgPath, "err", err)
			os.Exit(2)
		}
		logger.Info("loaded control preset config", "path", cfgPath)
	}

	st, storeCloser, err := openControlStore(*dataPath, *migrateJSON, logger)
	if err != nil {
		logger.Error("init store failed", "err", err)
		os.Exit(1)
	}
	if storeCloser != nil {
		defer storeCloser.Close()
	}

	cfg := allocator.DefaultConfig()
	cfg.LeaseTTL = *leaseTTL
	cfg.NodeOfflineAfter = *nodeOfflineAfter
	cfg.NodeEvictAfter = *nodeEvictAfter
	cfg.MaxTunnelsPerUser = *maxPerUser
	cfg.MaxTunnelsPerIP = *maxPerIP
	alloc := allocator.New(st, cfg)
	authSvc := auth.New(st, *adminToken)

	var staticFS fs.FS
	if *webDir != "" {
		if info, err := os.Stat(*webDir); err == nil && info.IsDir() {
			staticFS = os.DirFS(*webDir)
			logger.Info("serving static web portal", "dir", *webDir)
		}
	}

	srv := server.New(alloc, server.Options{
		Version:                 buildinfo.Current(),
		AdminToken:              *adminToken,
		Auth:                    authSvc,
		TrustProxy:              *trustProxy,
		StaticFS:                staticFS,
		EnableReachabilityProbe: *reachabilityProbe,
	})

	grpcSrv := srv.NewGRPCServer()
	httpServer := &http.Server{
		Addr:              *listen,
		Handler:           srv.HTTPAndGRPCHandler(grpcSrv),
		ReadHeaderTimeout: 10 * time.Second,
	}

	ctx, cancel := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer cancel()

	var dedicatedGRPC *net.Listener
	if addr := strings.TrimSpace(*grpcListen); addr != "" {
		ln, err := net.Listen("tcp", addr)
		if err != nil {
			logger.Error("listen dedicated gRPC port failed", "addr", addr, "err", err)
			os.Exit(1)
		}
		dedicatedGRPC = &ln
		go func() {
			logger.Info("dedicated gRPC push server listening", "addr", addr)
			if err := grpcSrv.Serve(ln); err != nil {
				logger.Error("dedicated gRPC server stopped", "err", err)
				cancel()
			}
		}()
	}

	go func() {
		ticker := time.NewTicker(30 * time.Second)
		defer ticker.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case now := <-ticker.C:
				if sweptTunnels, evictedNodes := alloc.SweepExpired(now); sweptTunnels > 0 || evictedNodes > 0 {
					logger.Info("swept expired state", "tunnels_removed", sweptTunnels, "nodes_evicted", evictedNodes)
				}
			}
		}
	}()

	go func() {
		logger.Info("control-server listening (HTTP + gRPC push)", "version", buildinfo.Current(), "addr", *listen, "state_file", *dataPath)
		if err := httpServer.ListenAndServe(); err != nil && err != http.ErrServerClosed {
			logger.Error("http server error", "err", err)
			cancel()
		}
	}()

	<-ctx.Done()
	shutdownCtx, shutdownCancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer shutdownCancel()
	if dedicatedGRPC != nil {
		grpcSrv.GracefulStop()
	} else {
		grpcSrv.Stop()
	}
	_ = httpServer.Shutdown(shutdownCtx)
	logger.Info("control-server stopped cleanly")
}

func openControlStore(dataPath, migrateJSON string, logger *slog.Logger) (store.Store, io.Closer, error) {
	trimmed := strings.TrimSpace(dataPath)
	if trimmed == "" || strings.HasSuffix(strings.ToLower(trimmed), ".json") {
		js, err := store.NewJSONStore(trimmed)
		return js, nil, err
	}
	sq, err := store.NewSQLiteStore(trimmed)
	if err != nil {
		return nil, nil, err
	}
	legacyPath := strings.TrimSpace(migrateJSON)
	if legacyPath == "" {
		legacyPath = filepath.Join(filepath.Dir(trimmed), "control-state.json")
	}
	if migrated, migErr := sq.ImportJSONIfEmpty(legacyPath); migErr != nil {
		logger.Warn("auto-migrate legacy JSON state failed", "json_path", legacyPath, "err", migErr)
	} else if migrated {
		logger.Info("migrated legacy JSON state into SQLite database", "from", legacyPath, "to", trimmed)
	}
	return sq, sq, nil
}

func envOr(key, fallback string) string {
	if v := os.Getenv(key); v != "" {
		return v
	}
	return fallback
}
