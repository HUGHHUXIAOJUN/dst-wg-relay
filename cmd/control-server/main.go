package main

import (
	"context"
	"flag"
	"io/fs"
	"log/slog"
	"net/http"
	"os"
	"os/signal"
	"syscall"
	"time"

	"dst-wg-relay/internal/control/allocator"
	"dst-wg-relay/internal/control/auth"
	"dst-wg-relay/internal/control/server"
	"dst-wg-relay/internal/control/store"
)

func main() {
	listen := flag.String("listen", envOr("DWR_LISTEN", ":8080"), "HTTP listen address")
	dataPath := flag.String("data", envOr("DWR_DATA", "./data/control-state.json"), "JSON state file path (empty for memory-only)")
	adminToken := flag.String("admin-token", envOr("DWR_ADMIN_TOKEN", "dev-admin-secret"), "Admin bearer token for management and official nodes")
	webDir := flag.String("web-dir", envOr("DWR_WEB_DIR", "./web/portal/dist"), "Optional built web portal directory to serve")
	trustProxy := flag.Bool("trust-proxy", false, "Trust X-Forwarded-For / X-Real-IP headers from reverse proxy for client IP quota")
	leaseTTL := flag.Duration("lease-ttl", 3*time.Minute, "Tunnel lease expiration without client heartbeat")
	nodeOfflineAfter := flag.Duration("node-offline-after", 90*time.Second, "Duration without node heartbeat before marking offline")
	nodeEvictAfter := flag.Duration("node-evict-after", 10*time.Minute, "Duration without node heartbeat before evicting dead node and orphan tunnels (<0 disables)")
	maxPerUser := flag.Int("max-tunnels-per-user", 2, "Maximum concurrent active tunnels per user")
	maxPerIP := flag.Int("max-tunnels-per-ip", 2, "Maximum concurrent active tunnels per source public IP")
	flag.Parse()

	logger := slog.New(slog.NewTextHandler(os.Stdout, &slog.HandlerOptions{Level: slog.LevelInfo}))

	st, err := store.NewJSONStore(*dataPath)
	if err != nil {
		logger.Error("init store failed", "err", err)
		os.Exit(1)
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
		AdminToken: *adminToken,
		Auth:       authSvc,
		TrustProxy: *trustProxy,
		StaticFS:   staticFS,
	})

	httpServer := &http.Server{
		Addr:              *listen,
		Handler:           srv.Handler(),
		ReadHeaderTimeout: 10 * time.Second,
	}

	ctx, cancel := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer cancel()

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
		logger.Info("control-server listening", "addr", *listen, "state_file", *dataPath)
		if err := httpServer.ListenAndServe(); err != nil && err != http.ErrServerClosed {
			logger.Error("http server error", "err", err)
			cancel()
		}
	}()

	<-ctx.Done()
	shutdownCtx, shutdownCancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer shutdownCancel()
	_ = httpServer.Shutdown(shutdownCtx)
	logger.Info("control-server stopped cleanly")
}

func envOr(key, fallback string) string {
	if v := os.Getenv(key); v != "" {
		return v
	}
	return fallback
}
