package main

import (
	"flag"
	"path/filepath"
	"time"

	"dst-wg-relay/internal/pkg/jsoncfg"
)

const (
	defaultControlConfigName = "control-server.json"
	linuxControlEtcDir       = "/etc/dst-wg-relay"
)

// ControlConfig stores configuration loaded from control-server.json or --config.
type ControlConfig struct {
	Comment           string            `json:"comment,omitempty"`
	Listen            string            `json:"listen,omitempty"`
	GRPCListen        string            `json:"grpc_listen,omitempty"`
	Data              string            `json:"data,omitempty"`
	MigrateJSON       string            `json:"migrate_json,omitempty"`
	AdminToken        string            `json:"admin_token,omitempty"`
	WebDir            string            `json:"web_dir,omitempty"`
	TrustProxy        *bool             `json:"trust_proxy,omitempty"`
	ReachabilityProbe *bool             `json:"reachability_probe,omitempty"`
	LeaseTTL          *jsoncfg.Duration `json:"lease_ttl,omitempty"`
	NodeOfflineAfter  *jsoncfg.Duration `json:"node_offline_after,omitempty"`
	NodeEvictAfter    *jsoncfg.Duration `json:"node_evict_after,omitempty"`
	MaxTunnelsPerUser *int              `json:"max_tunnels_per_user,omitempty"`
	MaxTunnelsPerIP   *int              `json:"max_tunnels_per_ip,omitempty"`
}

func resolveControlConfigPath(explicit, exePath, workDir string) (string, bool, error) {
	var cands []string
	if exePath != "" {
		cands = append(cands, filepath.Join(filepath.Dir(exePath), defaultControlConfigName))
	}
	if workDir != "" {
		cands = append(cands, filepath.Join(workDir, defaultControlConfigName))
	}
	cands = append(cands, filepath.Join(linuxControlEtcDir, defaultControlConfigName))
	return jsoncfg.ResolvePath(explicit, cands...)
}

func loadControlConfig(path string) (cfg ControlConfig, tooPermissive bool, err error) {
	tooPermissive, err = jsoncfg.DecodeFile(path, &cfg)
	return cfg, tooPermissive, err
}

type controlFlagRefs struct {
	listen            *string
	grpcListen        *string
	dataPath          *string
	migrateJSON       *string
	adminToken        *string
	webDir            *string
	trustProxy        *bool
	reachabilityProbe *bool
	leaseTTL          *time.Duration
	nodeOfflineAfter  *time.Duration
	nodeEvictAfter    *time.Duration
	maxPerUser        *int
	maxPerIP          *int
}

func applyControlConfig(fs *flag.FlagSet, cfg *ControlConfig, refs controlFlagRefs) error {
	if cfg == nil {
		return nil
	}
	cliSet := jsoncfg.VisitedFlags(fs)

	jsoncfg.PickString(cliSet["listen"], refs.listen, "DWR_LISTEN", cfg.Listen)
	jsoncfg.PickString(cliSet["grpc-listen"], refs.grpcListen, "DWR_GRPC_LISTEN", cfg.GRPCListen)
	jsoncfg.PickString(cliSet["data"], refs.dataPath, "DWR_DATA", cfg.Data)
	jsoncfg.PickString(cliSet["migrate-json"], refs.migrateJSON, "DWR_MIGRATE_JSON", cfg.MigrateJSON)
	jsoncfg.PickString(cliSet["admin-token"], refs.adminToken, "DWR_ADMIN_TOKEN", cfg.AdminToken)
	jsoncfg.PickString(cliSet["web-dir"], refs.webDir, "DWR_WEB_DIR", cfg.WebDir)
	jsoncfg.PickBool(cliSet["trust-proxy"], refs.trustProxy, "DWR_TRUST_PROXY", cfg.TrustProxy)
	jsoncfg.PickBool(cliSet["reachability-probe"], refs.reachabilityProbe, "DWR_REACHABILITY_PROBE", cfg.ReachabilityProbe)
	if err := jsoncfg.PickDuration(cliSet["lease-ttl"], refs.leaseTTL, "", cfg.LeaseTTL); err != nil {
		return err
	}
	if err := jsoncfg.PickDuration(cliSet["node-offline-after"], refs.nodeOfflineAfter, "", cfg.NodeOfflineAfter); err != nil {
		return err
	}
	if err := jsoncfg.PickDuration(cliSet["node-evict-after"], refs.nodeEvictAfter, "", cfg.NodeEvictAfter); err != nil {
		return err
	}
	if err := jsoncfg.PickInt(cliSet["max-tunnels-per-user"], refs.maxPerUser, "", cfg.MaxTunnelsPerUser); err != nil {
		return err
	}
	return jsoncfg.PickInt(cliSet["max-tunnels-per-ip"], refs.maxPerIP, "", cfg.MaxTunnelsPerIP)
}
