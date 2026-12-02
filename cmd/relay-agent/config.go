package main

import (
	"errors"
	"flag"
	"fmt"
	"path/filepath"
	"time"

	"dst-wg-relay/internal/pkg/jsoncfg"
)

const (
	defaultRelayConfigName = "relay-agent.json"
	linuxRelayEtcDir       = "/etc/dst-wg-relay"
)

// RelayConfig stores node configuration loaded from relay-agent.json or --config.
type RelayConfig struct {
	Comment               string            `json:"comment,omitempty"`
	Instance              string            `json:"instance,omitempty"`
	NFTTable              string            `json:"nft_table,omitempty"`
	Control               string            `json:"control,omitempty"`
	EnrollToken           string            `json:"enroll_token,omitempty"`
	AdminToken            string            `json:"admin_token,omitempty"`
	StateDir              string            `json:"state_dir,omitempty"`
	NodeID                string            `json:"node_id,omitempty"`
	Name                  string            `json:"name,omitempty"`
	Region                string            `json:"region,omitempty"`
	PublicIP              string            `json:"public_ip,omitempty"`
	PublicIface           string            `json:"public_iface,omitempty"`
	WGIface               string            `json:"wg_iface,omitempty"`
	WGPort                *uint             `json:"wg_port,omitempty"`
	WGPubKey              string            `json:"wg_pubkey,omitempty"`
	TunnelCIDR            string            `json:"tunnel_cidr,omitempty"`
	PortStart             *uint             `json:"port_start,omitempty"`
	PortEnd               *uint             `json:"port_end,omitempty"`
	MaxTunnels            *int              `json:"max_tunnels,omitempty"`
	RateMbps              *int              `json:"rate_mbps,omitempty"`
	PeerUDPPPS            *int              `json:"peer_udp_pps,omitempty"`
	PeerUDPBurst          *int              `json:"peer_udp_burst,omitempty"`
	Private               *bool             `json:"private,omitempty"`
	AllowTCP              *bool             `json:"allow_tcp,omitempty"`
	AllowEgress           *bool             `json:"allow_egress,omitempty"`
	DNSProxy              *bool             `json:"dns_proxy,omitempty"`
	DNSListen             string            `json:"dns_listen,omitempty"`
	UpstreamDNS           string            `json:"upstream_dns,omitempty"`
	ProbeListen           string            `json:"probe_listen,omitempty"`
	ProbeURL              string            `json:"probe_url,omitempty"`
	UDPProbe              *bool             `json:"udp_probe,omitempty"`
	GRPCPush              *bool             `json:"grpc_push,omitempty"`
	GRPCAddr              string            `json:"grpc_addr,omitempty"`
	SyncInterval          *jsoncfg.Duration `json:"sync_interval,omitempty"`
	IdleTimeout           string            `json:"idle_timeout,omitempty"`
	ClientOfflineTTL      *jsoncfg.Duration `json:"client_offline_ttl,omitempty"`
	TrafficMode           string            `json:"traffic_mode,omitempty"`
	TrafficIface          string            `json:"traffic_iface,omitempty"`
	MonthlyLimitGB        *float64          `json:"monthly_limit_gb,omitempty"`
	CustomTemplatesFile   string            `json:"custom_templates_file,omitempty"`
	CustomTemplatesURL    string            `json:"custom_templates_url,omitempty"`
	CustomTemplatesRefresh *jsoncfg.Duration `json:"custom_templates_refresh,omitempty"`
	CustomTemplatesNote   string            `json:"custom_templates_note,omitempty"`
	DryRun                *bool             `json:"dry_run,omitempty"`
}

func resolveRelayConfigPath(explicit, instance, exePath, workDir string) (string, bool, error) {
	var cands []string
	inst := sanitizeInstance(instance)
	addDirs := func(filename string) {
		if exePath != "" {
			cands = append(cands, filepath.Join(filepath.Dir(exePath), filename))
		}
		if workDir != "" {
			cands = append(cands, filepath.Join(workDir, filename))
		}
		cands = append(cands, filepath.Join(linuxRelayEtcDir, filename))
	}
	if inst != "" {
		addDirs("relay-agent-" + inst + ".json")
	}
	addDirs(defaultRelayConfigName)
	return jsoncfg.ResolvePath(explicit, cands...)
}

func loadRelayConfig(path string) (cfg RelayConfig, tooPermissive bool, err error) {
	tooPermissive, err = jsoncfg.DecodeFile(path, &cfg)
	if err != nil {
		return RelayConfig{}, tooPermissive, err
	}
	if cfg.EnrollToken != "" && cfg.AdminToken != "" && cfg.EnrollToken != cfg.AdminToken {
		return RelayConfig{}, tooPermissive, errors.New(`config cannot set different "enroll_token" and "admin_token"`)
	}
	if cfg.EnrollToken == "" && cfg.AdminToken != "" {
		cfg.EnrollToken = cfg.AdminToken
	}
	return cfg, tooPermissive, nil
}

type relayFlagRefs struct {
	instance          *string
	nftTable          *string
	controlURL        *string
	enrollToken       *string
	adminToken        *string
	stateDir          *string
	nodeID            *string
	nodeName          *string
	region            *string
	publicIP          *string
	publicIface       *string
	wgIface           *string
	wgPort            *uint
	wgPubKey          *string
	tunnelCIDR        *string
	portStart         *uint
	portEnd           *uint
	maxTunnels        *int
	rateMbps          *int
	peerUDPPPS        *int
	peerUDPBurst      *int
	isPrivate         *bool
	allowTCP          *bool
	allowEgress       *bool
	enableDNS         *bool
	dnsListen         *string
	upstreamDNS       *string
	probeListen       *string
	probeURL          *string
	udpProbe          *bool
	grpcPush          *bool
	grpcAddr          *string
	syncInterval      *time.Duration
	idleTimeoutFlag   *string
	clientOfflineTTL  *time.Duration
	trafficMode       *string
	trafficIface      *string
	monthlyLimitGB    *float64
	customTmplFile    *string
	customTmplURL     *string
	customTmplRefresh *time.Duration
	customTmplNote    *string
	dryRun            *bool
}

func applyRelayConfig(fs *flag.FlagSet, cfg *RelayConfig, refs relayFlagRefs) error {
	if cfg == nil {
		return nil
	}
	cliSet := jsoncfg.VisitedFlags(fs)

	jsoncfg.PickString(cliSet["instance"], refs.instance, "DWR_INSTANCE", cfg.Instance)
	jsoncfg.PickString(cliSet["nft-table"], refs.nftTable, "DWR_NFT_TABLE", cfg.NFTTable)
	jsoncfg.PickString(cliSet["control"], refs.controlURL, "DWR_CONTROL_URL", cfg.Control)
	if !cliSet["admin-token"] && !cliSet["enroll-token"] {
		tokEnv := envOr("DWR_ENROLL_TOKEN", envOr("DWR_ADMIN_TOKEN", ""))
		if tokEnv != "" {
			*refs.enrollToken = tokEnv
		} else if cfg.EnrollToken != "" {
			*refs.enrollToken = cfg.EnrollToken
		}
	}
	jsoncfg.PickString(cliSet["state-dir"], refs.stateDir, "DWR_STATE_DIR", cfg.StateDir)
	jsoncfg.PickString(cliSet["node-id"], refs.nodeID, "DWR_NODE_ID", cfg.NodeID)
	jsoncfg.PickString(cliSet["name"], refs.nodeName, "DWR_NODE_NAME", cfg.Name)
	jsoncfg.PickString(cliSet["region"], refs.region, "DWR_REGION", cfg.Region)
	jsoncfg.PickString(cliSet["public-ip"], refs.publicIP, "DWR_PUBLIC_IP", cfg.PublicIP)
	jsoncfg.PickString(cliSet["public-iface"], refs.publicIface, "DWR_PUBLIC_IFACE", cfg.PublicIface)
	jsoncfg.PickString(cliSet["wg-iface"], refs.wgIface, "DWR_WG_IFACE", cfg.WGIface)
	if err := jsoncfg.PickUint(cliSet["wg-port"], refs.wgPort, "", cfg.WGPort); err != nil {
		return err
	}
	jsoncfg.PickString(cliSet["wg-pubkey"], refs.wgPubKey, "DWR_WG_PUBKEY", cfg.WGPubKey)
	jsoncfg.PickString(cliSet["tunnel-cidr"], refs.tunnelCIDR, "", cfg.TunnelCIDR)
	for _, item := range []struct {
		flagName string
		target   *uint
		val      *uint
	}{
		{"port-start", refs.portStart, cfg.PortStart},
		{"port-end", refs.portEnd, cfg.PortEnd},
	} {
		if err := jsoncfg.PickUint(cliSet[item.flagName], item.target, "", item.val); err != nil {
			return fmt.Errorf("%s: %w", item.flagName, err)
		}
	}
	for _, item := range []struct {
		flagName string
		target   *int
		val      *int
	}{
		{"max-tunnels", refs.maxTunnels, cfg.MaxTunnels},
		{"rate-mbps", refs.rateMbps, cfg.RateMbps},
		{"peer-udp-pps", refs.peerUDPPPS, cfg.PeerUDPPPS},
		{"peer-udp-burst", refs.peerUDPBurst, cfg.PeerUDPBurst},
	} {
		if err := jsoncfg.PickInt(cliSet[item.flagName], item.target, "", item.val); err != nil {
			return fmt.Errorf("%s: %w", item.flagName, err)
		}
	}
	jsoncfg.PickBool(cliSet["private"], refs.isPrivate, "", cfg.Private)
	jsoncfg.PickBool(cliSet["allow-tcp"], refs.allowTCP, "DWR_ALLOW_TCP", cfg.AllowTCP)
	jsoncfg.PickBool(cliSet["allow-egress"], refs.allowEgress, "DWR_ALLOW_EGRESS", cfg.AllowEgress)
	jsoncfg.PickBool(cliSet["dns-proxy"], refs.enableDNS, "", cfg.DNSProxy)
	jsoncfg.PickString(cliSet["dns-listen"], refs.dnsListen, "", cfg.DNSListen)
	jsoncfg.PickString(cliSet["upstream-dns"], refs.upstreamDNS, "", cfg.UpstreamDNS)
	jsoncfg.PickString(cliSet["probe-listen"], refs.probeListen, "DWR_PROBE_LISTEN", cfg.ProbeListen)
	jsoncfg.PickString(cliSet["probe-url"], refs.probeURL, "DWR_PROBE_URL", cfg.ProbeURL)
	jsoncfg.PickBool(cliSet["udp-probe"], refs.udpProbe, "", cfg.UDPProbe)
	jsoncfg.PickBool(cliSet["grpc-push"], refs.grpcPush, "", cfg.GRPCPush)
	jsoncfg.PickString(cliSet["grpc-addr"], refs.grpcAddr, "DWR_GRPC_ADDR", cfg.GRPCAddr)
	if err := jsoncfg.PickDuration(cliSet["sync-interval"], refs.syncInterval, "", cfg.SyncInterval); err != nil {
		return err
	}
	jsoncfg.PickString(cliSet["idle-timeout"], refs.idleTimeoutFlag, "DWR_IDLE_TIMEOUT", cfg.IdleTimeout)
	if err := jsoncfg.PickDuration(cliSet["client-offline-ttl"], refs.clientOfflineTTL, "", cfg.ClientOfflineTTL); err != nil {
		return err
	}
	jsoncfg.PickString(cliSet["traffic-mode"], refs.trafficMode, "DWR_TRAFFIC_MODE", cfg.TrafficMode)
	jsoncfg.PickString(cliSet["traffic-iface"], refs.trafficIface, "DWR_TRAFFIC_IFACE", cfg.TrafficIface)
	if err := jsoncfg.PickFloat64(cliSet["monthly-limit-gb"], refs.monthlyLimitGB, "", cfg.MonthlyLimitGB); err != nil {
		return err
	}
	jsoncfg.PickString(cliSet["custom-templates-file"], refs.customTmplFile, "DWR_CUSTOM_TEMPLATES_FILE", cfg.CustomTemplatesFile)
	jsoncfg.PickString(cliSet["custom-templates-url"], refs.customTmplURL, "DWR_CUSTOM_TEMPLATES_URL", cfg.CustomTemplatesURL)
	if err := jsoncfg.PickDuration(cliSet["custom-templates-refresh"], refs.customTmplRefresh, "", cfg.CustomTemplatesRefresh); err != nil {
		return err
	}
	jsoncfg.PickString(cliSet["custom-templates-note"], refs.customTmplNote, "DWR_CUSTOM_TEMPLATES_NOTE", cfg.CustomTemplatesNote)
	jsoncfg.PickBool(cliSet["dry-run"], refs.dryRun, "", cfg.DryRun)
	return nil
}
