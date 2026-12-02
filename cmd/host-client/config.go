package main

import (
	"errors"
	"flag"
	"path/filepath"
	"strings"

	"dst-wg-relay/internal/pkg/jsoncfg"
)

const defaultConfigFilename = "host-client.json"

// ClientConfig stores preset parameters loaded from host-client.json across all 4 tunnel modes.
type ClientConfig struct {
	Comment       string             `json:"comment,omitempty"`
	Control       string             `json:"control,omitempty"`
	Token         string             `json:"token,omitempty"`
	StateDir      string             `json:"state_dir,omitempty"`
	User          string             `json:"user,omitempty"`
	Node          string             `json:"node,omitempty"`
	Netns         string             `json:"netns,omitempty"`
	Game          string             `json:"game,omitempty"`
	Session       string             `json:"session,omitempty"`
	Shards        *int               `json:"shards,omitempty"`
	ClusterDir    string             `json:"cluster_dir,omitempty"`
	RestoreOnExit *bool              `json:"restore_on_exit,omitempty"`
	Forward       jsoncfg.StringList `json:"forward,omitempty"`
	Forwards      jsoncfg.StringList `json:"forwards,omitempty"`
	LocalPorts    jsoncfg.PortList   `json:"local_ports,omitempty"`
	PublicPorts   jsoncfg.PortList   `json:"public_ports,omitempty"`
	Proto         jsoncfg.StringList `json:"proto,omitempty"`
	ProcessNames  jsoncfg.StringList `json:"process_names,omitempty"`
	Socks5        string             `json:"socks5,omitempty"`
	Socks5Auth    string             `json:"socks5_auth,omitempty"`
	EgressDNS     string             `json:"egress_dns,omitempty"`
	DryRun        *bool              `json:"dry_run,omitempty"`
}

func resolveConfigPath(explicit, exePath, workDir string) (string, bool, error) {
	var cands []string
	if exePath != "" {
		cands = append(cands, filepath.Join(filepath.Dir(exePath), defaultConfigFilename))
	}
	if workDir != "" {
		cands = append(cands, filepath.Join(workDir, defaultConfigFilename))
	}
	return jsoncfg.ResolvePath(explicit, cands...)
}

func loadClientConfig(path string) (ClientConfig, error) {
	var cfg ClientConfig
	if _, err := jsoncfg.DecodeFile(path, &cfg); err != nil {
		return ClientConfig{}, err
	}
	if len(cfg.Forward) > 0 && len(cfg.Forwards) > 0 {
		return ClientConfig{}, errors.New(`config cannot set both "forward" and "forwards"`)
	}
	if len(cfg.Forward) > 0 {
		cfg.Forwards = cfg.Forward
		cfg.Forward = nil
	}
	return cfg, nil
}

// applyConfigPrecedence merges defaults <- config <- env <- explicit CLI flags.
// If the caller selects a mode on CLI (e.g. --socks5), conflicting mode fields from JSON are ignored.
func applyConfigPrecedence(
	fs *flag.FlagSet,
	cfg *ClientConfig,
	cliControl *string,
	cliToken *string,
	cliStateDir *string,
	cliUser *string,
	cliNode *string,
	cliNetns *string,
	cliGame *string,
	cliSession *string,
	cliShards *int,
	cliClusterDir *string,
	cliRestore *bool,
	cliSocks5 *string,
	cliSocks5Auth *string,
	cliEgressDNS *string,
	cliDryRun *bool,
	cliForwards *stringListFlag,
	cliLocalPorts *stringListFlag,
	cliPublicPorts *stringListFlag,
	cliProto *stringListFlag,
	cliProcNames *stringListFlag,
) {
	cliSet := jsoncfg.VisitedFlags(fs)

	if cfg != nil {
		cliWantsSocks := cliSet["socks5"] && strings.TrimSpace(*cliSocks5) != ""
		cliWantsFwd := cliSet["forward"] && len(*cliForwards) > 0
		cliWantsGame := (cliSet["local-ports"] && len(*cliLocalPorts) > 0) ||
			(cliSet["cluster-dir"] && strings.TrimSpace(*cliClusterDir) != "") ||
			cliSet["game"]

		effectiveCfg := *cfg
		switch {
		case cliWantsSocks:
			effectiveCfg.Forwards = nil
			effectiveCfg.LocalPorts = nil
			effectiveCfg.PublicPorts = nil
			effectiveCfg.ClusterDir = ""
			effectiveCfg.Proto = nil
			effectiveCfg.ProcessNames = nil
		case cliWantsFwd:
			effectiveCfg.Socks5 = ""
			effectiveCfg.Socks5Auth = ""
			effectiveCfg.LocalPorts = nil
			effectiveCfg.ClusterDir = ""
			effectiveCfg.Proto = nil
			effectiveCfg.ProcessNames = nil
		case cliWantsGame:
			effectiveCfg.Socks5 = ""
			effectiveCfg.Socks5Auth = ""
			effectiveCfg.Forwards = nil
		}

		jsoncfg.PickString(cliSet["control"], cliControl, "DWR_CONTROL_URL", effectiveCfg.Control)
		jsoncfg.PickString(cliSet["token"], cliToken, "DWR_TOKEN", effectiveCfg.Token)
		jsoncfg.PickString(cliSet["state-dir"], cliStateDir, "DWR_STATE_DIR", effectiveCfg.StateDir)
		jsoncfg.PickString(cliSet["user"], cliUser, "DWR_USER", effectiveCfg.User)
		jsoncfg.PickString(cliSet["node"], cliNode, "DWR_NODE", effectiveCfg.Node)
		jsoncfg.PickString(cliSet["netns"], cliNetns, "DWR_NETNS", effectiveCfg.Netns)
		jsoncfg.PickString(cliSet["game"], cliGame, "DWR_GAME", effectiveCfg.Game)
		jsoncfg.PickString(cliSet["session"], cliSession, "DWR_SESSION", effectiveCfg.Session)
		jsoncfg.PickString(cliSet["cluster-dir"], cliClusterDir, "DWR_CLUSTER_DIR", effectiveCfg.ClusterDir)
		jsoncfg.PickString(cliSet["socks5"], cliSocks5, "DWR_SOCKS5", effectiveCfg.Socks5)
		jsoncfg.PickString(cliSet["socks5-auth"], cliSocks5Auth, "DWR_SOCKS5_AUTH", effectiveCfg.Socks5Auth)
		jsoncfg.PickString(cliSet["egress-dns"], cliEgressDNS, "DWR_EGRESS_DNS", effectiveCfg.EgressDNS)

		_ = jsoncfg.PickInt(cliSet["shards"], cliShards, "", effectiveCfg.Shards)
		jsoncfg.PickBool(cliSet["restore-on-exit"], cliRestore, "", effectiveCfg.RestoreOnExit)
		jsoncfg.PickBool(cliSet["dry-run"], cliDryRun, "", effectiveCfg.DryRun)

		*cliForwards = stringListFlag(jsoncfg.PickSlice(cliSet["forward"], *cliForwards, "DWR_FORWARDS", effectiveCfg.Forwards))
		*cliLocalPorts = stringListFlag(jsoncfg.PickSlice(cliSet["local-ports"], *cliLocalPorts, "DWR_LOCAL_PORTS", effectiveCfg.LocalPorts))
		*cliPublicPorts = stringListFlag(jsoncfg.PickSlice(cliSet["public-ports"], *cliPublicPorts, "DWR_PUBLIC_PORTS", effectiveCfg.PublicPorts))
		*cliProto = stringListFlag(jsoncfg.PickSlice(cliSet["proto"], *cliProto, "DWR_PROTO", effectiveCfg.Proto))
		*cliProcNames = stringListFlag(jsoncfg.PickSlice(cliSet["process-names"], *cliProcNames, "DWR_PROCESS_NAMES", effectiveCfg.ProcessNames))
		return
	}

	*cliForwards = stringListFlag(jsoncfg.PickSlice(cliSet["forward"], *cliForwards, "DWR_FORWARDS", nil))
	*cliLocalPorts = stringListFlag(jsoncfg.PickSlice(cliSet["local-ports"], *cliLocalPorts, "DWR_LOCAL_PORTS", nil))
	*cliPublicPorts = stringListFlag(jsoncfg.PickSlice(cliSet["public-ports"], *cliPublicPorts, "DWR_PUBLIC_PORTS", nil))
	*cliProto = stringListFlag(jsoncfg.PickSlice(cliSet["proto"], *cliProto, "DWR_PROTO", nil))
	*cliProcNames = stringListFlag(jsoncfg.PickSlice(cliSet["process-names"], *cliProcNames, "DWR_PROCESS_NAMES", nil))
}
