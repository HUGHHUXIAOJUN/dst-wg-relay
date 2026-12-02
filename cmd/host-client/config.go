package main

import (
	"bytes"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"
)

const defaultConfigFilename = "host-client.json"

// StringList decodes either a JSON string array or a comma-separated string.
type StringList []string

// UnmarshalJSON accepts ["a", "b"] or "a,b" for flexible hand-edited configs.
func (s *StringList) UnmarshalJSON(data []byte) error {
	trimmed := bytes.TrimSpace(data)
	if bytes.Equal(trimmed, []byte("null")) {
		*s = nil
		return nil
	}
	if len(trimmed) > 0 && trimmed[0] == '"' {
		var raw string
		if err := json.Unmarshal(trimmed, &raw); err != nil {
			return err
		}
		var out []string
		for _, part := range strings.Split(raw, ",") {
			if p := strings.TrimSpace(part); p != "" {
				out = append(out, p)
			}
		}
		*s = out
		return nil
	}
	var items []string
	if err := json.Unmarshal(trimmed, &items); err != nil {
		return err
	}
	var out []string
	for _, item := range items {
		for _, part := range strings.Split(item, ",") {
			if p := strings.TrimSpace(part); p != "" {
				out = append(out, p)
			}
		}
	}
	*s = out
	return nil
}

// PortList decodes JSON numbers, number arrays, string arrays, or comma strings into string tokens.
type PortList []string

// UnmarshalJSON accepts [8211], ["8211"], 8211, or "8211,25565".
func (p *PortList) UnmarshalJSON(data []byte) error {
	trimmed := bytes.TrimSpace(data)
	if bytes.Equal(trimmed, []byte("null")) {
		*p = nil
		return nil
	}
	if len(trimmed) > 0 && trimmed[0] == '[' {
		var elems []json.RawMessage
		if err := json.Unmarshal(trimmed, &elems); err != nil {
			return err
		}
		var out []string
		for _, elem := range elems {
			var sub PortList
			if err := sub.UnmarshalJSON(elem); err != nil {
				return err
			}
			out = append(out, sub...)
		}
		*p = out
		return nil
	}
	if len(trimmed) > 0 && trimmed[0] == '"' {
		var s string
		if err := json.Unmarshal(trimmed, &s); err != nil {
			return err
		}
		var out []string
		for _, part := range strings.Split(s, ",") {
			if tok := strings.TrimSpace(part); tok != "" {
				out = append(out, tok)
			}
		}
		*p = out
		return nil
	}
	var num int
	if err := json.Unmarshal(trimmed, &num); err != nil {
		return fmt.Errorf("expected port number, string, or array: %w", err)
	}
	*p = []string{strconv.Itoa(num)}
	return nil
}

// ClientConfig stores preset parameters loaded from host-client.json across all 4 tunnel modes.
type ClientConfig struct {
	Comment       string     `json:"comment,omitempty"`
	Control       string     `json:"control,omitempty"`
	Token         string     `json:"token,omitempty"`
	StateDir      string     `json:"state_dir,omitempty"`
	User          string     `json:"user,omitempty"`
	Node          string     `json:"node,omitempty"`
	Game          string     `json:"game,omitempty"`
	Session       string     `json:"session,omitempty"`
	Shards        *int       `json:"shards,omitempty"`
	ClusterDir    string     `json:"cluster_dir,omitempty"`
	RestoreOnExit *bool      `json:"restore_on_exit,omitempty"`
	Forward       StringList `json:"forward,omitempty"`
	Forwards      StringList `json:"forwards,omitempty"`
	LocalPorts    PortList   `json:"local_ports,omitempty"`
	PublicPorts   PortList   `json:"public_ports,omitempty"`
	Proto         StringList `json:"proto,omitempty"`
	ProcessNames  StringList `json:"process_names,omitempty"`
	Socks5        string     `json:"socks5,omitempty"`
	Socks5Auth    string     `json:"socks5_auth,omitempty"`
	EgressDNS     string     `json:"egress_dns,omitempty"`
	DryRun        *bool      `json:"dry_run,omitempty"`
}

func resolveConfigPath(explicit string, exePath string, workDir string) (string, bool, error) {
	trimmed := strings.TrimSpace(explicit)
	if trimmed != "" {
		info, err := os.Stat(trimmed)
		if err != nil {
			return "", false, fmt.Errorf("stat config file %q: %w", trimmed, err)
		}
		if info.IsDir() {
			return "", false, fmt.Errorf("config path %q is a directory", trimmed)
		}
		return trimmed, true, nil
	}

	var candidates []string
	if exePath != "" {
		candidates = append(candidates, filepath.Join(filepath.Dir(exePath), defaultConfigFilename))
	}
	if workDir != "" {
		wdCandidate := filepath.Join(workDir, defaultConfigFilename)
		if len(candidates) == 0 || !strings.EqualFold(candidates[0], wdCandidate) {
			candidates = append(candidates, wdCandidate)
		}
	}
	for _, cand := range candidates {
		info, err := os.Stat(cand)
		if err == nil && !info.IsDir() {
			return cand, true, nil
		}
	}
	return "", false, nil
}

func loadClientConfig(path string) (ClientConfig, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return ClientConfig{}, fmt.Errorf("read config %q: %w", path, err)
	}
	// Strip UTF-8 BOM if saved by Windows Notepad.
	raw = bytes.TrimPrefix(raw, []byte{0xEF, 0xBB, 0xBF})
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()

	var cfg ClientConfig
	if err := dec.Decode(&cfg); err != nil {
		return ClientConfig{}, fmt.Errorf("parse config %q: %w", path, err)
	}
	if dec.More() {
		return ClientConfig{}, fmt.Errorf("parse config %q: trailing JSON tokens", path)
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

// applyCLIAndEnvOverrides merges defaults <- config <- env <- explicit CLI flags.
// If the caller selects a mode on CLI (e.g. --socks5), conflicting mode fields from JSON are ignored.
func applyConfigPrecedence(
	fs *flag.FlagSet,
	cfg *ClientConfig,
	cliControl *string,
	cliToken *string,
	cliStateDir *string,
	cliUser *string,
	cliNode *string,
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
	cliSet := make(map[string]bool)
	fs.Visit(func(f *flag.Flag) {
		cliSet[f.Name] = true
	})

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

		*cliControl = pickString(cliSet["control"], *cliControl, "DWR_CONTROL_URL", effectiveCfg.Control, "http://127.0.0.1:8080")
		*cliToken = pickString(cliSet["token"], *cliToken, "DWR_TOKEN", effectiveCfg.Token, "")
		*cliStateDir = pickString(cliSet["state-dir"], *cliStateDir, "DWR_STATE_DIR", effectiveCfg.StateDir, *cliStateDir)
		*cliUser = pickString(cliSet["user"], *cliUser, "DWR_USER", effectiveCfg.User, *cliUser)
		*cliNode = pickString(cliSet["node"], *cliNode, "DWR_NODE", effectiveCfg.Node, "")
		*cliGame = pickString(cliSet["game"], *cliGame, "DWR_GAME", effectiveCfg.Game, "dst")
		*cliSession = pickString(cliSet["session"], *cliSession, "DWR_SESSION", effectiveCfg.Session, "")
		*cliClusterDir = pickString(cliSet["cluster-dir"], *cliClusterDir, "DWR_CLUSTER_DIR", effectiveCfg.ClusterDir, "")
		*cliSocks5 = pickString(cliSet["socks5"], *cliSocks5, "DWR_SOCKS5", effectiveCfg.Socks5, "")
		*cliSocks5Auth = pickString(cliSet["socks5-auth"], *cliSocks5Auth, "DWR_SOCKS5_AUTH", effectiveCfg.Socks5Auth, "")
		*cliEgressDNS = pickString(cliSet["egress-dns"], *cliEgressDNS, "DWR_EGRESS_DNS", effectiveCfg.EgressDNS, "1.1.1.1,223.5.5.5")

		if !cliSet["shards"] && effectiveCfg.Shards != nil {
			*cliShards = *effectiveCfg.Shards
		}
		if !cliSet["restore-on-exit"] && effectiveCfg.RestoreOnExit != nil {
			*cliRestore = *effectiveCfg.RestoreOnExit
		}
		if !cliSet["dry-run"] && effectiveCfg.DryRun != nil {
			*cliDryRun = *effectiveCfg.DryRun
		}

		*cliForwards = pickSlice(cliSet["forward"], *cliForwards, "DWR_FORWARDS", []string(effectiveCfg.Forwards))
		*cliLocalPorts = pickSlice(cliSet["local-ports"], *cliLocalPorts, "DWR_LOCAL_PORTS", []string(effectiveCfg.LocalPorts))
		*cliPublicPorts = pickSlice(cliSet["public-ports"], *cliPublicPorts, "DWR_PUBLIC_PORTS", []string(effectiveCfg.PublicPorts))
		*cliProto = pickSlice(cliSet["proto"], *cliProto, "DWR_PROTO", []string(effectiveCfg.Proto))
		*cliProcNames = pickSlice(cliSet["process-names"], *cliProcNames, "DWR_PROCESS_NAMES", []string(effectiveCfg.ProcessNames))
		return
	}

	*cliForwards = pickSlice(cliSet["forward"], *cliForwards, "DWR_FORWARDS", nil)
	*cliLocalPorts = pickSlice(cliSet["local-ports"], *cliLocalPorts, "DWR_LOCAL_PORTS", nil)
	*cliPublicPorts = pickSlice(cliSet["public-ports"], *cliPublicPorts, "DWR_PUBLIC_PORTS", nil)
	*cliProto = pickSlice(cliSet["proto"], *cliProto, "DWR_PROTO", nil)
	*cliProcNames = pickSlice(cliSet["process-names"], *cliProcNames, "DWR_PROCESS_NAMES", nil)
}

func pickString(fromCLI bool, cliVal, envKey, cfgVal, fallback string) string {
	if fromCLI {
		return cliVal
	}
	if v := strings.TrimSpace(os.Getenv(envKey)); v != "" {
		return v
	}
	if v := strings.TrimSpace(cfgVal); v != "" {
		return v
	}
	return fallback
}

func pickSlice(fromCLI bool, cliVal stringListFlag, envKey string, cfgVal []string) stringListFlag {
	if fromCLI && len(cliVal) > 0 {
		return cliVal
	}
	if envRaw := strings.TrimSpace(os.Getenv(envKey)); envRaw != "" {
		var out stringListFlag
		_ = out.Set(envRaw)
		return out
	}
	if len(cfgVal) > 0 {
		return append(stringListFlag(nil), cfgVal...)
	}
	return nil
}
