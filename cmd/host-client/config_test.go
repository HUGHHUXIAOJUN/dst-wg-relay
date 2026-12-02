package main

import (
	"flag"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"dst-wg-relay/internal/pkg/jsoncfg"
)

func TestResolveConfigPathPriorityAndExplicit(t *testing.T) {
	tmp := t.TempDir()
	exeDir := filepath.Join(tmp, "bin")
	workDir := filepath.Join(tmp, "work")
	if err := os.MkdirAll(exeDir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(workDir, 0o755); err != nil {
		t.Fatal(err)
	}

	exePath := filepath.Join(exeDir, "host-client.exe")
	exeCfg := filepath.Join(exeDir, defaultConfigFilename)
	wdCfg := filepath.Join(workDir, defaultConfigFilename)

	// No config anywhere -> ok=false, err=nil
	got, ok, err := resolveConfigPath("", exePath, workDir)
	if err != nil || ok || got != "" {
		t.Fatalf("expected no config, got path=%q ok=%v err=%v", got, ok, err)
	}

	// Only workDir has host-client.json -> picks workDir
	if err := os.WriteFile(wdCfg, []byte(`{"node":"n1"}`), 0o644); err != nil {
		t.Fatal(err)
	}
	got, ok, err = resolveConfigPath("", exePath, workDir)
	if err != nil || !ok || got != wdCfg {
		t.Fatalf("expected workDir config %q, got path=%q ok=%v err=%v", wdCfg, got, ok, err)
	}

	// Both exeDir and workDir have host-client.json -> exeDir wins
	if err := os.WriteFile(exeCfg, []byte(`{"node":"n2"}`), 0o644); err != nil {
		t.Fatal(err)
	}
	got, ok, err = resolveConfigPath("", exePath, workDir)
	if err != nil || !ok || got != exeCfg {
		t.Fatalf("expected exeDir config %q, got path=%q ok=%v err=%v", exeCfg, got, ok, err)
	}

	// Explicit --config pointing to non-existent file must error
	if _, _, err := resolveConfigPath(filepath.Join(tmp, "missing.json"), exePath, workDir); err == nil {
		t.Fatal("expected error for missing explicit config path")
	}
}

func TestLoadClientConfigAllModesAndValidation(t *testing.T) {
	tmp := t.TempDir()

	// Mode 3 port_forward with UTF-8 BOM + comma/array flexibility + singular forward
	p3 := filepath.Join(tmp, "mode3.json")
	raw3 := append([]byte{0xEF, 0xBB, 0xBF}, []byte(`{
		"comment": "expose local service",
		"control": "http://1.95.127.5:8080",
		"node": "relay-01",
		"forwards": ["127.0.0.1:2888", "udp:127.0.0.1:7777"],
		"public_ports": [20000, "20001"]
	}`)...)
	if err := os.WriteFile(p3, raw3, 0o644); err != nil {
		t.Fatal(err)
	}
	cfg3, err := loadClientConfig(p3)
	if err != nil {
		t.Fatalf("load mode3 config: %v", err)
	}
	if !reflect.DeepEqual([]string(cfg3.Forwards), []string{"127.0.0.1:2888", "udp:127.0.0.1:7777"}) {
		t.Fatalf("unexpected forwards: %#v", cfg3.Forwards)
	}
	if !reflect.DeepEqual([]string(cfg3.PublicPorts), []string{"20000", "20001"}) {
		t.Fatalf("unexpected public_ports: %#v", cfg3.PublicPorts)
	}

	// Mode 4 socks5_gateway
	p4 := filepath.Join(tmp, "mode4.json")
	if err := os.WriteFile(p4, []byte(`{
		"control": "http://1.95.127.5:8080",
		"node": "relay-01",
		"socks5": "127.0.0.1:10808",
		"socks5_auth": "alice:secret",
		"egress_dns": "1.1.1.1,223.5.5.5"
	}`), 0o644); err != nil {
		t.Fatal(err)
	}
	cfg4, err := loadClientConfig(p4)
	if err != nil {
		t.Fatalf("load mode4 config: %v", err)
	}
	if cfg4.Socks5 != "127.0.0.1:10808" || cfg4.Socks5Auth != "alice:secret" {
		t.Fatalf("unexpected mode4 cfg: %+v", cfg4)
	}

	// Mode 2 game custom NAT with number/string forms
	p2 := filepath.Join(tmp, "mode2.json")
	if err := os.WriteFile(p2, []byte(`{
		"control": "http://1.95.127.5:8080",
		"node": "relay-01",
		"game": "mc",
		"local_ports": 25565,
		"proto": "tcp",
		"process_names": ["java.exe"]
	}`), 0o644); err != nil {
		t.Fatal(err)
	}
	cfg2, err := loadClientConfig(p2)
	if err != nil {
		t.Fatalf("load mode2 config: %v", err)
	}
	if !reflect.DeepEqual([]string(cfg2.LocalPorts), []string{"25565"}) || !reflect.DeepEqual([]string(cfg2.Proto), []string{"tcp"}) {
		t.Fatalf("unexpected mode2 cfg: %+v", cfg2)
	}

	// Unknown typo field must fail loudly
	bad := filepath.Join(tmp, "typo.json")
	if err := os.WriteFile(bad, []byte(`{"forword":"127.0.0.1:2888"}`), 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := loadClientConfig(bad); err == nil || !strings.Contains(err.Error(), "unknown field") {
		t.Fatalf("expected unknown field error, got %v", err)
	}
}

func TestApplyConfigPrecedenceAndCLIModeOverride(t *testing.T) {
	t.Setenv("DWR_CONTROL_URL", "")
	t.Setenv("DWR_NODE", "")
	t.Setenv("DWR_SOCKS5", "")
	t.Setenv("DWR_FORWARDS", "")

	newFlags := func(args []string) (
		*flag.FlagSet, *string, *string, *string, *string, *string, *string, *string, *string,
		*int, *string, *bool, *string, *string, *string, *bool,
		*stringListFlag, *stringListFlag, *stringListFlag, *stringListFlag, *stringListFlag,
	) {
		fs := flag.NewFlagSet("run", flag.ContinueOnError)
		c := fs.String("control", "http://127.0.0.1:8080", "")
		tok := fs.String("token", "", "")
		sd := fs.String("state-dir", "/tmp/state", "")
		u := fs.String("user", "default-u", "")
		n := fs.String("node", "", "")
		ns := fs.String("netns", "dstns", "")
		g := fs.String("game", "dst", "")
		sess := fs.String("session", "", "")
		sh := fs.Int("shards", 0, "")
		cd := fs.String("cluster-dir", "", "")
		roe := fs.Bool("restore-on-exit", true, "")
		s5 := fs.String("socks5", "", "")
		s5a := fs.String("socks5-auth", "", "")
		dns := fs.String("egress-dns", "1.1.1.1,223.5.5.5", "")
		dr := fs.Bool("dry-run", false, "")
		var fwd, lp, pp, pr, pn stringListFlag
		fs.Var(&fwd, "forward", "")
		fs.Var(&lp, "local-ports", "")
		fs.Var(&pp, "public-ports", "")
		fs.Var(&pr, "proto", "")
		fs.Var(&pn, "process-names", "")
		if err := fs.Parse(args); err != nil {
			t.Fatal(err)
		}
		return fs, c, tok, sd, u, n, ns, g, sess, sh, cd, roe, s5, s5a, dns, dr, &fwd, &lp, &pp, &pr, &pn
	}

	shardsTwo := 2
	dryTrue := true
	cfg := &ClientConfig{
		Control:  "http://1.95.127.5:8080",
		Node:     "relay-01",
		Forwards: jsoncfg.StringList{"127.0.0.1:2888"},
		Shards:   &shardsTwo,
		DryRun:   &dryTrue,
	}

	// 1) Pure config with empty CLI args -> uses config values
	fs, c, tok, sd, u, n, ns, g, sess, sh, cd, roe, s5, s5a, dns, dr, fwd, lp, pp, pr, pn := newFlags(nil)
	applyConfigPrecedence(fs, cfg, c, tok, sd, u, n, ns, g, sess, sh, cd, roe, s5, s5a, dns, dr, fwd, lp, pp, pr, pn)
	if *c != "http://1.95.127.5:8080" || *n != "relay-01" || !*dr || !reflect.DeepEqual([]string(*fwd), []string{"127.0.0.1:2888"}) {
		t.Fatalf("expected config values, got c=%q n=%q dr=%v fwd=%v", *c, *n, *dr, *fwd)
	}

	// 2) CLI --socks5 overrides JSON forwards cleanly without conflicting mode collision
	fs, c, tok, sd, u, n, ns, g, sess, sh, cd, roe, s5, s5a, dns, dr, fwd, lp, pp, pr, pn = newFlags([]string{"--socks5", "127.0.0.1:10808"})
	applyConfigPrecedence(fs, cfg, c, tok, sd, u, n, ns, g, sess, sh, cd, roe, s5, s5a, dns, dr, fwd, lp, pp, pr, pn)
	if *s5 != "127.0.0.1:10808" || len(*fwd) != 0 || *c != "http://1.95.127.5:8080" {
		t.Fatalf("expected CLI --socks5 override keeping control URL and clearing JSON forwards, got s5=%q fwd=%v c=%q", *s5, *fwd, *c)
	}
}
