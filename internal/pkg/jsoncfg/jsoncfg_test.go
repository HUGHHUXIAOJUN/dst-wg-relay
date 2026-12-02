package jsoncfg

import (
	"flag"
	"os"
	"path/filepath"
	"reflect"
	"testing"
	"time"
)

func TestResolvePathAndDecodeFile(t *testing.T) {
	tmp := t.TempDir()
	first := filepath.Join(tmp, "a.json")
	second := filepath.Join(tmp, "b.json")

	if got, ok, err := ResolvePath("", first, second); err != nil || ok || got != "" {
		t.Fatalf("expected missing, got %q %v %v", got, ok, err)
	}
	if err := os.WriteFile(second, []byte(`{"dur":"5s"}`), 0o644); err != nil {
		t.Fatal(err)
	}
	if got, ok, err := ResolvePath("", first, second); err != nil || !ok || got != second {
		t.Fatalf("expected second %q, got %q %v %v", second, got, ok, err)
	}
	if err := os.WriteFile(first, append([]byte{0xEF, 0xBB, 0xBF}, []byte(`{"dur":"12s","ports":[80, "443"],"items":"a,b"}`)...), 0o600); err != nil {
		t.Fatal(err)
	}
	if got, ok, err := ResolvePath("", first, second); err != nil || !ok || got != first {
		t.Fatalf("expected first %q, got %q %v %v", first, got, ok, err)
	}
	if _, _, err := ResolvePath(filepath.Join(tmp, "missing.json"), first); err == nil {
		t.Fatal("expected error for missing explicit config path")
	}

	var parsed struct {
		Dur   Duration   `json:"dur"`
		Ports PortList   `json:"ports"`
		Items StringList `json:"items"`
	}
	if _, err := DecodeFile(first, &parsed); err != nil {
		t.Fatalf("DecodeFile: %v", err)
	}
	if parsed.Dur.Value != 12*time.Second || !reflect.DeepEqual([]string(parsed.Ports), []string{"80", "443"}) || !reflect.DeepEqual([]string(parsed.Items), []string{"a", "b"}) {
		t.Fatalf("unexpected decoded values: %+v", parsed)
	}
}

func TestPickHelpersPrecedence(t *testing.T) {
	t.Setenv("TEST_JCFG_STR", "")
	t.Setenv("TEST_JCFG_INT", "")
	t.Setenv("TEST_JCFG_BOOL", "")
	t.Setenv("TEST_JCFG_DUR", "")

	fs := flag.NewFlagSet("test", flag.ContinueOnError)
	s := fs.String("str", "default", "")
	n := fs.Int("num", 10, "")
	b := fs.Bool("flag", false, "")
	d := fs.Duration("dur", 5*time.Second, "")
	if err := fs.Parse([]string{"--str", "from-cli"}); err != nil {
		t.Fatal(err)
	}
	visited := VisitedFlags(fs)

	cfgInt := 42
	cfgBool := true
	cfgDur := Duration{Value: 30 * time.Second}
	PickString(visited["str"], s, "TEST_JCFG_STR", "from-cfg")
	if err := PickInt(visited["num"], n, "TEST_JCFG_INT", &cfgInt); err != nil {
		t.Fatal(err)
	}
	PickBool(visited["flag"], b, "TEST_JCFG_BOOL", &cfgBool)
	if err := PickDuration(visited["dur"], d, "TEST_JCFG_DUR", &cfgDur); err != nil {
		t.Fatal(err)
	}
	if *s != "from-cli" || *n != 42 || !*b || *d != 30*time.Second {
		t.Fatalf("unexpected precedence result s=%q n=%d b=%v d=%v", *s, *n, *b, *d)
	}

	// Env beats JSON when CLI flag wasn't passed
	t.Setenv("TEST_JCFG_INT", "99")
	n2 := 10
	if err := PickInt(false, &n2, "TEST_JCFG_INT", &cfgInt); err != nil {
		t.Fatal(err)
	}
	if n2 != 99 {
		t.Fatalf("expected env=99 to override json=42, got %d", n2)
	}
}
