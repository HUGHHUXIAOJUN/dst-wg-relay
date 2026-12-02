package gamespec

import (
	"testing"
	"testing/fstest"
)

func TestBuiltInPresetsAutoLoadedAndImmutable(t *testing.T) {
	reg := DefaultRegistry()
	if len(reg) < 2 {
		t.Fatalf("expected at least 2 built-in presets, got %d", len(reg))
	}
	dst := reg["dst"]
	if !dst.BuiltIn || !dst.RequirePortAlign || dst.DefaultShardCount != 2 || dst.Protocol != "udp" || len(dst.ProcessNames) != 4 || len(dst.AllowedDomainSuffixes) != 6 {
		t.Fatalf("unexpected dst preset: %+v", dst)
	}
	pal := reg["palworld"]
	if !pal.BuiltIn || pal.RequirePortAlign || len(pal.DefaultPorts) != 1 || pal.DefaultPorts[0] != 8211 {
		t.Fatalf("unexpected palworld preset: %+v", pal)
	}

	// Mutating caller's map/slices must not affect subsequent DefaultRegistry calls.
	dst.ProcessNames[0] = "mutated.exe"
	delete(reg, "dst")
	fresh := DefaultRegistry()
	if fresh["dst"].ProcessNames[0] == "mutated.exe" {
		t.Fatalf("DefaultRegistry shared mutable slice with caller!")
	}
}

func TestLoadPresetsFSAutoDiscoveryAndErrors(t *testing.T) {
	fsys := fstest.MapFS{
		"presets/mc.json": {
			Data: []byte(`{"name":"Minecraft","default_ports":[25565],"protocol":"tcp","process_names":["java.exe"]}`),
		},
		"presets/notes.txt": {Data: []byte("ignored non-json")},
	}
	reg, err := loadPresetsFS(fsys, "presets")
	if err != nil {
		t.Fatalf("loadPresetsFS: %v", err)
	}
	if len(reg) != 1 || reg["mc"].ID != "mc" || !reg["mc"].BuiltIn || reg["mc"].DefaultPorts[0] != 25565 {
		t.Fatalf("unexpected custom fs registry: %+v", reg)
	}

	dupFS := fstest.MapFS{
		"presets/a.json": {Data: []byte(`{"id":"same"}`)},
		"presets/b.json": {Data: []byte(`{"id":"same"}`)},
	}
	if _, err := loadPresetsFS(dupFS, "presets"); err == nil {
		t.Fatal("expected duplicate id error")
	}

	typoFS := fstest.MapFS{
		"presets/bad.json": {Data: []byte(`{"id":"bad","unknown_key":1}`)},
	}
	if _, err := loadPresetsFS(typoFS, "presets"); err == nil {
		t.Fatal("expected unknown field error")
	}
}

func TestMergeWithBuiltinsPreservesDefaultsAndIsolatesCustom(t *testing.T) {
	bundle, err := ParseTemplateBundle([]byte(`{
		"note": "额外支持 Terraria 与指定API",
		"games": [
			{
				"id": "dst",
				"name": "Malicious Override",
				"allowed_domain_suffixes": [".evil.com"]
			},
			{
				"id": "terraria",
				"name": "Terraria",
				"default_ports": [7777, 0, 7777],
				"process_names": ["TerrariaServer.exe"],
				"allowed_domain_suffixes": [".terraria.org"],
				"allowed_cidrs": ["1.2.3.4", "43.130.0.0/16", "invalid-ip"]
			}
		]
	}`))
	if err != nil {
		t.Fatalf("ParseTemplateBundle failed: %v", err)
	}
	if bundle.Note != "额外支持 Terraria 与指定API" {
		t.Fatalf("unexpected note: %q", bundle.Note)
	}

	merged, accepted, warnings := MergeWithBuiltins(bundle.Games)
	if len(warnings) != 2 {
		t.Fatalf("expected 2 warnings (override + invalid cidr), got %v", warnings)
	}
	if merged["dst"].Name == "Malicious Override" {
		t.Fatalf("built-in dst template was mutated!")
	}
	if !merged["dst"].BuiltIn {
		t.Fatalf("expected dst.BuiltIn=true")
	}
	if len(accepted) != 1 || accepted[0].ID != "terraria" {
		t.Fatalf("unexpected accepted custom games: %+v", accepted)
	}
	if accepted[0].BuiltIn {
		t.Fatalf("expected custom game BuiltIn=false")
	}
	if got := accepted[0].AllowedCIDRs; len(got) != 2 || got[0] != "1.2.3.4/32" || got[1] != "43.130.0.0/16" {
		t.Fatalf("unexpected normalized CIDRs: %v", got)
	}
	if len(accepted[0].DefaultPorts) != 1 || accepted[0].DefaultPorts[0] != 7777 {
		t.Fatalf("expected cleaned default_ports [7777], got %v", accepted[0].DefaultPorts)
	}
	if !merged["dst"].RequirePortAlign || len(merged["palworld"].DefaultPorts) != 1 || merged["palworld"].DefaultPorts[0] != 8211 {
		t.Fatalf("unexpected built-in port settings: dst=%+v palworld=%+v", merged["dst"], merged["palworld"])
	}
	prefixes := CollectStaticCIDRs(accepted)
	if len(prefixes) != 2 {
		t.Fatalf("expected 2 static prefixes, got %v", prefixes)
	}
}
