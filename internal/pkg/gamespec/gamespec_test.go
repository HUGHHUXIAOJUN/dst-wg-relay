package gamespec

import (
	"testing"
)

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
