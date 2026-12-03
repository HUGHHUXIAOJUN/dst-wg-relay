package buildinfo

import "testing"

func TestCurrentAndSameVersion(t *testing.T) {
	orig := Version
	defer func() { Version = orig }()

	Version = "  "
	if got := Current(); got != "dev" {
		t.Fatalf("expected dev fallback, got %q", got)
	}

	Version = " v0.1.1 "
	if got := Current(); got != "v0.1.1" {
		t.Fatalf("expected trimmed v0.1.1, got %q", got)
	}

	if !SameVersion("v0.1.1", "0.1.1") {
		t.Fatal("expected v0.1.1 and 0.1.1 to match")
	}
	if !SameVersion(" V0.1.1 ", "v0.1.1") {
		t.Fatal("expected case-insensitive prefix trim match")
	}
	if SameVersion("v0.1.0", "v0.1.1") {
		t.Fatal("did not expect v0.1.0 and v0.1.1 to match")
	}
	if SameVersion("", "v0.1.1") {
		t.Fatal("did not expect empty version to match")
	}
}
