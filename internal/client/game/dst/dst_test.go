package dst

import (
	"os"
	"path/filepath"
	"testing"
)

func TestDiscoverAlignAndRestore(t *testing.T) {
	root := t.TempDir()
	clusterDir := filepath.Join(root, "Cluster_1")
	masterDir := filepath.Join(clusterDir, "Master")
	cavesDir := filepath.Join(clusterDir, "Caves")

	for _, d := range []string{masterDir, cavesDir} {
		if err := os.MkdirAll(d, 0o755); err != nil {
			t.Fatalf("MkdirAll: %v", err)
		}
	}

	clusterINI := "[NETWORK]\ncluster_name = Test World\n[SHARD]\nshard_enabled = true\n"
	masterINI := "[NETWORK]\nserver_port = 10999\n\n[SHARD]\nis_master = true\n"
	cavesINI := "[NETWORK]\nserver_port = 11000\n\n[SHARD]\nis_master = false\n"

	if err := os.WriteFile(filepath.Join(clusterDir, "cluster.ini"), []byte(clusterINI), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(masterDir, "server.ini"), []byte(masterINI), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(cavesDir, "server.ini"), []byte(cavesINI), 0o644); err != nil {
		t.Fatal(err)
	}

	clusters, err := DiscoverClusters(root)
	if err != nil {
		t.Fatalf("DiscoverClusters: %v", err)
	}
	if len(clusters) != 1 || len(clusters[0].Shards) != 2 {
		t.Fatalf("unexpected discovery result: %+v", clusters)
	}
	if !clusters[0].Shards[0].IsMaster || clusters[0].Shards[0].Name != "Master" {
		t.Fatalf("expected Master sorted first, got %+v", clusters[0].Shards)
	}

	changes, err := AlignShardPorts(clusters[0], []uint16{20001, 20002})
	if err != nil {
		t.Fatalf("AlignShardPorts: %v", err)
	}
	if len(changes) != 2 || changes[0].NewPort != 20001 || changes[1].NewPort != 20002 {
		t.Fatalf("unexpected changes: %+v", changes)
	}

	rawMaster, _ := os.ReadFile(filepath.Join(masterDir, "server.ini"))
	if got := parseINIValue(string(rawMaster), "NETWORK", "server_port"); got != "20001" {
		t.Fatalf("expected Master server_port=20001, got %q", got)
	}

	if err := RestoreShardPorts(clusters[0]); err != nil {
		t.Fatalf("RestoreShardPorts: %v", err)
	}
	restoredMaster, _ := os.ReadFile(filepath.Join(masterDir, "server.ini"))
	if got := parseINIValue(string(restoredMaster), "NETWORK", "server_port"); got != "10999" {
		t.Fatalf("expected restored Master server_port=10999, got %q", got)
	}
}
