package store

import (
	"path/filepath"
	"testing"
	"time"

	"dst-wg-relay/internal/pkg/gamespec"
	"dst-wg-relay/internal/pkg/proto"
)

func TestSQLiteStoreRoundTripAndJSONMigration(t *testing.T) {
	dir := t.TempDir()
	jsonPath := filepath.Join(dir, "legacy.json")
	dbPath := filepath.Join(dir, "control.db")

	js, err := NewJSONStore(jsonPath)
	if err != nil {
		t.Fatalf("NewJSONStore: %v", err)
	}
	now := time.Date(2026, 12, 2, 8, 0, 0, 0, time.UTC)
	if err := js.Update(func(st *State) error {
		st.Users["alice"] = UserRecord{
			Username:     "alice",
			Role:         "user",
			PasswordHash: "pbkdf2$100000$salt$hash",
			EnrollToken:  "enr_alice",
			CreatedAt:    now,
		}
		st.Nodes["n1"] = proto.NodeRecord{
			NodeID:         "n1",
			InstanceID:     "inst_1",
			AgentVersion:   "v0.1.1",
			Name:           "Node 1",
			Region:         "GZ",
			PublicIP:       "1.95.127.5",
			WGPort:         51820,
			WGPublicKey:    "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=",
			TunnelCIDR:     "10.66.0.0/24",
			PortRangeStart: 20000,
			PortRangeEnd:   20100,
			MaxTunnels:     10,
			IsPrivate:      true,
			AllowTCP:       true,
			AllowEgress:    true,
			OwnerUsername:  "alice",
			CustomGames:    []gamespec.Spec{{ID: "mc", Name: "MC"}},
			LastSeenAt:     now,
		}
		st.Tunnels["tun_1"] = proto.TunnelLease{
			ID:              "tun_1",
			UserID:          "u1",
			NodeID:          "n1",
			GameID:          "port-forward",
			Mode:            proto.TunnelModePortForward,
			ClientPublicKey: "BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB=",
			ClientWGIP:      "10.66.0.2",
			ServerWGIP:      "10.66.0.1",
			Ports:           []uint16{20000, 20001},
			PortProtocols:   []string{"tcp", "both"},
			Status:          proto.TunnelStatusActive,
			CreatedAt:       now,
			ExpiresAt:       now.Add(3 * time.Minute),
			LastHeartbeatAt: now,
		}
		st.LoginGuards["user:alice"] = LoginGuardRecord{
			Key:           "user:alice",
			Failures:      2,
			LastFailureAt: now,
		}
		return nil
	}); err != nil {
		t.Fatalf("seed legacy json: %v", err)
	}

	sq, err := NewSQLiteStore(dbPath)
	if err != nil {
		t.Fatalf("NewSQLiteStore: %v", err)
	}
	migrated, err := sq.ImportJSONIfEmpty(jsonPath)
	if err != nil || !migrated {
		t.Fatalf("expected legacy JSON migration to succeed, migrated=%v err=%v", migrated, err)
	}
	if err := sq.Close(); err != nil {
		t.Fatalf("Close sqlite: %v", err)
	}

	// Reopen from disk to prove full persistence across restarts.
	sq2, err := NewSQLiteStore(dbPath)
	if err != nil {
		t.Fatalf("reopen NewSQLiteStore: %v", err)
	}
	defer sq2.Close()

	snap := sq2.Snapshot()
	if snap.Users["alice"].EnrollToken != "enr_alice" || snap.EnrollTokens["enr_alice"] != "alice" {
		t.Fatalf("expected user & enroll token persisted, got users=%+v enrolls=%+v", snap.Users, snap.EnrollTokens)
	}
	if len(snap.Nodes["n1"].CustomGames) != 1 || snap.Nodes["n1"].CustomGames[0].ID != "mc" || !snap.Nodes["n1"].AllowTCP || !snap.Nodes["n1"].AllowEgress || snap.Nodes["n1"].AgentVersion != "v0.1.1" {
		t.Fatalf("expected node custom games, allow_tcp, allow_egress & agent_version persisted, got %+v", snap.Nodes["n1"])
	}
	if len(snap.Tunnels["tun_1"].Ports) != 2 || snap.Tunnels["tun_1"].Mode != proto.TunnelModePortForward || len(snap.Tunnels["tun_1"].PortProtocols) != 2 || snap.Tunnels["tun_1"].PortProtocols[0] != "tcp" || snap.LoginGuards["user:alice"].Failures != 2 {
		t.Fatalf("expected tunnel and login guard persisted, got tuns=%+v guards=%+v", snap.Tunnels, snap.LoginGuards)
	}
}
