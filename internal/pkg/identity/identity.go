// Package identity persists local device/node credentials and WireGuard X25519 keys
// so clients can perform idempotent reconnects and relay nodes own an isolated secret.
package identity

import (
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"

	"dst-wg-relay/internal/pkg/wgkey"
)

// ClientIdentity persists the host-client's WireGuard keypair across restarts (3.2 deduplication).
type ClientIdentity struct {
	DeviceID   string        `json:"device_id"`
	KeyPair    wgkey.KeyPair `json:"key_pair"`
}

// RelayIdentity persists the relay-agent's self-generated per-node secret token.
type RelayIdentity struct {
	NodeToken string `json:"node_token"`
}

// DefaultStateDir returns a writable directory for persistent relay/client state files.
func DefaultStateDir() string {
	if cfgDir, err := os.UserConfigDir(); err == nil && cfgDir != "" {
		return filepath.Join(cfgDir, "dst-wg-relay")
	}
	if home, err := os.UserHomeDir(); err == nil && home != "" {
		return filepath.Join(home, ".dst-wg-relay")
	}
	return filepath.Join(".", ".dst-wg-relay")
}

// LoadOrCreateClient reads or generates a persistent ClientIdentity at <dir>/client-identity.json.
func LoadOrCreateClient(dir string) (ClientIdentity, error) {
	if dir == "" {
		dir = DefaultStateDir()
	}
	path := filepath.Join(dir, "client-identity.json")
	raw, err := os.ReadFile(path)
	if err == nil {
		var id ClientIdentity
		if jsonErr := json.Unmarshal(raw, &id); jsonErr == nil && id.DeviceID != "" && wgkey.ValidatePublicKey(id.KeyPair.PublicKey) == nil {
			return id, nil
		}
	} else if !errors.Is(err, os.ErrNotExist) {
		return ClientIdentity{}, fmt.Errorf("read client identity: %w", err)
	}

	kp, err := wgkey.GenerateKeyPair()
	if err != nil {
		return ClientIdentity{}, err
	}
	devID, err := RandomHex("dev_", 8)
	if err != nil {
		return ClientIdentity{}, err
	}
	id := ClientIdentity{DeviceID: devID, KeyPair: kp}
	if err := writePrivateJSON(path, id); err != nil {
		return ClientIdentity{}, err
	}
	return id, nil
}

// LoadOrCreateRelay reads or generates a per-node secret at <dir>/relay-<nodeID>.json.
func LoadOrCreateRelay(dir, nodeID string) (RelayIdentity, error) {
	if dir == "" {
		dir = DefaultStateDir()
	}
	safeID := sanitizeFilename(nodeID)
	path := filepath.Join(dir, "relay-"+safeID+".json")
	raw, err := os.ReadFile(path)
	if err == nil {
		var id RelayIdentity
		if jsonErr := json.Unmarshal(raw, &id); jsonErr == nil && id.NodeToken != "" {
			return id, nil
		}
	} else if !errors.Is(err, os.ErrNotExist) {
		return RelayIdentity{}, fmt.Errorf("read relay identity: %w", err)
	}

	tok, err := RandomHex("ntk_", 16)
	if err != nil {
		return RelayIdentity{}, err
	}
	id := RelayIdentity{NodeToken: tok}
	if err := writePrivateJSON(path, id); err != nil {
		return RelayIdentity{}, err
	}
	return id, nil
}

// RandomHex returns prefix + hex(nBytes random bytes).
func RandomHex(prefix string, nBytes int) (string, error) {
	b := make([]byte, nBytes)
	if _, err := rand.Read(b); err != nil {
		return "", err
	}
	return prefix + hex.EncodeToString(b), nil
}

func writePrivateJSON(path string, v any) error {
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return err
	}
	raw, err := json.MarshalIndent(v, "", "  ")
	if err != nil {
		return err
	}
	return os.WriteFile(path, raw, 0o600)
}

func sanitizeFilename(s string) string {
	out := make([]byte, 0, len(s))
	for i := 0; i < len(s); i++ {
		c := s[i]
		if (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') || c == '-' || c == '_' {
			out = append(out, c)
		} else {
			out = append(out, '_')
		}
	}
	if len(out) == 0 {
		return "default"
	}
	return string(out)
}
