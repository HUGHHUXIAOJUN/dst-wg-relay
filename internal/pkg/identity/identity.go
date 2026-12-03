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
	"runtime"
	"sort"
	"strings"
	"time"

	"dst-wg-relay/internal/pkg/wgkey"
)

const linuxRootStateDir = "/var/lib/dst-wg-relay"

var legacyLinuxRootStateDirs = []string{
	"/root/.config/dst-wg-relay",
	"/.dst-wg-relay",
	"/root/.dst-wg-relay",
}

// ClientIdentity persists the host-client's WireGuard keypair across restarts (3.2 deduplication).
type ClientIdentity struct {
	DeviceID   string        `json:"device_id"`
	KeyPair    wgkey.KeyPair `json:"key_pair"`
}

// RelayIdentity persists the relay-agent's self-generated per-node secret token.
type RelayIdentity struct {
	NodeToken string `json:"node_token"`
}

// RelayRuntime records last known control/node info so offline CLI `release` / `kick` commands
// work without retyping --control and --node-id.
type RelayRuntime struct {
	NodeID     string `json:"node_id"`
	ControlURL string `json:"control_url"`
	InstanceID string `json:"instance_id,omitempty"`
	Instance   string `json:"instance,omitempty"`
}

// DefaultStateDir returns a writable directory for persistent relay/client state files.
// On Linux, root processes (including systemd units without $HOME and sudo commands)
// always share /var/lib/dst-wg-relay so daemon and CLI invocations agree on one path.
func DefaultStateDir() string {
	return resolveDefaultStateDir(runtime.GOOS, os.Geteuid(), os.UserConfigDir, os.UserHomeDir)
}

func resolveDefaultStateDir(
	goos string,
	euid int,
	userConfigDir func() (string, error),
	userHomeDir func() (string, error),
) string {
	if goos == "linux" && euid == 0 {
		return linuxRootStateDir
	}
	if cfgDir, err := userConfigDir(); err == nil && cfgDir != "" {
		return filepath.Join(cfgDir, "dst-wg-relay")
	}
	if home, err := userHomeDir(); err == nil && home != "" {
		return filepath.Join(home, ".dst-wg-relay")
	}
	return filepath.Join(".", ".dst-wg-relay")
}

// MigrateLegacyLinuxRootState copies persistent state files (identity, node token,
// traffic baseline, and runtime metadata) from pre-fix Linux root directories
// (/root/.config/dst-wg-relay, /.dst-wg-relay, /root/.dst-wg-relay) into /var/lib/dst-wg-relay
// when the destination file does not yet exist.
func MigrateLegacyLinuxRootState(stateDir string) (sources []string, copied []string, err error) {
	return migrateLegacyStateDir(stateDir, runtime.GOOS, os.Geteuid(), legacyLinuxRootStateDirs)
}

func migrateLegacyStateDir(stateDir, goos string, euid int, legacyDirs []string) ([]string, []string, error) {
	if goos != "linux" || euid != 0 {
		return nil, nil, nil
	}
	cleanTarget := filepath.Clean(strings.TrimSpace(stateDir))
	if cleanTarget != filepath.Clean(linuxRootStateDir) {
		return nil, nil, nil
	}
	return copyMissingPersistentFiles(cleanTarget, legacyDirs)
}

func copyMissingPersistentFiles(targetDir string, legacyDirs []string) ([]string, []string, error) {
	type candidate struct {
		srcDir  string
		srcPath string
		modTime time.Time
	}
	bestByName := make(map[string]candidate)

	for _, legacyDir := range legacyDirs {
		cleanLegacy := filepath.Clean(strings.TrimSpace(legacyDir))
		if cleanLegacy == "" || cleanLegacy == targetDir {
			continue
		}
		entries, err := os.ReadDir(cleanLegacy)
		if err != nil {
			continue
		}
		for _, entry := range entries {
			if entry.IsDir() || !isPersistentStateFile(entry.Name()) {
				continue
			}
			srcPath := filepath.Join(cleanLegacy, entry.Name())
			info, statErr := entry.Info()
			if statErr != nil || info.Size() == 0 {
				continue
			}
			// Skip files already present in targetDir so active state is never overwritten.
			if _, dstErr := os.Stat(filepath.Join(targetDir, entry.Name())); dstErr == nil {
				continue
			} else if !errors.Is(dstErr, os.ErrNotExist) {
				continue
			}

			if prev, exists := bestByName[entry.Name()]; !exists || info.ModTime().After(prev.modTime) {
				bestByName[entry.Name()] = candidate{
					srcDir:  cleanLegacy,
					srcPath: srcPath,
					modTime: info.ModTime(),
				}
			}
		}
	}

	if len(bestByName) == 0 {
		return nil, nil, nil
	}
	if err := os.MkdirAll(targetDir, 0o700); err != nil {
		return nil, nil, fmt.Errorf("create state dir %s: %w", targetDir, err)
	}

	names := make([]string, 0, len(bestByName))
	for name := range bestByName {
		names = append(names, name)
	}
	sort.Strings(names)

	sourceSet := make(map[string]struct{})
	var sources, copied []string
	for _, name := range names {
		cand := bestByName[name]
		raw, err := os.ReadFile(cand.srcPath)
		if err != nil {
			return sources, copied, fmt.Errorf("read legacy state %s: %w", cand.srcPath, err)
		}
		dstPath := filepath.Join(targetDir, name)
		f, err := os.OpenFile(dstPath, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
		if err != nil {
			if errors.Is(err, os.ErrExist) {
				continue
			}
			return sources, copied, fmt.Errorf("write migrated state %s: %w", dstPath, err)
		}
		_, writeErr := f.Write(raw)
		closeErr := f.Close()
		if writeErr != nil {
			_ = os.Remove(dstPath)
			return sources, copied, fmt.Errorf("write migrated state %s: %w", dstPath, writeErr)
		}
		if closeErr != nil {
			_ = os.Remove(dstPath)
			return sources, copied, fmt.Errorf("close migrated state %s: %w", dstPath, closeErr)
		}
		if _, seen := sourceSet[cand.srcDir]; !seen {
			sourceSet[cand.srcDir] = struct{}{}
			sources = append(sources, cand.srcDir)
		}
		copied = append(copied, name)
	}
	sort.Strings(sources)
	return sources, copied, nil
}

func isPersistentStateFile(name string) bool {
	if !strings.HasSuffix(name, ".json") || strings.HasSuffix(name, ".endpoint.json") {
		return false
	}
	return name == "client-identity.json" ||
		strings.HasPrefix(name, "relay-") ||
		strings.HasPrefix(name, "traffic-") ||
		strings.HasSuffix(name, ".runtime.json")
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

// LoadRelay reads an existing per-node secret at <dir>/relay-<nodeID>.json without creating one.
func LoadRelay(dir, nodeID string) (RelayIdentity, error) {
	if dir == "" {
		dir = DefaultStateDir()
	}
	path := filepath.Join(dir, "relay-"+sanitizeFilename(nodeID)+".json")
	raw, err := os.ReadFile(path)
	if err != nil {
		return RelayIdentity{}, err
	}
	var id RelayIdentity
	if err := json.Unmarshal(raw, &id); err != nil {
		return RelayIdentity{}, err
	}
	if id.NodeToken == "" {
		return RelayIdentity{}, errors.New("empty node_token in relay identity")
	}
	return id, nil
}

// LoadOrCreateRelay reads or generates a per-node secret at <dir>/relay-<nodeID>.json.
func LoadOrCreateRelay(dir, nodeID string) (RelayIdentity, error) {
	if dir == "" {
		dir = DefaultStateDir()
	}
	if id, err := LoadRelay(dir, nodeID); err == nil {
		return id, nil
	} else if !errors.Is(err, os.ErrNotExist) {
		return RelayIdentity{}, fmt.Errorf("read relay identity: %w", err)
	}

	safeID := sanitizeFilename(nodeID)
	path := filepath.Join(dir, "relay-"+safeID+".json")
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

// RelayRuntimeFile returns the persisted runtime metadata path for one relay-agent app instance.
func RelayRuntimeFile(dir, appName string) string {
	if dir == "" {
		dir = DefaultStateDir()
	}
	return filepath.Join(dir, sanitizeFilename(appName)+".runtime.json")
}

// SaveRelayRuntime saves the last used control URL and node ID for CLI `release` / `kick`.
func SaveRelayRuntime(dir, appName string, rt RelayRuntime) error {
	return writePrivateJSON(RelayRuntimeFile(dir, appName), rt)
}

// LoadRelayRuntime loads previously saved relay runtime metadata.
func LoadRelayRuntime(dir, appName string) (RelayRuntime, error) {
	raw, err := os.ReadFile(RelayRuntimeFile(dir, appName))
	if err != nil {
		return RelayRuntime{}, err
	}
	var rt RelayRuntime
	if err := json.Unmarshal(raw, &rt); err != nil {
		return RelayRuntime{}, err
	}
	return rt, nil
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
