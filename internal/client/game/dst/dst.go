// Package dst discovers Don't Starve Together cluster folders and aligns shard
// server_port values with relay-allocated public ports.
package dst

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"sort"
	"strconv"
	"strings"
)

const BackupSuffix = ".wg-relay.bak"

// Shard describes one world shard directory (e.g., Master or Caves) inside a cluster.
type Shard struct {
	Name             string `json:"name"`
	Dir              string `json:"dir"`
	ServerINIPath    string `json:"server_ini_path"`
	IsMaster         bool   `json:"is_master"`
	CurrentPort      uint16 `json:"current_port"`
	MasterServerPort uint16 `json:"master_server_port"`
	AuthPort         uint16 `json:"auth_port"`
	BackupExists     bool   `json:"backup_exists"`
}

// Cluster describes one DST dedicated server save cluster containing cluster.ini and shard dirs.
type Cluster struct {
	Name               string  `json:"name"`
	Dir                string  `json:"dir"`
	ClusterDisplayName string  `json:"cluster_display_name"`
	Shards             []Shard `json:"shards"`
}

// DefaultClusterRoots returns typical Klei DST cluster save root directories for the host OS.
func DefaultClusterRoots() []string {
	home, err := os.UserHomeDir()
	if err != nil || home == "" {
		return nil
	}
	if runtime.GOOS == "windows" {
		return []string{
			filepath.Join(home, "Documents", "Klei", "DoNotStarveTogether"),
			filepath.Join(home, "Documents", "Klei", "DoNotStarveTogetherDedicatedServer"),
		}
	}
	return []string{
		filepath.Join(home, ".klei", "DoNotStarveTogether"),
	}
}

// DiscoverClusters scans rootDir for DST cluster folders containing cluster.ini and shards.
func DiscoverClusters(rootDir string) ([]Cluster, error) {
	entries, err := os.ReadDir(rootDir)
	if err != nil {
		return nil, err
	}

	var clusters []Cluster
	for _, entry := range entries {
		if !entry.IsDir() {
			continue
		}
		clusterDir := filepath.Join(rootDir, entry.Name())
		clusterINI := filepath.Join(clusterDir, "cluster.ini")
		rawCluster, err := os.ReadFile(clusterINI)
		if err != nil {
			continue
		}
		shards, err := discoverShards(clusterDir)
		if err != nil || len(shards) == 0 {
			continue
		}
		clusters = append(clusters, Cluster{
			Name:               entry.Name(),
			Dir:                clusterDir,
			ClusterDisplayName: parseINIValue(string(rawCluster), "NETWORK", "cluster_name"),
			Shards:             shards,
		})
	}
	sort.Slice(clusters, func(i, j int) bool { return clusters[i].Name < clusters[j].Name })
	return clusters, nil
}

func discoverShards(clusterDir string) ([]Shard, error) {
	entries, err := os.ReadDir(clusterDir)
	if err != nil {
		return nil, err
	}
	var shards []Shard
	for _, entry := range entries {
		if !entry.IsDir() {
			continue
		}
		shardDir := filepath.Join(clusterDir, entry.Name())
		iniPath := filepath.Join(shardDir, "server.ini")
		raw, err := os.ReadFile(iniPath)
		if err != nil {
			continue
		}
		content := string(raw)
		port, _ := strconv.Atoi(parseINIValue(content, "NETWORK", "server_port"))
		masterSteamPort, _ := strconv.Atoi(parseINIValue(content, "STEAM", "master_server_port"))
		authPort, _ := strconv.Atoi(parseINIValue(content, "STEAM", "authentication_port"))
		isMaster := strings.EqualFold(parseINIValue(content, "SHARD", "is_master"), "true")
		_, bakErr := os.Stat(iniPath + BackupSuffix)

		shards = append(shards, Shard{
			Name:             entry.Name(),
			Dir:              shardDir,
			ServerINIPath:    iniPath,
			IsMaster:         isMaster,
			CurrentPort:      uint16(port),
			MasterServerPort: uint16(masterSteamPort),
			AuthPort:         uint16(authPort),
			BackupExists:     bakErr == nil,
		})
	}

	// Sort Master shard first so it always receives the primary allocated port.
	sort.Slice(shards, func(i, j int) bool {
		if shards[i].IsMaster != shards[j].IsMaster {
			return shards[i].IsMaster
		}
		return shards[i].Name < shards[j].Name
	})
	return shards, nil
}

// PortChange records one shard's previous and aligned port.
type PortChange struct {
	ShardName string `json:"shard_name"`
	OldPort   uint16 `json:"old_port"`
	NewPort   uint16 `json:"new_port"`
}

// AlignShardPorts backs up each shard's server.ini (if not yet backed up) and sets server_port
// to match the ports assigned by the relay node.
func AlignShardPorts(cluster Cluster, allocatedPorts []uint16) ([]PortChange, error) {
	if len(allocatedPorts) < len(cluster.Shards) {
		return nil, fmt.Errorf("allocated %d ports, but cluster %s has %d shards", len(allocatedPorts), cluster.Name, len(cluster.Shards))
	}
	changes := make([]PortChange, 0, len(cluster.Shards))
	for i, shard := range cluster.Shards {
		targetPort := allocatedPorts[i]
		raw, err := os.ReadFile(shard.ServerINIPath)
		if err != nil {
			return nil, fmt.Errorf("read %s: %w", shard.ServerINIPath, err)
		}
		bakPath := shard.ServerINIPath + BackupSuffix
		if _, err := os.Stat(bakPath); errors.Is(err, os.ErrNotExist) {
			if err := os.WriteFile(bakPath, raw, 0o644); err != nil {
				return nil, fmt.Errorf("write backup %s: %w", bakPath, err)
			}
		}

		updated := upsertINIValue(string(raw), "NETWORK", "server_port", strconv.Itoa(int(targetPort)))
		if err := os.WriteFile(shard.ServerINIPath, []byte(updated), 0o644); err != nil {
			return nil, fmt.Errorf("write %s: %w", shard.ServerINIPath, err)
		}
		changes = append(changes, PortChange{
			ShardName: shard.Name,
			OldPort:   shard.CurrentPort,
			NewPort:   targetPort,
		})
	}
	return changes, nil
}

// RestoreShardPorts restores every backed-up server.ini inside cluster and deletes backups.
func RestoreShardPorts(cluster Cluster) error {
	for _, shard := range cluster.Shards {
		bakPath := shard.ServerINIPath + BackupSuffix
		raw, err := os.ReadFile(bakPath)
		if errors.Is(err, os.ErrNotExist) {
			continue
		}
		if err != nil {
			return fmt.Errorf("read backup %s: %w", bakPath, err)
		}
		if err := os.WriteFile(shard.ServerINIPath, raw, 0o644); err != nil {
			return fmt.Errorf("restore %s: %w", shard.ServerINIPath, err)
		}
		_ = os.Remove(bakPath)
	}
	return nil
}

func parseINIValue(content, section, key string) string {
	lines := strings.Split(strings.ReplaceAll(content, "\r\n", "\n"), "\n")
	currentSection := ""
	for _, line := range lines {
		trimmed := strings.TrimSpace(line)
		if trimmed == "" || strings.HasPrefix(trimmed, "#") || strings.HasPrefix(trimmed, ";") {
			continue
		}
		if strings.HasPrefix(trimmed, "[") && strings.HasSuffix(trimmed, "]") {
			currentSection = strings.TrimSpace(trimmed[1 : len(trimmed)-1])
			continue
		}
		if !strings.EqualFold(currentSection, section) {
			continue
		}
		k, v, ok := strings.Cut(trimmed, "=")
		if !ok {
			continue
		}
		if strings.EqualFold(strings.TrimSpace(k), key) {
			return strings.TrimSpace(v)
		}
	}
	return ""
}

func upsertINIValue(content, section, key, value string) string {
	nl := "\n"
	if strings.Contains(content, "\r\n") {
		nl = "\r\n"
	}
	lines := strings.Split(strings.ReplaceAll(content, "\r\n", "\n"), "\n")
	currentSection := ""
	sectionStart := -1
	sectionEnd := len(lines)

	for i, line := range lines {
		trimmed := strings.TrimSpace(line)
		if strings.HasPrefix(trimmed, "[") && strings.HasSuffix(trimmed, "]") {
			if strings.EqualFold(currentSection, section) {
				sectionEnd = i
				break
			}
			currentSection = strings.TrimSpace(trimmed[1 : len(trimmed)-1])
			if strings.EqualFold(currentSection, section) {
				sectionStart = i
			}
			continue
		}
		if strings.EqualFold(currentSection, section) {
			if k, _, ok := strings.Cut(trimmed, "="); ok && strings.EqualFold(strings.TrimSpace(k), key) {
				lines[i] = fmt.Sprintf("%s = %s", key, value)
				return strings.Join(lines, nl)
			}
		}
	}

	newLine := fmt.Sprintf("%s = %s", key, value)
	if sectionStart >= 0 {
		out := make([]string, 0, len(lines)+1)
		out = append(out, lines[:sectionEnd]...)
		out = append(out, newLine)
		out = append(out, lines[sectionEnd:]...)
		return strings.Join(out, nl)
	}

	if len(lines) > 0 && strings.TrimSpace(lines[len(lines)-1]) != "" {
		lines = append(lines, "")
	}
	lines = append(lines, "["+section+"]", newLine)
	return strings.Join(lines, nl)
}
