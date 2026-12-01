// Package gamespec defines declarative profiles for supported game servers so
// client process routing and relay egress whitelists remain data-driven.
package gamespec

import "strings"

// Spec describes process matching, port requirements, and allowed outbound domains for a game.
type Spec struct {
	ID                    string   `json:"id"`
	Name                  string   `json:"name"`
	Description           string   `json:"description"`
	ProcessNames          []string `json:"process_names"`
	DefaultShardCount     int      `json:"default_shard_count"`
	MaxShardCount         int      `json:"max_shard_count"`
	Protocol              string   `json:"protocol"`
	AllowedDomainSuffixes []string `json:"allowed_domain_suffixes"`
}

// DefaultRegistry returns the built-in supported game templates.
func DefaultRegistry() map[string]Spec {
	return map[string]Spec{
		"dst": {
			ID:          "dst",
			Name:        "饥荒联机版 (Don't Starve Together)",
			Description: "支持 Master + Caves 及多世界端口对齐、Klei 大厅上报与 Steam 认证。",
			ProcessNames: []string{
				"dontstarve_dedicated_server_nullrenderer.exe",
				"dontstarve_dedicated_server_nullrenderer_x64.exe",
				"dontstarve_dedicated_server_nullrenderer",
				"dontstarve_dedicated_server_nullrenderer_x64",
			},
			DefaultShardCount: 2,
			MaxShardCount:     8,
			Protocol:          "udp",
			AllowedDomainSuffixes: []string{
				".klei.com",
				".kleientertainment.com",
				".steampowered.com",
				".steamserver.net",
				".steamstatic.com",
				".valve.net",
			},
		},
		"palworld": {
			ID:          "palworld",
			Name:        "幻兽帕鲁 (Palworld) [模板预留]",
			Description: "通用 UDP 游戏服务模板示例，后续可直接补充专用适配器。",
			ProcessNames: []string{
				"PalServer-Win64-Shipping-Cmd.exe",
				"PalServer-Linux-Shipping",
			},
			DefaultShardCount: 1,
			MaxShardCount:     2,
			Protocol:          "udp",
			AllowedDomainSuffixes: []string{
				".epicgames.com",
				".steampowered.com",
				".steamserver.net",
			},
		},
	}
}

// MatchesDomain reports whether fqdn is permitted by this game spec's suffix whitelist.
func (s Spec) MatchesDomain(fqdn string) bool {
	normalized := strings.ToLower(strings.TrimSuffix(strings.TrimSpace(fqdn), "."))
	if normalized == "" {
		return false
	}
	for _, suffix := range s.AllowedDomainSuffixes {
		clean := strings.ToLower(strings.TrimPrefix(suffix, "."))
		if clean == "" {
			continue
		}
		if normalized == clean || strings.HasSuffix(normalized, "."+clean) {
			return true
		}
	}
	return false
}
