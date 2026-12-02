// Package gamespec defines declarative profiles for supported game servers so
// client process routing and relay egress whitelists remain data-driven.
package gamespec

import (
	"bytes"
	"embed"
	"encoding/json"
	"fmt"
	"io/fs"
	"net/netip"
	"path"
	"sort"
	"strings"
)

//go:embed presets/*.json
var builtInPresetFS embed.FS

var builtInRegistry = mustLoadBuiltInPresets()

// Spec describes process matching, port requirements, and allowed outbound domains/IPs for a game or service.
type Spec struct {
	ID                    string   `json:"id"`
	Name                  string   `json:"name"`
	Description           string   `json:"description"`
	ProcessNames          []string `json:"process_names"`
	DefaultShardCount     int      `json:"default_shard_count"`
	MaxShardCount         int      `json:"max_shard_count"`
	DefaultPorts          []uint16 `json:"default_ports,omitempty"`
	RequirePortAlign      bool     `json:"require_port_align,omitempty"`
	Protocol              string   `json:"protocol"`
	AllowedDomainSuffixes []string `json:"allowed_domain_suffixes"`
	AllowedCIDRs          []string `json:"allowed_cidrs,omitempty"`
	BuiltIn               bool     `json:"built_in,omitempty"`
}

// CustomTemplateBundle represents the JSON schema loaded by relay nodes from file or URL.
type CustomTemplateBundle struct {
	Note  string `json:"note,omitempty"`
	Games []Spec `json:"games"`
}

// DefaultRegistry returns a fresh copy of all built-in game templates auto-loaded
// from embedded presets/*.json files once at package startup.
func DefaultRegistry() map[string]Spec {
	out := make(map[string]Spec, len(builtInRegistry))
	for id, spec := range builtInRegistry {
		out[id] = CloneSpec(spec)
	}
	return out
}

func mustLoadBuiltInPresets() map[string]Spec {
	reg, err := loadPresetsFS(builtInPresetFS, "presets")
	if err != nil {
		panic(fmt.Sprintf("load built-in game presets: %v", err))
	}
	return reg
}

func loadPresetsFS(fsys fs.FS, dir string) (map[string]Spec, error) {
	entries, err := fs.ReadDir(fsys, dir)
	if err != nil {
		return nil, err
	}
	reg := make(map[string]Spec, len(entries))
	for _, entry := range entries {
		if entry.IsDir() || !strings.HasSuffix(strings.ToLower(entry.Name()), ".json") {
			continue
		}
		filePath := path.Join(dir, entry.Name())
		raw, err := fs.ReadFile(fsys, filePath)
		if err != nil {
			return nil, fmt.Errorf("read %s: %w", filePath, err)
		}
		raw = bytes.TrimPrefix(raw, []byte{0xEF, 0xBB, 0xBF})
		dec := json.NewDecoder(bytes.NewReader(raw))
		dec.DisallowUnknownFields()

		var rawSpec Spec
		if err := dec.Decode(&rawSpec); err != nil {
			return nil, fmt.Errorf("decode %s: %w", filePath, err)
		}
		if dec.More() {
			return nil, fmt.Errorf("decode %s: trailing JSON tokens", filePath)
		}

		id := strings.TrimSpace(rawSpec.ID)
		if id == "" {
			id = strings.TrimSuffix(entry.Name(), path.Ext(entry.Name()))
		}
		if _, dup := reg[id]; dup {
			return nil, fmt.Errorf("duplicate built-in game id %q in %s", id, filePath)
		}

		spec := normalizeCustomSpec(rawSpec, id)
		normCIDRs, cidrWarnings := NormalizeCIDRs(spec.AllowedCIDRs)
		if len(cidrWarnings) > 0 {
			return nil, fmt.Errorf("invalid allowed_cidrs in %s: %s", filePath, strings.Join(cidrWarnings, "; "))
		}
		spec.AllowedCIDRs = normCIDRs
		spec.BuiltIn = true
		reg[id] = spec
	}
	if len(reg) == 0 {
		return nil, fmt.Errorf("no preset json files found in %s", dir)
	}
	return reg, nil
}

// ParseTemplateBundle decodes either {"note": "...", "games": [...]} or a bare [...] JSON array.
func ParseTemplateBundle(raw []byte) (CustomTemplateBundle, error) {
	trimmed := bytes.TrimSpace(raw)
	if len(trimmed) == 0 {
		return CustomTemplateBundle{}, nil
	}
	if trimmed[0] == '[' {
		var list []Spec
		if err := json.Unmarshal(trimmed, &list); err != nil {
			return CustomTemplateBundle{}, fmt.Errorf("parse custom template array: %w", err)
		}
		return CustomTemplateBundle{Games: list}, nil
	}
	var bundle CustomTemplateBundle
	if err := json.Unmarshal(trimmed, &bundle); err != nil {
		return CustomTemplateBundle{}, fmt.Errorf("parse custom template bundle: %w", err)
	}
	return bundle, nil
}

// MergeWithBuiltins merges node-scoped custom game specs atop a fresh copy of DefaultRegistry.
// Built-in game IDs cannot be overwritten so default templates always stay intact.
func MergeWithBuiltins(custom []Spec) (merged map[string]Spec, accepted []Spec, warnings []string) {
	merged = DefaultRegistry()
	seenCustom := make(map[string]struct{}, len(custom))

	for _, rawSpec := range custom {
		id := strings.TrimSpace(rawSpec.ID)
		if id == "" {
			warnings = append(warnings, "ignored custom game template with empty id")
			continue
		}
		if _, isBuiltIn := merged[id]; isBuiltIn {
			warnings = append(warnings, fmt.Sprintf("ignored custom game %q because built-in templates cannot be overridden", id))
			continue
		}
		if _, dup := seenCustom[id]; dup {
			warnings = append(warnings, fmt.Sprintf("ignored duplicate custom game %q", id))
			continue
		}

		spec := normalizeCustomSpec(rawSpec, id)
		normCIDRs, cidrWarnings := NormalizeCIDRs(spec.AllowedCIDRs)
		spec.AllowedCIDRs = normCIDRs
		warnings = append(warnings, cidrWarnings...)

		seenCustom[id] = struct{}{}
		merged[id] = spec
		accepted = append(accepted, spec)
	}
	sort.Slice(accepted, func(i, j int) bool { return accepted[i].ID < accepted[j].ID })
	return merged, accepted, warnings
}

// SortedList returns all specs in registry sorted by built-in priority first, then ID.
func SortedList(registry map[string]Spec) []Spec {
	out := make([]Spec, 0, len(registry))
	for _, spec := range registry {
		out = append(out, CloneSpec(spec))
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].BuiltIn != out[j].BuiltIn {
			return out[i].BuiltIn
		}
		return out[i].ID < out[j].ID
	})
	return out
}

// CloneSpec deep-copies slices on a Spec.
func CloneSpec(s Spec) Spec {
	if s.ProcessNames != nil {
		s.ProcessNames = append([]string(nil), s.ProcessNames...)
	}
	if s.DefaultPorts != nil {
		s.DefaultPorts = append([]uint16(nil), s.DefaultPorts...)
	}
	if s.AllowedDomainSuffixes != nil {
		s.AllowedDomainSuffixes = append([]string(nil), s.AllowedDomainSuffixes...)
	}
	if s.AllowedCIDRs != nil {
		s.AllowedCIDRs = append([]string(nil), s.AllowedCIDRs...)
	}
	return s
}

func normalizeCustomSpec(s Spec, id string) Spec {
	s.ID = id
	s.Name = strings.TrimSpace(s.Name)
	if s.Name == "" {
		s.Name = id
	}
	s.Description = strings.TrimSpace(s.Description)
	s.Protocol = strings.ToLower(strings.TrimSpace(s.Protocol))
	if s.Protocol == "" {
		s.Protocol = "udp"
	}
	s.DefaultPorts = cleanPortSlice(s.DefaultPorts)
	if s.DefaultShardCount <= 0 {
		if len(s.DefaultPorts) > 0 {
			s.DefaultShardCount = len(s.DefaultPorts)
		} else {
			s.DefaultShardCount = 1
		}
	}
	if s.MaxShardCount < s.DefaultShardCount {
		s.MaxShardCount = s.DefaultShardCount
	}
	s.ProcessNames = cleanStringSlice(s.ProcessNames)
	s.AllowedDomainSuffixes = cleanStringSlice(s.AllowedDomainSuffixes)
	s.BuiltIn = false
	return s
}

func cleanPortSlice(ports []uint16) []uint16 {
	var out []uint16
	seen := make(map[uint16]struct{}, len(ports))
	for _, p := range ports {
		if p == 0 {
			continue
		}
		if _, ok := seen[p]; ok {
			continue
		}
		seen[p] = struct{}{}
		out = append(out, p)
	}
	return out
}

func cleanStringSlice(items []string) []string {
	var out []string
	seen := make(map[string]struct{}, len(items))
	for _, item := range items {
		v := strings.TrimSpace(item)
		if v == "" {
			continue
		}
		if _, ok := seen[v]; ok {
			continue
		}
		seen[v] = struct{}{}
		out = append(out, v)
	}
	return out
}

// NormalizeCIDRs validates and normalizes IPv4 addresses/CIDRs into canonical prefix strings.
func NormalizeCIDRs(raw []string) ([]string, []string) {
	var out []string
	var warnings []string
	seen := make(map[string]struct{}, len(raw))
	for _, item := range raw {
		prefix, err := parseIPv4OrPrefix(item)
		if err != nil {
			warnings = append(warnings, fmt.Sprintf("ignored invalid allowed_cidr %q: %v", item, err))
			continue
		}
		norm := prefix.String()
		if _, ok := seen[norm]; ok {
			continue
		}
		seen[norm] = struct{}{}
		out = append(out, norm)
	}
	sort.Strings(out)
	return out, warnings
}

// CollectStaticCIDRs returns sorted unique IPv4 prefixes across all specs.
func CollectStaticCIDRs(specs []Spec) []netip.Prefix {
	seen := make(map[netip.Prefix]struct{})
	for _, sp := range specs {
		for _, raw := range sp.AllowedCIDRs {
			p, err := parseIPv4OrPrefix(raw)
			if err != nil {
				continue
			}
			seen[p] = struct{}{}
		}
	}
	out := make([]netip.Prefix, 0, len(seen))
	for p := range seen {
		out = append(out, p)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].String() < out[j].String() })
	return out
}

func parseIPv4OrPrefix(raw string) (netip.Prefix, error) {
	v := strings.TrimSpace(raw)
	if v == "" {
		return netip.Prefix{}, fmt.Errorf("empty cidr")
	}
	if addr, err := netip.ParseAddr(v); err == nil {
		if !addr.Is4() {
			return netip.Prefix{}, fmt.Errorf("only IPv4 is supported")
		}
		return netip.PrefixFrom(addr, 32), nil
	}
	p, err := netip.ParsePrefix(v)
	if err != nil {
		return netip.Prefix{}, err
	}
	if !p.Addr().Is4() {
		return netip.Prefix{}, fmt.Errorf("only IPv4 prefix is supported")
	}
	return p.Masked(), nil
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
