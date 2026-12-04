// Package jsoncfg provides shared JSON preset discovery, strict decoding, and
// CLI > environment > JSON > default precedence resolution for all binaries.
package jsoncfg

import (
	"bytes"
	"encoding/json"
	"flag"
	"fmt"
	"os"
	"runtime"
	"strconv"
	"strings"
	"time"
)

// StringList decodes either a JSON string array or a comma-separated string.
type StringList []string

// UnmarshalJSON accepts ["a", "b"] or "a,b" for hand-edited JSON configs.
func (s *StringList) UnmarshalJSON(data []byte) error {
	trimmed := bytes.TrimSpace(data)
	if bytes.Equal(trimmed, []byte("null")) {
		*s = nil
		return nil
	}
	if len(trimmed) > 0 && trimmed[0] == '"' {
		var raw string
		if err := json.Unmarshal(trimmed, &raw); err != nil {
			return err
		}
		*s = splitCommaNonEmpty(raw)
		return nil
	}
	var items []string
	if err := json.Unmarshal(trimmed, &items); err != nil {
		return err
	}
	var out []string
	for _, item := range items {
		out = append(out, splitCommaNonEmpty(item)...)
	}
	*s = out
	return nil
}

// PortList decodes JSON numbers, number arrays, string arrays, or comma strings into string tokens.
type PortList []string

// UnmarshalJSON accepts [8211], ["8211"], 8211, or "8211,25565".
func (p *PortList) UnmarshalJSON(data []byte) error {
	trimmed := bytes.TrimSpace(data)
	if bytes.Equal(trimmed, []byte("null")) {
		*p = nil
		return nil
	}
	if len(trimmed) > 0 && trimmed[0] == '[' {
		var elems []json.RawMessage
		if err := json.Unmarshal(trimmed, &elems); err != nil {
			return err
		}
		var out []string
		for _, elem := range elems {
			var sub PortList
			if err := sub.UnmarshalJSON(elem); err != nil {
				return err
			}
			out = append(out, sub...)
		}
		*p = out
		return nil
	}
	if len(trimmed) > 0 && trimmed[0] == '"' {
		var s string
		if err := json.Unmarshal(trimmed, &s); err != nil {
			return err
		}
		*p = splitCommaNonEmpty(s)
		return nil
	}
	var num int
	if err := json.Unmarshal(trimmed, &num); err != nil {
		return fmt.Errorf("expected port number, string, or array: %w", err)
	}
	*p = []string{strconv.Itoa(num)}
	return nil
}

// Duration decodes Go duration strings (e.g. "3m", "90s") or numeric seconds from JSON.
type Duration struct {
	Value time.Duration
}

// UnmarshalJSON parses a duration string ("10m", "-1s") or numeric second count.
func (d *Duration) UnmarshalJSON(data []byte) error {
	trimmed := bytes.TrimSpace(data)
	if bytes.Equal(trimmed, []byte("null")) {
		return nil
	}
	if len(trimmed) > 0 && trimmed[0] == '"' {
		var s string
		if err := json.Unmarshal(trimmed, &s); err != nil {
			return err
		}
		parsed, err := time.ParseDuration(strings.TrimSpace(s))
		if err != nil {
			return fmt.Errorf("invalid duration %q: %w", s, err)
		}
		d.Value = parsed
		return nil
	}
	var secs float64
	if err := json.Unmarshal(trimmed, &secs); err != nil {
		return fmt.Errorf("expected duration string or seconds number: %w", err)
	}
	d.Value = time.Duration(secs * float64(time.Second))
	return nil
}

func splitCommaNonEmpty(raw string) []string {
	var out []string
	for _, part := range strings.Split(raw, ",") {
		if p := strings.TrimSpace(part); p != "" {
			out = append(out, p)
		}
	}
	return out
}

// ResolvePath locates an explicit config file (failing if missing/directory) or
// picks the first regular file present among ordered candidates.
func ResolvePath(explicit string, candidates ...string) (string, bool, error) {
	trimmed := strings.TrimSpace(explicit)
	if trimmed != "" {
		info, err := os.Stat(trimmed)
		if err != nil {
			return "", false, fmt.Errorf("stat config file %q: %w", trimmed, err)
		}
		if info.IsDir() {
			return "", false, fmt.Errorf("config path %q is a directory", trimmed)
		}
		return trimmed, true, nil
	}

	seen := make(map[string]struct{}, len(candidates))
	for _, cand := range candidates {
		cand = strings.TrimSpace(cand)
		if cand == "" {
			continue
		}
		dedupKey := cand
		if runtime.GOOS == "windows" {
			dedupKey = strings.ToLower(cand)
		}
		if _, dup := seen[dedupKey]; dup {
			continue
		}
		seen[dedupKey] = struct{}{}
		info, err := os.Stat(cand)
		if err == nil && !info.IsDir() {
			return cand, true, nil
		}
	}
	return "", false, nil
}

// DecodeFile strictly decodes a UTF-8 JSON file (stripping optional BOM) into dst,
// disallowing unknown fields, and reports whether Unix group/other permission bits are set.
func DecodeFile(path string, dst any) (tooPermissive bool, err error) {
	info, statErr := os.Stat(path)
	if statErr == nil && runtime.GOOS != "windows" {
		tooPermissive = info.Mode().Perm()&0o077 != 0
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		return tooPermissive, fmt.Errorf("read config %q: %w", path, err)
	}
	raw = bytes.TrimPrefix(raw, []byte{0xEF, 0xBB, 0xBF})
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	if err := dec.Decode(dst); err != nil {
		return tooPermissive, fmt.Errorf("parse config %q: %w", path, err)
	}
	if dec.More() {
		return tooPermissive, fmt.Errorf("parse config %q: trailing JSON tokens", path)
	}
	return tooPermissive, nil
}

// VisitedFlags returns the set of flag names explicitly specified on the command line.
func VisitedFlags(fs *flag.FlagSet) map[string]bool {
	out := make(map[string]bool)
	fs.Visit(func(f *flag.Flag) {
		out[f.Name] = true
	})
	return out
}

// PickString resolves target using CLI > non-empty envKey > non-empty cfgVal > existing default.
func PickString(fromCLI bool, target *string, envKey, cfgVal string) {
	if fromCLI {
		return
	}
	if envKey != "" {
		if v := strings.TrimSpace(os.Getenv(envKey)); v != "" {
			*target = v
			return
		}
	}
	if v := strings.TrimSpace(cfgVal); v != "" {
		*target = v
	}
}

// PickBool resolves target using CLI > bool envKey > cfgVal pointer > existing default.
func PickBool(fromCLI bool, target *bool, envKey string, cfgVal *bool) {
	if fromCLI {
		return
	}
	if envKey != "" {
		if v, ok := parseEnvBool(envKey); ok {
			*target = v
			return
		}
	}
	if cfgVal != nil {
		*target = *cfgVal
	}
}

// PickInt resolves target using CLI > int envKey > cfgVal pointer > existing default.
func PickInt(fromCLI bool, target *int, envKey string, cfgVal *int) error {
	if fromCLI {
		return nil
	}
	if envKey != "" {
		if raw := strings.TrimSpace(os.Getenv(envKey)); raw != "" {
			v, err := strconv.Atoi(raw)
			if err != nil {
				return fmt.Errorf("invalid %s=%q: %w", envKey, raw, err)
			}
			*target = v
			return nil
		}
	}
	if cfgVal != nil {
		*target = *cfgVal
	}
	return nil
}

// PickUint resolves target using CLI > uint envKey > cfgVal pointer > existing default.
func PickUint(fromCLI bool, target *uint, envKey string, cfgVal *uint) error {
	if fromCLI {
		return nil
	}
	if envKey != "" {
		if raw := strings.TrimSpace(os.Getenv(envKey)); raw != "" {
			v, err := strconv.ParseUint(raw, 10, 64)
			if err != nil {
				return fmt.Errorf("invalid %s=%q: %w", envKey, raw, err)
			}
			*target = uint(v)
			return nil
		}
	}
	if cfgVal != nil {
		*target = *cfgVal
	}
	return nil
}

// PickFloat64 resolves target using CLI > float envKey > cfgVal pointer > existing default.
func PickFloat64(fromCLI bool, target *float64, envKey string, cfgVal *float64) error {
	if fromCLI {
		return nil
	}
	if envKey != "" {
		if raw := strings.TrimSpace(os.Getenv(envKey)); raw != "" {
			v, err := strconv.ParseFloat(raw, 64)
			if err != nil {
				return fmt.Errorf("invalid %s=%q: %w", envKey, raw, err)
			}
			*target = v
			return nil
		}
	}
	if cfgVal != nil {
		*target = *cfgVal
	}
	return nil
}

// PickDuration resolves target using CLI > duration envKey > cfgVal pointer > existing default.
func PickDuration(fromCLI bool, target *time.Duration, envKey string, cfgVal *Duration) error {
	if fromCLI {
		return nil
	}
	if envKey != "" {
		if raw := strings.TrimSpace(os.Getenv(envKey)); raw != "" {
			v, err := time.ParseDuration(raw)
			if err != nil {
				return fmt.Errorf("invalid %s=%q: %w", envKey, raw, err)
			}
			*target = v
			return nil
		}
	}
	if cfgVal != nil {
		*target = cfgVal.Value
	}
	return nil
}

// PickSlice resolves slice flags using non-empty CLI > envKey > cfgVal.
func PickSlice(fromCLI bool, cliVal []string, envKey string, cfgVal []string) []string {
	if fromCLI && len(cliVal) > 0 {
		return cliVal
	}
	if envKey != "" {
		if envRaw := strings.TrimSpace(os.Getenv(envKey)); envRaw != "" {
			return splitCommaNonEmpty(envRaw)
		}
	}
	if len(cfgVal) > 0 {
		return append([]string(nil), cfgVal...)
	}
	return nil
}

// EnvBool parses a boolean environment variable ("1/true/yes/on" or "0/false/no/off"),
// returning fallback when unset or unrecognized.
func EnvBool(key string, fallback bool) bool {
	if v, ok := parseEnvBool(key); ok {
		return v
	}
	return fallback
}

func parseEnvBool(key string) (bool, bool) {
	v := strings.TrimSpace(strings.ToLower(os.Getenv(key)))
	switch v {
	case "1", "true", "yes", "on":
		return true, true
	case "0", "false", "no", "off":
		return false, true
	default:
		return false, false
	}
}
