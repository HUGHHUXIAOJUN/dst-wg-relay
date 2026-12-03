// Package buildinfo holds compile-time release metadata injected via -ldflags.
package buildinfo

import "strings"

// Version is overridden at release build time via:
// -ldflags="-X dst-wg-relay/internal/pkg/buildinfo.Version=vX.Y.Z"
var Version = "dev"

// Current returns the normalized build version, defaulting to "dev".
func Current() string {
	v := strings.TrimSpace(Version)
	if v == "" {
		return "dev"
	}
	return v
}

// SameVersion reports whether two version strings represent the same release,
// ignoring an optional leading "v" prefix and surrounding whitespace.
func SameVersion(a, b string) bool {
	na := canonical(a)
	nb := canonical(b)
	return na != "" && na == nb
}

func canonical(v string) string {
	s := strings.TrimSpace(v)
	if s == "" {
		return ""
	}
	s = strings.TrimPrefix(strings.TrimPrefix(s, "v"), "V")
	return strings.ToLower(s)
}
