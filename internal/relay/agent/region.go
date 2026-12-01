package agent

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/netip"
	"strings"
	"time"
)

const defaultGeoIPLookupTemplate = "http://ip-api.com/json/%s?lang=zh-CN&fields=status,country,regionName,city"

// ResolveRegion resolves "--region auto" via best-effort GeoIP lookup and preserves
// explicit manual region labels unchanged.
func ResolveRegion(ctx context.Context, configured, publicIP string, dryRun bool, client *http.Client) string {
	return resolveRegionWithTemplate(ctx, configured, publicIP, dryRun, defaultGeoIPLookupTemplate, client)
}

func resolveRegionWithTemplate(ctx context.Context, configured, publicIP string, dryRun bool, urlTemplate string, client *http.Client) string {
	trimmed := strings.TrimSpace(configured)
	if trimmed != "" && !strings.EqualFold(trimmed, "auto") {
		return trimmed
	}

	addr, err := netip.ParseAddr(strings.TrimSpace(publicIP))
	if err != nil || addr.IsLoopback() || addr.IsPrivate() || addr.IsUnspecified() || (dryRun && publicIP == "203.0.113.10") {
		return "Local-Test"
	}

	if client == nil {
		client = &http.Client{Timeout: 3 * time.Second}
	}
	reqCtx, cancel := context.WithTimeout(ctx, 3*time.Second)
	defer cancel()

	req, err := http.NewRequestWithContext(reqCtx, http.MethodGet, fmt.Sprintf(urlTemplate, addr.String()), nil)
	if err != nil {
		return "Auto"
	}
	resp, err := client.Do(req)
	if err != nil {
		return "Auto"
	}
	defer resp.Body.Close()
	if resp.StatusCode >= 300 {
		return "Auto"
	}

	var geo struct {
		Status     string `json:"status"`
		Country    string `json:"country"`
		RegionName string `json:"regionName"`
		City       string `json:"city"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&geo); err != nil {
		return "Auto"
	}
	if strings.ToLower(strings.TrimSpace(geo.Status)) != "success" {
		return "Auto"
	}

	parts := make([]string, 0, 3)
	for _, p := range []string{geo.Country, geo.RegionName, geo.City} {
		v := strings.TrimSpace(p)
		if v == "" {
			continue
		}
		if len(parts) > 0 && (parts[len(parts)-1] == v || strings.Contains(parts[len(parts)-1], v)) {
			continue
		}
		parts = append(parts, v)
	}
	if len(parts) == 0 {
		return "Auto"
	}
	return strings.Join(parts, "-")
}
