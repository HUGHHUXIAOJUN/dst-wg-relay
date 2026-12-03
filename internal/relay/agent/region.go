package agent

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/netip"
	"strings"
	"time"
)

const (
	defaultGeoIPLookupTemplate = "http://ip-api.com/json/%s?lang=zh-CN&fields=status,country,regionName,city"
	fallbackIPInfoTemplate     = "https://ipinfo.io/%s/json"
	geoIPLookupTimeout         = 5 * time.Second
	geoIPTotalTimeout          = 8 * time.Second
	geoIPRetryDelay            = 1 * time.Second
	regionTimeoutFallback      = "超时"
)

type geoIPProvider struct {
	name        string
	urlTemplate string
	parse       func([]byte) (string, bool)
}

func defaultGeoIPProviders() []geoIPProvider {
	return []geoIPProvider{
		{
			name:        "ip-api",
			urlTemplate: defaultGeoIPLookupTemplate,
			parse:       parseIPAPIResponse,
		},
		{
			name:        "ipinfo",
			urlTemplate: fallbackIPInfoTemplate,
			parse:       parseIPInfoResponse,
		},
	}
}

// ResolveRegion resolves "--region auto" via multi-source GeoIP lookup (up to 5s per source,
// bounded by an overall 8s deadline across fallback/retry) and returns "超时" if all providers fail,
// while preserving explicit manual region labels unchanged.
func ResolveRegion(ctx context.Context, configured, publicIP string, dryRun bool, client *http.Client) string {
	lookupCtx, cancel := context.WithTimeout(ctx, geoIPTotalTimeout)
	defer cancel()
	return resolveRegionWithProviders(lookupCtx, configured, publicIP, dryRun, defaultGeoIPProviders(), geoIPRetryDelay, client)
}

func resolveRegionWithTemplate(ctx context.Context, configured, publicIP string, dryRun bool, urlTemplate string, client *http.Client) string {
	providers := []geoIPProvider{
		{
			name:        "ip-api",
			urlTemplate: urlTemplate,
			parse:       parseIPAPIResponse,
		},
	}
	return resolveRegionWithProviders(ctx, configured, publicIP, dryRun, providers, 0, client)
}

func resolveRegionWithProviders(
	ctx context.Context,
	configured, publicIP string,
	dryRun bool,
	providers []geoIPProvider,
	retryDelay time.Duration,
	client *http.Client,
) string {
	trimmed := strings.TrimSpace(configured)
	if trimmed != "" && !strings.EqualFold(trimmed, "auto") {
		return trimmed
	}

	addr, err := netip.ParseAddr(strings.TrimSpace(publicIP))
	if err != nil || addr.IsLoopback() || addr.IsPrivate() || addr.IsUnspecified() || (dryRun && publicIP == "203.0.113.10") {
		return "Local-Test"
	}

	if len(providers) == 0 {
		return regionTimeoutFallback
	}
	if client == nil {
		client = &http.Client{Timeout: geoIPLookupTimeout}
	}

	const maxAttempts = 2 // Initial attempt across all providers + 1 retry round.
	for attempt := 0; attempt < maxAttempts; attempt++ {
		if attempt > 0 && retryDelay > 0 {
			timer := time.NewTimer(retryDelay)
			select {
			case <-ctx.Done():
				timer.Stop()
				return regionTimeoutFallback
			case <-timer.C:
			}
		}

		for _, provider := range providers {
			if region, ok := queryGeoIPProvider(ctx, client, provider, addr.String()); ok {
				return region
			}
		}
		if ctx.Err() != nil {
			break
		}
	}
	return regionTimeoutFallback
}

func queryGeoIPProvider(ctx context.Context, client *http.Client, provider geoIPProvider, ip string) (string, bool) {
	if provider.urlTemplate == "" || provider.parse == nil {
		return "", false
	}
	reqCtx, cancel := context.WithTimeout(ctx, geoIPLookupTimeout)
	defer cancel()

	req, err := http.NewRequestWithContext(reqCtx, http.MethodGet, fmt.Sprintf(provider.urlTemplate, ip), nil)
	if err != nil {
		return "", false
	}
	resp, err := client.Do(req)
	if err != nil {
		return "", false
	}
	defer resp.Body.Close()
	if resp.StatusCode >= 300 {
		return "", false
	}

	body, err := io.ReadAll(io.LimitReader(resp.Body, 64<<10))
	if err != nil {
		return "", false
	}
	return provider.parse(body)
}

func parseIPAPIResponse(raw []byte) (string, bool) {
	var geo struct {
		Status     string `json:"status"`
		Country    string `json:"country"`
		RegionName string `json:"regionName"`
		City       string `json:"city"`
	}
	if err := json.Unmarshal(raw, &geo); err != nil {
		return "", false
	}
	if !strings.EqualFold(strings.TrimSpace(geo.Status), "success") {
		return "", false
	}
	joined := joinRegionParts(geo.Country, geo.RegionName, geo.City)
	return joined, joined != ""
}

func parseIPInfoResponse(raw []byte) (string, bool) {
	var geo struct {
		Country string `json:"country"`
		Region  string `json:"region"`
		City    string `json:"city"`
	}
	if err := json.Unmarshal(raw, &geo); err != nil {
		return "", false
	}
	joined := joinRegionParts(geo.Country, geo.Region, geo.City)
	return joined, joined != ""
}

func joinRegionParts(items ...string) string {
	parts := make([]string, 0, len(items))
	for _, p := range items {
		v := strings.TrimSpace(p)
		if v == "" {
			continue
		}
		if len(parts) > 0 && (parts[len(parts)-1] == v || strings.Contains(parts[len(parts)-1], v)) {
			continue
		}
		parts = append(parts, v)
	}
	return strings.Join(parts, "-")
}
