package agent

import (
	"context"
	"io"
	"log/slog"
	"net/http"
	"net/netip"
	"os"
	"reflect"
	"strings"
	"sync"
	"time"

	"dst-wg-relay/internal/pkg/gamespec"
)

// TemplateLoader loads per-node custom game templates incrementally from a local file
// and/or a remote HTTP JSON URL without ever modifying built-in default templates.
type TemplateLoader struct {
	CustomFile      string
	CustomURL       string
	RefreshInterval time.Duration
	FallbackNote    string
	HTTPClient      *http.Client
	Logger          *slog.Logger

	mu             sync.RWMutex
	merged         map[string]gamespec.Spec
	custom         []gamespec.Spec
	staticCIDRs    []netip.Prefix
	note           string
	enabled        bool
	lastFileLoad   time.Time
	lastRemoteLoad time.Time
	cachedRemote   gamespec.CustomTemplateBundle
	hasRemoteCache bool
}

// NewTemplateLoader initializes a TemplateLoader seeded with DefaultRegistry.
func NewTemplateLoader(filePath, remoteURL, note string, refresh time.Duration, logger *slog.Logger) *TemplateLoader {
	if refresh <= 0 {
		refresh = 10 * time.Minute
	}
	return &TemplateLoader{
		CustomFile:      strings.TrimSpace(filePath),
		CustomURL:       strings.TrimSpace(remoteURL),
		RefreshInterval: refresh,
		FallbackNote:    strings.TrimSpace(note),
		HTTPClient:      &http.Client{Timeout: 6 * time.Second},
		Logger:          logger,
		merged:          gamespec.DefaultRegistry(),
		note:            strings.TrimSpace(note),
		enabled:         strings.TrimSpace(filePath) != "" || strings.TrimSpace(remoteURL) != "" || strings.TrimSpace(note) != "",
	}
}

// ReloadIfDue refreshes templates on initial load or when RefreshInterval elapses.
// It returns true if the effective custom game set or static CIDR list changed.
func (l *TemplateLoader) ReloadIfDue(ctx context.Context, now time.Time) bool {
	if l == nil {
		return false
	}
	l.mu.RLock()
	needRemote := l.CustomURL != "" && (l.lastRemoteLoad.IsZero() || now.Sub(l.lastRemoteLoad) >= l.RefreshInterval)
	fileInterval := l.RefreshInterval
	if fileInterval > 30*time.Second {
		fileInterval = 30 * time.Second
	}
	needFile := l.CustomFile != "" && (l.lastFileLoad.IsZero() || now.Sub(l.lastFileLoad) >= fileInterval)
	l.mu.RUnlock()

	if !needFile && !needRemote {
		return false
	}
	return l.Reload(ctx, now, needRemote)
}

// Reload parses local CustomFile and optionally refreshes CustomURL, merging incrementally atop defaults.
func (l *TemplateLoader) Reload(ctx context.Context, now time.Time, fetchRemote bool) bool {
	if l == nil {
		return false
	}
	var combined []gamespec.Spec
	notes := make([]string, 0, 3)

	if l.CustomFile != "" {
		l.mu.Lock()
		l.lastFileLoad = now
		l.mu.Unlock()
		if raw, err := os.ReadFile(l.CustomFile); err == nil {
			bundle, parseErr := gamespec.ParseTemplateBundle(raw)
			if parseErr != nil {
				if l.Logger != nil {
					l.Logger.Warn("failed to parse custom templates file", "file", l.CustomFile, "err", parseErr)
				}
			} else {
				combined = append(combined, bundle.Games...)
				if strings.TrimSpace(bundle.Note) != "" {
					notes = append(notes, strings.TrimSpace(bundle.Note))
				}
			}
		} else if l.Logger != nil {
			l.Logger.Warn("failed to read custom templates file", "file", l.CustomFile, "err", err)
		}
	}

	if l.CustomURL != "" {
		var remoteBundle gamespec.CustomTemplateBundle
		var remoteOK bool
		if fetchRemote {
			if b, err := l.fetchRemoteBundle(ctx); err != nil {
				if l.Logger != nil {
					l.Logger.Warn("failed to fetch online custom templates; keeping previous cache if any", "url", l.CustomURL, "err", err)
				}
			} else {
				remoteBundle = b
				remoteOK = true
			}
		}
		l.mu.Lock()
		l.lastRemoteLoad = now
		if remoteOK {
			l.cachedRemote = remoteBundle
			l.hasRemoteCache = true
		} else if l.hasRemoteCache {
			remoteBundle = l.cachedRemote
			remoteOK = true
		}
		l.mu.Unlock()
		if remoteOK {
			combined = append(combined, remoteBundle.Games...)
			if strings.TrimSpace(remoteBundle.Note) != "" {
				notes = append(notes, strings.TrimSpace(remoteBundle.Note))
			}
		}
	}

	if l.FallbackNote != "" {
		notes = append(notes, l.FallbackNote)
	}

	merged, accepted, warnings := gamespec.MergeWithBuiltins(combined)
	for _, w := range warnings {
		if l.Logger != nil {
			l.Logger.Warn("custom game template notice", "detail", w)
		}
	}
	staticCIDRs := gamespec.CollectStaticCIDRs(accepted)
	resolvedNote := joinUniqueStrings(notes, "；")
	enabled := l.CustomFile != "" || l.CustomURL != "" || len(accepted) > 0 || resolvedNote != ""

	l.mu.Lock()
	defer l.mu.Unlock()
	changed := !reflect.DeepEqual(l.custom, accepted) || !reflect.DeepEqual(l.staticCIDRs, staticCIDRs) || l.note != resolvedNote || l.enabled != enabled
	l.merged = merged
	l.custom = accepted
	l.staticCIDRs = staticCIDRs
	l.note = resolvedNote
	l.enabled = enabled
	return changed
}

func (l *TemplateLoader) fetchRemoteBundle(ctx context.Context) (gamespec.CustomTemplateBundle, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, l.CustomURL, nil)
	if err != nil {
		return gamespec.CustomTemplateBundle{}, err
	}
	client := l.HTTPClient
	if client == nil {
		client = &http.Client{Timeout: 6 * time.Second}
	}
	resp, err := client.Do(req)
	if err != nil {
		return gamespec.CustomTemplateBundle{}, err
	}
	defer resp.Body.Close()
	if resp.StatusCode >= 300 {
		return gamespec.CustomTemplateBundle{}, &apiError{Method: http.MethodGet, Path: l.CustomURL, StatusCode: resp.StatusCode}
	}
	raw, err := io.ReadAll(io.LimitReader(resp.Body, 2<<20))
	if err != nil {
		return gamespec.CustomTemplateBundle{}, err
	}
	return gamespec.ParseTemplateBundle(raw)
}

// MatchDomain checks if fqdn is permitted by either built-in games or this node's custom templates.
func (l *TemplateLoader) MatchDomain(fqdn string) bool {
	l.mu.RLock()
	defer l.mu.RUnlock()
	for _, spec := range l.merged {
		if spec.MatchesDomain(fqdn) {
			return true
		}
	}
	return false
}

// Snapshot returns current custom template settings and static egress IP prefixes for this node.
func (l *TemplateLoader) Snapshot() (enabled bool, note string, custom []gamespec.Spec, staticCIDRs []netip.Prefix) {
	l.mu.RLock()
	defer l.mu.RUnlock()
	outGames := make([]gamespec.Spec, len(l.custom))
	for i, g := range l.custom {
		outGames[i] = gamespec.CloneSpec(g)
	}
	outCIDRs := append([]netip.Prefix(nil), l.staticCIDRs...)
	return l.enabled, l.note, outGames, outCIDRs
}

func joinUniqueStrings(items []string, sep string) string {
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
	return strings.Join(out, sep)
}
