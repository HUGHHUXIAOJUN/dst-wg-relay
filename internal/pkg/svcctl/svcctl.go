// Package svcctl provides cross-platform background service / boot-autostart management
// (Linux systemd units and Windows HKCU Run registry entries) plus local runtime status reporting.
package svcctl

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"sort"
	"strings"
	"time"
)

const (
	RelayServiceName  = "dst-wg-relay-agent"
	ClientServiceName = "dst-wg-relay-client"
)

// Spec defines a managed daemon or autostart target.
type Spec struct {
	Name        string
	Description string
	ExecPath    string
	Args        []string
	WorkDir     string
	Env         map[string]string
}

// LocalEndpoint records where a running local agent/client exposes /status and /stop.
type LocalEndpoint struct {
	PID         int       `json:"pid"`
	ControlAddr string    `json:"control_addr"`
	LocalToken  string    `json:"local_token"`
	StartedAt   time.Time `json:"started_at"`
}

// EndpointFile returns the path storing the local control endpoint metadata.
func EndpointFile(stateDir, appName string) string {
	return filepath.Join(stateDir, appName+".endpoint.json")
}

// SaveEndpoint persists local status endpoint coordinates for `<app> status` / `<app> stop`.
func SaveEndpoint(stateDir, appName string, ep LocalEndpoint) error {
	if err := os.MkdirAll(stateDir, 0o700); err != nil {
		return err
	}
	raw, err := json.MarshalIndent(ep, "", "  ")
	if err != nil {
		return err
	}
	return os.WriteFile(EndpointFile(stateDir, appName), raw, 0o600)
}

// RemoveEndpoint cleans up the local endpoint metadata on graceful exit.
func RemoveEndpoint(stateDir, appName string) {
	_ = os.Remove(EndpointFile(stateDir, appName))
}

// LoadEndpoint reads saved local endpoint metadata.
func LoadEndpoint(stateDir, appName string) (LocalEndpoint, error) {
	raw, err := os.ReadFile(EndpointFile(stateDir, appName))
	if err != nil {
		return LocalEndpoint{}, err
	}
	var ep LocalEndpoint
	if err := json.Unmarshal(raw, &ep); err != nil {
		return LocalEndpoint{}, err
	}
	return ep, nil
}

// QueryLocalStatus queries the running local agent/client HTTP status endpoint.
func QueryLocalStatus(stateDir, appName string) (map[string]any, bool, error) {
	ep, err := LoadEndpoint(stateDir, appName)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil, false, nil
		}
		return nil, false, err
	}
	client := &http.Client{Timeout: 1500 * time.Millisecond}
	req, _ := http.NewRequest(http.MethodGet, "http://"+ep.ControlAddr+"/status", nil)
	resp, err := client.Do(req)
	if err != nil {
		return nil, false, nil
	}
	defer resp.Body.Close()
	if resp.StatusCode >= 300 {
		return nil, false, fmt.Errorf("local status HTTP %d", resp.StatusCode)
	}
	var payload map[string]any
	if err := json.NewDecoder(resp.Body).Decode(&payload); err != nil {
		return nil, false, err
	}
	return payload, true, nil
}

// InspectRuntime gathers live local endpoint status together with OS autostart/systemd state.
// liveEndpoint indicates whether the local HTTP control endpoint responded directly.
func InspectRuntime(stateDir, appName, serviceName string) (payload map[string]any, liveEndpoint bool, err error) {
	return inspectRuntimeWith(stateDir, appName, serviceName, IsAutostartEnabled, IsServiceActive, runtime.GOOS, os.Geteuid())
}

func inspectRuntimeWith(
	stateDir, appName, serviceName string,
	autostartFn, activeFn func(string) bool,
	goos string,
	euid int,
) (map[string]any, bool, error) {
	autostart := autostartFn(serviceName)
	systemdActive := activeFn(serviceName)
	payload, running, err := QueryLocalStatus(stateDir, appName)
	if err != nil {
		if errors.Is(err, os.ErrPermission) && systemdActive {
			running = false
			err = nil
		} else {
			return nil, false, err
		}
	}
	if !running {
		out := map[string]any{
			"running":           systemdActive,
			"service_name":      serviceName,
			"state_dir":         stateDir,
			"autostart_enabled": autostart,
		}
		if systemdActive {
			out["systemd_active"] = true
			if goos == "linux" && euid != 0 {
				out["note"] = "systemd service is active as root; run with sudo for full tunnel/traffic status"
			} else {
				out["note"] = "systemd service is active, but no local endpoint was found in state_dir; check --state-dir or restart the service"
			}
		}
		return out, false, nil
	}
	payload["autostart_enabled"] = autostart
	payload["service_name"] = serviceName
	payload["state_dir"] = stateDir
	if systemdActive {
		payload["systemd_active"] = true
	}
	return payload, true, nil
}

// CollectServiceEnv captures environment overrides (e.g. DWR_STATE_DIR) for flags not passed explicitly on CLI.
func CollectServiceEnv(args []string, flagToEnv map[string]string) map[string]string {
	if len(flagToEnv) == 0 {
		return nil
	}
	present := extractPresentFlags(args)
	var out map[string]string
	for flagName, envKey := range flagToEnv {
		if present[flagName] {
			continue
		}
		if val := strings.TrimSpace(os.Getenv(envKey)); val != "" {
			if out == nil {
				out = make(map[string]string)
			}
			out[envKey] = val
		}
	}
	return out
}

// AppendMissingEnvFlags materializes set environment overrides as explicit "--flag value" arguments
// so service/autostart installers preserve them uniformly on both Linux systemd and Windows Run keys.
func AppendMissingEnvFlags(args []string, flagToEnv map[string]string) []string {
	out := append([]string(nil), args...)
	if len(flagToEnv) == 0 {
		return out
	}
	present := extractPresentFlags(args)
	flagNames := make([]string, 0, len(flagToEnv))
	for flagName := range flagToEnv {
		flagNames = append(flagNames, flagName)
	}
	sort.Strings(flagNames)
	for _, flagName := range flagNames {
		if present[flagName] {
			continue
		}
		if val := strings.TrimSpace(os.Getenv(flagToEnv[flagName])); val != "" {
			out = append(out, "--"+flagName, val)
		}
	}
	return out
}

func extractPresentFlags(args []string) map[string]bool {
	present := make(map[string]bool)
	for _, a := range args {
		if a == "--" {
			break
		}
		if !strings.HasPrefix(a, "-") || len(a) <= 1 {
			continue
		}
		name := strings.TrimLeft(a, "-")
		if eq := strings.IndexByte(name, '='); eq >= 0 {
			name = name[:eq]
		}
		present[name] = true
	}
	return present
}

// StopLocalProcess requests a clean shutdown of the locally running process.
func StopLocalProcess(stateDir, appName string) error {
	ep, err := LoadEndpoint(stateDir, appName)
	if err != nil {
		return fmt.Errorf("no running local %s endpoint found: %w", appName, err)
	}
	client := &http.Client{Timeout: 3 * time.Second}
	req, _ := http.NewRequest(http.MethodPost, "http://"+ep.ControlAddr+"/stop", nil)
	if ep.LocalToken != "" {
		req.Header.Set("Authorization", "Bearer "+ep.LocalToken)
	}
	resp, err := client.Do(req)
	if err != nil {
		return err
	}
	_ = resp.Body.Close()
	if resp.StatusCode >= 300 {
		return fmt.Errorf("stop request failed: HTTP %d", resp.StatusCode)
	}
	return nil
}

// StartLocalControlServer serves GET /status and POST /stop on 127.0.0.1:<ephemeral> for CLI queries.
func StartLocalControlServer(ctx context.Context, stateDir, appName, localToken string, statusFn func() any, onStop func()) error {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /status", func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json; charset=utf-8")
		_ = json.NewEncoder(w).Encode(statusFn())
	})
	mux.HandleFunc("POST /stop", func(w http.ResponseWriter, r *http.Request) {
		if localToken != "" && strings.TrimPrefix(r.Header.Get("Authorization"), "Bearer ") != localToken {
			http.Error(w, "unauthorized", http.StatusUnauthorized)
			return
		}
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(`{"stopping":true}`))
		if onStop != nil {
			go onStop()
		}
	})

	netLn, err := netListenLocalhost()
	if err != nil {
		return err
	}
	addr := netLn.Addr().String()
	if err := SaveEndpoint(stateDir, appName, LocalEndpoint{
		PID:         os.Getpid(),
		ControlAddr: addr,
		LocalToken:  localToken,
		StartedAt:   time.Now().UTC(),
	}); err != nil {
		_ = netLn.Close()
		return err
	}

	srv := &http.Server{Handler: mux, ReadHeaderTimeout: 3 * time.Second}
	go func() {
		<-ctx.Done()
		RemoveEndpoint(stateDir, appName)
		c, cancel := context.WithTimeout(context.Background(), time.Second)
		defer cancel()
		_ = srv.Shutdown(c)
	}()
	go func() {
		_ = srv.Serve(netLn)
	}()
	return nil
}

// RenderSystemdUnit renders a Linux systemd unit with Restart=on-failure so explicit release
// exit(0) keeps the node stopped while unexpected crashes still auto-recover.
func RenderSystemdUnit(spec Spec) string {
	var argsQuoted []string
	for _, a := range spec.Args {
		argsQuoted = append(argsQuoted, quoteSystemdArg(a))
	}
	execLine := quoteSystemdArg(spec.ExecPath)
	if len(argsQuoted) > 0 {
		execLine += " " + strings.Join(argsQuoted, " ")
	}
	workDirLine := ""
	if spec.WorkDir != "" {
		workDirLine = fmt.Sprintf("WorkingDirectory=%s\n", spec.WorkDir)
	}
	var envLines strings.Builder
	if len(spec.Env) > 0 {
		keys := make([]string, 0, len(spec.Env))
		for k := range spec.Env {
			if strings.TrimSpace(k) != "" && spec.Env[k] != "" {
				keys = append(keys, k)
			}
		}
		sort.Strings(keys)
		for _, k := range keys {
			fmt.Fprintf(&envLines, "Environment=%s\n", quoteSystemdArg(k+"="+spec.Env[k]))
		}
	}
	return fmt.Sprintf(`[Unit]
Description=%s
After=network-online.target
Wants=network-online.target

[Service]
Type=simple
%s%sExecStart=%s
Restart=on-failure
RestartSec=3

[Install]
WantedBy=multi-user.target
`, spec.Description, workDirLine, envLines.String(), execLine)
}

// RenderWindowsRunCommand builds a quoted command string suitable for Windows HKCU Run autostart.
func RenderWindowsRunCommand(execPath string, args []string) string {
	parts := make([]string, 0, 1+len(args))
	parts = append(parts, quoteWindowsArg(execPath))
	for _, a := range args {
		parts = append(parts, quoteWindowsArg(a))
	}
	return strings.Join(parts, " ")
}

// InstallAutostart installs boot autostart (systemd on Linux, HKCU Run on Windows) and starts if Linux systemd.
func InstallAutostart(spec Spec) error {
	switch runtime.GOOS {
	case "linux":
		unitPath, userMode := systemdUnitPath(spec.Name)
		if err := os.MkdirAll(filepath.Dir(unitPath), 0o755); err != nil {
			return err
		}
		if err := os.WriteFile(unitPath, []byte(RenderSystemdUnit(spec)), 0o644); err != nil {
			return fmt.Errorf("write unit %s: %w", unitPath, err)
		}
		if err := runSystemctl(userMode, "daemon-reload"); err != nil {
			return err
		}
		return runSystemctl(userMode, "enable", "--now", spec.Name+".service")
	case "windows":
		if err := validateWindowsAutostartSpec(spec); err != nil {
			return err
		}
		cmdLine := RenderWindowsRunCommand(spec.ExecPath, spec.Args)
		return runReg("add", `HKCU\Software\Microsoft\Windows\CurrentVersion\Run`, "/v", spec.Name, "/t", "REG_SZ", "/d", cmdLine, "/f")
	default:
		return fmt.Errorf("autostart install is not implemented for %s", runtime.GOOS)
	}
}

func validateWindowsAutostartSpec(spec Spec) error {
	for k, v := range spec.Env {
		if strings.TrimSpace(k) != "" && v != "" {
			return fmt.Errorf("windows HKCU Run autostart cannot attach environment variable %q; pass equivalent CLI flags in Spec.Args instead", k)
		}
	}
	return nil
}

// DisableAutostart turns off boot autostart cleanly without killing the current running process.
// Used when a node is explicitly released via portal (410 Gone) before the process exits itself.
func DisableAutostart(serviceName string) error {
	switch runtime.GOOS {
	case "linux":
		_, userMode := systemdUnitPath(serviceName)
		return runSystemctl(userMode, "disable", serviceName+".service")
	case "windows":
		_ = runReg("delete", `HKCU\Software\Microsoft\Windows\CurrentVersion\Run`, "/v", serviceName, "/f")
		return nil
	default:
		return nil
	}
}

// UninstallAutostart disables, stops, and removes the OS service/autostart registration.
func UninstallAutostart(serviceName string) error {
	switch runtime.GOOS {
	case "linux":
		unitPath, userMode := systemdUnitPath(serviceName)
		_ = runSystemctl(userMode, "disable", "--now", serviceName+".service")
		if err := os.Remove(unitPath); err != nil && !errors.Is(err, os.ErrNotExist) {
			return err
		}
		_ = runSystemctl(userMode, "daemon-reload")
		return nil
	case "windows":
		return DisableAutostart(serviceName)
	default:
		return fmt.Errorf("autostart uninstall is not implemented for %s", runtime.GOOS)
	}
}

// ControlService runs start | stop | restart on Linux systemd services.
func ControlService(serviceName, action string) error {
	if runtime.GOOS != "linux" {
		return fmt.Errorf("service %s is supported via systemd on Linux (on Windows use `run` / `stop`)", action)
	}
	_, userMode := systemdUnitPath(serviceName)
	return runSystemctl(userMode, action, serviceName+".service")
}

// IsAutostartEnabled reports whether boot autostart is currently enabled.
func IsAutostartEnabled(serviceName string) bool {
	switch runtime.GOOS {
	case "linux":
		return querySystemdUnitState(serviceName, "is-enabled")
	case "windows":
		return runReg("query", `HKCU\Software\Microsoft\Windows\CurrentVersion\Run`, "/v", serviceName) == nil
	default:
		return false
	}
}

// IsServiceActive reports whether the Linux systemd service unit is currently active.
func IsServiceActive(serviceName string) bool {
	return querySystemdUnitState(serviceName, "is-active")
}

func querySystemdUnitState(serviceName, subcmd string) bool {
	if runtime.GOOS != "linux" {
		return false
	}
	unit := serviceName + ".service"
	userUnitPath, userMode := systemdUnitPath(serviceName)
	if !userMode {
		return runSystemctl(false, subcmd, "--quiet", unit) == nil
	}
	if runSystemctl(true, subcmd, "--quiet", unit) == nil {
		return true
	}
	// Non-root users commonly check status of a root-installed system unit.
	if _, err := os.Stat(userUnitPath); errors.Is(err, os.ErrNotExist) {
		return runSystemctl(false, subcmd, "--quiet", unit) == nil
	}
	return false
}

func systemdUnitPath(serviceName string) (string, bool) {
	if os.Geteuid() == 0 {
		return filepath.Join("/etc/systemd/system", serviceName+".service"), false
	}
	cfgDir, err := os.UserConfigDir()
	if err != nil || cfgDir == "" {
		cfgDir = filepath.Join(os.Getenv("HOME"), ".config")
	}
	return filepath.Join(cfgDir, "systemd", "user", serviceName+".service"), true
}

func runSystemctl(userMode bool, args ...string) error {
	if userMode {
		args = append([]string{"--user"}, args...)
	}
	cmd := exec.Command("systemctl", args...)
	out, err := cmd.CombinedOutput()
	if err != nil {
		return fmt.Errorf("systemctl %s: %w: %s", strings.Join(args, " "), err, strings.TrimSpace(string(out)))
	}
	return nil
}

func runReg(args ...string) error {
	cmd := exec.Command("reg.exe", args...)
	out, err := cmd.CombinedOutput()
	if err != nil {
		return fmt.Errorf("reg %s: %w: %s", strings.Join(args, " "), err, strings.TrimSpace(string(out)))
	}
	return nil
}

func quoteSystemdArg(s string) string {
	if s == "" || strings.ContainsAny(s, " \t\n\"'\\") {
		escaped := strings.ReplaceAll(s, `\`, `\\`)
		escaped = strings.ReplaceAll(escaped, `"`, `\"`)
		return `"` + escaped + `"`
	}
	return s
}

func quoteWindowsArg(s string) string {
	if s == "" || strings.ContainsAny(s, " \t\"") {
		return `"` + strings.ReplaceAll(s, `"`, `\"`) + `"`
	}
	return s
}
