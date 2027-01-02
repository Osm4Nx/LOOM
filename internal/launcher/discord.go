package launcher

import (
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
)

const (
	// ClientKindElectron identifies the classic Electron Discord client (app-* / Update.exe).
	ClientKindElectron = "electron"
	// ClientKindPhoenix identifies the Rust/GPUI Discord Phoenix client (phoenix-*).
	ClientKindPhoenix = "phoenix"
)

// ClientPreference selects which Discord client distribution Loom should target.
type ClientPreference int

const (
	ClientAuto ClientPreference = iota
	ClientPreferPhoenix
	ClientPreferClassic
)

// ErrDiscordNotFound indicates neither app-*\Discord.exe, phoenix-*\Discord.exe, nor Update.exe could be located.
var ErrDiscordNotFound = errors.New("launcher: Discord installation not found")

// LaunchTarget describes the resolved executable to start Discord.
type LaunchTarget struct {
	Path       string
	IsUpdater  bool
	Version    string
	ClientKind string
}

// IsPhoenix reports whether the launch target uses Discord's Rust/GPUI Phoenix binary.
func (t LaunchTarget) IsPhoenix() bool {
	return t.ClientKind == ClientKindPhoenix
}

// DefaultDiscordDir returns %LOCALAPPDATA%\Discord.
func DefaultDiscordDir() (string, error) {
	localAppData := os.Getenv("LOCALAPPDATA")
	if localAppData == "" {
		return "", errors.New("launcher: LOCALAPPDATA environment variable is empty")
	}
	return filepath.Join(localAppData, "Discord"), nil
}

// ReadLauncherDistribution parses %LOCALAPPDATA%\Discord\launcher_settings.toml
// and returns the lowercased top-level "distribution" value (e.g. "phoenix" or "app"),
// or "" if the file is missing or does not specify a distribution.
func ReadLauncherDistribution(baseDir string) string {
	data, err := os.ReadFile(filepath.Join(baseDir, "launcher_settings.toml"))
	if err != nil {
		return ""
	}
	content := strings.TrimPrefix(string(data), "\xEF\xBB\xBF")
	for _, rawLine := range strings.Split(content, "\n") {
		line := strings.TrimSpace(rawLine)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		if strings.HasPrefix(line, "[") {
			break
		}
		k, v, ok := strings.Cut(line, "=")
		if !ok {
			continue
		}
		if !strings.EqualFold(strings.TrimSpace(k), "distribution") {
			continue
		}
		return strings.ToLower(parseTOMLStringValue(v))
	}
	return ""
}

func parseTOMLStringValue(raw string) string {
	s := strings.TrimSpace(raw)
	if len(s) >= 2 && (s[0] == '"' || s[0] == '\'') {
		q := s[0]
		if end := strings.IndexByte(s[1:], q); end >= 0 {
			return strings.TrimSpace(s[1 : 1+end])
		}
	}
	if idx := strings.IndexByte(s, '#'); idx >= 0 {
		s = s[:idx]
	}
	return strings.TrimSpace(s)
}

// FindDiscordBinary scans baseDir according to launcher_settings.toml (ClientAuto).
func FindDiscordBinary(baseDir string) (LaunchTarget, error) {
	return FindDiscordTarget(baseDir, ClientAuto)
}

// FindDiscordTarget resolves the Discord executable in baseDir honoring pref
// (or launcher_settings.toml distribution when pref is ClientAuto).
func FindDiscordTarget(baseDir string, pref ClientPreference) (LaunchTarget, error) {
	if _, err := os.ReadDir(baseDir); err != nil {
		return LaunchTarget{}, fmt.Errorf("%w: %v", ErrDiscordNotFound, err)
	}

	switch pref {
	case ClientPreferPhoenix:
		if t, ok := findLatestVersionedBinary(baseDir, "phoenix-", ClientKindPhoenix); ok {
			return t, nil
		}
		return LaunchTarget{}, fmt.Errorf("%w: phoenix-* bulunamadi", ErrDiscordNotFound)

	case ClientPreferClassic:
		if t, ok := findLatestVersionedBinary(baseDir, "app-", ClientKindElectron); ok {
			return t, nil
		}
		if t, ok := findUpdaterFallback(baseDir); ok {
			return t, nil
		}
		return LaunchTarget{}, ErrDiscordNotFound

	case ClientAuto:
		fallthrough
	default:
		dist := ReadLauncherDistribution(baseDir)
		if dist == ClientKindPhoenix {
			if t, ok := findLatestVersionedBinary(baseDir, "phoenix-", ClientKindPhoenix); ok {
				return t, nil
			}
			if t, ok := findLatestVersionedBinary(baseDir, "app-", ClientKindElectron); ok {
				return t, nil
			}
			if t, ok := findUpdaterFallback(baseDir); ok {
				return t, nil
			}
			return LaunchTarget{}, ErrDiscordNotFound
		}

		if t, ok := findLatestVersionedBinary(baseDir, "app-", ClientKindElectron); ok {
			return t, nil
		}
		if t, ok := findUpdaterFallback(baseDir); ok {
			return t, nil
		}
		if t, ok := findLatestVersionedBinary(baseDir, "phoenix-", ClientKindPhoenix); ok {
			return t, nil
		}
		return LaunchTarget{}, ErrDiscordNotFound
	}
}

func findLatestVersionedBinary(baseDir, prefix, clientKind string) (LaunchTarget, bool) {
	entries, err := os.ReadDir(baseDir)
	if err != nil {
		return LaunchTarget{}, false
	}

	var best LaunchTarget
	var bestVer []int
	found := false

	for _, entry := range entries {
		if !entry.IsDir() {
			continue
		}
		name := entry.Name()
		if !strings.HasPrefix(strings.ToLower(name), prefix) {
			continue
		}
		verStr := name[len(prefix):]
		verNums, ok := parseVersion(verStr)
		if !ok {
			continue
		}

		exePath := filepath.Join(baseDir, name, "Discord.exe")
		info, err := os.Stat(exePath)
		if err != nil || info.IsDir() {
			continue
		}

		if !found || compareVersions(verNums, bestVer) > 0 {
			found = true
			bestVer = verNums
			best = LaunchTarget{
				Path:       exePath,
				IsUpdater:  false,
				Version:    verStr,
				ClientKind: clientKind,
			}
		}
	}

	return best, found
}

func findUpdaterFallback(baseDir string) (LaunchTarget, bool) {
	updaterPath := filepath.Join(baseDir, "Update.exe")
	if info, err := os.Stat(updaterPath); err == nil && !info.IsDir() {
		return LaunchTarget{
			Path:       updaterPath,
			IsUpdater:  true,
			ClientKind: ClientKindElectron,
		}, true
	}
	return LaunchTarget{}, false
}

// BuildLaunchArgs constructs process arguments so only Discord routes via the local proxy.
func BuildLaunchArgs(target LaunchTarget, proxyAddr string) []string {
	proxyFlag := "--proxy-server=http://" + proxyAddr
	if target.IsPhoenix() {
		return []string{proxyFlag}
	}

	bypassFlag := "--proxy-bypass-list=<-loopback>"
	if target.IsUpdater {
		return []string{
			"--processStart",
			"Discord.exe",
			"--process-start-args=" + proxyFlag + " " + bypassFlag,
		}
	}
	return []string{proxyFlag, bypassFlag}
}

// BuildLaunchEnvForTarget returns the child environment for target.
// For Phoenix (Rust/GPUI), HTTP_PROXY/HTTPS_PROXY/ALL_PROXY/NO_PROXY are stripped and NOT injected,
// avoiding Rust gateway WebSocket 400 errors while still using --proxy-server.
// For Electron, BuildLaunchEnv injects child-scoped proxy variables.
func BuildLaunchEnvForTarget(target LaunchTarget, baseEnv []string, proxyAddr string) []string {
	if target.IsPhoenix() {
		return stripProxyEnv(baseEnv)
	}
	return BuildLaunchEnv(baseEnv, proxyAddr)
}

func stripProxyEnv(baseEnv []string) []string {
	out := make([]string, 0, len(baseEnv))
	for _, entry := range baseEnv {
		key, _, hasEq := strings.Cut(entry, "=")
		if !hasEq {
			continue
		}
		switch strings.ToUpper(strings.TrimSpace(key)) {
		case "HTTP_PROXY", "HTTPS_PROXY", "ALL_PROXY", "NO_PROXY":
			continue
		}
		out = append(out, entry)
	}
	return out
}

// BuildLaunchEnv preserves baseEnv while stripping any existing proxy variables
// and injecting HTTP_PROXY, HTTPS_PROXY, ALL_PROXY, and NO_PROXY scoped strictly
// to the launched Discord child process (and its updater subprocesses).
func BuildLaunchEnv(baseEnv []string, proxyAddr string) []string {
	proxyURL := "http://" + proxyAddr
	stripped := stripProxyEnv(baseEnv)
	out := make([]string, 0, len(stripped)+4)
	out = append(out, stripped...)
	out = append(out,
		"HTTP_PROXY="+proxyURL,
		"HTTPS_PROXY="+proxyURL,
		"ALL_PROXY="+proxyURL,
		"NO_PROXY=localhost,127.0.0.1",
	)
	return out
}

// LaunchDiscord starts target asynchronously with an explicitly visible window,
// proxy CLI flags, and target-appropriate child-scoped environment variables.
func LaunchDiscord(target LaunchTarget, proxyAddr string) (*os.Process, error) {
	return LaunchDiscordWithExitHook(target, proxyAddr, nil)
}

// LaunchDiscordWithExitHook starts target like LaunchDiscord and invokes onExit
// when cmd.Wait() observes the launched child process exit.
func LaunchDiscordWithExitHook(
	target LaunchTarget,
	proxyAddr string,
	onExit func(pid int, exitCode int, err error),
) (*os.Process, error) {
	args := BuildLaunchArgs(target, proxyAddr)
	cmd := exec.Command(target.Path, args...)
	cmd.Dir = filepath.Dir(target.Path)
	cmd.Env = BuildLaunchEnvForTarget(target, os.Environ(), proxyAddr)
	configureVisibleProcess(cmd)

	if err := cmd.Start(); err != nil {
		return nil, fmt.Errorf("launcher: start %s: %w", target.Path, err)
	}

	pid := 0
	if cmd.Process != nil {
		pid = cmd.Process.Pid
	}

	go func() {
		waitErr := cmd.Wait()
		if onExit != nil {
			code := 0
			if waitErr != nil {
				var exitErr *exec.ExitError
				if errors.As(waitErr, &exitErr) {
					code = exitErr.ExitCode()
				} else {
					code = -1
				}
			}
			onExit(pid, code, waitErr)
		}
	}()

	return cmd.Process, nil
}

func parseVersion(s string) ([]int, bool) {
	if s == "" {
		return nil, false
	}
	parts := strings.Split(s, ".")
	nums := make([]int, len(parts))
	for i, p := range parts {
		v, err := strconv.Atoi(p)
		if err != nil || v < 0 {
			return nil, false
		}
		nums[i] = v
	}
	return nums, true
}

func compareVersions(a, b []int) int {
	n := max(len(a), len(b))
	for i := range n {
		var va, vb int
		if i < len(a) {
			va = a[i]
		}
		if i < len(b) {
			vb = b[i]
		}
		if va < vb {
			return -1
		}
		if va > vb {
			return 1
		}
	}
	return 0
}
