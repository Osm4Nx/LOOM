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

// ErrDiscordNotFound indicates neither app-*\Discord.exe nor Update.exe could be located.
var ErrDiscordNotFound = errors.New("launcher: Discord installation not found")

// LaunchTarget describes the resolved executable to start Discord.
type LaunchTarget struct {
	Path      string
	IsUpdater bool
	Version   string
}

// DefaultDiscordDir returns %LOCALAPPDATA%\Discord.
func DefaultDiscordDir() (string, error) {
	localAppData := os.Getenv("LOCALAPPDATA")
	if localAppData == "" {
		return "", errors.New("launcher: LOCALAPPDATA environment variable is empty")
	}
	return filepath.Join(localAppData, "Discord"), nil
}

// FindDiscordBinary scans baseDir for app-*\Discord.exe ordered numerically by semver,
// falling back to Update.exe only when no app-* binary is present.
func FindDiscordBinary(baseDir string) (LaunchTarget, error) {
	entries, err := os.ReadDir(baseDir)
	if err != nil {
		return LaunchTarget{}, fmt.Errorf("%w: %v", ErrDiscordNotFound, err)
	}

	var best LaunchTarget
	var bestVer []int
	foundApp := false

	for _, entry := range entries {
		if !entry.IsDir() {
			continue
		}
		name := entry.Name()
		if !strings.HasPrefix(strings.ToLower(name), "app-") {
			continue
		}
		verStr := name[4:]
		verNums, ok := parseVersion(verStr)
		if !ok {
			continue
		}

		exePath := filepath.Join(baseDir, name, "Discord.exe")
		info, err := os.Stat(exePath)
		if err != nil || info.IsDir() {
			continue
		}

		if !foundApp || compareVersions(verNums, bestVer) > 0 {
			foundApp = true
			bestVer = verNums
			best = LaunchTarget{
				Path:      exePath,
				IsUpdater: false,
				Version:   verStr,
			}
		}
	}

	if foundApp {
		return best, nil
	}

	updaterPath := filepath.Join(baseDir, "Update.exe")
	if info, err := os.Stat(updaterPath); err == nil && !info.IsDir() {
		return LaunchTarget{
			Path:      updaterPath,
			IsUpdater: true,
		}, nil
	}

	return LaunchTarget{}, ErrDiscordNotFound
}

// BuildLaunchArgs constructs process arguments so only Discord routes via the local proxy.
func BuildLaunchArgs(target LaunchTarget, proxyAddr string) []string {
	proxyFlag := "--proxy-server=http://" + proxyAddr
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

// BuildLaunchEnv preserves baseEnv while stripping any existing proxy variables
// and injecting HTTP_PROXY, HTTPS_PROXY, ALL_PROXY, and NO_PROXY scoped strictly
// to the launched Discord child process (and its updater subprocesses).
func BuildLaunchEnv(baseEnv []string, proxyAddr string) []string {
	proxyURL := "http://" + proxyAddr
	out := make([]string, 0, len(baseEnv)+4)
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
	out = append(out,
		"HTTP_PROXY="+proxyURL,
		"HTTPS_PROXY="+proxyURL,
		"ALL_PROXY="+proxyURL,
		"NO_PROXY=localhost,127.0.0.1",
	)
	return out
}

// LaunchDiscord starts target asynchronously with an explicitly visible window,
// proxy CLI flags, and child-scoped proxy environment variables.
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
	cmd.Env = BuildLaunchEnv(os.Environ(), proxyAddr)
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
