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

// LaunchDiscord starts target asynchronously with an explicitly visible window
// and clean inherited environment (never setting HTTP_PROXY/HTTPS_PROXY), and reaps
// the child exit status in the background.
func LaunchDiscord(target LaunchTarget, proxyAddr string) (*os.Process, error) {
	args := BuildLaunchArgs(target, proxyAddr)
	cmd := exec.Command(target.Path, args...)
	cmd.Dir = filepath.Dir(target.Path)
	cmd.Env = os.Environ()
	configureVisibleProcess(cmd)

	if err := cmd.Start(); err != nil {
		return nil, fmt.Errorf("launcher: start %s: %w", target.Path, err)
	}

	go func() {
		_ = cmd.Wait()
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
