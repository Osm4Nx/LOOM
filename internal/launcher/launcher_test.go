//go:build windows

package launcher

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"log/slog"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"
	"unsafe"
)

func TestFindDiscordBinarySemverOrderingAndFallback(t *testing.T) {
	t.Run("prefers_highest_numeric_semver_over_lexicographical", func(t *testing.T) {
		base := t.TempDir()
		versions := []string{"app-1.0.9059", "app-1.0.9275", "app-1.0.10000", "app-1.0.999"}
		for _, v := range versions {
			dir := filepath.Join(base, v)
			if err := os.MkdirAll(dir, 0o755); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(filepath.Join(dir, "Discord.exe"), []byte("exe"), 0o644); err != nil {
				t.Fatal(err)
			}
		}
		// Higher version folder without Discord.exe must be ignored.
		if err := os.MkdirAll(filepath.Join(base, "app-1.0.99999"), 0o755); err != nil {
			t.Fatal(err)
		}
		// Also include Update.exe to ensure app-* takes precedence.
		if err := os.WriteFile(filepath.Join(base, "Update.exe"), []byte("upd"), 0o644); err != nil {
			t.Fatal(err)
		}

		target, err := FindDiscordBinary(base)
		if err != nil {
			t.Fatalf("FindDiscordBinary error: %v", err)
		}
		if target.IsUpdater {
			t.Fatal("expected direct Discord.exe, got Update.exe")
		}
		if target.Version != "1.0.10000" {
			t.Fatalf("selected version %q, want 1.0.10000", target.Version)
		}
		wantPath := filepath.Join(base, "app-1.0.10000", "Discord.exe")
		if target.Path != wantPath {
			t.Fatalf("path = %q, want %q", target.Path, wantPath)
		}
	})

	t.Run("falls_back_to_update_exe_when_no_app_dir", func(t *testing.T) {
		base := t.TempDir()
		upd := filepath.Join(base, "Update.exe")
		if err := os.WriteFile(upd, []byte("upd"), 0o644); err != nil {
			t.Fatal(err)
		}

		target, err := FindDiscordBinary(base)
		if err != nil {
			t.Fatalf("FindDiscordBinary fallback error: %v", err)
		}
		if !target.IsUpdater || target.Path != upd {
			t.Fatalf("unexpected fallback target: %+v", target)
		}
	})

	t.Run("returns_not_found_when_missing", func(t *testing.T) {
		base := t.TempDir()
		if _, err := FindDiscordBinary(base); !errors.Is(err, ErrDiscordNotFound) {
			t.Fatalf("expected ErrDiscordNotFound, got %v", err)
		}
	})
}

func TestBuildLaunchArgs(t *testing.T) {
	direct := BuildLaunchArgs(LaunchTarget{Path: `C:\Discord\app-1.0.9275\Discord.exe`}, "127.0.0.1:54321")
	wantDirect := []string{
		"--proxy-server=http://127.0.0.1:54321",
		"--proxy-bypass-list=<-loopback>",
	}
	if !reflect.DeepEqual(direct, wantDirect) {
		t.Fatalf("direct args = %v, want %v", direct, wantDirect)
	}

	updater := BuildLaunchArgs(LaunchTarget{Path: `C:\Discord\Update.exe`, IsUpdater: true}, "127.0.0.1:54321")
	wantUpdater := []string{
		"--processStart",
		"Discord.exe",
		"--process-start-args=--proxy-server=http://127.0.0.1:54321 --proxy-bypass-list=<-loopback>",
	}
	if !reflect.DeepEqual(updater, wantUpdater) {
		t.Fatalf("updater args = %v, want %v", updater, wantUpdater)
	}
}

func TestMonitorLifecycleStateMachine(t *testing.T) {
	t.Run("startup_grace_and_transient_update_gap_then_clean_exit", func(t *testing.T) {
		var mu sync.Mutex
		now := time.Date(2026, 12, 20, 23, 0, 0, 0, time.UTC)
		clock := func() time.Time {
			mu.Lock()
			defer mu.Unlock()
			return now
		}

		// Sequence:
		// 0, 1: empty during grace -> stay alive
		// 2, 3: active -> seenActive = true
		// 4, 5: empty (2 ticks < 3) -> transient update gap, stay alive
		// 6:    active -> resets consecutiveEmpty to 0
		// 7,8,9: 3 consecutive empty -> exit nil
		seq := []bool{false, false, true, true, false, false, true, false, false, false}
		idx := 0

		cfg := MonitorConfig{
			PollInterval:      time.Millisecond,
			StartupGrace:      10 * time.Second,
			EmptyChecksToExit: 3,
			Now:               clock,
		}

		err := MonitorLifecycle(context.Background(), cfg, func() (bool, error) {
			mu.Lock()
			now = now.Add(time.Second)
			mu.Unlock()
			if idx >= len(seq) {
				return false, nil
			}
			v := seq[idx]
			idx++
			return v, nil
		})
		if err != nil {
			t.Fatalf("MonitorLifecycle error: %v", err)
		}
		if idx != len(seq) {
			t.Fatalf("exited early at step %d, expected %d", idx, len(seq))
		}
	})

	t.Run("exits_after_grace_when_discord_never_starts", func(t *testing.T) {
		var mu sync.Mutex
		now := time.Date(2026, 12, 20, 23, 0, 0, 0, time.UTC)
		clock := func() time.Time {
			mu.Lock()
			defer mu.Unlock()
			return now
		}

		cfg := MonitorConfig{
			PollInterval:      time.Millisecond,
			StartupGrace:      2 * time.Second,
			EmptyChecksToExit: 3,
			Now:               clock,
		}

		polls := 0
		err := MonitorLifecycle(context.Background(), cfg, func() (bool, error) {
			polls++
			mu.Lock()
			now = now.Add(time.Second)
			mu.Unlock()
			return false, nil
		})
		if err != nil {
			t.Fatalf("MonitorLifecycle error: %v", err)
		}
		if polls != 4 {
			t.Fatalf("expected 4 polls (1 grace + 3 post-grace empty), got %d", polls)
		}
	})

	t.Run("respects_context_cancellation", func(t *testing.T) {
		ctx, cancel := context.WithCancel(context.Background())
		polls := 0
		err := MonitorLifecycle(ctx, MonitorConfig{PollInterval: time.Millisecond}, func() (bool, error) {
			polls++
			if polls == 2 {
				cancel()
			}
			return true, nil
		})
		if !errors.Is(err, context.Canceled) {
			t.Fatalf("expected context.Canceled, got %v", err)
		}
	})
}

func TestSingleInstanceMutex(t *testing.T) {
	name := fmt.Sprintf(`Local\LoomUnitTest_%d_%d`, os.Getpid(), time.Now().UnixNano())

	lock1, ok1, err := AcquireSingleInstance(name)
	if err != nil || !ok1 || lock1 == nil {
		t.Fatalf("first AcquireSingleInstance failed: ok=%v err=%v", ok1, err)
	}

	lock2, ok2, err := AcquireSingleInstance(name)
	if err != nil || ok2 || lock2 != nil {
		if lock2 != nil {
			_ = lock2.Release()
		}
		_ = lock1.Release()
		t.Fatalf("second AcquireSingleInstance should fail while held: ok=%v err=%v", ok2, err)
	}

	if err := lock1.Release(); err != nil {
		t.Fatalf("Release error: %v", err)
	}

	lock3, ok3, err := AcquireSingleInstance(name)
	if err != nil || !ok3 || lock3 == nil {
		t.Fatalf("AcquireSingleInstance after Release failed: ok=%v err=%v", ok3, err)
	}
	_ = lock3.Release()
}

func TestTurkishUnicodeUsernamePathAndVisibility(t *testing.T) {
	base := filepath.Join(t.TempDir(), "CİHAN_ŞĞÜÖÇ", "Discord")
	appDir := filepath.Join(base, "app-1.0.9275")
	if err := os.MkdirAll(appDir, 0o755); err != nil {
		t.Fatal(err)
	}
	exePath := filepath.Join(appDir, "Discord.exe")
	if err := os.WriteFile(exePath, []byte("exe"), 0o644); err != nil {
		t.Fatal(err)
	}
	updPath := filepath.Join(base, "Update.exe")
	if err := os.WriteFile(updPath, []byte("upd"), 0o644); err != nil {
		t.Fatal(err)
	}

	target, err := FindDiscordBinary(base)
	if err != nil {
		t.Fatalf("FindDiscordBinary error on Turkish path: %v", err)
	}
	if target.Path != exePath {
		t.Fatalf("path = %q, want %q", target.Path, exePath)
	}
	if filepath.Dir(target.Path) != appDir {
		t.Fatalf("dir = %q, want %q", filepath.Dir(target.Path), appDir)
	}
	if !isPathInDir(updPath, base) {
		t.Fatalf("isPathInDir failed for Turkish path %q in %q", updPath, base)
	}

	cmd := exec.Command(target.Path, BuildLaunchArgs(target, "127.0.0.1:50000")...)
	configureVisibleProcess(cmd)
	if cmd.SysProcAttr == nil || cmd.SysProcAttr.HideWindow {
		t.Fatalf("expected HideWindow=false on launched Discord command")
	}
}

func TestWindowStatsStateSummary(t *testing.T) {
	if got := (WindowStats{VisibleWindows: 1}).StateSummary(); got != "visible" {
		t.Fatalf("got %q, want visible", got)
	}
	if got := (WindowStats{MinimizedWindows: 1}).StateSummary(); got != "minimized" {
		t.Fatalf("got %q, want minimized", got)
	}
	if got := (WindowStats{HiddenWindows: 1}).StateSummary(); got != "hidden_or_tray" {
		t.Fatalf("got %q, want hidden_or_tray", got)
	}
	if got := (WindowStats{}).StateSummary(); got != "no_window" {
		t.Fatalf("got %q, want no_window", got)
	}
}

func TestBuildExplorerSelectCmdLine(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "CİHAN_ŞĞÜÖÇ", "Loom")
	if err := os.MkdirAll(dir, 0o755); err != nil {
		t.Fatal(err)
	}

	logFile := filepath.Join(dir, "loom.log")
	if err := os.WriteFile(logFile, []byte("test log"), 0o644); err != nil {
		t.Fatal(err)
	}

	gotFile := BuildExplorerSelectCmdLine(logFile)
	wantFile := `explorer.exe /select,"` + logFile + `"`
	if gotFile != wantFile {
		t.Fatalf("existing file cmdline = %q, want %q", gotFile, wantFile)
	}

	missingFile := filepath.Join(dir, "missing.log")
	gotDir := BuildExplorerSelectCmdLine(missingFile)
	wantDir := `explorer.exe "` + dir + `"`
	if gotDir != wantDir {
		t.Fatalf("missing file fallback cmdline = %q, want %q", gotDir, wantDir)
	}
}

func TestMonitorAndRecoverNormalUserExit(t *testing.T) {
	now := time.Unix(1_700_000_000, 0)
	var mu sync.Mutex
	clock := func() time.Time {
		mu.Lock()
		defer mu.Unlock()
		return now
	}

	target := LaunchTarget{
		Path:    `C:\Users\Test\AppData\Local\Discord\app-1.0.9275\Discord.exe`,
		Version: "1.0.9275",
	}

	poll := 0
	closeCalls := 0
	launchCalls := 0

	err := MonitorAndRecover(context.Background(), target, RecoveryConfig{
		PollInterval:      time.Millisecond,
		StartupGrace:      2 * time.Second,
		EmptyChecksToExit: 3,
		Now:               clock,
	}, RecoveryHooks{
		InspectProcesses: func() (ProcessSnapshot, error) {
			poll++
			mu.Lock()
			now = now.Add(2 * time.Second)
			mu.Unlock()
			if poll <= 2 {
				return ProcessSnapshot{
					Discord: []RunningProcess{{PID: 100, ImagePath: target.Path}},
				}, nil
			}
			return ProcessSnapshot{}, nil
		},
		DiscoverDiscord: func() (LaunchTarget, error) { return target, nil },
		CloseDiscord: func(context.Context) error {
			closeCalls++
			return nil
		},
		LaunchDiscord: func(LaunchTarget) error {
			launchCalls++
			return nil
		},
	})
	if err != nil {
		t.Fatalf("MonitorAndRecover unexpected error: %v", err)
	}
	if closeCalls != 0 || launchCalls != 0 {
		t.Fatalf("expected 0 recoveries on normal user exit, got close=%d launch=%d", closeCalls, launchCalls)
	}
	if poll != 5 {
		t.Fatalf("expected 5 polls (2 active + 3 empty), got %d", poll)
	}
}

func TestMonitorAndRecoverUpdateExeTransition(t *testing.T) {
	now := time.Unix(1_700_000_000, 0)
	var mu sync.Mutex
	clock := func() time.Time {
		mu.Lock()
		defer mu.Unlock()
		return now
	}

	base := filepath.Join(t.TempDir(), "Discord")
	oldExe := filepath.Join(base, "app-1.0.9275", "Discord.exe")
	newExe := filepath.Join(base, "app-1.0.9276", "Discord.exe")
	updExe := filepath.Join(base, "Update.exe")
	for _, p := range []string{oldExe, newExe, updExe} {
		if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, []byte("bin"), 0o644); err != nil {
			t.Fatal(err)
		}
	}

	initial := LaunchTarget{Path: oldExe, Version: "1.0.9275"}
	updated := LaunchTarget{Path: newExe, Version: "1.0.9276"}

	poll := 0
	closeCalls := 0
	var launched []LaunchTarget
	var reasons []string

	err := MonitorAndRecover(context.Background(), initial, RecoveryConfig{
		PollInterval:      time.Millisecond,
		StartupGrace:      2 * time.Second,
		EmptyChecksToExit: 3,
		PostUpdateSettle:  3 * time.Second,
		MaxUpdateWait:     3 * time.Minute,
		RecoveryCooldown:  15 * time.Second,
		MaxRecoveries:     3,
		Now:               clock,
	}, RecoveryHooks{
		InspectProcesses: func() (ProcessSnapshot, error) {
			poll++
			mu.Lock()
			now = now.Add(time.Second)
			mu.Unlock()

			switch {
			case poll <= 2:
				return ProcessSnapshot{
					Discord: []RunningProcess{{PID: 100, ImagePath: oldExe}},
				}, nil
			case poll <= 8:
				// Update.exe running for 6 polls while Discord.exe is 0: Loom must NOT exit.
				return ProcessSnapshot{
					Updaters: []RunningProcess{{PID: 200, ImagePath: updExe}},
				}, nil
			case poll <= 12:
				// Update.exe finished, settle window elapses and new Discord.exe starts without proxy.
				return ProcessSnapshot{
					Discord: []RunningProcess{{PID: 300, ImagePath: newExe}},
				}, nil
			default:
				// After recovery, user quits Discord -> clean exit.
				return ProcessSnapshot{}, nil
			}
		},
		DiscoverDiscord: func() (LaunchTarget, error) { return updated, nil },
		CloseDiscord: func(context.Context) error {
			closeCalls++
			return nil
		},
		LaunchDiscord: func(t LaunchTarget) error {
			launched = append(launched, t)
			return nil
		},
		OnRecovered: func(reason string, oldT, newT LaunchTarget, attempt int) {
			reasons = append(reasons, reason)
		},
	})
	if err != nil {
		t.Fatalf("MonitorAndRecover unexpected error: %v", err)
	}
	if closeCalls != 1 || len(launched) != 1 {
		t.Fatalf("expected 1 recovery (close=1, launch=1), got close=%d launch=%d", closeCalls, len(launched))
	}
	if launched[0].Version != "1.0.9276" || !SameBinaryPath(launched[0].Path, newExe) {
		t.Fatalf("launched wrong target: %+v", launched[0])
	}
	if len(reasons) != 1 || !strings.HasPrefix(reasons[0], "update_") {
		t.Fatalf("expected update_* recovery reason, got %v", reasons)
	}
}

func TestMonitorAndRecoverAppPathChangeTurkishUnicode(t *testing.T) {
	now := time.Unix(1_700_000_000, 0)
	var mu sync.Mutex
	clock := func() time.Time {
		mu.Lock()
		defer mu.Unlock()
		return now
	}

	base := filepath.Join(t.TempDir(), "CİHAN_ŞĞÜÖÇ", "Discord")
	oldExe := filepath.Join(base, "app-1.0.9275", "Discord.exe")
	newExe := filepath.Join(base, "app-1.0.9276", "Discord.exe")
	for _, p := range []string{oldExe, newExe} {
		if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, []byte("bin"), 0o644); err != nil {
			t.Fatal(err)
		}
	}

	initial := LaunchTarget{Path: oldExe, Version: "1.0.9275"}
	updated := LaunchTarget{Path: newExe, Version: "1.0.9276"}

	poll := 0
	var launched []LaunchTarget
	var reasons []string

	err := MonitorAndRecover(context.Background(), initial, RecoveryConfig{
		PollInterval:      time.Millisecond,
		StartupGrace:      2 * time.Second,
		EmptyChecksToExit: 3,
		RecoveryCooldown:  15 * time.Second,
		MaxRecoveries:     3,
		Now:               clock,
	}, RecoveryHooks{
		InspectProcesses: func() (ProcessSnapshot, error) {
			poll++
			mu.Lock()
			now = now.Add(time.Second)
			mu.Unlock()

			switch {
			case poll == 1:
				return ProcessSnapshot{
					Discord: []RunningProcess{{PID: 111, ImagePath: oldExe}},
				}, nil
			case poll <= 3:
				// Process switched directly to app-1.0.9276 under Turkish username directory.
				return ProcessSnapshot{
					Discord: []RunningProcess{{PID: 222, ImagePath: newExe}},
				}, nil
			default:
				return ProcessSnapshot{}, nil
			}
		},
		DiscoverDiscord: func() (LaunchTarget, error) { return updated, nil },
		CloseDiscord:    func(context.Context) error { return nil },
		LaunchDiscord: func(t LaunchTarget) error {
			launched = append(launched, t)
			return nil
		},
		OnRecovered: func(reason string, oldT, newT LaunchTarget, attempt int) {
			reasons = append(reasons, reason)
		},
	})
	if err != nil {
		t.Fatalf("MonitorAndRecover unexpected error: %v", err)
	}
	if len(launched) != 1 || launched[0].Version != "1.0.9276" {
		t.Fatalf("expected relaunch of 1.0.9276, got %+v", launched)
	}
	if len(reasons) != 1 || reasons[0] != "app_path_changed" {
		t.Fatalf("expected reason app_path_changed, got %v", reasons)
	}
}

func TestMonitorAndRecoverCooldownAndMaxLimit(t *testing.T) {
	now := time.Unix(1_700_000_000, 0)
	var mu sync.Mutex
	clock := func() time.Time {
		mu.Lock()
		defer mu.Unlock()
		return now
	}

	var logBuf bytes.Buffer
	logger := slog.New(slog.NewTextHandler(&logBuf, &slog.HandlerOptions{Level: slog.LevelInfo}))

	base := t.TempDir()
	ver := 9275
	targetFor := func(v int) LaunchTarget {
		return LaunchTarget{
			Path:    filepath.Join(base, fmt.Sprintf("app-1.0.%d", v), "Discord.exe"),
			Version: fmt.Sprintf("1.0.%d", v),
		}
	}

	initial := targetFor(ver)
	diskVer := 9276
	poll := 0
	var launchTimes []time.Duration
	start := now

	err := MonitorAndRecover(context.Background(), initial, RecoveryConfig{
		PollInterval:      time.Millisecond,
		StartupGrace:      2 * time.Second,
		EmptyChecksToExit: 3,
		RecoveryCooldown:  15 * time.Second,
		MaxRecoveries:     3,
		Now:               clock,
	}, RecoveryHooks{
		Logger: logger,
		InspectProcesses: func() (ProcessSnapshot, error) {
			poll++
			mu.Lock()
			now = now.Add(time.Second)
			mu.Unlock()
			if poll <= 55 {
				// Continuously reports diskVer != currentTarget so trigger fires every poll.
				return ProcessSnapshot{
					Discord: []RunningProcess{{PID: uint32(1000 + poll), ImagePath: targetFor(diskVer).Path}},
				}, nil
			}
			return ProcessSnapshot{}, nil
		},
		DiscoverDiscord: func() (LaunchTarget, error) {
			return targetFor(diskVer), nil
		},
		CloseDiscord: func(context.Context) error { return nil },
		LaunchDiscord: func(t LaunchTarget) error {
			launchTimes = append(launchTimes, now.Sub(start))
			diskVer++
			return nil
		},
	})
	if err != nil {
		t.Fatalf("MonitorAndRecover unexpected error: %v", err)
	}
	if len(launchTimes) != 3 {
		t.Fatalf("expected exactly 3 bounded recoveries, got %d (%v)", len(launchTimes), launchTimes)
	}
	for i := 1; i < len(launchTimes); i++ {
		if delta := launchTimes[i] - launchTimes[i-1]; delta < 15*time.Second {
			t.Fatalf("recovery cooldown violated between attempt %d and %d: %v < 15s", i, i+1, delta)
		}
	}
	if !strings.Contains(logBuf.String(), "otomatik toparlama ust sinirina ulasildi") {
		t.Fatalf("expected max limit WARN log, got:\n%s", logBuf.String())
	}
}

func TestMonitorAndRecoverUpdateStuckTimeout(t *testing.T) {
	now := time.Unix(1_700_000_000, 0)
	var mu sync.Mutex
	clock := func() time.Time {
		mu.Lock()
		defer mu.Unlock()
		return now
	}

	var logBuf bytes.Buffer
	logger := slog.New(slog.NewTextHandler(&logBuf, &slog.HandlerOptions{Level: slog.LevelInfo}))

	base := filepath.Join(t.TempDir(), "Discord")
	updExe := filepath.Join(base, "Update.exe")
	target := LaunchTarget{
		Path:    filepath.Join(base, "app-1.0.9275", "Discord.exe"),
		Version: "1.0.9275",
	}

	polls := 0
	launchCalls := 0
	err := MonitorAndRecover(context.Background(), target, RecoveryConfig{
		PollInterval:      time.Millisecond,
		StartupGrace:      2 * time.Second,
		EmptyChecksToExit: 3,
		MaxUpdateWait:     3 * time.Minute,
		Now:               clock,
	}, RecoveryHooks{
		Logger: logger,
		InspectProcesses: func() (ProcessSnapshot, error) {
			polls++
			mu.Lock()
			now = now.Add(30 * time.Second)
			mu.Unlock()
			return ProcessSnapshot{
				Updaters: []RunningProcess{{PID: 555, ImagePath: updExe}},
			}, nil
		},
		LaunchDiscord: func(LaunchTarget) error {
			launchCalls++
			return nil
		},
	})
	if err != nil {
		t.Fatalf("MonitorAndRecover unexpected error: %v", err)
	}
	if launchCalls != 0 {
		t.Fatalf("expected 0 launches when Update.exe times out with no Discord.exe, got %d", launchCalls)
	}
	if polls < 6 || polls > 10 {
		t.Fatalf("expected timeout around 3m (~7 polls of 30s), got %d polls", polls)
	}
	if !strings.Contains(logBuf.String(), "Update.exe guvenlik zaman asimi asildi") {
		t.Fatalf("expected timeout WARN log, got:\n%s", logBuf.String())
	}
}

func TestTurkishAnilCihanAndShort83PathMatching(t *testing.T) {
	root := t.TempDir()
	userDirs := []string{
		filepath.Join(root, "Anıl", "AppData", "Local", "Discord"),
		filepath.Join(root, "CİHAN_ŞĞÜÖÇ", "AppData", "Local", "Discord"),
	}

	for _, base := range userDirs {
		updPath := filepath.Join(base, "Update.exe")
		appExe := filepath.Join(base, "app-1.0.9269", "Discord.exe")
		nestedUpd := filepath.Join(base, "app-1.0.9269", "Update.exe")
		for _, p := range []string{updPath, appExe, nestedUpd} {
			if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(p, []byte("bin"), 0o644); err != nil {
				t.Fatal(err)
			}
		}

		if !isPathInDir(updPath, base) {
			t.Fatalf("isPathInDir failed for direct updater %q in %q", updPath, base)
		}
		if !isPathInDir(nestedUpd, base) {
			t.Fatalf("isPathInDir failed for nested path %q in %q", nestedUpd, base)
		}
		if !SameBinaryPath(appExe, filepath.Join(base, "app-1.0.9269", ".", "discord.exe")) {
			t.Fatalf("SameBinaryPath failed for case/clean variant of %q", appExe)
		}

		// Test Windows 8.3 short path vs long Unicode path if volume generates 8.3 aliases.
		if ptr, err := syscall.UTF16PtrFromString(appExe); err == nil {
			buf := make([]uint16, 1024)
			r1, _, _ := procGetShortPathNameW.Call(
				uintptr(unsafe.Pointer(ptr)),
				uintptr(unsafe.Pointer(&buf[0])),
				uintptr(len(buf)),
			)
			if r1 > 0 && int(r1) < len(buf) {
				shortExe := syscall.UTF16ToString(buf[:r1])
				if !SameBinaryPath(shortExe, appExe) {
					t.Fatalf("SameBinaryPath failed for 8.3 short=%q long=%q", shortExe, appExe)
				}
				if !isPathInDir(shortExe, base) {
					t.Fatalf("isPathInDir failed for 8.3 short=%q in %q", shortExe, base)
				}
			}
		}
	}
}

func TestInspectProcessesOpenProcessAccessDeniedFallback(t *testing.T) {
	entries := []processEntryInfo{
		{PID: 4100, ParentPID: 100, ExeName: "Discord.exe"},
		{PID: 4101, ParentPID: 4100, ExeName: "Update.exe"},
		{PID: 9999, ParentPID: 50, ExeName: "Update.exe"}, // Unrelated non-Discord updater with denied query.
	}

	snap := inspectProcessesFromEntries(`C:\Users\Anıl\AppData\Local\Discord`, entries, func(uint32) string {
		// Simulate OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION) / QueryFullProcessImageNameW access denied.
		return ""
	})

	if len(snap.Discord) != 1 || snap.Discord[0].PID != 4100 || !snap.Discord[0].PathUnknown {
		t.Fatalf("expected Discord.exe PID 4100 preserved with PathUnknown=true, got %+v", snap.Discord)
	}
	if len(snap.Updaters) != 1 || snap.Updaters[0].PID != 4101 || !snap.Updaters[0].PathUnknown {
		t.Fatalf("expected only child Update.exe PID 4101 preserved, got %+v", snap.Updaters)
	}

	// Verify MonitorAndRecover keeps Loom alive while PathUnknown Discord.exe is present and logs one WARN.
	now := time.Unix(1_700_000_000, 0)
	var mu sync.Mutex
	clock := func() time.Time {
		mu.Lock()
		defer mu.Unlock()
		return now
	}
	var logBuf bytes.Buffer
	logger := slog.New(slog.NewTextHandler(&logBuf, &slog.HandlerOptions{Level: slog.LevelInfo}))

	poll := 0
	err := MonitorAndRecover(context.Background(), LaunchTarget{
		Path:    `C:\Users\Anıl\AppData\Local\Discord\app-1.0.9269\Discord.exe`,
		Version: "1.0.9269",
	}, RecoveryConfig{
		PollInterval:      time.Millisecond,
		StartupGrace:      2 * time.Second,
		EmptyChecksToExit: 3,
		PostUpdateSettle:  3 * time.Second,
		Now:               clock,
	}, RecoveryHooks{
		Logger: logger,
		InspectProcesses: func() (ProcessSnapshot, error) {
			poll++
			mu.Lock()
			now = now.Add(2 * time.Second)
			mu.Unlock()
			if poll <= 5 {
				return snap, nil
			}
			return ProcessSnapshot{}, nil
		},
	})
	if err != nil {
		t.Fatalf("MonitorAndRecover unexpected error: %v", err)
	}
	// 5 active polls + 2 Update.exe post-update settle polls (3s at 2s step) + 3 empty polls = 10.
	if poll != 10 {
		t.Fatalf("expected 10 polls (5 active + 2 settle + 3 empty), got %d", poll)
	}
	logs := logBuf.String()
	if got := strings.Count(logs, "path_unknown=true"); got != 1 {
		t.Fatalf("expected single path_unknown=true WARN, got %d\nlogs:\n%s", got, logs)
	}
}

func TestBuildLaunchEnvProxyVars(t *testing.T) {
	base := []string{
		"PATH=C:\\Windows\\System32",
		"http_proxy=http://10.0.0.1:8888",
		"HTTPS_PROXY=http://old:9999",
		"ALL_PROXY=socks5://old:1080",
		"NO_PROXY=*",
		"LOCALAPPDATA=C:\\Users\\Anıl\\AppData\\Local",
	}

	got := BuildLaunchEnv(base, "127.0.0.1:54321")
	kv := make(map[string]string, len(got))
	for _, entry := range got {
		k, v, ok := strings.Cut(entry, "=")
		if !ok {
			t.Fatalf("malformed env entry %q", entry)
		}
		kv[k] = v
	}

	if kv["PATH"] != `C:\Windows\System32` || kv["LOCALAPPDATA"] != `C:\Users\Anıl\AppData\Local` {
		t.Fatalf("base env vars lost: %+v", kv)
	}
	if kv["HTTP_PROXY"] != "http://127.0.0.1:54321" {
		t.Fatalf("HTTP_PROXY = %q", kv["HTTP_PROXY"])
	}
	if kv["HTTPS_PROXY"] != "http://127.0.0.1:54321" {
		t.Fatalf("HTTPS_PROXY = %q", kv["HTTPS_PROXY"])
	}
	if kv["ALL_PROXY"] != "http://127.0.0.1:54321" {
		t.Fatalf("ALL_PROXY = %q", kv["ALL_PROXY"])
	}
	if kv["NO_PROXY"] != "localhost,127.0.0.1" {
		t.Fatalf("NO_PROXY = %q", kv["NO_PROXY"])
	}
	if _, exists := kv["http_proxy"]; exists {
		t.Fatalf("stale lowercase http_proxy should be stripped")
	}
}
