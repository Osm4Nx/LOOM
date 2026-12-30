//go:build windows

package launcher

import (
	"context"
	"log/slog"
	"path/filepath"
	"time"
)

const (
	defaultPollInterval      = 2 * time.Second
	defaultStartupGrace      = 30 * time.Second
	defaultEmptyChecksToExit = 3
	defaultMaxUpdateWait     = 3 * time.Minute
	defaultPostUpdateSettle  = 3 * time.Second
	defaultMaxRecoveries     = 3
	defaultRecoveryCooldown  = 15 * time.Second
)

// RecoveryConfig configures update detection and bounded post-update recovery.
type RecoveryConfig struct {
	PollInterval      time.Duration
	StartupGrace      time.Duration
	EmptyChecksToExit int
	MaxUpdateWait     time.Duration
	PostUpdateSettle  time.Duration
	MaxRecoveries     int
	RecoveryCooldown  time.Duration
	Now               func() time.Time
}

// RecoveryHooks supplies external process/launch dependencies so tests can run deterministically.
type RecoveryHooks struct {
	InspectProcesses func() (ProcessSnapshot, error)
	DiscoverDiscord  func() (LaunchTarget, error)
	CloseDiscord     func(context.Context) error
	LaunchDiscord    func(LaunchTarget) error
	OnRecovered      func(reason string, oldTarget, newTarget LaunchTarget, attempt int)
	Logger           *slog.Logger
}

// MonitorAndRecoverDiscord watches Discord.exe and Update.exe, keeps the existing proxy
// alive across self-updates, relaunches newly updated Discord versions with proxy flags,
// and exits cleanly when the user quits Discord.
func MonitorAndRecoverDiscord(ctx context.Context, discordDir string, initialTarget LaunchTarget, proxyAddr string, cfg RecoveryConfig, logger *slog.Logger, onRecovered func(reason string, oldTarget, newTarget LaunchTarget, attempt int)) error {
	return MonitorAndRecover(ctx, initialTarget, cfg, RecoveryHooks{
		InspectProcesses: func() (ProcessSnapshot, error) {
			return InspectDiscordProcesses(discordDir)
		},
		DiscoverDiscord: func() (LaunchTarget, error) {
			return FindDiscordBinary(discordDir)
		},
		CloseDiscord: func(c context.Context) error {
			return CloseExistingDiscord(c, discordDir, 5*time.Second)
		},
		LaunchDiscord: func(t LaunchTarget) error {
			_, err := LaunchDiscordWithExitHook(t, proxyAddr, func(pid int, exitCode int, waitErr error) {
				if logger != nil {
					logger.Info("Discord alt sureci sonlandi",
						"pid", pid,
						"exit_code", exitCode,
						"target", t.Path,
						"err", waitErr,
					)
				}
			})
			return err
		},
		OnRecovered: onRecovered,
		Logger:      logger,
	})
}

// MonitorAndRecover runs the post-update detection and auto-recovery state machine.
func MonitorAndRecover(ctx context.Context, initialTarget LaunchTarget, cfg RecoveryConfig, hooks RecoveryHooks) error {
	pollInterval := cfg.PollInterval
	if pollInterval <= 0 {
		pollInterval = defaultPollInterval
	}
	startupGrace := cfg.StartupGrace
	if startupGrace < 0 {
		startupGrace = defaultStartupGrace
	} else if startupGrace == 0 {
		startupGrace = defaultStartupGrace
	}
	emptyExit := cfg.EmptyChecksToExit
	if emptyExit <= 0 {
		emptyExit = defaultEmptyChecksToExit
	}
	maxUpdateWait := cfg.MaxUpdateWait
	if maxUpdateWait <= 0 {
		maxUpdateWait = defaultMaxUpdateWait
	}
	postUpdateSettle := cfg.PostUpdateSettle
	if postUpdateSettle <= 0 {
		postUpdateSettle = defaultPostUpdateSettle
	}
	maxRecoveries := cfg.MaxRecoveries
	if maxRecoveries <= 0 {
		maxRecoveries = defaultMaxRecoveries
	}
	recoveryCooldown := cfg.RecoveryCooldown
	if recoveryCooldown <= 0 {
		recoveryCooldown = defaultRecoveryCooldown
	}
	nowFn := cfg.Now
	if nowFn == nil {
		nowFn = time.Now
	}

	logInfo := func(msg string, args ...any) {
		if hooks.Logger != nil {
			hooks.Logger.Info(msg, args...)
		}
	}
	logWarn := func(msg string, args ...any) {
		if hooks.Logger != nil {
			hooks.Logger.Warn(msg, args...)
		}
	}

	currentTarget := initialTarget
	startTime := nowFn()
	emptyChecks := 0
	updating := false
	updateStartedAt := time.Time{}
	sawDiscordDrop := false
	preUpdatePIDs := make(map[uint32]struct{})
	lastDiscordPIDs := make(map[uint32]struct{})

	settling := false
	settleStartedAt := time.Time{}

	recoveries := 0
	lastRecoveryAt := time.Time{}
	limitWarned := false
	warnedPathUnknown := false

	attemptRecovery := func(reason string, nowTime time.Time) {
		if recoveries >= maxRecoveries {
			if !limitWarned {
				logWarn("otomatik toparlama ust sinirina ulasildi",
					"neden", reason,
					"max_recoveries", maxRecoveries,
				)
				limitWarned = true
			}
			return
		}
		if !lastRecoveryAt.IsZero() && nowTime.Sub(lastRecoveryAt) < recoveryCooldown {
			return
		}

		recoveries++
		attempt := recoveries
		lastRecoveryAt = nowTime
		oldTarget := currentTarget

		logInfo("Discord guncelleme sonrasi otomatik toparlama baslatiliyor",
			"neden", reason,
			"eski_surum", targetVersionLabel(oldTarget),
			"deneme_no", attempt,
		)

		if hooks.CloseDiscord != nil {
			if err := hooks.CloseDiscord(ctx); err != nil {
				logWarn("toparlama sirasinda mevcut Discord kapatilamadi", "err", err, "deneme_no", attempt)
			}
		}

		if hooks.DiscoverDiscord == nil || hooks.LaunchDiscord == nil {
			logWarn("toparlama kancalari eksik", "deneme_no", attempt)
			return
		}

		newTarget, err := hooks.DiscoverDiscord()
		if err != nil {
			logWarn("toparlama sirasinda Discord ikilisi bulunamadi", "err", err, "deneme_no", attempt)
			return
		}

		if err := hooks.LaunchDiscord(newTarget); err != nil {
			logWarn("toparlama sirasinda yeni Discord baslatilamadi",
				"err", err,
				"yeni_surum", targetVersionLabel(newTarget),
				"deneme_no", attempt,
			)
			return
		}

		currentTarget = newTarget
		emptyChecks = 0
		updating = false
		settling = false
		sawDiscordDrop = false
		startTime = nowTime
		lastDiscordPIDs = make(map[uint32]struct{})
		preUpdatePIDs = make(map[uint32]struct{})

		logInfo("Discord otomatik toparlama tamamlandi",
			"neden", reason,
			"eski_surum", targetVersionLabel(oldTarget),
			"yeni_surum", targetVersionLabel(newTarget),
			"yeni_yol", newTarget.Path,
			"deneme_no", attempt,
		)

		if hooks.OnRecovered != nil {
			hooks.OnRecovered(reason, oldTarget, newTarget, attempt)
		}
	}

	for {
		timer := time.NewTimer(pollInterval)
		select {
		case <-ctx.Done():
			timer.Stop()
			return ctx.Err()
		case <-timer.C:
		}

		nowTime := nowFn()
		snap, err := hooks.InspectProcesses()
		if err != nil {
			return err
		}

		if !warnedPathUnknown {
			for _, p := range snap.Discord {
				if p.PathUnknown {
					warnedPathUnknown = true
					logWarn("Discord surec yolu okunamadi, surec aktif sayiliyor",
						"path_unknown", true,
						"process", "Discord.exe",
						"pid", p.PID,
					)
					break
				}
			}
			if !warnedPathUnknown {
				for _, p := range snap.Updaters {
					if p.PathUnknown {
						warnedPathUnknown = true
						logWarn("Discord Update.exe yolu okunamadi, surec aktif sayiliyor",
							"path_unknown", true,
							"process", "Update.exe",
							"pid", p.PID,
						)
						break
					}
				}
			}
		}

		if len(snap.Updaters) > 0 {
			emptyChecks = 0
			settling = false
			if !updating {
				updating = true
				updateStartedAt = nowTime
				sawDiscordDrop = len(snap.Discord) == 0
				preUpdatePIDs = pidSet(lastDiscordPIDs, snap.Discord)
				logInfo("Discord Update.exe algilandi, guncelleme bekleniyor",
					"updater_count", len(snap.Updaters),
					"mevcut_surum", targetVersionLabel(currentTarget),
				)
			} else if len(snap.Discord) == 0 {
				sawDiscordDrop = true
			}

			if nowTime.Sub(updateStartedAt) >= maxUpdateWait {
				logWarn("Update.exe guvenlik zaman asimi asildi",
					"elapsed", nowTime.Sub(updateStartedAt).Round(time.Second),
					"discord_count", len(snap.Discord),
				)
				if len(snap.Discord) == 0 {
					return nil
				}
				updating = false
			} else {
				updatePIDSet(&lastDiscordPIDs, snap.Discord)
				continue
			}
		}

		if updating {
			updating = false
			settling = true
			settleStartedAt = nowTime
			if len(snap.Discord) == 0 {
				sawDiscordDrop = true
			}
			logInfo("Update.exe sonlandi, yeni surecler icin pencere bekleniyor",
				"settle_ms", postUpdateSettle.Milliseconds(),
			)
		}

		if settling {
			if len(snap.Discord) == 0 {
				sawDiscordDrop = true
			}
			if nowTime.Sub(settleStartedAt) < postUpdateSettle {
				emptyChecks = 0
				updatePIDSet(&lastDiscordPIDs, snap.Discord)
				continue
			}
			settling = false

			if mismatchPath := findMismatchedDiscordPath(snap.Discord, currentTarget); mismatchPath != "" {
				attemptRecovery("update_app_path_changed", nowTime)
				continue
			}
			if len(snap.Discord) > 0 && (sawDiscordDrop || disjointPIDs(preUpdatePIDs, snap.Discord)) {
				attemptRecovery("update_restarted_discord", nowTime)
				continue
			}
			if len(snap.Discord) == 0 && hooks.DiscoverDiscord != nil {
				if discovered, discErr := hooks.DiscoverDiscord(); discErr == nil && discovered.Path != "" && !SameBinaryPath(discovered.Path, currentTarget.Path) {
					attemptRecovery("update_new_disk_version", nowTime)
					continue
				}
			}
		}

		updatePIDSet(&lastDiscordPIDs, snap.Discord)

		if len(snap.Discord) > 0 {
			emptyChecks = 0
			if mismatchPath := findMismatchedDiscordPath(snap.Discord, currentTarget); mismatchPath != "" {
				attemptRecovery("app_path_changed", nowTime)
			}
			continue
		}

		if nowTime.Sub(startTime) < startupGrace {
			emptyChecks = 0
			continue
		}

		emptyChecks++
		if emptyChecks >= emptyExit {
			return nil
		}
	}
}

func findMismatchedDiscordPath(procs []RunningProcess, currentTarget LaunchTarget) string {
	for _, p := range procs {
		if p.ImagePath == "" || !isAppDiscordPath(p.ImagePath) {
			continue
		}
		if !SameBinaryPath(p.ImagePath, currentTarget.Path) {
			return p.ImagePath
		}
	}
	return ""
}

func targetVersionLabel(t LaunchTarget) string {
	if t.Version != "" {
		return t.Version
	}
	if t.Path != "" {
		return filepath.Base(filepath.Dir(t.Path))
	}
	return "unknown"
}

func pidSet(existing map[uint32]struct{}, current []RunningProcess) map[uint32]struct{} {
	out := make(map[uint32]struct{}, len(existing)+len(current))
	for k := range existing {
		out[k] = struct{}{}
	}
	for _, p := range current {
		out[p.PID] = struct{}{}
	}
	return out
}

func updatePIDSet(dst *map[uint32]struct{}, current []RunningProcess) {
	m := make(map[uint32]struct{}, len(current))
	for _, p := range current {
		m[p.PID] = struct{}{}
	}
	*dst = m
}

func disjointPIDs(before map[uint32]struct{}, current []RunningProcess) bool {
	if len(before) == 0 || len(current) == 0 {
		return false
	}
	for _, p := range current {
		if _, ok := before[p.PID]; ok {
			return false
		}
	}
	return true
}

// MonitorConfig controls the process-tree polling state machine.
type MonitorConfig struct {
	PollInterval      time.Duration
	StartupGrace      time.Duration
	EmptyChecksToExit int
	Now               func() time.Time
}

func (c MonitorConfig) withDefaults() MonitorConfig {
	if c.PollInterval <= 0 {
		c.PollInterval = defaultPollInterval
	}
	if c.StartupGrace <= 0 {
		c.StartupGrace = defaultStartupGrace
	}
	if c.EmptyChecksToExit <= 0 {
		c.EmptyChecksToExit = defaultEmptyChecksToExit
	}
	if c.Now == nil {
		c.Now = time.Now
	}
	return c
}

// MonitorDiscord blocks until Discord.exe and Discord's Update.exe have exited
// for EmptyChecksToExit consecutive polls (after StartupGrace), or until ctx is cancelled.
func MonitorDiscord(ctx context.Context, discordDir string, cfg MonitorConfig) error {
	return MonitorLifecycle(ctx, cfg, func() (bool, error) {
		discordPIDs, updaterPIDs, err := FindDiscordProcesses(discordDir)
		if err != nil {
			return false, err
		}
		return len(discordPIDs) > 0 || len(updaterPIDs) > 0, nil
	})
}

// MonitorLifecycle runs the pure state machine over scan() so tests can verify
// startup grace, update gap recovery, and consecutive-empty debounce deterministically.
func MonitorLifecycle(ctx context.Context, cfg MonitorConfig, scan func() (active bool, err error)) error {
	cfg = cfg.withDefaults()
	startedAt := cfg.Now()
	seenActive := false
	consecutiveEmpty := 0

	ticker := time.NewTicker(cfg.PollInterval)
	defer ticker.Stop()

	for {
		active, err := scan()
		if err == nil {
			if active {
				seenActive = true
				consecutiveEmpty = 0
			} else if seenActive || cfg.Now().Sub(startedAt) >= cfg.StartupGrace {
				consecutiveEmpty++
				if consecutiveEmpty >= cfg.EmptyChecksToExit {
					return nil
				}
			}
		}

		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-ticker.C:
		}
	}
}
