//go:build windows

package launcher

import (
	"context"
	"log/slog"
	"path/filepath"
	"time"
)

const (
	defaultPollInterval          = 2 * time.Second
	defaultStartupGrace          = 30 * time.Second
	defaultEmptyChecksToExit     = 3
	defaultMaxUpdateWait         = 3 * time.Minute
	defaultPostUpdateSettle      = 3 * time.Second
	defaultMaxRecoveries         = 3
	defaultRecoveryCooldown      = 15 * time.Second
	defaultPhoenixFallbackWindow = 8 * time.Second
)

// RecoveryConfig configures update detection and bounded post-update recovery.
type RecoveryConfig struct {
	PollInterval          time.Duration
	StartupGrace          time.Duration
	EmptyChecksToExit     int
	MaxUpdateWait         time.Duration
	PostUpdateSettle      time.Duration
	MaxRecoveries         int
	RecoveryCooldown      time.Duration
	PhoenixFallbackWindow time.Duration
	Now                   func() time.Time
}

// EarlyExitEvent reports an unexpectedly fast process exit of the launched Discord target.
type EarlyExitEvent struct {
	Target   LaunchTarget
	ExitCode int
	Err      error
	Elapsed  time.Duration
}

// RecoveryHooks supplies external process/launch dependencies so tests can run deterministically.
type RecoveryHooks struct {
	InspectProcesses     func() (ProcessSnapshot, error)
	InspectWindows       func() (WindowStats, error)
	ReadDistribution     func() string
	DiscoverDiscord      func() (LaunchTarget, error)
	DiscoverForSwitch    func() (LaunchTarget, error)
	DiscoverClassic      func() (LaunchTarget, error)
	CloseDiscord         func(context.Context) error
	LaunchDiscord        func(LaunchTarget) error
	OnRecovered          func(reason string, oldTarget, newTarget LaunchTarget, attempt int)
	AllowPhoenixFallback bool
	EarlyExit            <-chan EarlyExitEvent
	Logger               *slog.Logger
}

// MonitorAndRecoverDiscord watches Discord.exe and Update.exe, keeps the existing proxy
// alive across self-updates, relaunches newly updated Discord versions with proxy flags,
// and exits cleanly when the user quits Discord.
func MonitorAndRecoverDiscord(ctx context.Context, discordDir string, initialTarget LaunchTarget, proxyAddr string, cfg RecoveryConfig, logger *slog.Logger, onRecovered func(reason string, oldTarget, newTarget LaunchTarget, attempt int)) error {
	return MonitorAndRecoverDiscordWithPref(ctx, discordDir, initialTarget, ClientAuto, proxyAddr, cfg, logger, nil, onRecovered)
}

// MonitorAndRecoverDiscordWithPref watches Discord.exe and Discord updaters while honoring
// clientPref, automatically handling live Electron <-> Phoenix distribution switches and
// falling back to classic Electron if Phoenix exits quickly with an error in ClientAuto mode.
func MonitorAndRecoverDiscordWithPref(
	ctx context.Context,
	discordDir string,
	initialTarget LaunchTarget,
	clientPref ClientPreference,
	proxyAddr string,
	cfg RecoveryConfig,
	logger *slog.Logger,
	earlyExit <-chan EarlyExitEvent,
	onRecovered func(reason string, oldTarget, newTarget LaunchTarget, attempt int),
) error {
	mergedExit := make(chan EarlyExitEvent, 4)
	if earlyExit != nil {
		go func() {
			for {
				select {
				case <-ctx.Done():
					return
				case ev, ok := <-earlyExit:
					if !ok {
						return
					}
					select {
					case mergedExit <- ev:
					default:
					}
				}
			}
		}()
	}

	return MonitorAndRecover(ctx, initialTarget, cfg, RecoveryHooks{
		InspectProcesses: func() (ProcessSnapshot, error) {
			return InspectDiscordProcesses(discordDir)
		},
		InspectWindows: func() (WindowStats, error) {
			return InspectDiscordWindows(discordDir)
		},
		ReadDistribution: func() string {
			return ReadLauncherDistribution(discordDir)
		},
		DiscoverDiscord: func() (LaunchTarget, error) {
			return FindDiscordTarget(discordDir, clientPref)
		},
		DiscoverForSwitch: func() (LaunchTarget, error) {
			return FindDiscordTarget(discordDir, ClientAuto)
		},
		DiscoverClassic: func() (LaunchTarget, error) {
			return FindDiscordTarget(discordDir, ClientPreferClassic)
		},
		CloseDiscord: func(c context.Context) error {
			return CloseExistingDiscord(c, discordDir, 5*time.Second)
		},
		LaunchDiscord: func(t LaunchTarget) error {
			launchedAt := time.Now()
			_, err := LaunchDiscordWithExitHook(t, proxyAddr, func(pid int, exitCode int, waitErr error) {
				if logger != nil {
					logger.Info("Discord alt sureci sonlandi",
						"client", t.ClientKind,
						"pid", pid,
						"exit_code", exitCode,
						"target", t.Path,
						"err", waitErr,
					)
				}
				select {
				case mergedExit <- EarlyExitEvent{
					Target:   t,
					ExitCode: exitCode,
					Err:      waitErr,
					Elapsed:  time.Since(launchedAt),
				}:
				default:
				}
			})
			return err
		},
		OnRecovered:          onRecovered,
		AllowPhoenixFallback: clientPref == ClientAuto,
		EarlyExit:            mergedExit,
		Logger:               logger,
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
	phoenixFallbackWindow := cfg.PhoenixFallbackWindow
	if phoenixFallbackWindow <= 0 {
		phoenixFallbackWindow = defaultPhoenixFallbackWindow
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

	lastDist := ""
	if hooks.ReadDistribution != nil {
		lastDist = hooks.ReadDistribution()
	}

	settling := false
	settleStartedAt := time.Time{}

	recoveries := 0
	lastRecoveryAt := time.Time{}
	limitWarned := false
	warnedPathUnknown := false
	phoenixFallbackDone := false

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
		if reason != "distribution_switched" && !lastRecoveryAt.IsZero() && nowTime.Sub(lastRecoveryAt) < recoveryCooldown {
			return
		}

		discoverFn := hooks.DiscoverDiscord
		if (reason == "distribution_switched" || reason == "client_switch") && hooks.DiscoverForSwitch != nil {
			discoverFn = hooks.DiscoverForSwitch
		}

		if reason == "distribution_switched" {
			if discoverFn == nil || hooks.LaunchDiscord == nil {
				logWarn("toparlama kancalari eksik", "neden", reason)
				return
			}
			peekTarget, err := discoverFn()
			if err != nil {
				logWarn("dagitim degisimi sonrasi Discord ikilisi bulunamadi", "err", err)
				return
			}
			if SameBinaryPath(peekTarget.Path, currentTarget.Path) {
				currentTarget = peekTarget
				return
			}
		}

		recoveries++
		attempt := recoveries
		lastRecoveryAt = nowTime
		oldTarget := currentTarget

		logInfo("Discord guncelleme sonrasi otomatik toparlama baslatiliyor",
			"neden", reason,
			"eski_istemci", oldTarget.ClientKind,
			"eski_surum", targetVersionLabel(oldTarget),
			"deneme_no", attempt,
		)

		if hooks.CloseDiscord != nil {
			if err := hooks.CloseDiscord(ctx); err != nil {
				logWarn("toparlama sirasinda mevcut Discord kapatilamadi", "err", err, "deneme_no", attempt)
			}
		}

		if discoverFn == nil || hooks.LaunchDiscord == nil {
			logWarn("toparlama kancalari eksik", "deneme_no", attempt)
			return
		}

		newTarget, err := discoverFn()
		if err != nil {
			logWarn("toparlama sirasinda Discord ikilisi bulunamadi", "err", err, "deneme_no", attempt)
			return
		}

		if err := hooks.LaunchDiscord(newTarget); err != nil {
			logWarn("toparlama sirasinda yeni Discord baslatilamadi",
				"err", err,
				"yeni_istemci", newTarget.ClientKind,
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
		if hooks.ReadDistribution != nil {
			if d := hooks.ReadDistribution(); d != "" {
				lastDist = d
			}
		}

		logInfo("Discord otomatik toparlama tamamlandi",
			"neden", reason,
			"eski_istemci", oldTarget.ClientKind,
			"yeni_istemci", newTarget.ClientKind,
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
		case ev, ok := <-hooks.EarlyExit:
			timer.Stop()
			if !ok {
				hooks.EarlyExit = nil
				continue
			}
			if shouldTriggerPhoenixFallback(hooks, phoenixFallbackDone, currentTarget, ev, phoenixFallbackWindow) {
				phoenixFallbackDone = true
				logWarn("Phoenix erken ve hatali sonlandi, klasik Electron istemcisine dusuluyor",
					"exit_code", ev.ExitCode,
					"elapsed_ms", ev.Elapsed.Milliseconds(),
					"target", ev.Target.Path,
					"err", ev.Err,
				)
				if hooks.DiscoverClassic != nil && hooks.LaunchDiscord != nil {
					classicTarget, discErr := hooks.DiscoverClassic()
					if discErr != nil {
						logWarn("klasik Electron istemcisi bulunamadi", "err", discErr)
					} else {
						if hooks.CloseDiscord != nil {
							_ = hooks.CloseDiscord(ctx)
						}
						if launchErr := hooks.LaunchDiscord(classicTarget); launchErr != nil {
							logWarn("klasik Electron istemcisi baslatilamadi", "err", launchErr)
						} else {
							nowFallback := nowFn()
							oldTarget := currentTarget
							currentTarget = classicTarget
							emptyChecks = 0
							updating = false
							settling = false
							sawDiscordDrop = false
							startTime = nowFallback
							lastDiscordPIDs = make(map[uint32]struct{})
							preUpdatePIDs = make(map[uint32]struct{})
							if hooks.ReadDistribution != nil {
								if d := hooks.ReadDistribution(); d != "" {
									lastDist = d
								}
							}
							recoveries++
							lastRecoveryAt = nowFallback
							logInfo("klasik Electron istemcisine dusus tamamlandi",
								"eski_istemci", oldTarget.ClientKind,
								"yeni_istemci", classicTarget.ClientKind,
								"yeni_surum", targetVersionLabel(classicTarget),
								"yeni_yol", classicTarget.Path,
							)
							if hooks.OnRecovered != nil {
								hooks.OnRecovered("phoenix_early_exit_fallback", oldTarget, classicTarget, recoveries)
							}
						}
					}
				}
			}
			continue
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
				reason := "update_app_path_changed"
				if mk := discordClientKindFromPath(mismatchPath); mk != "" && currentTarget.ClientKind != "" && mk != currentTarget.ClientKind {
					reason = "client_switch"
				}
				attemptRecovery(reason, nowTime)
				continue
			}
			if len(snap.Discord) > 0 && (sawDiscordDrop || disjointPIDs(preUpdatePIDs, snap.Discord)) {
				attemptRecovery("update_restarted_discord", nowTime)
				continue
			}
			if len(snap.Discord) == 0 {
				discoverSwitch := hooks.DiscoverForSwitch
				if discoverSwitch == nil {
					discoverSwitch = hooks.DiscoverDiscord
				}
				if discoverSwitch != nil {
					if discovered, discErr := discoverSwitch(); discErr == nil && discovered.Path != "" && !SameBinaryPath(discovered.Path, currentTarget.Path) {
						reason := "update_new_disk_version"
						if discovered.ClientKind != "" && currentTarget.ClientKind != "" && discovered.ClientKind != currentTarget.ClientKind {
							reason = "client_switch"
						}
						attemptRecovery(reason, nowTime)
						continue
					}
				}
			}
		}

		if hooks.ReadDistribution != nil {
			curDist := hooks.ReadDistribution()
			if curDist != "" && curDist != lastDist {
				prevDist := lastDist
				lastDist = curDist
				logInfo("Discord istemci dagitim degisikligi algilandi",
					"old_dist", prevDist,
					"new_dist", curDist,
				)
				attemptRecovery("distribution_switched", nowTime)
				continue
			}
		}

		updatePIDSet(&lastDiscordPIDs, snap.Discord)

		if len(snap.Discord) > 0 {
			emptyChecks = 0
			if mismatchPath := findMismatchedDiscordPath(snap.Discord, currentTarget); mismatchPath != "" {
				reason := "app_path_changed"
				if mk := discordClientKindFromPath(mismatchPath); mk != "" && currentTarget.ClientKind != "" && mk != currentTarget.ClientKind {
					reason = "client_switch"
				}
				attemptRecovery(reason, nowTime)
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

func shouldTriggerPhoenixFallback(
	hooks RecoveryHooks,
	alreadyDone bool,
	currentTarget LaunchTarget,
	ev EarlyExitEvent,
	window time.Duration,
) bool {
	if !hooks.AllowPhoenixFallback || alreadyDone {
		return false
	}
	if !currentTarget.IsPhoenix() || !ev.Target.IsPhoenix() {
		return false
	}
	if ev.ExitCode == 0 && ev.Err == nil {
		return false
	}
	if ev.Elapsed >= window {
		return false
	}
	if hooks.InspectWindows != nil {
		if stats, err := hooks.InspectWindows(); err == nil && stats.VisibleWindows > 0 {
			return false
		}
	}
	return true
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
