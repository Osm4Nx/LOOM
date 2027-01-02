package main

import (
	"context"
	"crypto/tls"
	"errors"
	"flag"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/url"
	"os"
	"os/signal"
	"path/filepath"
	"sync"
	"syscall"
	"time"

	"loom/internal/dns"
	"loom/internal/installer"
	"loom/internal/launcher"
	"loom/internal/proxy"
	"loom/internal/strategy"
	"loom/internal/updater"
	"loom/internal/version"
)

const maxLogSizeBytes = 1 << 20 // 1 MiB

type checkTarget struct {
	label string
	url   string
	tls12 bool
}

var checkTargets = []checkTarget{
	{label: "https://discord.com/api/v10/gateway", url: "https://discord.com/api/v10/gateway"},
	{label: "https://gateway.discord.gg", url: "https://gateway.discord.gg"},
	{label: "https://cdn.discordapp.com", url: "https://cdn.discordapp.com"},
	{label: "https://updates.discord.com", url: "https://updates.discord.com"},
	{label: "updates.discord.com (TLS 1.2)", url: "https://updates.discord.com", tls12: true},
	{label: "https://discord.com/api/updates/stable?platform=win", url: "https://discord.com/api/updates/stable?platform=win"},
	{label: "https://dl.discordapp.net", url: "https://dl.discordapp.net"},
}

func main() {
	os.Exit(run())
}

func run() int {
	if curExe, err := os.Executable(); err == nil {
		updater.CleanupOldBinary(curExe)
	}

	checkMode := flag.Bool("check", false, "Discord'u acmadan strateji ve Discord uclarini test et")
	debugMode := flag.Bool("debug", false, "Detayli hata ayiklama loglarini ac")
	noRestart := flag.Bool("no-restart", false, "Halihazirda acik Discord sureclerini kapatma")
	installMode := flag.Bool("install", false, "Loom'u kalici klasore kur ve kisayollar olustur")
	uninstallMode := flag.Bool("uninstall", false, "Loom'u bilgisayardan kaldir")
	portableMode := flag.Bool("portable", false, "Kurulum sormadan tasinabilir modda calistir")
	yesMode := flag.Bool("yes", false, "Onay penceresi gostermeden devam et")
	checkUpdateMode := flag.Bool("check-update", false, "GitHub Releases uzerinden yeni surum kontrolu yap")
	updateMode := flag.Bool("update", false, "Yeni surum varsa indir, SHA256 dogrula ve guncelle")
	noUpdate := flag.Bool("no-update", false, "Arka plan otomatik guncelleme kontrolunu devre disi birak")
	phoenixMode := flag.Bool("phoenix", false, "Discord Phoenix istemcisini (phoenix-*) zorla baslat")
	classicMode := flag.Bool("classic", false, "Klasik Electron Discord istemcisini (app-*) zorla baslat")
	flag.Parse()

	if *phoenixMode && *classicMode {
		fmt.Fprintln(os.Stderr, "[HATA] --phoenix ve --classic bayraklari ayni anda kullanilamaz.")
		return 1
	}

	clientPref := launcher.ClientAuto
	switch {
	case *phoenixMode:
		clientPref = launcher.ClientPreferPhoenix
	case *classicMode:
		clientPref = launcher.ClientPreferClassic
	}

	if *installMode {
		return runInstall(*debugMode)
	}
	if *uninstallMode {
		return runUninstall(*yesMode)
	}

	logger, logPath, closeLog := initLogger(*debugMode, *checkMode || *checkUpdateMode || *updateMode)
	defer closeLog()
	logger.Info("Loom baslatildi", "version", version.Version)

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	if *checkUpdateMode {
		return runCheckUpdate(ctx, logger)
	}
	if *updateMode {
		return runCLIUpdate(ctx, logger)
	}
	if *checkMode {
		return runCheck(ctx, logger, logPath)
	}

	return runLauncher(ctx, logger, logPath, closeLog, *noRestart, *portableMode, *debugMode, *noUpdate, clientPref)
}

func runInstall(debug bool) int {
	logger, logPath, closeLog := initLogger(debug, true)
	defer closeLog()

	installedExe, err := installer.Install()
	if err != nil {
		logger.Error("kurulum basarisiz", "err", err)
		fmt.Fprintf(os.Stderr, "[HATA] Kurulum basarisiz: %v\nLog: %s\n", err, logPath)
		return 1
	}

	logger.Info("Loom kuruldu", "exe", installedExe, "version", version.Version)
	fmt.Printf("Loom v%s basariyla kuruldu: %s\n", version.Version, installedExe)
	return 0
}

func runUninstall(yes bool) int {
	if !yes {
		ans := launcher.ShowPromptYesNo("Loom Kaldır",
			"Loom bilgisayarınızdan kaldırılsın mı?\n(Masaüstü/Başlat kısayolları ve ayar dosyaları silinecektir.)")
		if ans != launcher.IDYES {
			return 0
		}
	}

	_ = launcher.RestoreUpdateBridge(nil)

	if _, err := installer.Uninstall(nil); err != nil {
		fmt.Fprintf(os.Stderr, "[HATA] Kaldirma basarisiz: %v\n", err)
		if !yes {
			launcher.ShowErrorDialog("Loom - Kaldırma Hatası", fmt.Sprintf("Loom kaldırılırken hata oluştu:\n%v", err))
		}
		return 1
	}

	if !yes {
		launcher.ShowInfoDialog("Loom", "Loom başarıyla kaldırıldı.")
	} else {
		fmt.Println("Loom basariyla kaldirildi.")
	}
	return 0
}

func runLauncher(
	ctx context.Context,
	logger *slog.Logger,
	logPath string,
	closeLog func(),
	noRestart bool,
	portable bool,
	debug bool,
	noUpdate bool,
	clientPref launcher.ClientPreference,
) int {
	if !portable && clientPref == launcher.ClientAuto {
		status, installedExe, statusErr := installer.CheckInstallStatus()
		if statusErr == nil && status == installer.StatusInstalledNewer {
			logger.Info("kurulu Loom surumu daha yeni veya ayni; kurulu konumdan baslatiliyor", "exe", installedExe)
			forwardArgs := buildForwardArgs(debug, noRestart, noUpdate, clientPref)
			closeLog()
			if err := installer.LaunchInstalled(installedExe, forwardArgs...); err != nil {
				launcher.ShowErrorWithLogOption("Loom - Başlatma Hatası",
					fmt.Sprintf("Kurulu Loom başlatılamadı:\n%v", err), logPath)
				return 1
			}
			return 0
		}
		if statusErr == nil && (status == installer.StatusNotInstalled || status == installer.StatusUpdateAvailable) {
			var prompt string
			if status == installer.StatusNotInstalled {
				prompt = "Loom bilgisayarına kurulsun mu?\n\n" +
					"• Evet: Kalıcı klasöre kurulur, masaüstüne temiz 'Loom' kısayolu eklenir ve Discord başlatılır.\n" +
					"• Hayır: Kurulum yapmadan bu seferlik taşınabilir çalıştır.\n" +
					"• İptal: Çıkış."
			} else {
				prompt = "Mevcut Loom kurulumu bu sürümle güncellensin mi?\n\n" +
					"• Evet: Kalıcı kurulum güncellenir, kısayollar yenilenir ve Discord başlatılır.\n" +
					"• Hayır: Güncellemeden bu seferlik taşınabilir çalıştır.\n" +
					"• İptal: Çıkış."
			}

			switch launcher.ShowPromptYesNoCancel("Loom", prompt) {
			case launcher.IDYES:
				installedExe, err := installer.Install()
				if err != nil {
					logger.Error("kurulum/guncelleme basarisiz", "err", err)
					launcher.ShowErrorWithLogOption("Loom - Kurulum Hatası",
						fmt.Sprintf("Loom kurulumu tamamlanamadı:\n%v", err), logPath)
					return 1
				}
				logger.Info("kurulum tamamlandi, kurulu konumdan baslatiliyor", "exe", installedExe)
				forwardArgs := buildForwardArgs(debug, noRestart, noUpdate, clientPref)
				closeLog()
				if err := installer.LaunchInstalled(installedExe, forwardArgs...); err != nil {
					launcher.ShowErrorWithLogOption("Loom - Başlatma Hatası",
						fmt.Sprintf("Kurulu Loom başlatılamadı:\n%v", err), logPath)
					return 1
				}
				return 0
			case launcher.IDCANCEL, 0:
				return 0
			case launcher.IDNO:
				// Continue in portable mode for this run.
			}
		}
	}

	lock, acquired, err := launcher.AcquireSingleInstance(launcher.SingleInstanceMutexName)
	if err != nil {
		logger.Warn("tekil ornek mutex alinamadi, devam ediliyor", "err", err)
	} else if !acquired {
		logger.Info("Loom zaten calisiyor; ikinci ornek sessizce sonlaniyor")
		return 0
	} else {
		defer func() { _ = lock.Release() }()
	}

	if restoreErr := launcher.RestoreUpdateBridge(logger); restoreErr != nil {
		logger.Warn("onceki guncelleme koprusu ayari geri yuklenirken uyari", "err", restoreErr)
	}

	discordDir, err := launcher.DefaultDiscordDir()
	if err != nil {
		logger.Error("Discord dizini belirlenemedi", "err", err)
		launcher.ShowErrorWithLogOption("Loom - Discord Bulunamadı",
			"Discord kurulum dizini bulunamadı.", logPath)
		return 1
	}

	target, err := launcher.FindDiscordTarget(discordDir, clientPref)
	if err != nil {
		logger.Error("Discord calistirilabilir dosyasi bulunamadi", "dir", discordDir, "err", err)
		launcher.ShowErrorWithLogOption("Loom - Discord Bulunamadı",
			fmt.Sprintf("Discord (%s) bulunamadı. Lütfen Discord'un kurulu olduğundan emin olun.", discordDir), logPath)
		return 1
	}
	logger.Info("Discord hedefi secildi",
		"client", target.ClientKind,
		"path", target.Path,
		"updater", target.IsUpdater,
		"version", target.Version,
	)

	resolver := dns.NewResolver()
	initialStrat := strategy.DefaultStrategies()[0]
	pxy := proxy.NewServer(resolver, initialStrat, proxy.WithLogger(logger))

	proxyAddr, err := pxy.Start(ctx)
	if err != nil {
		logger.Error("yerel proxy baslatilamadi", "err", err)
		launcher.ShowErrorWithLogOption("Loom - Başlatma Hatası",
			fmt.Sprintf("Yerel proxy başlatılamadı:\n%v", err), logPath)
		return 1
	}
	defer func() { _ = pxy.Close() }()
	logger.Info("yerel proxy dinliyor", "addr", proxyAddr)

	mgr := strategy.NewManager(resolver, pxy, proxyAddr, strategy.WithLogger(logger))
	selected, err := mgr.Select(ctx)
	if err != nil {
		logger.Error("tum DPI atlatma stratejileri basarisiz oldu", "err", err)
		launcher.ShowErrorWithLogOption("Loom - Bağlantı Hatası",
			"Discord sunucularına bağlanılamadı (tüm kullanıcı alanı stratejileri başarısız).\nİnternet bağlantınızı kontrol edin.", logPath)
		return 1
	}
	logger.Info("calisan strateji secildi",
		"strategy", selected.Strategy.Name,
		"doh", resolver.ActiveProvider(),
		"latency_ms", selected.Latency.Milliseconds(),
		"tls12_blocked", selected.TLS12Blocked,
	)

	if selected.TLS12Blocked {
		bridge := proxy.NewUpdateBridge(resolver, pxy.Strategy, proxy.WithBridgeLogger(logger))
		bridgeURL, bridgeErr := bridge.Start(ctx)
		if bridgeErr != nil {
			logger.Warn("yerel TLS 1.3 guncelleme koprusu baslatilamadi", "err", bridgeErr)
		} else {
			defer func() { _ = bridge.Close() }()
			if applyErr := launcher.ApplyUpdateBridge(bridgeURL, logger); applyErr != nil {
				logger.Warn("Discord settings.json kopru ayari uygulanamadi", "err", applyErr)
			} else {
				defer func() { _ = launcher.RestoreUpdateBridge(logger) }()
			}
		}
	}

	pxy.EnableEscalation(mgr.Strategies(), func(host string, oldSpec, newSpec proxy.StrategySpec, attempt int) {
		if pxy.Strategy().Name != newSpec.Name {
			return
		}
		if promoErr := mgr.PromoteStrategy(newSpec); promoErr != nil {
			logger.Warn("yukseltilen strateji kaydedilemedi", "strategy", newSpec.Name, "err", promoErr)
		}
	})

	if !noRestart {
		if err := launcher.CloseExistingDiscord(ctx, discordDir, 5*time.Second); err != nil {
			logger.Warn("mevcut Discord kapatilirken uyari", "err", err)
		}
	}

	pxy.EnableStartupErrorLog(60*time.Second, 20)
	earlyExitCh := make(chan launcher.EarlyExitEvent, 1)
	launchStartedAt := time.Now()
	if _, err := launcher.LaunchDiscordWithExitHook(target, proxyAddr, func(pid int, exitCode int, waitErr error) {
		logger.Info("Discord alt sureci sonlandi",
			"client", target.ClientKind,
			"pid", pid,
			"exit_code", exitCode,
			"target", target.Path,
			"err", waitErr,
		)
		select {
		case earlyExitCh <- launcher.EarlyExitEvent{
			Target:   target,
			ExitCode: exitCode,
			Err:      waitErr,
			Elapsed:  time.Since(launchStartedAt),
		}:
		default:
		}
	}); err != nil {
		logger.Error("Discord baslatilamadi", "err", err)
		launcher.ShowErrorWithLogOption("Loom - Discord Başlatılamadı",
			fmt.Sprintf("Discord başlatılamadı:\n%v", err), logPath)
		return 1
	}
	logger.Info("Discord baslatildi, surec agaci izleniyor", "client", target.ClientKind)

	go logPostLaunchWindowState(ctx, logger, discordDir, pxy)

	var updateWG sync.WaitGroup
	if !noUpdate {
		go runBackgroundUpdateCheck(ctx, logger, &updateWG)
	}

	err = launcher.MonitorAndRecoverDiscordWithPref(ctx, discordDir, target, clientPref, proxyAddr, launcher.RecoveryConfig{}, logger, earlyExitCh,
		func(reason string, oldTarget, newTarget launcher.LaunchTarget, attempt int) {
			pxy.EnableStartupErrorLog(60*time.Second, 20)
			go logPostLaunchWindowState(ctx, logger, discordDir, pxy)
		})
	if err != nil && !errors.Is(err, context.Canceled) {
		logger.Warn("surec izleme uyarisi", "err", err)
	}
	updateWG.Wait()
	proxyConns, proxyErrs := pxy.Stats()
	logger.Info("Discord kapandi, Loom sonlaniyor",
		"proxy_conns", proxyConns,
		"proxy_errors", proxyErrs,
	)
	return 0
}

func runCheck(ctx context.Context, logger *slog.Logger, logPath string) int {
	fmt.Printf("Loom v%s Tanılama Modu (--check)\n", version.Version)
	fmt.Println("-----------------------------------")

	resolver := dns.NewResolver()
	pxy := proxy.NewServer(resolver, strategy.DefaultStrategies()[0])

	proxyAddr, err := pxy.Start(ctx)
	if err != nil {
		fmt.Printf("[HATA] Yerel proxy başlatılamadı: %v\n", err)
		return 1
	}
	defer func() { _ = pxy.Close() }()

	cfgPath, _ := strategy.DefaultConfigPath()
	mgr := strategy.NewManager(resolver, pxy, proxyAddr, strategy.WithLogger(logger))

	selected, err := mgr.Select(ctx)
	if err != nil {
		logger.Error("strateji secimi basarisiz", "err", err)
		fmt.Printf("[HATA] Çalışan strateji bulunamadı: %v\n", err)
		if logPath != "" {
			fmt.Printf("Log: %s\n", logPath)
		}
		return 1
	}

	fmt.Printf("Aktif Strateji : %s (probe: %d ms)\n", selected.Strategy.Name, selected.Latency.Milliseconds())
	if selected.TLS12Blocked {
		fmt.Println("TLS 1.2 Durumu : DPI engelli (yerel TLS 1.3 güncelleme köprüsü kullanılacak)")
	}
	fmt.Printf("DoH Sağlayıcı  : %s\n", resolver.ActiveProvider())
	fmt.Printf("Yerel Proxy    : http://%s\n", proxyAddr)
	if cfgPath != "" {
		fmt.Printf("Yapılandırma   : %s\n", cfgPath)
	}
	fmt.Println()

	proxyURL, _ := url.Parse("http://" + proxyAddr)
	allOK := true

	for _, target := range checkTargets {
		status, latency, probeErr := probeEndpoint(ctx, proxyURL, target.url, target.tls12)
		if probeErr != nil {
			if target.tls12 {
				logger.Warn("uc noktasi TLS 1.2 engelli, yerel kopru ile asilacak", "target", target.label, "url", target.url, "err", probeErr)
				fmt.Printf("  [WARN] %-38s | %4d ms | (yerel TLS 1.3 guncelleme koprusu ile asilacak) hata: %v\n", target.label, latency.Milliseconds(), probeErr)
				continue
			}
			allOK = false
			logger.Error("uc noktasi testi basarisiz", "target", target.label, "url", target.url, "tls12", target.tls12, "err", probeErr)
			fmt.Printf("  [FAIL] %-38s | %4d ms | hata: %v\n", target.label, latency.Milliseconds(), probeErr)
			continue
		}
		logger.Info("uc noktasi testi basarili", "target", target.label, "url", target.url, "tls12", target.tls12, "status", status, "latency_ms", latency.Milliseconds())
		fmt.Printf("  [PASS] %-38s | HTTP %d | %4d ms\n", target.label, status, latency.Milliseconds())
	}

	if !allOK {
		return 1
	}
	return 0
}

func buildForwardArgs(debug, noRestart, noUpdate bool, clientPref launcher.ClientPreference) []string {
	var args []string
	if debug {
		args = append(args, "--debug")
	}
	if noRestart {
		args = append(args, "--no-restart")
	}
	if noUpdate {
		args = append(args, "--no-update")
	}
	switch clientPref {
	case launcher.ClientPreferPhoenix:
		args = append(args, "--phoenix")
	case launcher.ClientPreferClassic:
		args = append(args, "--classic")
	}
	return args
}

func probeEndpoint(ctx context.Context, proxyURL *url.URL, endpoint string, forceTLS12 bool) (int, time.Duration, error) {
	var tlsCfg *tls.Config
	if forceTLS12 {
		tlsCfg = &tls.Config{
			MinVersion:       tls.VersionTLS12,
			MaxVersion:       tls.VersionTLS12,
			CurvePreferences: []tls.CurveID{tls.X25519, tls.CurveP256},
		}
	}
	tr := &http.Transport{
		Proxy:             http.ProxyURL(proxyURL),
		TLSClientConfig:   tlsCfg,
		DisableKeepAlives: true,
		ForceAttemptHTTP2: false,
	}
	defer tr.CloseIdleConnections()

	client := &http.Client{
		Transport: tr,
		Timeout:   8 * time.Second,
	}

	reqCtx, cancel := context.WithTimeout(ctx, 8*time.Second)
	defer cancel()

	req, err := http.NewRequestWithContext(reqCtx, http.MethodGet, endpoint, nil)
	if err != nil {
		return 0, 0, err
	}
	req.Header.Set("User-Agent", version.UserAgent())

	start := time.Now()
	resp, err := client.Do(req)
	latency := time.Since(start)
	if err != nil {
		return 0, latency, err
	}
	_, copyErr := io.Copy(io.Discard, resp.Body)
	_ = resp.Body.Close()
	if copyErr != nil {
		return resp.StatusCode, latency, copyErr
	}
	return resp.StatusCode, latency, nil
}

func logPostLaunchWindowState(ctx context.Context, logger *slog.Logger, discordDir string, pxy *proxy.Server) {
	timer := time.NewTimer(10 * time.Second)
	defer timer.Stop()

	select {
	case <-ctx.Done():
		return
	case <-timer.C:
	}

	stats, err := launcher.InspectDiscordWindows(discordDir)
	if err != nil {
		logger.Warn("discord baslatma sonrasi pencere kontrolu basarisiz", "err", err)
		return
	}

	var proxyConns, proxyErrs int64
	if pxy != nil {
		proxyConns, proxyErrs = pxy.Stats()
	}

	logger.Info("discord baslatma sonrasi durum",
		"process_count", stats.ProcessCount,
		"updater_count", stats.UpdaterCount,
		"visible_windows", stats.VisibleWindows,
		"minimized_windows", stats.MinimizedWindows,
		"hidden_windows", stats.HiddenWindows,
		"window_state", stats.StateSummary(),
		"proxy_conns", proxyConns,
		"proxy_errors", proxyErrs,
	)
}

func initLogger(debug bool, checkMode bool) (*slog.Logger, string, func()) {
	level := slog.LevelInfo
	if debug {
		level = slog.LevelDebug
	}

	logPath := ""
	var logFile *os.File
	if base, err := os.UserConfigDir(); err == nil {
		dir := filepath.Join(base, "Loom")
		if mkErr := os.MkdirAll(dir, 0o755); mkErr == nil {
			logPath = filepath.Join(dir, "loom.log")
			flags := os.O_CREATE | os.O_WRONLY | os.O_APPEND
			if info, statErr := os.Stat(logPath); statErr == nil && info.Size() > maxLogSizeBytes {
				flags = os.O_CREATE | os.O_WRONLY | os.O_TRUNC
			}
			if f, openErr := os.OpenFile(logPath, flags, 0o644); openErr == nil {
				logFile = f
			}
		}
	}

	var out io.Writer = io.Discard
	switch {
	case logFile != nil && checkMode && debug:
		out = io.MultiWriter(logFile, os.Stderr)
	case logFile != nil:
		out = logFile
	case checkMode && debug:
		out = os.Stderr
	}

	logger := slog.New(slog.NewTextHandler(out, &slog.HandlerOptions{Level: level}))
	cleanup := func() {
		if logFile != nil {
			_ = logFile.Close()
		}
	}
	return logger, logPath, cleanup
}

func runCheckUpdate(ctx context.Context, logger *slog.Logger) int {
	fmt.Printf("Loom v%s Guncelleme Kontrolu\n", version.Version)
	fmt.Println("--------------------------------")

	u := updater.New()
	rel, err := u.CheckLatest(ctx)
	if err != nil {
		logger.Warn("guncelleme kontrolu basarisiz", "err", err)
		fmt.Fprintf(os.Stderr, "[HATA] GitHub Releases kontrol edilemedi: %v\n", err)
		return 1
	}

	if cfgPath, pathErr := strategy.DefaultConfigPath(); pathErr == nil && cfgPath != "" {
		now := time.Now().UTC()
		_ = strategy.UpdateConfigAtomic(cfgPath, func(cfg *strategy.Config) {
			cfg.LastUpdateCheck = now
		})
	}

	if !rel.HasUpdate {
		fmt.Printf("Loom v%s zaten en guncel surumdur.\n", version.Version)
		return 0
	}

	fmt.Printf("Yeni surum bulundu : v%s\n", rel.Version)
	if rel.HTMLURL != "" {
		fmt.Printf("Surum Sayfasi     : %s\n", rel.HTMLURL)
	}
	fmt.Println("Guncellemek icin  : loom-cli.exe --update")
	return 0
}

func runCLIUpdate(ctx context.Context, logger *slog.Logger) int {
	fmt.Printf("Loom v%s Otomatik Guncelleme\n", version.Version)
	fmt.Println("--------------------------------")

	u := updater.New()
	rel, err := u.CheckLatest(ctx)
	if err != nil {
		logger.Warn("guncelleme kontrolu basarisiz", "err", err)
		fmt.Fprintf(os.Stderr, "[HATA] GitHub Releases kontrol edilemedi: %v\n", err)
		return 1
	}

	if cfgPath, pathErr := strategy.DefaultConfigPath(); pathErr == nil && cfgPath != "" {
		now := time.Now().UTC()
		_ = strategy.UpdateConfigAtomic(cfgPath, func(cfg *strategy.Config) {
			cfg.LastUpdateCheck = now
		})
	}

	if !rel.HasUpdate {
		fmt.Printf("Loom v%s zaten en guncel surumdur.\n", version.Version)
		return 0
	}

	curExe, err := os.Executable()
	if err != nil {
		fmt.Fprintf(os.Stderr, "[HATA] Calisan dosya yolu alinamadi: %v\n", err)
		return 1
	}

	fmt.Printf("Yeni surum indiriliyor (v%s) ve SHA256 dogrulaniyor...\n", rel.Version)
	shaHex, sizeBytes, err := u.ApplyUpdate(ctx, curExe, rel)
	if err != nil {
		logger.Error("CLI guncelleme basarisiz", "err", err)
		fmt.Fprintf(os.Stderr, "[HATA] Guncelleme basarisiz: %v\n", err)
		return 1
	}

	logger.Info("Loom CLI ile guncellendi", "new_version", rel.Version, "sha256", shaHex, "size_bytes", sizeBytes)
	fmt.Printf("Loom v%s basariyla kuruldu (%d bayt).\nSHA256: %s\nHedef : %s\n", rel.Version, sizeBytes, shaHex, curExe)
	return 0
}

func runBackgroundUpdateCheck(ctx context.Context, logger *slog.Logger, swapWG *sync.WaitGroup) {
	cfgPath, err := strategy.DefaultConfigPath()
	if err != nil {
		return
	}

	var cfg *strategy.Config
	if loaded, loadErr := strategy.LoadConfig(cfgPath); loadErr == nil {
		cfg = loaded
	}

	u := updater.New()
	now := time.Now()
	if !u.ShouldCheck(cfg, now, false) {
		return
	}

	rel, err := u.CheckLatest(ctx)
	if err != nil {
		logger.Warn("arka plan guncelleme kontrolu basarisiz", "err", err)
		return
	}

	checkedAt := time.Now().UTC()
	_ = strategy.UpdateConfigAtomic(cfgPath, func(c *strategy.Config) {
		c.LastUpdateCheck = checkedAt
	})

	if rel == nil || !rel.HasUpdate || !u.ShouldPrompt(cfg, rel.Version) {
		return
	}

	prompt := fmt.Sprintf(
		"Loom için yeni sürüm hazır: v%s (Mevcut: v%s)\n\n"+
			"• Evet: İndir, SHA256 doğrula ve otomatik güncelle.\n"+
			"• Hayır: Bu sürümü atla.\n"+
			"• İptal: Daha sonra hatırlat.",
		rel.Version, version.Version,
	)

	switch launcher.ShowPromptYesNoCancelInfo("Loom Güncelleme", prompt) {
	case launcher.IDNO:
		_ = strategy.UpdateConfigAtomic(cfgPath, func(c *strategy.Config) {
			c.SkippedVersion = rel.Version
		})
		logger.Info("kullanici surumu atladi", "skipped_version", rel.Version)
	case launcher.IDCANCEL, 0:
		logger.Info("kullanici guncellemeyi erteledi", "candidate_version", rel.Version)
	case launcher.IDYES:
		curExe, exeErr := os.Executable()
		if exeErr != nil {
			logger.Warn("guncelleme icin exe yolu alinamadi", "err", exeErr)
			return
		}
		swapWG.Add(1)
		defer swapWG.Done()

		dlCtx, cancel := context.WithTimeout(context.Background(), updater.DefaultDownloadTimeout+15*time.Second)
		defer cancel()

		shaHex, sizeBytes, applyErr := u.ApplyUpdate(dlCtx, curExe, rel)
		if applyErr != nil {
			logger.Warn("otomatik guncelleme basarisiz", "err", applyErr, "target_version", rel.Version)
			launcher.ShowErrorDialog("Loom Güncelleme Hatası",
				fmt.Sprintf("Loom v%s indirilemedi veya doğrulanamadı:\n%v\n\nAçık Discord oturumunuz çalışmaya devam edecektir.", rel.Version, applyErr))
			return
		}

		logger.Info("otomatik guncelleme basariyla tamamlandi",
			"new_version", rel.Version,
			"sha256", shaHex,
			"size_bytes", sizeBytes,
		)
		launcher.ShowInfoDialog("Loom Güncelleme",
			fmt.Sprintf("Loom v%s başarıyla kuruldu. Açık Discord oturumunuz kesilmedi; bir sonraki açılışta yeni sürüm çalışacaktır.", rel.Version))
	}
}
