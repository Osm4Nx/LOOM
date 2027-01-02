# Changelog

All notable changes to **Loom** are documented in this file.

## [1.2.0] - 2027-01-02

### Added
- Native user-space support for Discord's Rust/GPUI **Phoenix** client (`%LOCALAPPDATA%\Discord\phoenix-2.0.*`):
  - Pure-stdlib `ReadLauncherDistribution` parses `launcher_settings.toml` (`distribution = "phoenix"` selects the latest `phoenix-*` `Discord.exe`; missing file or `"app"` keeps classic Electron `app-*`).
  - Optional `--phoenix` and `--classic` CLI flags for manual override.
  - Launches Phoenix with `--proxy-server=http://127.0.0.1:<port>` only and explicitly omits `HTTP_PROXY`/`HTTPS_PROXY`/`ALL_PROXY`/`NO_PROXY` environment variables so Phoenix's Rust Gateway WebSocket avoids `400` errors.
  - Process monitoring recognizes `phoenix-*` binaries and `updater_bootstrap.exe`, tracks live `app` ↔ `phoenix` switches (`distribution_switched` / `client_switch`) without tearing down the local proxy, and automatically falls back to classic Electron in `ClientAuto` mode if Phoenix exits with a non-zero error within 8 seconds without opening a visible window.

## [1.1.5] - 2026-12-31

### Added
- Non-blocking TLS 1.2 capability detection (`ProbeResult.TLS12Blocked`) in `internal/strategy/probe.go`: strategies passing TLS 1.3 (`discord.com/api/v10/gateway`, `updates_classic`, `updates_pq`) are no longer discarded when ISP DPI resets TLS 1.2 plaintext server certificates (`updates_tls12`); `--check` reports TLS 1.2 blockages as `[WARN]` instead of failing when TLS 1.3 succeeds.
- Local loopback-only TLS 1.3 update bridge (`internal/proxy/update_bridge.go`): strictly allowlisted (`updates.discord.com`, `dl.discordapp.net`, `stable.dl2.discordapp.net`, `ptb.dl2.discordapp.net`, `canary.dl2.discordapp.net`, `discord.com`), enforces `MinVersion: tls.VersionTLS13` + full certificate validation (`InsecureSkipVerify: false`) via Loom's DoH + DPI desync strategy, rewrites JSON/text manifest URLs and `3xx` `Location` headers, and streams binaries untouched.
- Crash-safe, reversible Discord `settings.json` management (`internal/launcher/settings_bridge.go`): backs up prior values to `%LOCALAPPDATA%\Loom\discord_settings_backup.json`, preserves user settings and non-Loom custom `NEW_UPDATE_ENDPOINT` values, and restores clean state on startup recovery, exit, `SIGINT`/`SIGTERM`, and `--uninstall`.
- Downgrade protection (`internal/installer/version_windows.go`): reads installed PE `VS_FIXEDFILEINFO` (falling back to HKCU Uninstall `DisplayVersion`) so older `loom.exe` binaries launch the newer installed version instead of overwriting it.

## [1.1.4] - 2026-12-31

### Added
- First-packet raw TCP header splitting (`TCPSplitPos` in `proxy.StrategySpec`) and `SplitTLSRecSNIPlus1` (`sni+1` TLS record fragmentation), introducing `tcp_split2_tlsrec_sni`, `tcp_split3_tlsrec_sni`, `tcp_split2_raw`, and `tcp_split1_tlsrec_sni` right after `tlsrec_sni_mid` to break the 5-byte TLS record header across separate TCP segments.
- Mandatory TLS 1.2 (`MinVersion: TLS 1.2, MaxVersion: TLS 1.2`) probe stage (`updates_tls12`) against `https://updates.discord.com` in `Manager.Probe` to reject strategies whose TLS 1.2 server certificate triggers ISP DPI RST at ~1400 bytes.
- Dedicated `updates.discord.com (TLS 1.2)` verification line in `loom-cli.exe --check`.

## [1.1.3] - 2026-12-31

### Added
- Dual-size TLS probing on `https://updates.discord.com` (`internal/strategy/probe.go`): verifies both a small classic `X25519` (`< 512` bytes, matching Discord's built-in updater) and a large Post-Quantum `X25519MLKEM768` `ClientHello` with full response body reads (`io.Copy(io.Discard, resp.Body)`), plus single-line `strateji probu ozeti` (`rejected=...`) INFO logging.
- Early-relay delayed DPI RST auto-escalation in `internal/proxy`: tracks `RelayStats` (`RxBytes`, `TxBytes`, `Elapsed`, directional errors) and automatically promotes the active strategy to the next `SeparateTCP: true` tier on `WSAECONNRESET` / `connection reset` occurring within `elapsed < 5s` and `rx_bytes < 64 KB` (with 2-second per-strategy cooldown and `config.json` persistence).
- Harsh multi-chunk SNI TLS+TCP split tier (`tlsrec_sni_chop_tcp`, `SplitTLSRecSNIChop`) chopping the SNI into 2–4 byte TLS records sent as separate paced (`6ms`) `TCP_NODELAY` segments.
- Startup `version=1.1.3` log line and expanded proxy WARN diagnostics (`strategy`, `desync`, `ch_len`, `rx_bytes`, `tx_bytes`, `elapsed_ms`).

### Changed
- Removed `-s -w` symbol-stripping flags from `build.ps1` and GitHub Actions build workflows to reduce browser and Windows Defender SmartScreen false positives.

## [1.1.2] - 2026-12-30

### Added
- Transparent runtime Early-RST strategy auto-escalation in `internal/proxy`: detects immediate TCP RST/EOF/timeout before `ServerHello`, retries harsher paced strategies (up to 5 attempts / 12s budget with resolved IP rotation), forwards seamlessly without failing Discord, and promotes the working strategy to `config.json`.
- Dual-target Post-Quantum (`X25519MLKEM768`) startup probing in `internal/strategy` verifying both `https://discord.com/api/v10/gateway` and `https://updates.discord.com` before selecting a strategy.
- Enforced `TCP_NODELAY` before ClientHello writes and tuned `3ms`–`5ms` pacing across harsher split tiers to prevent Windows TCP coalescing.

## [1.1.1] - 2026-12-30

### Fixed
- Process inspection & path matching for Turkish Unicode usernames (e.g. `Anıl` with `ı`, `CİHAN` with `İ`) and Windows 8.3 short paths (`ANL~1`) using `GetLongPathNameW`, `filepath.EvalSymlinks`, and `os.SameFile` ancestor traversal.
- Prevented premature `process_count=0` exit when `OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION)` fails on an active `Discord.exe` or child `Update.exe` (counted with `path_unknown=true` fallback).
- Added `Update.exe` windows to `InspectDiscordWindows` so Discord's update splash screen is properly tracked.
- Passed child-scoped `HTTP_PROXY`, `HTTPS_PROXY`, `ALL_PROXY`, and `NO_PROXY` environment variables to Discord and its built-in updater, plus added `discordcdn.com` to the proxy allowlist.
- Added rate-limited per-`(host, reason)` proxy diagnostics, `proxy_conns`/`proxy_errors` stats, child process `exit_code` logging, and updater endpoints in `--check`.

## [1.1.0] - 2026-12-30

### Added
- Centralized semantic versioning package (`internal/version`) injectable at build time via `-ldflags`.
- Optional `-version` flag in `tools/genicon` for embedding matching Windows `RT_VERSION` metadata in CI releases.
- Pure-stdlib GitHub Releases auto-updater (`internal/updater`) with:
  - Non-blocking background version check (12-hour throttle, `config.json` persistence of `auto_update`, `last_update_check`, `skipped_version`).
  - Strict HTTPS + trusted GitHub host validation (`github.com`, `objects.githubusercontent.com`, `release-assets.githubusercontent.com`), including redirect checks.
  - Mandatory `SHA256SUMS.txt` verification before activating downloaded binaries.
  - Atomic Windows `.exe` swap (`loom.exe.old`) that preserves active Discord sessions without interruption.
  - CLI flags `--check-update`, `--update`, and `--no-update`.
- Open-source GitHub repository files (`LICENSE`, `README.md`, `SECURITY.md`, `CONTRIBUTING.md`, issue forms, and GitHub Actions CI/Release workflows).

### Fixed
- `Manager.persist` in `internal/strategy` now updates `config.json` atomically via `UpdateConfigAtomic`, preserving auto-updater preferences and check timestamps.

## [1.0.5] - 2026-12-30

### Added
- Automatic post-update Discord recovery (`Update.exe` lifecycle monitoring and `app-1.0.xxxx` path change detection via `os.SameFile`) keeping the local proxy and active DPI strategy alive.
- Loop protection (max 3 recoveries per session, 15s cooldown, 3m `Update.exe` safety timeout) while preserving normal user tray-exit termination.

## [1.0.4] - 2026-12-20

### Added
- One-click Windows installer/uninstaller (`internal/installer`) using native Win32 COM (`IShellLinkW`) shortcuts, HKCU per-user Uninstall registration (zero UAC), and embedded icon extraction.
- One-click `loom.log` opening via `explorer.exe /select` in GUI error dialogs.

## [1.0.3] - 2026-12-20

### Added
- Full multi-resolution Windows `.ico` layers (`16`–`256` including `24` and `96` DPI scales) and `RT_VERSION` COFF resource generation in pure Go.
- Shortcut icon binding to `%LOCALAPPDATA%\Loom\loom.ico` and shell icon cache refresh.

## [1.0.2] - 2026-12-20

### Fixed
- Explicit `cmd.Dir` and visible window startup (`HideWindow: false`) for `Discord.exe`.
- UTF-16 / `os.SameFile` path handling for Turkish Unicode usernames (`CİHAN`, etc.) and post-launch window visibility diagnostics.

## [1.0.1] - 2026-12-20

### Added
- Staggered parallel racing DoH resolver across Cloudflare, Google, Quad9, and AdGuard bootstrap IPs.
- Three additional pure user-space TLS fragmentation strategies (`tlsrec_1byte_sni_tcp`, `tlsrec_pos1_tcp_split`, `tlsrec_multi_small`) and per-layer failure classification.

## [1.0.0] - 2026-12-20

### Added
- Initial pure-Go, zero-dependency, zero-driver, user-space Discord launcher (`internal/dns`, `internal/proxy`, `internal/strategy`, `internal/launcher`, `cmd/loom`) with Post-Quantum TLS `ClientHello` record parsing and `--check` diagnostics.
