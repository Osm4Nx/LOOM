package launcher

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"os"
	"path/filepath"
	"strings"
)

const (
	discordSettingsEndpointKey = "NEW_UPDATE_ENDPOINT"
	discordSettingsDeadlineKey = "DESKTOP_TTI_UPDATE_CHECK_DEADLINE_MS"
	bridgeUpdateDeadlineMS     = 8000
)

type settingsBackupFile struct {
	Entries map[string]settingsBackupEntry `json:"entries"`
}

type settingsBackupEntry struct {
	Existed      bool `json:"existed"`
	HadEndpoint  bool `json:"had_endpoint"`
	PrevEndpoint any  `json:"prev_endpoint,omitempty"`
	HadDeadline  bool `json:"had_deadline"`
	PrevDeadline any  `json:"prev_deadline,omitempty"`
}

// DefaultDiscordSettingsPaths returns %APPDATA%\discord\settings.json plus PTB/Canary
// settings paths when their respective config directories exist.
func DefaultDiscordSettingsPaths() []string {
	appData, err := os.UserConfigDir()
	if err != nil || appData == "" {
		return nil
	}
	paths := []string{filepath.Join(appData, "discord", "settings.json")}
	for _, channel := range []string{"discordptb", "discordcanary"} {
		dir := filepath.Join(appData, channel)
		if info, statErr := os.Stat(dir); statErr == nil && info.IsDir() {
			paths = append(paths, filepath.Join(dir, "settings.json"))
		}
	}
	return paths
}

// DefaultSettingsBackupPath returns %LOCALAPPDATA%\Loom\discord_settings_backup.json.
func DefaultSettingsBackupPath() (string, error) {
	base := os.Getenv("LOCALAPPDATA")
	if base == "" {
		var err error
		base, err = os.UserCacheDir()
		if err != nil || base == "" {
			return "", errors.New("launcher: LOCALAPPDATA environment variable is empty")
		}
	}
	return filepath.Join(base, "Loom", "discord_settings_backup.json"), nil
}

// ApplyUpdateBridge persists a crash-safe backup and configures Discord's
// NEW_UPDATE_ENDPOINT to use Loom's local TLS 1.3 UpdateBridge.
func ApplyUpdateBridge(endpoint string, logger *slog.Logger) error {
	backupPath, err := DefaultSettingsBackupPath()
	if err != nil {
		return err
	}
	return ApplyUpdateBridgeWithPaths(DefaultDiscordSettingsPaths(), backupPath, endpoint, logger)
}

// RestoreUpdateBridge restores Discord's settings.json from any backup left by
// Loom and cleans up orphaned loopback NEW_UPDATE_ENDPOINT entries.
func RestoreUpdateBridge(logger *slog.Logger) error {
	backupPath, err := DefaultSettingsBackupPath()
	if err != nil {
		return err
	}
	return RestoreUpdateBridgeWithPaths(DefaultDiscordSettingsPaths(), backupPath, logger)
}

// ApplyUpdateBridgeWithPaths applies the bridge endpoint to settingsPaths using backupPath.
func ApplyUpdateBridgeWithPaths(settingsPaths []string, backupPath, endpoint string, logger *slog.Logger) error {
	endpoint = strings.TrimRight(strings.TrimSpace(endpoint), "/") + "/"
	if endpoint == "/" {
		return errors.New("launcher: empty update bridge endpoint")
	}

	backup := settingsBackupFile{Entries: make(map[string]settingsBackupEntry)}
	if backupPath != "" {
		if existing, err := loadSettingsBackup(backupPath); err == nil && len(existing.Entries) > 0 {
			for k, v := range existing.Entries {
				backup.Entries[k] = v
			}
		}
	}

	type pendingWrite struct {
		path     string
		settings map[string]any
	}
	var writes []pendingWrite

	for _, p := range settingsPaths {
		if strings.TrimSpace(p) == "" {
			continue
		}
		settings, existed, err := readSettingsJSON(p)
		if err != nil {
			if logger != nil {
				logger.Warn("Discord settings.json okunamadi, atlandi", "path", p, "err", err)
			}
			continue
		}

		prevEP, hasEP := settings[discordSettingsEndpointKey]
		if hasEP {
			if epStr, ok := prevEP.(string); ok {
				trimmed := strings.TrimSpace(epStr)
				if trimmed != "" && !isDefaultDiscordUpdateEndpoint(trimmed) && !strings.HasPrefix(trimmed, "http://127.0.0.1:") {
					if logger != nil {
						logger.Warn("ozel NEW_UPDATE_ENDPOINT korundu, guncelleme koprusu uygulanmadi",
							"path", p,
							"endpoint", trimmed,
						)
					}
					continue
				}
			}
		}

		prevDL, hasDL := settings[discordSettingsDeadlineKey]
		if _, alreadyBacked := backup.Entries[p]; !alreadyBacked {
			backup.Entries[p] = settingsBackupEntry{
				Existed:      existed,
				HadEndpoint:  hasEP,
				PrevEndpoint: prevEP,
				HadDeadline:  hasDL,
				PrevDeadline: prevDL,
			}
		}

		settings[discordSettingsEndpointKey] = endpoint
		settings[discordSettingsDeadlineKey] = bridgeUpdateDeadlineMS
		writes = append(writes, pendingWrite{path: p, settings: settings})
	}

	if len(writes) == 0 {
		return nil
	}

	if backupPath != "" {
		if err := writeJSONAtomic(backupPath, backup); err != nil {
			return fmt.Errorf("launcher: write settings backup: %w", err)
		}
	}

	for _, w := range writes {
		if err := writeJSONAtomic(w.path, w.settings); err != nil {
			return fmt.Errorf("launcher: write discord settings %s: %w", w.path, err)
		}
	}

	if logger != nil {
		logger.Info("yerel TLS 1.3 guncelleme koprusu Discord ayarlarina baglandi", "endpoint", endpoint)
	}
	return nil
}

// RestoreUpdateBridgeWithPaths restores any backed-up settings and cleans up stale loopback endpoints.
func RestoreUpdateBridgeWithPaths(settingsPaths []string, backupPath string, logger *slog.Logger) error {
	handled := make(map[string]bool)
	var errs []error

	if backupPath != "" {
		backup, err := loadSettingsBackup(backupPath)
		if err == nil {
			for p, entry := range backup.Entries {
				handled[filepath.Clean(p)] = true
				settings, existed, readErr := readSettingsJSON(p)
				if readErr != nil {
					errs = append(errs, readErr)
					continue
				}
				if !existed {
					continue
				}
				if epStr, ok := settings[discordSettingsEndpointKey].(string); ok {
					trimmed := strings.TrimSpace(epStr)
					if trimmed != "" && !strings.HasPrefix(trimmed, "http://127.0.0.1:") {
						continue
					}
				}

				if !entry.Existed {
					delete(settings, discordSettingsEndpointKey)
					delete(settings, discordSettingsDeadlineKey)
				} else {
					if entry.HadEndpoint {
						settings[discordSettingsEndpointKey] = entry.PrevEndpoint
					} else {
						delete(settings, discordSettingsEndpointKey)
					}
					if entry.HadDeadline {
						settings[discordSettingsDeadlineKey] = entry.PrevDeadline
					} else {
						delete(settings, discordSettingsDeadlineKey)
					}
				}
				if wErr := writeJSONAtomic(p, settings); wErr != nil {
					errs = append(errs, wErr)
				}
			}
			if len(errs) == 0 {
				_ = os.Remove(backupPath)
			}
		} else if !errors.Is(err, os.ErrNotExist) {
			errs = append(errs, err)
		}
	}

	for _, p := range settingsPaths {
		if strings.TrimSpace(p) == "" || handled[filepath.Clean(p)] {
			continue
		}
		settings, existed, readErr := readSettingsJSON(p)
		if readErr != nil || !existed {
			continue
		}
		epStr, ok := settings[discordSettingsEndpointKey].(string)
		if !ok || !strings.HasPrefix(strings.TrimSpace(epStr), "http://127.0.0.1:") {
			continue
		}
		delete(settings, discordSettingsEndpointKey)
		if isNumber8000(settings[discordSettingsDeadlineKey]) {
			delete(settings, discordSettingsDeadlineKey)
		}
		if wErr := writeJSONAtomic(p, settings); wErr != nil {
			errs = append(errs, wErr)
		}
	}

	if logger != nil && len(handled) > 0 && len(errs) == 0 {
		logger.Info("Discord settings.json guncelleme koprusu temizlendi")
	}
	return errors.Join(errs...)
}

func isDefaultDiscordUpdateEndpoint(v string) bool {
	return strings.EqualFold(strings.TrimRight(v, "/"), "https://updates.discord.com")
}

func isNumber8000(v any) bool {
	switch n := v.(type) {
	case json.Number:
		return n.String() == "8000"
	case float64:
		return n == 8000
	case int:
		return n == 8000
	case int64:
		return n == 8000
	default:
		return false
	}
}

func readSettingsJSON(path string) (map[string]any, bool, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return map[string]any{}, false, nil
		}
		return nil, false, err
	}
	trimmed := bytes.TrimSpace(data)
	if len(trimmed) == 0 {
		return map[string]any{}, true, nil
	}
	dec := json.NewDecoder(bytes.NewReader(trimmed))
	dec.UseNumber()
	var m map[string]any
	if err := dec.Decode(&m); err != nil {
		return nil, true, err
	}
	if m == nil {
		m = map[string]any{}
	}
	return m, true, nil
}

func loadSettingsBackup(path string) (*settingsBackupFile, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.UseNumber()
	var b settingsBackupFile
	if err := dec.Decode(&b); err != nil {
		return nil, err
	}
	if b.Entries == nil {
		b.Entries = make(map[string]settingsBackupEntry)
	}
	return &b, nil
}

func writeJSONAtomic(path string, v any) error {
	dir := filepath.Dir(path)
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return err
	}
	data, err := json.MarshalIndent(v, "", "  ")
	if err != nil {
		return err
	}
	data = append(data, '\n')

	tmp, err := os.CreateTemp(dir, "*.tmp")
	if err != nil {
		return err
	}
	tmpName := tmp.Name()
	cleanup := true
	defer func() {
		if cleanup {
			_ = tmp.Close()
			_ = os.Remove(tmpName)
		}
	}()

	if _, err := tmp.Write(data); err != nil {
		return err
	}
	if err := tmp.Sync(); err != nil {
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	if err := os.Rename(tmpName, path); err != nil {
		return err
	}
	cleanup = false
	return nil
}
