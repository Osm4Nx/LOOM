package launcher

import (
	"encoding/json"
	"os"
	"path/filepath"
	"testing"
)

func TestSettingsBridgeApplyRestorePreservesBounds(t *testing.T) {
	dir := t.TempDir()
	settingsPath := filepath.Join(dir, "discord", "settings.json")
	backupPath := filepath.Join(dir, "Loom", "discord_settings_backup.json")

	if err := os.MkdirAll(filepath.Dir(settingsPath), 0o755); err != nil {
		t.Fatal(err)
	}
	origJSON := `{
  "IS_MAXIMIZED": false,
  "WINDOW_BOUNDS": {
    "x": 100,
    "y": 200,
    "width": 1280,
    "height": 720
  }
}
`
	if err := os.WriteFile(settingsPath, []byte(origJSON), 0o644); err != nil {
		t.Fatal(err)
	}

	const endpoint = "http://127.0.0.1:54321/"
	if err := ApplyUpdateBridgeWithPaths([]string{settingsPath}, backupPath, endpoint, nil); err != nil {
		t.Fatalf("ApplyUpdateBridgeWithPaths error: %v", err)
	}

	if _, err := os.Stat(backupPath); err != nil {
		t.Fatalf("expected backup file at %s: %v", backupPath, err)
	}

	modified, _, err := readSettingsJSON(settingsPath)
	if err != nil {
		t.Fatal(err)
	}
	if modified[discordSettingsEndpointKey] != endpoint {
		t.Fatalf("NEW_UPDATE_ENDPOINT = %v, want %q", modified[discordSettingsEndpointKey], endpoint)
	}
	if !isNumber8000(modified[discordSettingsDeadlineKey]) {
		t.Fatalf("DESKTOP_TTI_UPDATE_CHECK_DEADLINE_MS = %v, want 8000", modified[discordSettingsDeadlineKey])
	}
	if _, ok := modified["WINDOW_BOUNDS"]; !ok {
		t.Fatal("WINDOW_BOUNDS lost after ApplyUpdateBridge")
	}

	if err := RestoreUpdateBridgeWithPaths([]string{settingsPath}, backupPath, nil); err != nil {
		t.Fatalf("RestoreUpdateBridgeWithPaths error: %v", err)
	}

	if _, err := os.Stat(backupPath); !os.IsNotExist(err) {
		t.Fatalf("expected backup file removed after restore, stat err = %v", err)
	}

	restored, _, err := readSettingsJSON(settingsPath)
	if err != nil {
		t.Fatal(err)
	}
	if _, hasEP := restored[discordSettingsEndpointKey]; hasEP {
		t.Fatalf("expected NEW_UPDATE_ENDPOINT removed, got %v", restored[discordSettingsEndpointKey])
	}
	if _, hasDL := restored[discordSettingsDeadlineKey]; hasDL {
		t.Fatalf("expected DESKTOP_TTI_UPDATE_CHECK_DEADLINE_MS removed, got %v", restored[discordSettingsDeadlineKey])
	}
	if restored["IS_MAXIMIZED"] != false {
		t.Fatalf("IS_MAXIMIZED changed: %v", restored["IS_MAXIMIZED"])
	}
	bounds, ok := restored["WINDOW_BOUNDS"].(map[string]any)
	if !ok || bounds["width"] != json.Number("1280") {
		t.Fatalf("WINDOW_BOUNDS altered: %#v", restored["WINDOW_BOUNDS"])
	}
}

func TestSettingsBridgePreservesCustomUserEndpoint(t *testing.T) {
	dir := t.TempDir()
	settingsPath := filepath.Join(dir, "discord", "settings.json")
	backupPath := filepath.Join(dir, "Loom", "discord_settings_backup.json")
	if err := os.MkdirAll(filepath.Dir(settingsPath), 0o755); err != nil {
		t.Fatal(err)
	}

	const customURL = "https://custom-mirror.example.org/updates/"
	if err := os.WriteFile(settingsPath, []byte(`{"NEW_UPDATE_ENDPOINT":"`+customURL+`","FOO":"bar"}`), 0o644); err != nil {
		t.Fatal(err)
	}

	if err := ApplyUpdateBridgeWithPaths([]string{settingsPath}, backupPath, "http://127.0.0.1:55555/", nil); err != nil {
		t.Fatalf("ApplyUpdateBridgeWithPaths error: %v", err)
	}

	got, _, err := readSettingsJSON(settingsPath)
	if err != nil {
		t.Fatal(err)
	}
	if got[discordSettingsEndpointKey] != customURL {
		t.Fatalf("custom NEW_UPDATE_ENDPOINT was overwritten: got %v want %q", got[discordSettingsEndpointKey], customURL)
	}
	if _, err := os.Stat(backupPath); !os.IsNotExist(err) {
		t.Fatalf("expected no backup file when nothing modified, stat err=%v", err)
	}
}

func TestSettingsBridgeCrashRecoveryAndOrphanCleanup(t *testing.T) {
	dir := t.TempDir()
	settingsWithBackup := filepath.Join(dir, "discord", "settings.json")
	settingsOrphan := filepath.Join(dir, "discordptb", "settings.json")
	backupPath := filepath.Join(dir, "Loom", "discord_settings_backup.json")

	if err := os.MkdirAll(filepath.Dir(settingsWithBackup), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Dir(settingsOrphan), 0o755); err != nil {
		t.Fatal(err)
	}

	// Simulate prior state with a default updates.discord.com endpoint before crash.
	if err := os.WriteFile(settingsWithBackup, []byte(`{"NEW_UPDATE_ENDPOINT":"https://updates.discord.com/","THEME":"dark"}`), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := ApplyUpdateBridgeWithPaths([]string{settingsWithBackup}, backupPath, "http://127.0.0.1:51111/", nil); err != nil {
		t.Fatal(err)
	}

	// Also create an orphan stale loopback entry without a backup entry.
	if err := os.WriteFile(settingsOrphan, []byte(`{"NEW_UPDATE_ENDPOINT":"http://127.0.0.1:49999/","DESKTOP_TTI_UPDATE_CHECK_DEADLINE_MS":8000,"KEEP":1}`), 0o644); err != nil {
		t.Fatal(err)
	}

	// Startup crash recovery should restore settingsWithBackup AND clean settingsOrphan.
	if err := RestoreUpdateBridgeWithPaths([]string{settingsWithBackup, settingsOrphan}, backupPath, nil); err != nil {
		t.Fatalf("RestoreUpdateBridgeWithPaths error: %v", err)
	}

	restored1, _, err := readSettingsJSON(settingsWithBackup)
	if err != nil {
		t.Fatal(err)
	}
	if restored1[discordSettingsEndpointKey] != "https://updates.discord.com/" || restored1["THEME"] != "dark" {
		t.Fatalf("backup restore mismatch: %#v", restored1)
	}

	restored2, _, err := readSettingsJSON(settingsOrphan)
	if err != nil {
		t.Fatal(err)
	}
	if _, ok := restored2[discordSettingsEndpointKey]; ok {
		t.Fatalf("expected orphan loopback endpoint removed, got %#v", restored2)
	}
	if _, ok := restored2[discordSettingsDeadlineKey]; ok {
		t.Fatalf("expected orphan deadline removed, got %#v", restored2)
	}
	if restored2["KEEP"] != json.Number("1") {
		t.Fatalf("unrelated key lost during orphan cleanup: %#v", restored2)
	}
}
