package strategy

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"time"
)

const CurrentConfigVersion = 1

// Config stores the last verified DPI bypass strategy and auto-update state in %APPDATA%\Loom\config.json.
type Config struct {
	Version         int       `json:"version"`
	LastStrategy    string    `json:"last_strategy"`
	LastVerifiedAt  time.Time `json:"last_verified_at"`
	DoHProvider     string    `json:"doh_provider,omitempty"`
	AutoUpdate      *bool     `json:"auto_update,omitempty"`
	LastUpdateCheck time.Time `json:"last_update_check,omitempty"`
	SkippedVersion  string    `json:"skipped_version,omitempty"`
}

// IsAutoUpdateEnabled reports whether automatic update checks are enabled (default true).
func (c *Config) IsAutoUpdateEnabled() bool {
	if c == nil || c.AutoUpdate == nil {
		return true
	}
	return *c.AutoUpdate
}

// DefaultConfigPath returns %APPDATA%\Loom\config.json on Windows (via os.UserConfigDir).
func DefaultConfigPath() (string, error) {
	base, err := os.UserConfigDir()
	if err != nil {
		return "", fmt.Errorf("strategy: locate user config dir: %w", err)
	}
	return filepath.Join(base, "Loom", "config.json"), nil
}

// LoadConfig reads and parses a Config JSON file from path.
func LoadConfig(path string) (*Config, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	var cfg Config
	if err := json.Unmarshal(data, &cfg); err != nil {
		return nil, fmt.Errorf("strategy: decode config: %w", err)
	}
	return &cfg, nil
}

// SaveConfigAtomic writes cfg to path atomically via a temporary file in the same directory.
func SaveConfigAtomic(path string, cfg *Config) error {
	if cfg == nil {
		return fmt.Errorf("strategy: nil config")
	}
	dir := filepath.Dir(path)
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return fmt.Errorf("strategy: create config dir: %w", err)
	}

	cp := *cfg
	if cp.Version == 0 {
		cp.Version = CurrentConfigVersion
	}
	if cp.AutoUpdate == nil {
		enabled := true
		cp.AutoUpdate = &enabled
	}

	data, err := json.MarshalIndent(cp, "", "  ")
	if err != nil {
		return fmt.Errorf("strategy: encode config: %w", err)
	}
	data = append(data, '\n')

	tmp, err := os.CreateTemp(dir, "config-*.tmp")
	if err != nil {
		return fmt.Errorf("strategy: create temp config: %w", err)
	}
	tmpPath := tmp.Name()
	cleanup := true
	defer func() {
		if cleanup {
			_ = tmp.Close()
			_ = os.Remove(tmpPath)
		}
	}()

	if _, err := tmp.Write(data); err != nil {
		return fmt.Errorf("strategy: write temp config: %w", err)
	}
	if err := tmp.Sync(); err != nil {
		return fmt.Errorf("strategy: sync temp config: %w", err)
	}
	if err := tmp.Close(); err != nil {
		return fmt.Errorf("strategy: close temp config: %w", err)
	}

	if err := os.Rename(tmpPath, path); err != nil {
		return fmt.Errorf("strategy: replace config: %w", err)
	}
	cleanup = false
	return nil
}

// UpdateConfigAtomic loads any existing Config (ignoring ErrNotExist), applies mutate,
// and atomically persists the merged result so unrelated fields are preserved.
func UpdateConfigAtomic(path string, mutate func(*Config)) error {
	var cfg Config
	if existing, err := LoadConfig(path); err == nil && existing != nil {
		cfg = *existing
	} else if err != nil && !errors.Is(err, os.ErrNotExist) {
		return err
	}
	if mutate != nil {
		mutate(&cfg)
	}
	return SaveConfigAtomic(path, &cfg)
}
