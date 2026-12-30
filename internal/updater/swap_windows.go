//go:build windows

package updater

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"

	"loom/internal/installer"
)

// AtomicSwapBinary replaces currentExePath with verifiedTmpPath on Windows by renaming
// the running executable aside to <exe>.old (valid on NTFS) and moving the verified
// binary into its place. On failure, it restores currentExePath and deletes verifiedTmpPath.
func AtomicSwapBinary(currentExePath, verifiedTmpPath string) error {
	if currentExePath == "" || verifiedTmpPath == "" {
		return errors.New("updater: empty swap path")
	}

	oldPath := currentExePath + ".old"
	_ = os.Remove(oldPath)

	hadCurrent := false
	if _, err := os.Stat(currentExePath); err == nil {
		hadCurrent = true
		if err := os.Rename(currentExePath, oldPath); err != nil {
			_ = os.Remove(verifiedTmpPath)
			return fmt.Errorf("updater: move current binary aside: %w", err)
		}
	}

	if err := os.Rename(verifiedTmpPath, currentExePath); err != nil {
		_ = os.Remove(verifiedTmpPath)
		if hadCurrent {
			_ = os.Rename(oldPath, currentExePath)
		}
		return fmt.Errorf("updater: activate new binary: %w", err)
	}

	return nil
}

// CleanupOldBinary silently removes the leftover <exe>.old binary left after an atomic swap.
func CleanupOldBinary(currentExePath string) {
	if currentExePath == "" {
		return
	}
	_ = os.Remove(currentExePath + ".old")
}

// ApplyUpdate downloads, verifies SHA256, swaps currentExePath atomically without killing
// any running Discord session, and updates HKCU Uninstall DisplayVersion if applicable.
func (u *Updater) ApplyUpdate(ctx context.Context, currentExePath string, rel *ReleaseInfo) (shaHex string, sizeBytes int64, err error) {
	targetDir := filepath.Dir(currentExePath)
	tmpPath, shaHex, sizeBytes, err := u.DownloadAndVerify(ctx, targetDir, rel)
	if err != nil {
		return "", 0, err
	}

	if err := AtomicSwapBinary(currentExePath, tmpPath); err != nil {
		return "", 0, err
	}

	if installedPath, pathErr := installer.InstalledExePath(); pathErr == nil {
		if fi1, e1 := os.Stat(currentExePath); e1 == nil {
			if fi2, e2 := os.Stat(installedPath); e2 == nil && os.SameFile(fi1, fi2) {
				_ = installer.UpdateUninstallVersion(rel.Version, sizeBytes)
			}
		}
	}

	return shaHex, sizeBytes, nil
}
