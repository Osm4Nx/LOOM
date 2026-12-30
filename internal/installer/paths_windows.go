//go:build windows

package installer

import (
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"syscall"
	"unsafe"
)

var (
	folderIDDesktop  = guid{0xB4BFCC3A, 0xDB2C, 0x424C, [8]byte{0xB0, 0x29, 0x7F, 0xE9, 0x9A, 0x87, 0xC6, 0x41}}
	folderIDPrograms = guid{0xA77F5D77, 0x2E2B, 0x44C3, [8]byte{0xA6, 0xA2, 0xAB, 0xA6, 0x01, 0x05, 0x4A, 0x51}}

	shell32                  = syscall.NewLazyDLL("shell32.dll")
	procSHGetKnownFolderPath = shell32.NewProc("SHGetKnownFolderPath")
	procSHChangeNotify       = shell32.NewProc("SHChangeNotify")
)

const (
	kfFlagCreate = 0x00008000
	shcneAssoc   = 0x08000000
	shcnfIdList  = 0x0000
)

// InstallDir returns %LOCALAPPDATA%\Loom.
func InstallDir() (string, error) {
	base := os.Getenv("LOCALAPPDATA")
	if base == "" {
		return "", errors.New("installer: LOCALAPPDATA environment variable is empty")
	}
	return filepath.Join(base, "Loom"), nil
}

// InstalledExePath returns %LOCALAPPDATA%\Loom\loom.exe.
func InstalledExePath() (string, error) {
	dir, err := InstallDir()
	if err != nil {
		return "", err
	}
	return filepath.Join(dir, "loom.exe"), nil
}

// InstalledIconPath returns %LOCALAPPDATA%\Loom\loom.ico.
func InstalledIconPath() (string, error) {
	dir, err := InstallDir()
	if err != nil {
		return "", err
	}
	return filepath.Join(dir, "loom.ico"), nil
}

// ConfigDir returns %APPDATA%\Loom.
func ConfigDir() (string, error) {
	base, err := os.UserConfigDir()
	if err != nil {
		return "", fmt.Errorf("installer: locate APPDATA: %w", err)
	}
	return filepath.Join(base, "Loom"), nil
}

// DesktopDir resolves the user's real Desktop directory (including OneDrive redirection)
// via SHGetKnownFolderPath(FOLDERID_Desktop).
func DesktopDir() (string, error) {
	return knownFolderPath(&folderIDDesktop)
}

// StartMenuLoomDir resolves <Programs>\Loom via SHGetKnownFolderPath(FOLDERID_Programs).
func StartMenuLoomDir() (string, error) {
	programs, err := knownFolderPath(&folderIDPrograms)
	if err != nil {
		return "", err
	}
	return filepath.Join(programs, "Loom"), nil
}

func knownFolderPath(id *guid) (string, error) {
	var ptr *uint16
	hr, _, _ := procSHGetKnownFolderPath.Call(
		uintptr(unsafe.Pointer(id)),
		kfFlagCreate,
		0,
		uintptr(unsafe.Pointer(&ptr)),
	)
	if int32(hr) < 0 || ptr == nil {
		return "", fmt.Errorf("installer: SHGetKnownFolderPath failed: 0x%08X", uint32(hr))
	}
	defer procCoTaskMemFree.Call(uintptr(unsafe.Pointer(ptr)))

	slice := unsafe.Slice(ptr, 32768)
	return syscall.UTF16ToString(slice), nil
}

// RefreshIconCache notifies Windows Explorer and Shell to reload shortcut/file icons.
func RefreshIconCache() {
	if sysRoot := os.Getenv("SystemRoot"); sysRoot != "" {
		ie4 := filepath.Join(sysRoot, "System32", "ie4uinit.exe")
		if _, err := os.Stat(ie4); err == nil {
			cmd := exec.Command(ie4, "-show")
			cmd.SysProcAttr = &syscall.SysProcAttr{HideWindow: true}
			_ = cmd.Run()
		}
	}
	_, _, _ = procSHChangeNotify.Call(shcneAssoc, shcnfIdList, 0, 0)
}
