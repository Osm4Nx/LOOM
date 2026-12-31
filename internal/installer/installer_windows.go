//go:build windows

package installer

import (
	"crypto/sha256"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
	"time"
	"unsafe"

	"loom/internal/version"
)

// InstallStatus describes the relationship between the currently running binary and %LOCALAPPDATA%\Loom\loom.exe.
type InstallStatus int

const (
	StatusRunningInstalled InstallStatus = iota
	StatusNotInstalled
	StatusUpdateAvailable
	StatusAlreadyUpToDate
	StatusInstalledNewer
)

var (
	kernel32             = syscall.NewLazyDLL("kernel32.dll")
	procOpenProcess      = kernel32.NewProc("OpenProcess")
	procTerminateProcess = kernel32.NewProc("TerminateProcess")
)

const processTerminate uint32 = 0x0001

// CheckInstallStatus inspects whether the current executable is running from %LOCALAPPDATA%\Loom\loom.exe
// and whether the installed binary matches the running one.
func CheckInstallStatus() (status InstallStatus, installedExe string, err error) {
	curExe, err := os.Executable()
	if err != nil {
		return StatusNotInstalled, "", err
	}
	installedExe, err = InstalledExePath()
	if err != nil {
		return StatusNotInstalled, "", err
	}

	curInfo, errCur := os.Stat(curExe)
	instInfo, errInst := os.Stat(installedExe)
	if errInst != nil {
		if os.IsNotExist(errInst) {
			return StatusNotInstalled, installedExe, nil
		}
		return StatusNotInstalled, installedExe, errInst
	}
	if errCur == nil && os.SameFile(curInfo, instInfo) {
		return StatusRunningInstalled, installedExe, nil
	}

	same, err := FilesEqualSHA256(curExe, installedExe)
	if err != nil {
		return classifyInstallStatus(version.Version, ReadInstalledVersion(installedExe), false), installedExe, nil
	}
	return classifyInstallStatus(version.Version, ReadInstalledVersion(installedExe), same), installedExe, nil
}

// FilesEqualSHA256 reports whether files a and b have identical size and SHA-256 digest.
func FilesEqualSHA256(a, b string) (bool, error) {
	ia, err := os.Stat(a)
	if err != nil {
		return false, err
	}
	ib, err := os.Stat(b)
	if err != nil {
		return false, err
	}
	if ia.Size() != ib.Size() {
		return false, nil
	}
	ha, err := fileSHA256(a)
	if err != nil {
		return false, err
	}
	hb, err := fileSHA256(b)
	if err != nil {
		return false, err
	}
	return ha == hb, nil
}

func fileSHA256(path string) ([32]byte, error) {
	var sum [32]byte
	f, err := os.Open(path)
	if err != nil {
		return sum, err
	}
	defer f.Close()

	h := sha256.New()
	if _, err := io.Copy(h, f); err != nil {
		return sum, err
	}
	copy(sum[:], h.Sum(nil))
	return sum, nil
}

// StopOtherLoomProcesses terminates any running loom.exe instances other than the current process.
func StopOtherLoomProcesses(timeout time.Duration) error {
	if timeout <= 0 {
		timeout = 5 * time.Second
	}
	selfPID := uint32(os.Getpid())

	deadline := time.Now().Add(timeout)
	for {
		pids, err := findOtherLoomPIDs(selfPID)
		if err != nil {
			return err
		}
		if len(pids) == 0 {
			return nil
		}
		for _, pid := range pids {
			h, _, _ := procOpenProcess.Call(uintptr(processTerminate), 0, uintptr(pid))
			if h != 0 {
				_, _, _ = procTerminateProcess.Call(h, 0)
				_ = syscall.CloseHandle(syscall.Handle(h))
			}
		}
		if !time.Now().Before(deadline) {
			return errors.New("installer: timed out stopping running loom.exe")
		}
		time.Sleep(150 * time.Millisecond)
	}
}

func findOtherLoomPIDs(selfPID uint32) ([]uint32, error) {
	snap, err := syscall.CreateToolhelp32Snapshot(syscall.TH32CS_SNAPPROCESS, 0)
	if err != nil {
		return nil, err
	}
	defer syscall.CloseHandle(snap)

	var entry syscall.ProcessEntry32
	entry.Size = uint32(unsafe.Sizeof(entry))
	if err := syscall.Process32First(snap, &entry); err != nil {
		return nil, err
	}

	var pids []uint32
	for {
		if entry.ProcessID != selfPID {
			exeName := syscall.UTF16ToString(entry.ExeFile[:])
			if strings.EqualFold(exeName, "loom.exe") {
				pids = append(pids, entry.ProcessID)
			}
		}
		if err := syscall.Process32Next(snap, &entry); err != nil {
			break
		}
	}
	return pids, nil
}

// Install installs Loom into %LOCALAPPDATA%\Loom, writes the embedded .ico,
// creates Desktop and Start Menu shortcuts via COM, writes HKCU Uninstall info,
// and refreshes the Windows icon cache.
func Install() (installedExe string, err error) {
	if err := StopOtherLoomProcesses(5 * time.Second); err != nil {
		return "", err
	}

	installDir, err := InstallDir()
	if err != nil {
		return "", err
	}
	if err := os.MkdirAll(installDir, 0o755); err != nil {
		return "", fmt.Errorf("installer: create install dir: %w", err)
	}

	curExe, err := os.Executable()
	if err != nil {
		return "", err
	}
	srcExe := curExe
	if strings.EqualFold(filepath.Base(curExe), "loom-cli.exe") {
		guiSibling := filepath.Join(filepath.Dir(curExe), "loom.exe")
		if info, statErr := os.Stat(guiSibling); statErr == nil && !info.IsDir() {
			srcExe = guiSibling
		}
	}

	installedExe = filepath.Join(installDir, "loom.exe")
	installedIco := filepath.Join(installDir, "loom.ico")

	sameFile := false
	if ci, err1 := os.Stat(srcExe); err1 == nil {
		if ii, err2 := os.Stat(installedExe); err2 == nil && os.SameFile(ci, ii) {
			sameFile = true
		}
	}
	if !sameFile {
		if err := copyFileAtomic(srcExe, installedExe); err != nil {
			return "", fmt.Errorf("installer: copy loom.exe: %w", err)
		}
	}

	if err := writeBytesAtomic(installedIco, EmbeddedIconICO); err != nil {
		return "", fmt.Errorf("installer: write loom.ico: %w", err)
	}

	desktopDir, err := DesktopDir()
	if err != nil {
		return "", err
	}
	// Clean stale loom.exe.lnk if present; never touch a direct loom.exe on Desktop.
	_ = os.Remove(filepath.Join(desktopDir, "loom.exe.lnk"))

	if err := CreateShortcut(ShortcutSpec{
		LinkPath:    filepath.Join(desktopDir, "Loom.lnk"),
		TargetPath:  installedExe,
		WorkingDir:  installDir,
		IconPath:    installedIco,
		IconIndex:   0,
		Description: "Loom",
	}); err != nil {
		return "", fmt.Errorf("installer: desktop shortcut: %w", err)
	}

	startMenuDir, err := StartMenuLoomDir()
	if err != nil {
		return "", err
	}
	if err := CreateShortcut(ShortcutSpec{
		LinkPath:    filepath.Join(startMenuDir, "Loom.lnk"),
		TargetPath:  installedExe,
		WorkingDir:  installDir,
		IconPath:    installedIco,
		IconIndex:   0,
		Description: "Loom",
	}); err != nil {
		return "", fmt.Errorf("installer: start menu shortcut: %w", err)
	}
	if err := CreateShortcut(ShortcutSpec{
		LinkPath:    filepath.Join(startMenuDir, "Loom Kaldır.lnk"),
		TargetPath:  installedExe,
		Arguments:   "--uninstall",
		WorkingDir:  installDir,
		IconPath:    installedIco,
		IconIndex:   0,
		Description: "Loom Kaldır",
	}); err != nil {
		return "", fmt.Errorf("installer: start menu uninstall shortcut: %w", err)
	}

	var sizeBytes int64
	if info, statErr := os.Stat(installedExe); statErr == nil {
		sizeBytes = info.Size()
	}
	if err := WriteUninstallRegistry(installDir, installedExe, installedIco, version.Version, sizeBytes); err != nil {
		return "", err
	}

	RefreshIconCache()
	return installedExe, nil
}

// Uninstall removes Loom shortcuts, HKCU Uninstall registry, %APPDATA%\Loom, and %LOCALAPPDATA%\Loom.
// If running from inside %LOCALAPPDATA%\Loom, it schedules a hidden delayed self-delete on exit.
func Uninstall(beforeDeleteConfig func()) (selfScheduled bool, err error) {
	_ = StopOtherLoomProcesses(5 * time.Second)

	if desktopDir, derr := DesktopDir(); derr == nil {
		_ = os.Remove(filepath.Join(desktopDir, "Loom.lnk"))
		_ = os.Remove(filepath.Join(desktopDir, "loom.exe.lnk"))
	}
	if startMenuDir, serr := StartMenuLoomDir(); serr == nil {
		_ = os.RemoveAll(startMenuDir)
	}

	if rerr := DeleteUninstallRegistry(); rerr != nil {
		return false, rerr
	}

	if beforeDeleteConfig != nil {
		beforeDeleteConfig()
	}
	if cfgDir, cerr := ConfigDir(); cerr == nil {
		_ = os.RemoveAll(cfgDir)
	}

	installDir, err := InstallDir()
	if err == nil {
		curExe, exeErr := os.Executable()
		runningInsideInstall := false
		if exeErr == nil {
			if fi1, e1 := os.Stat(filepath.Dir(curExe)); e1 == nil {
				if fi2, e2 := os.Stat(installDir); e2 == nil && os.SameFile(fi1, fi2) {
					runningInsideInstall = true
				}
			}
		}

		if runningInsideInstall {
			_ = os.Remove(filepath.Join(installDir, "loom.ico"))
			if schedErr := scheduleSelfDelete(curExe, installDir); schedErr == nil {
				selfScheduled = true
			}
		} else {
			_ = os.RemoveAll(installDir)
		}
	}

	RefreshIconCache()
	return selfScheduled, nil
}

func scheduleSelfDelete(exePath, installDir string) error {
	comspec := os.Getenv("ComSpec")
	if comspec == "" {
		comspec = "cmd.exe"
	}
	cmdLine := fmt.Sprintf(
		`"%s" /C ping -n 3 127.0.0.1 >NUL & del /F /Q "%s" & rmdir /S /Q "%s"`,
		comspec, exePath, installDir,
	)
	cmd := exec.Command(comspec)
	cmd.SysProcAttr = &syscall.SysProcAttr{
		HideWindow: true,
		CmdLine:    cmdLine,
	}
	if err := cmd.Start(); err != nil {
		return err
	}
	go func() { _ = cmd.Wait() }()
	return nil
}

// LaunchInstalled starts the installed %LOCALAPPDATA%\Loom\loom.exe visibly and exits.
func LaunchInstalled(exePath string, extraArgs ...string) error {
	cmd := exec.Command(exePath, extraArgs...)
	cmd.Dir = filepath.Dir(exePath)
	cmd.Env = os.Environ()
	cmd.SysProcAttr = &syscall.SysProcAttr{HideWindow: false}
	if err := cmd.Start(); err != nil {
		return err
	}
	go func() { _ = cmd.Wait() }()
	return nil
}

func copyFileAtomic(src, dst string) error {
	in, err := os.Open(src)
	if err != nil {
		return err
	}
	defer in.Close()

	dir := filepath.Dir(dst)
	tmp, err := os.CreateTemp(dir, "loom-*.tmp")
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

	if _, err := io.Copy(tmp, in); err != nil {
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	if err := os.Rename(tmpName, dst); err != nil {
		return err
	}
	cleanup = false
	return nil
}

func writeBytesAtomic(dst string, data []byte) error {
	dir := filepath.Dir(dst)
	tmp, err := os.CreateTemp(dir, "loom-*.tmp")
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
	if err := tmp.Close(); err != nil {
		return err
	}
	if err := os.Rename(tmpName, dst); err != nil {
		return err
	}
	cleanup = false
	return nil
}
