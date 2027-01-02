//go:build windows

package launcher

import (
	"context"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
	"time"
	"unsafe"
)

const (
	// SingleInstanceMutexName prevents multiple Loom instances from running concurrently.
	SingleInstanceMutexName = `Local\LoomDiscordLauncher`

	errAlreadyExists           syscall.Errno = 183
	processTerminate           uint32        = 0x0001
	processQueryLimitedInfo    uint32        = 0x1000
	wmClose                    uintptr       = 0x0010
	mbOK                       uintptr       = 0x00000000
	mbYesNo                    uintptr       = 0x00000004
	mbYesNoCancel              uintptr       = 0x00000003
	mbIconError                uintptr       = 0x00000010
	mbIconQuestion             uintptr       = 0x00000020
	mbIconInformation          uintptr       = 0x00000040
	mbSetForeground            uintptr       = 0x00010000
	defaultDiscordCloseTimeout               = 5 * time.Second

	// MessageBox return codes.
	IDOK     = 1
	IDCANCEL = 2
	IDYES    = 6
	IDNO     = 7
)

var (
	kernel32 = syscall.NewLazyDLL("kernel32.dll")
	user32   = syscall.NewLazyDLL("user32.dll")

	procCreateMutexW              = kernel32.NewProc("CreateMutexW")
	procReleaseMutex              = kernel32.NewProc("ReleaseMutex")
	procOpenProcess               = kernel32.NewProc("OpenProcess")
	procTerminateProcess          = kernel32.NewProc("TerminateProcess")
	procQueryFullProcessImageName = kernel32.NewProc("QueryFullProcessImageNameW")
	procGetLongPathNameW          = kernel32.NewProc("GetLongPathNameW")
	procGetShortPathNameW         = kernel32.NewProc("GetShortPathNameW")

	procEnumWindows              = user32.NewProc("EnumWindows")
	procGetWindowThreadProcessId = user32.NewProc("GetWindowThreadProcessId")
	procPostMessageW             = user32.NewProc("PostMessageW")
	procMessageBoxW              = user32.NewProc("MessageBoxW")
	procIsWindowVisible          = user32.NewProc("IsWindowVisible")
	procIsIconic                 = user32.NewProc("IsIconic")
	procGetWindowTextLengthW     = user32.NewProc("GetWindowTextLengthW")
)

// configureVisibleProcess ensures Discord starts with a normal, visible window (never hidden).
func configureVisibleProcess(cmd *exec.Cmd) {
	if cmd == nil {
		return
	}
	cmd.SysProcAttr = &syscall.SysProcAttr{
		HideWindow: false,
	}
}

// InstanceLock holds an acquired Windows named mutex handle.
type InstanceLock struct {
	handle syscall.Handle
}

// AcquireSingleInstance creates a named Windows mutex. If another instance already holds it,
// acquired is false and err is nil.
func AcquireSingleInstance(name string) (lock *InstanceLock, acquired bool, err error) {
	namePtr, err := syscall.UTF16PtrFromString(name)
	if err != nil {
		return nil, false, err
	}

	r1, _, callErr := procCreateMutexW.Call(0, 0, uintptr(unsafe.Pointer(namePtr)))
	if r1 == 0 {
		return nil, false, fmt.Errorf("launcher: CreateMutexW: %w", callErr)
	}
	handle := syscall.Handle(r1)

	if callErr == errAlreadyExists {
		_ = syscall.CloseHandle(handle)
		return nil, false, nil
	}

	return &InstanceLock{handle: handle}, true, nil
}

// Release releases and closes the named mutex.
func (l *InstanceLock) Release() error {
	if l == nil || l.handle == 0 {
		return nil
	}
	_, _, _ = procReleaseMutex.Call(uintptr(l.handle))
	err := syscall.CloseHandle(l.handle)
	l.handle = 0
	return err
}

// RunningProcess describes a running process without touching another process's memory.
type RunningProcess struct {
	PID         uint32
	ParentPID   uint32
	ImagePath   string
	PathUnknown bool
}

// ProcessSnapshot captures active Discord.exe and Discord-scoped Update.exe processes.
type ProcessSnapshot struct {
	Discord  []RunningProcess
	Updaters []RunningProcess
}

type processEntryInfo struct {
	PID       uint32
	ParentPID uint32
	ExeName   string
}

func isUpdaterExeName(exeName string) bool {
	return strings.EqualFold(exeName, "Update.exe") ||
		strings.EqualFold(exeName, "updater_bootstrap.exe")
}

// InspectDiscordProcesses enumerates running Discord.exe and Discord-scoped updater
// processes (Update.exe, updater_bootstrap.exe) along with their executable paths using
// unprivileged CreateToolhelp32Snapshot and QueryFullProcessImageNameW (no ReadProcessMemory).
func InspectDiscordProcesses(discordDir string) (ProcessSnapshot, error) {
	snap, err := syscall.CreateToolhelp32Snapshot(syscall.TH32CS_SNAPPROCESS, 0)
	if err != nil {
		return ProcessSnapshot{}, fmt.Errorf("create process snapshot: %w", err)
	}
	if snap == syscall.InvalidHandle {
		return ProcessSnapshot{}, fmt.Errorf("invalid process snapshot handle")
	}
	defer func() { _ = syscall.CloseHandle(snap) }()

	var entry syscall.ProcessEntry32
	entry.Size = uint32(unsafe.Sizeof(entry))
	if err := syscall.Process32First(snap, &entry); err != nil {
		return ProcessSnapshot{}, fmt.Errorf("process32first: %w", err)
	}

	var entries []processEntryInfo
	for {
		exeName := syscall.UTF16ToString(entry.ExeFile[:])
		if strings.EqualFold(exeName, "Discord.exe") || isUpdaterExeName(exeName) {
			entries = append(entries, processEntryInfo{
				PID:       entry.ProcessID,
				ParentPID: entry.ParentProcessID,
				ExeName:   exeName,
			})
		}
		if err := syscall.Process32Next(snap, &entry); err != nil {
			break
		}
	}

	return inspectProcessesFromEntries(discordDir, entries, queryProcessImagePath), nil
}

// inspectProcessesFromEntries classifies snapshot entries so tests can deterministically
// simulate OpenProcess/QueryFullProcessImageNameW failures and Unicode/8.3 paths.
func inspectProcessesFromEntries(
	discordDir string,
	entries []processEntryInfo,
	queryPath func(uint32) string,
) ProcessSnapshot {
	var out ProcessSnapshot
	cleanDir := filepath.Clean(strings.TrimSpace(discordDir))
	discordPIDs := make(map[uint32]struct{}, len(entries))

	for _, e := range entries {
		if strings.EqualFold(e.ExeName, "Discord.exe") {
			discordPIDs[e.PID] = struct{}{}
			imgPath := ""
			if queryPath != nil {
				imgPath = queryPath(e.PID)
			}
			out.Discord = append(out.Discord, RunningProcess{
				PID:         e.PID,
				ParentPID:   e.ParentPID,
				ImagePath:   imgPath,
				PathUnknown: imgPath == "",
			})
		}
	}

	for _, e := range entries {
		if !isUpdaterExeName(e.ExeName) {
			continue
		}
		imgPath := ""
		if queryPath != nil {
			imgPath = queryPath(e.PID)
		}
		switch {
		case imgPath != "" && isPathInDir(imgPath, cleanDir):
			out.Updaters = append(out.Updaters, RunningProcess{
				PID:       e.PID,
				ParentPID: e.ParentPID,
				ImagePath: imgPath,
			})
		case imgPath == "":
			if _, fromDiscord := discordPIDs[e.ParentPID]; fromDiscord {
				out.Updaters = append(out.Updaters, RunningProcess{
					PID:         e.PID,
					ParentPID:   e.ParentPID,
					PathUnknown: true,
				})
			}
		}
	}

	return out
}

// canonicalizePath expands Windows 8.3 short paths (e.g. ANL~1) and symlinks while
// safely preserving Turkish Unicode characters (ı, İ, Ş, Ğ, Ü, Ö, Ç).
func canonicalizePath(p string) string {
	cleaned := filepath.Clean(strings.TrimSpace(p))
	if cleaned == "" || cleaned == "." {
		return ""
	}
	if ptr, err := syscall.UTF16PtrFromString(cleaned); err == nil {
		buf := make([]uint16, 1024)
		r1, _, _ := procGetLongPathNameW.Call(
			uintptr(unsafe.Pointer(ptr)),
			uintptr(unsafe.Pointer(&buf[0])),
			uintptr(len(buf)),
		)
		if r1 > 0 && int(r1) < len(buf) {
			if expanded := syscall.UTF16ToString(buf[:r1]); expanded != "" {
				cleaned = filepath.Clean(expanded)
			}
		}
	}
	if eval, err := filepath.EvalSymlinks(cleaned); err == nil && eval != "" {
		cleaned = filepath.Clean(eval)
	}
	return cleaned
}

// SameBinaryPath compares two Windows executable paths using os.SameFile (safe for Unicode/CİHAN/Anıl)
// and canonicalized long-path comparison when a file or directory has been removed.
func SameBinaryPath(a, b string) bool {
	ca := filepath.Clean(strings.TrimSpace(a))
	cb := filepath.Clean(strings.TrimSpace(b))
	if ca == "" || cb == "" || ca == "." || cb == "." {
		return false
	}
	if ia, errA := os.Stat(ca); errA == nil {
		if ib, errB := os.Stat(cb); errB == nil {
			return os.SameFile(ia, ib)
		}
	}
	la := canonicalizePath(ca)
	lb := canonicalizePath(cb)
	return strings.EqualFold(la, lb)
}

func isAppDiscordPath(p string) bool {
	if p == "" {
		return false
	}
	if !strings.EqualFold(filepath.Base(p), "Discord.exe") {
		return false
	}
	parent := strings.ToLower(filepath.Base(filepath.Dir(p)))
	return strings.HasPrefix(parent, "app-") || strings.HasPrefix(parent, "phoenix-")
}

func discordClientKindFromPath(p string) string {
	parent := strings.ToLower(filepath.Base(filepath.Dir(p)))
	switch {
	case strings.HasPrefix(parent, "phoenix-"):
		return ClientKindPhoenix
	case strings.HasPrefix(parent, "app-"):
		return ClientKindElectron
	default:
		return ""
	}
}

// FindDiscordProcesses enumerates running Discord.exe and Discord-scoped Update.exe PIDs
// using unprivileged CreateToolhelp32Snapshot.
func FindDiscordProcesses(discordDir string) (discordPIDs []uint32, updaterPIDs []uint32, err error) {
	snap, err := InspectDiscordProcesses(discordDir)
	if err != nil {
		return nil, nil, err
	}
	discordPIDs = make([]uint32, 0, len(snap.Discord))
	for _, p := range snap.Discord {
		discordPIDs = append(discordPIDs, p.PID)
	}
	updaterPIDs = make([]uint32, 0, len(snap.Updaters))
	for _, p := range snap.Updaters {
		updaterPIDs = append(updaterPIDs, p.PID)
	}
	return discordPIDs, updaterPIDs, nil
}

// isPathInDir checks whether filePath resides inside dir (direct or nested subdirectory),
// handling Turkish Unicode characters (Anıl, CİHAN) and Windows 8.3 short paths (ANL~1)
// via os.SameFile and GetLongPathNameW canonicalization.
func isPathInDir(filePath, dir string) bool {
	cleanFile := filepath.Clean(strings.TrimSpace(filePath))
	if cleanFile == "" || cleanFile == "." {
		return false
	}
	parent := filepath.Dir(cleanFile)
	if dir != "" && dir != "." {
		cleanDir := filepath.Clean(strings.TrimSpace(dir))
		fiDir, errDir := os.Stat(cleanDir)
		canonDir := canonicalizePath(cleanDir)

		cur := parent
		for {
			if errDir == nil {
				if fiCur, errCur := os.Stat(cur); errCur == nil && os.SameFile(fiCur, fiDir) {
					return true
				}
			}
			if canonCur := canonicalizePath(cur); canonCur != "" && strings.EqualFold(canonCur, canonDir) {
				return true
			}
			next := filepath.Dir(cur)
			if next == cur {
				break
			}
			cur = next
		}
		return false
	}
	return strings.EqualFold(filepath.Base(parent), "Discord") &&
		strings.EqualFold(filepath.Base(cleanFile), "Update.exe")
}

func queryProcessImagePath(pid uint32) string {
	h, _, _ := procOpenProcess.Call(uintptr(processQueryLimitedInfo), 0, uintptr(pid))
	if h == 0 {
		return ""
	}
	defer syscall.CloseHandle(syscall.Handle(h))

	buf := make([]uint16, 1024)
	size := uint32(len(buf))
	r1, _, _ := procQueryFullProcessImageName.Call(
		h,
		0,
		uintptr(unsafe.Pointer(&buf[0])),
		uintptr(unsafe.Pointer(&size)),
	)
	if r1 == 0 || size == 0 {
		return ""
	}
	return syscall.UTF16ToString(buf[:size])
}

// CloseExistingDiscord gracefully closes already-running Discord.exe and Discord Update.exe
// processes (including tray/child workers) and verifies two clean snapshots so Electron's
// single-instance lock is completely released before launching with --proxy-server.
func CloseExistingDiscord(ctx context.Context, discordDir string, graceTimeout time.Duration) error {
	if graceTimeout <= 0 {
		graceTimeout = defaultDiscordCloseTimeout
	}

	discordPIDs, updaterPIDs, err := FindDiscordProcesses(discordDir)
	if err != nil || (len(discordPIDs) == 0 && len(updaterPIDs) == 0) {
		return err
	}

	if len(discordPIDs) > 0 {
		pidSet := make(map[uint32]struct{}, len(discordPIDs))
		for _, pid := range discordPIDs {
			pidSet[pid] = struct{}{}
		}
		postCloseToPIDs(pidSet)

		deadline := time.Now().Add(graceTimeout)
		for time.Now().Before(deadline) {
			if ctx.Err() != nil {
				return ctx.Err()
			}
			d, u, err := FindDiscordProcesses(discordDir)
			if err != nil || (len(d) == 0 && len(u) == 0) {
				return err
			}
			time.Sleep(200 * time.Millisecond)
		}
	}

	// Terminate any remaining Discord.exe / Update.exe processes (multi-pass until 2 clean scans).
	cleanScans := 0
	waitEnd := time.Now().Add(5 * time.Second)
	for time.Now().Before(waitEnd) {
		if ctx.Err() != nil {
			return ctx.Err()
		}
		d, u, err := FindDiscordProcesses(discordDir)
		if err != nil {
			return err
		}
		if len(d) == 0 && len(u) == 0 {
			cleanScans++
			if cleanScans >= 2 {
				return nil
			}
			time.Sleep(250 * time.Millisecond)
			continue
		}
		cleanScans = 0
		terminatePIDs(d)
		terminatePIDs(u)
		time.Sleep(200 * time.Millisecond)
	}

	d, u, err := FindDiscordProcesses(discordDir)
	if err != nil {
		return err
	}
	if len(d) > 0 || len(u) > 0 {
		return fmt.Errorf("launcher: existing Discord processes still running (discord=%d, updater=%d)", len(d), len(u))
	}
	return nil
}

func terminatePIDs(pids []uint32) {
	for _, pid := range pids {
		h, _, _ := procOpenProcess.Call(uintptr(processTerminate), 0, uintptr(pid))
		if h != 0 {
			_, _, _ = procTerminateProcess.Call(h, 0)
			_ = syscall.CloseHandle(syscall.Handle(h))
		}
	}
}

func postCloseToPIDs(pidSet map[uint32]struct{}) {
	cb := syscall.NewCallback(func(hwnd, _ uintptr) uintptr {
		var pid uint32
		_, _, _ = procGetWindowThreadProcessId.Call(hwnd, uintptr(unsafe.Pointer(&pid)))
		if _, ok := pidSet[pid]; ok {
			_, _, _ = procPostMessageW.Call(hwnd, wmClose, 0, 0)
		}
		return 1
	})
	_, _, _ = procEnumWindows.Call(cb, 0)
}

// WindowStats summarizes running Discord process and top-level window visibility state.
type WindowStats struct {
	ProcessCount     int
	UpdaterCount     int
	VisibleWindows   int
	MinimizedWindows int
	HiddenWindows    int
}

// StateSummary returns a concise classification of Discord's post-launch window state.
func (w WindowStats) StateSummary() string {
	switch {
	case w.VisibleWindows > 0:
		return "visible"
	case w.MinimizedWindows > 0:
		return "minimized"
	case w.HiddenWindows > 0:
		return "hidden_or_tray"
	default:
		return "no_window"
	}
}

// InspectDiscordWindows counts running Discord.exe / Update.exe processes and classifies their top-level windows.
func InspectDiscordWindows(discordDir string) (WindowStats, error) {
	discordPIDs, updaterPIDs, err := FindDiscordProcesses(discordDir)
	if err != nil {
		return WindowStats{}, err
	}
	stats := WindowStats{
		ProcessCount: len(discordPIDs),
		UpdaterCount: len(updaterPIDs),
	}
	if len(discordPIDs) == 0 && len(updaterPIDs) == 0 {
		return stats, nil
	}

	pidSet := make(map[uint32]struct{}, len(discordPIDs)+len(updaterPIDs))
	for _, pid := range discordPIDs {
		pidSet[pid] = struct{}{}
	}
	for _, pid := range updaterPIDs {
		pidSet[pid] = struct{}{}
	}

	cb := syscall.NewCallback(func(hwnd, _ uintptr) uintptr {
		var pid uint32
		_, _, _ = procGetWindowThreadProcessId.Call(hwnd, uintptr(unsafe.Pointer(&pid)))
		if _, ok := pidSet[pid]; !ok {
			return 1
		}
		visible, _, _ := procIsWindowVisible.Call(hwnd)
		if visible != 0 {
			iconic, _, _ := procIsIconic.Call(hwnd)
			if iconic != 0 {
				stats.MinimizedWindows++
			} else {
				stats.VisibleWindows++
			}
			return 1
		}
		titleLen, _, _ := procGetWindowTextLengthW.Call(hwnd)
		if titleLen > 0 {
			stats.HiddenWindows++
		}
		return 1
	})
	_, _, _ = procEnumWindows.Call(cb, 0)

	return stats, nil
}

// ShowErrorDialog displays a native Windows error dialog for silent GUI failures.
func ShowErrorDialog(title, message string) {
	showMessageBox(title, message, mbOK|mbIconError|mbSetForeground)
}

// ShowInfoDialog displays a native Windows information dialog.
func ShowInfoDialog(title, message string) {
	showMessageBox(title, message, mbOK|mbIconInformation|mbSetForeground)
}

// ShowPromptYesNo displays a Yes/No question dialog and returns IDYES or IDNO.
func ShowPromptYesNo(title, message string) int {
	return showMessageBox(title, message, mbYesNo|mbIconQuestion|mbSetForeground)
}

// ShowPromptYesNoCancel displays a Yes/No/Cancel question dialog and returns IDYES, IDNO, or IDCANCEL.
func ShowPromptYesNoCancel(title, message string) int {
	return showMessageBox(title, message, mbYesNoCancel|mbIconQuestion|mbSetForeground)
}

// ShowPromptYesNoCancelInfo displays a Yes/No/Cancel informational dialog and returns IDYES, IDNO, or IDCANCEL.
func ShowPromptYesNoCancelInfo(title, message string) int {
	return showMessageBox(title, message, mbYesNoCancel|mbIconInformation|mbSetForeground)
}

// ShowErrorWithLogOption shows an error dialog asking whether to open loom.log in Explorer.
// If the user clicks Yes (IDYES), explorer.exe selects logPath (or opens its folder).
func ShowErrorWithLogOption(title, message, logPath string) {
	fullMsg := message +
		"\n\nHata kaydını (loom.log) şimdi açmak ister misiniz?\n" +
		"(Evet derseniz dosya Gezgin'de seçili olarak açılır; doğrudan paylaşabilirsiniz.)"
	if showMessageBox(title, fullMsg, mbYesNo|mbIconError|mbSetForeground) == IDYES {
		_ = OpenLogInExplorer(logPath)
	}
}

// BuildExplorerSelectCmdLine constructs a UTF-16-safe explorer.exe command line that selects logPath
// when it exists, or opens its parent folder (or %APPDATA%\Loom) otherwise.
func BuildExplorerSelectCmdLine(logPath string) string {
	if logPath != "" {
		if info, err := os.Stat(logPath); err == nil && !info.IsDir() {
			return fmt.Sprintf(`explorer.exe /select,"%s"`, filepath.Clean(logPath))
		}
		dir := filepath.Dir(logPath)
		if info, err := os.Stat(dir); err == nil && info.IsDir() {
			return fmt.Sprintf(`explorer.exe "%s"`, filepath.Clean(dir))
		}
	}
	if appData, err := os.UserConfigDir(); err == nil {
		dir := filepath.Join(appData, "Loom")
		if info, statErr := os.Stat(dir); statErr == nil && info.IsDir() {
			return fmt.Sprintf(`explorer.exe "%s"`, dir)
		}
		return fmt.Sprintf(`explorer.exe "%s"`, appData)
	}
	return "explorer.exe"
}

// OpenLogInExplorer opens Windows Explorer highlighting logPath (or its parent folder).
func OpenLogInExplorer(logPath string) error {
	cmdLine := BuildExplorerSelectCmdLine(logPath)
	cmd := exec.Command("explorer.exe")
	cmd.SysProcAttr = &syscall.SysProcAttr{
		CmdLine: cmdLine,
	}
	if err := cmd.Start(); err != nil {
		return err
	}
	go func() { _ = cmd.Wait() }()
	return nil
}

func showMessageBox(title, message string, flags uintptr) int {
	titlePtr, err := syscall.UTF16PtrFromString(title)
	if err != nil {
		return 0
	}
	msgPtr, err := syscall.UTF16PtrFromString(message)
	if err != nil {
		return 0
	}
	r1, _, _ := procMessageBoxW.Call(
		0,
		uintptr(unsafe.Pointer(msgPtr)),
		uintptr(unsafe.Pointer(titlePtr)),
		flags,
	)
	return int(r1)
}
