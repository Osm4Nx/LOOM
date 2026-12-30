//go:build windows

package installer

import (
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"syscall"
	"unsafe"
)

type guid struct {
	Data1 uint32
	Data2 uint16
	Data3 uint16
	Data4 [8]byte
}

var (
	clsidShellLink  = guid{0x00021401, 0x0000, 0x0000, [8]byte{0xC0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x46}}
	iidIShellLinkW  = guid{0x000214F9, 0x0000, 0x0000, [8]byte{0xC0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x46}}
	iidIPersistFile = guid{0x0000010B, 0x0000, 0x0000, [8]byte{0xC0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x46}}

	ole32              = syscall.NewLazyDLL("ole32.dll")
	procCoInitializeEx = ole32.NewProc("CoInitializeEx")
	procCoUninitialize = ole32.NewProc("CoUninitialize")
	procCoCreateInst   = ole32.NewProc("CoCreateInstance")
	procCoTaskMemFree  = ole32.NewProc("CoTaskMemFree")
)

const (
	coinitApartmentThreaded = 0x2
	clsctxInprocServer      = 0x1
	rpcEChangedMode         = int32(-2147417850) // 0x80010106
	stgmRead                = 0x0
)

type comObject struct {
	vtbl *[32]uintptr
}

// ShortcutSpec describes a Windows .lnk shortcut to create via IShellLinkW.
type ShortcutSpec struct {
	LinkPath    string
	TargetPath  string
	Arguments   string
	WorkingDir  string
	IconPath    string
	IconIndex   int32
	Description string
}

// CreateShortcut writes a Windows .lnk shortcut using native COM (IShellLinkW + IPersistFile),
// preserving full UTF-16 Unicode paths (e.g. Turkish usernames) without spawning PowerShell/WScript.
func CreateShortcut(spec ShortcutSpec) error {
	if spec.LinkPath == "" || spec.TargetPath == "" {
		return fmt.Errorf("installer: shortcut link and target paths are required")
	}
	if err := os.MkdirAll(filepath.Dir(spec.LinkPath), 0o755); err != nil {
		return fmt.Errorf("installer: create shortcut dir: %w", err)
	}

	runtime.LockOSThread()
	defer runtime.UnlockOSThread()

	uninit, err := coInit()
	if err != nil {
		return err
	}
	if uninit {
		defer procCoUninitialize.Call()
	}

	var shellLink *comObject
	hr, _, _ := procCoCreateInst.Call(
		uintptr(unsafe.Pointer(&clsidShellLink)),
		0,
		clsctxInprocServer,
		uintptr(unsafe.Pointer(&iidIShellLinkW)),
		uintptr(unsafe.Pointer(&shellLink)),
	)
	if int32(hr) < 0 || shellLink == nil {
		return fmt.Errorf("installer: CoCreateInstance(IShellLinkW) failed: 0x%08X", uint32(hr))
	}
	defer comRelease(shellLink)

	// IShellLinkW::SetPath (slot 20)
	if err := comCallUTF16(shellLink, 20, spec.TargetPath); err != nil {
		return fmt.Errorf("SetPath: %w", err)
	}
	if spec.Arguments != "" {
		// IShellLinkW::SetArguments (slot 11)
		if err := comCallUTF16(shellLink, 11, spec.Arguments); err != nil {
			return fmt.Errorf("SetArguments: %w", err)
		}
	}
	if spec.WorkingDir != "" {
		// IShellLinkW::SetWorkingDirectory (slot 9)
		if err := comCallUTF16(shellLink, 9, spec.WorkingDir); err != nil {
			return fmt.Errorf("SetWorkingDirectory: %w", err)
		}
	}
	if spec.Description != "" {
		// IShellLinkW::SetDescription (slot 7)
		if err := comCallUTF16(shellLink, 7, spec.Description); err != nil {
			return fmt.Errorf("SetDescription: %w", err)
		}
	}
	if spec.IconPath != "" {
		// IShellLinkW::SetIconLocation (slot 17)
		iconPtr, err := syscall.UTF16PtrFromString(spec.IconPath)
		if err != nil {
			return err
		}
		hr, _, _ = syscall.SyscallN(
			shellLink.vtbl[17],
			uintptr(unsafe.Pointer(shellLink)),
			uintptr(unsafe.Pointer(iconPtr)),
			uintptr(spec.IconIndex),
		)
		if int32(hr) < 0 {
			return fmt.Errorf("SetIconLocation: 0x%08X", uint32(hr))
		}
	}

	var persistFile *comObject
	hr, _, _ = syscall.SyscallN(
		shellLink.vtbl[0], // IUnknown::QueryInterface
		uintptr(unsafe.Pointer(shellLink)),
		uintptr(unsafe.Pointer(&iidIPersistFile)),
		uintptr(unsafe.Pointer(&persistFile)),
	)
	if int32(hr) < 0 || persistFile == nil {
		return fmt.Errorf("QueryInterface(IPersistFile): 0x%08X", uint32(hr))
	}
	defer comRelease(persistFile)

	linkPtr, err := syscall.UTF16PtrFromString(spec.LinkPath)
	if err != nil {
		return err
	}
	// IPersistFile::Save (slot 6)
	hr, _, _ = syscall.SyscallN(
		persistFile.vtbl[6],
		uintptr(unsafe.Pointer(persistFile)),
		uintptr(unsafe.Pointer(linkPtr)),
		1, // fRemember = TRUE
	)
	if int32(hr) < 0 {
		return fmt.Errorf("IPersistFile::Save: 0x%08X", uint32(hr))
	}

	return nil
}

// ReadShortcutTarget reads TargetPath, Arguments, and IconLocation back from an existing .lnk file.
func ReadShortcutTarget(linkPath string) (targetPath, args, iconPath string, err error) {
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()

	uninit, err := coInit()
	if err != nil {
		return "", "", "", err
	}
	if uninit {
		defer procCoUninitialize.Call()
	}

	var shellLink *comObject
	hr, _, _ := procCoCreateInst.Call(
		uintptr(unsafe.Pointer(&clsidShellLink)),
		0,
		clsctxInprocServer,
		uintptr(unsafe.Pointer(&iidIShellLinkW)),
		uintptr(unsafe.Pointer(&shellLink)),
	)
	if int32(hr) < 0 || shellLink == nil {
		return "", "", "", fmt.Errorf("CoCreateInstance: 0x%08X", uint32(hr))
	}
	defer comRelease(shellLink)

	var persistFile *comObject
	hr, _, _ = syscall.SyscallN(
		shellLink.vtbl[0],
		uintptr(unsafe.Pointer(shellLink)),
		uintptr(unsafe.Pointer(&iidIPersistFile)),
		uintptr(unsafe.Pointer(&persistFile)),
	)
	if int32(hr) < 0 || persistFile == nil {
		return "", "", "", fmt.Errorf("QueryInterface(IPersistFile): 0x%08X", uint32(hr))
	}
	defer comRelease(persistFile)

	linkPtr, err := syscall.UTF16PtrFromString(linkPath)
	if err != nil {
		return "", "", "", err
	}
	// IPersistFile::Load (slot 5)
	hr, _, _ = syscall.SyscallN(
		persistFile.vtbl[5],
		uintptr(unsafe.Pointer(persistFile)),
		uintptr(unsafe.Pointer(linkPtr)),
		stgmRead,
	)
	if int32(hr) < 0 {
		return "", "", "", fmt.Errorf("IPersistFile::Load: 0x%08X", uint32(hr))
	}

	buf := make([]uint16, 1024)
	// IShellLinkW::GetPath (slot 3)
	hr, _, _ = syscall.SyscallN(
		shellLink.vtbl[3],
		uintptr(unsafe.Pointer(shellLink)),
		uintptr(unsafe.Pointer(&buf[0])),
		uintptr(len(buf)),
		0,
		0,
	)
	if int32(hr) < 0 {
		return "", "", "", fmt.Errorf("GetPath: 0x%08X", uint32(hr))
	}
	targetPath = syscall.UTF16ToString(buf)

	argBuf := make([]uint16, 1024)
	// IShellLinkW::GetArguments (slot 10)
	hr, _, _ = syscall.SyscallN(
		shellLink.vtbl[10],
		uintptr(unsafe.Pointer(shellLink)),
		uintptr(unsafe.Pointer(&argBuf[0])),
		uintptr(len(argBuf)),
	)
	if int32(hr) >= 0 {
		args = syscall.UTF16ToString(argBuf)
	}

	icoBuf := make([]uint16, 1024)
	var icoIdx int32
	// IShellLinkW::GetIconLocation (slot 16)
	hr, _, _ = syscall.SyscallN(
		shellLink.vtbl[16],
		uintptr(unsafe.Pointer(shellLink)),
		uintptr(unsafe.Pointer(&icoBuf[0])),
		uintptr(len(icoBuf)),
		uintptr(unsafe.Pointer(&icoIdx)),
	)
	if int32(hr) >= 0 {
		iconPath = syscall.UTF16ToString(icoBuf)
	}

	return targetPath, args, iconPath, nil
}

func coInit() (shouldUninit bool, err error) {
	hr, _, _ := procCoInitializeEx.Call(0, coinitApartmentThreaded)
	code := int32(hr)
	if code == rpcEChangedMode {
		return false, nil
	}
	if code < 0 {
		return false, fmt.Errorf("installer: CoInitializeEx: 0x%08X", uint32(hr))
	}
	return true, nil
}

func comRelease(obj *comObject) {
	if obj != nil {
		_, _, _ = syscall.SyscallN(obj.vtbl[2], uintptr(unsafe.Pointer(obj)))
	}
}

func comCallUTF16(obj *comObject, slot int, val string) error {
	ptr, err := syscall.UTF16PtrFromString(val)
	if err != nil {
		return err
	}
	hr, _, _ := syscall.SyscallN(obj.vtbl[slot], uintptr(unsafe.Pointer(obj)), uintptr(unsafe.Pointer(ptr)))
	if int32(hr) < 0 {
		return fmt.Errorf("0x%08X", uint32(hr))
	}
	return nil
}
