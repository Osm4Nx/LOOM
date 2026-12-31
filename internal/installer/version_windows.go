//go:build windows

package installer

import (
	"fmt"
	"runtime"
	"strconv"
	"strings"
	"syscall"
	"unsafe"
)

var (
	versionDLL               = syscall.NewLazyDLL("version.dll")
	procGetFileVersionSizeW  = versionDLL.NewProc("GetFileVersionInfoSizeW")
	procGetFileVersionInfoW  = versionDLL.NewProc("GetFileVersionInfoW")
	procVerQueryValueW       = versionDLL.NewProc("VerQueryValueW")
)

type vsFixedFileInfo struct {
	Signature        uint32
	StrucVersion     uint32
	FileVersionMS    uint32
	FileVersionLS    uint32
	ProductVersionMS uint32
	ProductVersionLS uint32
	FileFlagsMask    uint32
	FileFlags        uint32
	FileOS           uint32
	FileType         uint32
	FileSubtype      uint32
	FileDateMS       uint32
	FileDateLS       uint32
}

// CompareVersions compares two dot-separated version strings numerically (-1, 0, +1),
// ignoring leading "v"/"V" and trailing zero segments (so 1.1.5.0 equals 1.1.5).
func CompareVersions(a, b string) int {
	pa := parseVersionParts(a)
	pb := parseVersionParts(b)
	n := max(len(pa), len(pb))
	for i := range n {
		var va, vb int
		if i < len(pa) {
			va = pa[i]
		}
		if i < len(pb) {
			vb = pb[i]
		}
		if va < vb {
			return -1
		}
		if va > vb {
			return 1
		}
	}
	return 0
}

func parseVersionParts(raw string) []int {
	v := strings.TrimSpace(strings.TrimPrefix(strings.TrimPrefix(raw, "v"), "V"))
	if idx := strings.IndexAny(v, "-+"); idx >= 0 {
		v = v[:idx]
	}
	if v == "" {
		return nil
	}
	segs := strings.Split(v, ".")
	out := make([]int, 0, len(segs))
	for _, s := range segs {
		num, err := strconv.Atoi(strings.TrimSpace(s))
		if err != nil || num < 0 {
			num = 0
		}
		out = append(out, num)
	}
	return out
}

// ReadPEFileVersion reads VS_FIXEDFILEINFO from exePath via Windows version.dll.
func ReadPEFileVersion(exePath string) (string, error) {
	pathPtr, err := syscall.UTF16PtrFromString(exePath)
	if err != nil {
		return "", err
	}

	var handle uint32
	size, _, callErr := procGetFileVersionSizeW.Call(
		uintptr(unsafe.Pointer(pathPtr)),
		uintptr(unsafe.Pointer(&handle)),
	)
	if size == 0 {
		return "", fmt.Errorf("installer: GetFileVersionInfoSizeW(%s): %v", exePath, callErr)
	}

	buf := make([]byte, size)
	r1, _, callErr := procGetFileVersionInfoW.Call(
		uintptr(unsafe.Pointer(pathPtr)),
		uintptr(handle),
		size,
		uintptr(unsafe.Pointer(&buf[0])),
	)
	if r1 == 0 {
		return "", fmt.Errorf("installer: GetFileVersionInfoW(%s): %v", exePath, callErr)
	}

	subBlock, err := syscall.UTF16PtrFromString(`\`)
	if err != nil {
		return "", err
	}
	var ptr unsafe.Pointer
	var valLen uint32
	r2, _, callErr := procVerQueryValueW.Call(
		uintptr(unsafe.Pointer(&buf[0])),
		uintptr(unsafe.Pointer(subBlock)),
		uintptr(unsafe.Pointer(&ptr)),
		uintptr(unsafe.Pointer(&valLen)),
	)
	if r2 == 0 || ptr == nil || valLen < uint32(unsafe.Sizeof(vsFixedFileInfo{})) {
		runtime.KeepAlive(buf)
		return "", fmt.Errorf("installer: VerQueryValueW(%s): %v", exePath, callErr)
	}

	ffi := *(*vsFixedFileInfo)(ptr)
	runtime.KeepAlive(buf)
	if ffi.Signature != 0xFEEF04BD {
		return "", fmt.Errorf("installer: unexpected VS_FIXEDFILEINFO signature 0x%08X", ffi.Signature)
	}

	maj := uint16(ffi.FileVersionMS >> 16)
	min := uint16(ffi.FileVersionMS & 0xFFFF)
	pat := uint16(ffi.FileVersionLS >> 16)
	bld := uint16(ffi.FileVersionLS & 0xFFFF)
	return fmt.Sprintf("%d.%d.%d.%d", maj, min, pat, bld), nil
}

// ReadInstalledVersion determines the installed Loom version from PE resources first,
// falling back to HKCU Uninstall DisplayVersion.
func ReadInstalledVersion(installedExe string) string {
	if ver, err := ReadPEFileVersion(installedExe); err == nil && ver != "" && CompareVersions(ver, "0.0.0.0") > 0 {
		return ver
	}
	return ReadUninstallDisplayVersion()
}

func classifyInstallStatus(runningVer, installedVer string, sameHash bool) InstallStatus {
	if sameHash {
		return StatusAlreadyUpToDate
	}
	if strings.TrimSpace(installedVer) != "" && CompareVersions(installedVer, runningVer) >= 0 {
		return StatusInstalledNewer
	}
	return StatusUpdateAvailable
}
