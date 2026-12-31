//go:build windows

package installer

import (
	"encoding/binary"
	"fmt"
	"syscall"
	"unicode/utf16"
	"unsafe"
)

const (
	uninstallSubKey = `Software\Microsoft\Windows\CurrentVersion\Uninstall\Loom`

	hkeyCurrentUser   uintptr = 0x80000001
	keyQueryValue     uintptr = 0x0001
	keySetValue       uintptr = 0x0002
	keyAllAccess      uintptr = 0x000F003F
	regSZ             uintptr = 1
	regDWORD          uintptr = 4
	errFileNotFound           = 2
	errPathNotFound           = 3
)

var (
	advapi32            = syscall.NewLazyDLL("advapi32.dll")
	procRegCreateKeyExW = advapi32.NewProc("RegCreateKeyExW")
	procRegOpenKeyExW   = advapi32.NewProc("RegOpenKeyExW")
	procRegQueryValueExW = advapi32.NewProc("RegQueryValueExW")
	procRegSetValueExW  = advapi32.NewProc("RegSetValueExW")
	procRegCloseKey     = advapi32.NewProc("RegCloseKey")
	procRegDeleteTreeW  = advapi32.NewProc("RegDeleteTreeW")
)

// WriteUninstallRegistry writes standard per-user HKCU Uninstall metadata (zero admin rights)
// so Loom appears in Windows Settings -> Installed Apps.
func WriteUninstallRegistry(installDir, exePath, iconPath, version string, sizeBytes int64) error {
	subKeyPtr, err := syscall.UTF16PtrFromString(uninstallSubKey)
	if err != nil {
		return err
	}

	var hKey uintptr
	r1, _, _ := procRegCreateKeyExW.Call(
		hkeyCurrentUser,
		uintptr(unsafe.Pointer(subKeyPtr)),
		0,
		0,
		0,
		keyAllAccess,
		0,
		uintptr(unsafe.Pointer(&hKey)),
		0,
	)
	if r1 != 0 {
		return fmt.Errorf("installer: RegCreateKeyExW failed: %d", r1)
	}
	defer procRegCloseKey.Call(hKey)

	strValues := map[string]string{
		"DisplayName":     "Loom",
		"DisplayVersion":  version,
		"Publisher":       "Loom",
		"DisplayIcon":     iconPath,
		"InstallLocation": installDir,
		"UninstallString": fmt.Sprintf(`"%s" --uninstall`, exePath),
	}
	for k, v := range strValues {
		if err := regSetSZ(hKey, k, v); err != nil {
			return fmt.Errorf("installer: set reg %s: %w", k, err)
		}
	}

	sizeKB := uint32(max(1, (sizeBytes+1023)/1024))
	dwordValues := map[string]uint32{
		"NoModify":      1,
		"NoRepair":      1,
		"EstimatedSize": sizeKB,
	}
	for k, v := range dwordValues {
		if err := regSetDWORD(hKey, k, v); err != nil {
			return fmt.Errorf("installer: set reg %s: %w", k, err)
		}
	}

	return nil
}

// UpdateUninstallVersion updates DisplayVersion (and EstimatedSize when positive)
// on an existing HKCU Uninstall key without creating one if Loom is running portably.
func UpdateUninstallVersion(ver string, sizeBytes int64) error {
	subKeyPtr, err := syscall.UTF16PtrFromString(uninstallSubKey)
	if err != nil {
		return err
	}

	var hKey uintptr
	r1, _, _ := procRegOpenKeyExW.Call(
		hkeyCurrentUser,
		uintptr(unsafe.Pointer(subKeyPtr)),
		0,
		keySetValue,
		uintptr(unsafe.Pointer(&hKey)),
	)
	if r1 == errFileNotFound || r1 == errPathNotFound {
		return nil
	}
	if r1 != 0 {
		return fmt.Errorf("installer: RegOpenKeyExW failed: %d", r1)
	}
	defer procRegCloseKey.Call(hKey)

	if err := regSetSZ(hKey, "DisplayVersion", ver); err != nil {
		return fmt.Errorf("installer: update reg DisplayVersion: %w", err)
	}
	if sizeBytes > 0 {
		sizeKB := uint32(max(1, (sizeBytes+1023)/1024))
		if err := regSetDWORD(hKey, "EstimatedSize", sizeKB); err != nil {
			return fmt.Errorf("installer: update reg EstimatedSize: %w", err)
		}
	}
	return nil
}

// ReadUninstallDisplayVersion reads DisplayVersion from Loom's HKCU Uninstall key.
func ReadUninstallDisplayVersion() string {
	subKeyPtr, err := syscall.UTF16PtrFromString(uninstallSubKey)
	if err != nil {
		return ""
	}

	var hKey uintptr
	r1, _, _ := procRegOpenKeyExW.Call(
		hkeyCurrentUser,
		uintptr(unsafe.Pointer(subKeyPtr)),
		0,
		keyQueryValue,
		uintptr(unsafe.Pointer(&hKey)),
	)
	if r1 != 0 {
		return ""
	}
	defer procRegCloseKey.Call(hKey)

	valNamePtr, err := syscall.UTF16PtrFromString("DisplayVersion")
	if err != nil {
		return ""
	}

	var valType uint32
	var bufLen uint32
	r2, _, _ := procRegQueryValueExW.Call(
		hKey,
		uintptr(unsafe.Pointer(valNamePtr)),
		0,
		uintptr(unsafe.Pointer(&valType)),
		0,
		uintptr(unsafe.Pointer(&bufLen)),
	)
	if r2 != 0 || valType != uint32(regSZ) || bufLen < 2 || bufLen > 1024 {
		return ""
	}

	buf := make([]uint16, (bufLen+1)/2)
	r3, _, _ := procRegQueryValueExW.Call(
		hKey,
		uintptr(unsafe.Pointer(valNamePtr)),
		0,
		uintptr(unsafe.Pointer(&valType)),
		uintptr(unsafe.Pointer(&buf[0])),
		uintptr(unsafe.Pointer(&bufLen)),
	)
	if r3 != 0 {
		return ""
	}
	return syscall.UTF16ToString(buf)
}

// DeleteUninstallRegistry removes the HKCU Uninstall key for Loom.
func DeleteUninstallRegistry() error {
	subKeyPtr, err := syscall.UTF16PtrFromString(uninstallSubKey)
	if err != nil {
		return err
	}
	r1, _, _ := procRegDeleteTreeW.Call(hkeyCurrentUser, uintptr(unsafe.Pointer(subKeyPtr)))
	if r1 != 0 && r1 != errFileNotFound && r1 != errPathNotFound {
		return fmt.Errorf("installer: RegDeleteTreeW failed: %d", r1)
	}
	return nil
}

func regSetSZ(hKey uintptr, name, value string) error {
	namePtr, err := syscall.UTF16PtrFromString(name)
	if err != nil {
		return err
	}
	u := append(utf16.Encode([]rune(value)), 0)
	buf := make([]byte, len(u)*2)
	for i, w := range u {
		binary.LittleEndian.PutUint16(buf[i*2:i*2+2], w)
	}
	r1, _, _ := procRegSetValueExW.Call(
		hKey,
		uintptr(unsafe.Pointer(namePtr)),
		0,
		regSZ,
		uintptr(unsafe.Pointer(&buf[0])),
		uintptr(len(buf)),
	)
	if r1 != 0 {
		return fmt.Errorf("RegSetValueExW(%s) code=%d", name, r1)
	}
	return nil
}

func regSetDWORD(hKey uintptr, name string, value uint32) error {
	namePtr, err := syscall.UTF16PtrFromString(name)
	if err != nil {
		return err
	}
	var buf [4]byte
	binary.LittleEndian.PutUint32(buf[:], value)
	r1, _, _ := procRegSetValueExW.Call(
		hKey,
		uintptr(unsafe.Pointer(namePtr)),
		0,
		regDWORD,
		uintptr(unsafe.Pointer(&buf[0])),
		4,
	)
	if r1 != 0 {
		return fmt.Errorf("RegSetValueExW(%s) code=%d", name, r1)
	}
	return nil
}
