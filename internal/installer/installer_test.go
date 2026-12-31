//go:build windows

package installer

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestEmbeddedIconValid(t *testing.T) {
	if len(EmbeddedIconICO) < 22 {
		t.Fatalf("embedded icon too small: %d bytes", len(EmbeddedIconICO))
	}
	// ICO header: reserved=0x0000, type=0x0001
	if !bytes.Equal(EmbeddedIconICO[:4], []byte{0x00, 0x00, 0x01, 0x00}) {
		t.Fatalf("invalid embedded ICO header: %x", EmbeddedIconICO[:4])
	}
}

func TestFilesEqualSHA256(t *testing.T) {
	dir := t.TempDir()
	a := filepath.Join(dir, "a.bin")
	b := filepath.Join(dir, "b.bin")
	c := filepath.Join(dir, "c.bin")
	d := filepath.Join(dir, "d.bin")

	_ = os.WriteFile(a, []byte("loom-v1.0.4-payload"), 0o644)
	_ = os.WriteFile(b, []byte("loom-v1.0.4-payload"), 0o644)
	_ = os.WriteFile(c, []byte("loom-v1.0.4-changed"), 0o644)
	_ = os.WriteFile(d, []byte("short"), 0o644)

	eq, err := FilesEqualSHA256(a, b)
	if err != nil || !eq {
		t.Fatalf("expected identical files to match: eq=%v err=%v", eq, err)
	}
	eq, err = FilesEqualSHA256(a, c)
	if err != nil || eq {
		t.Fatalf("expected same-size different-content mismatch: eq=%v err=%v", eq, err)
	}
	eq, err = FilesEqualSHA256(a, d)
	if err != nil || eq {
		t.Fatalf("expected different-size mismatch: eq=%v err=%v", eq, err)
	}
}

func TestCreateAndReadShortcutTurkishUnicode(t *testing.T) {
	base := filepath.Join(t.TempDir(), "CİHAN_ŞĞÜÖÇ", "LoomTest")
	if err := os.MkdirAll(base, 0o755); err != nil {
		t.Fatal(err)
	}
	targetExe := filepath.Join(base, "loom.exe")
	iconFile := filepath.Join(base, "loom.ico")
	lnkPath := filepath.Join(base, "Loom Kaldır.lnk")

	_ = os.WriteFile(targetExe, []byte("exe"), 0o644)
	_ = os.WriteFile(iconFile, EmbeddedIconICO, 0o644)

	err := CreateShortcut(ShortcutSpec{
		LinkPath:    lnkPath,
		TargetPath:  targetExe,
		Arguments:   "--uninstall",
		WorkingDir:  base,
		IconPath:    iconFile,
		IconIndex:   0,
		Description: "Loom Kaldır",
	})
	if err != nil {
		t.Fatalf("CreateShortcut error: %v", err)
	}

	if _, err := os.Stat(lnkPath); err != nil {
		t.Fatalf("shortcut file missing: %v", err)
	}

	gotTarget, gotArgs, gotIcon, err := ReadShortcutTarget(lnkPath)
	if err != nil {
		t.Fatalf("ReadShortcutTarget error: %v", err)
	}
	assertSamePath(t, "target", gotTarget, targetExe)
	assertSamePath(t, "workingDir", filepath.Dir(gotTarget), base)
	if gotArgs != "--uninstall" {
		t.Fatalf("args = %q, want --uninstall", gotArgs)
	}

	gotIconPath := gotIcon
	if idx := strings.LastIndex(gotIconPath, ","); idx >= 0 {
		gotIconPath = gotIconPath[:idx]
	}
	assertSamePath(t, "icon", gotIconPath, iconFile)

	if !strings.Contains(gotTarget, "CİHAN_ŞĞÜÖÇ") {
		t.Fatalf("expected Turkish Unicode folder in target path %q", gotTarget)
	}
	if !strings.Contains(gotIconPath, "CİHAN_ŞĞÜÖÇ") {
		t.Fatalf("expected Turkish Unicode folder in icon path %q", gotIconPath)
	}
}

func TestCompareVersionsAndDowngradeProtection(t *testing.T) {
	if CompareVersions("1.1.5.0", "1.1.5") != 0 {
		t.Fatal("expected 1.1.5.0 == 1.1.5")
	}
	if CompareVersions("1.1.5", "1.1.2") <= 0 {
		t.Fatal("expected 1.1.5 > 1.1.2")
	}
	if CompareVersions("1.1.2", "1.1.5") >= 0 {
		t.Fatal("expected 1.1.2 < 1.1.5")
	}

	if got := classifyInstallStatus("1.1.2", "1.1.5.0", false); got != StatusInstalledNewer {
		t.Fatalf("older binary vs newer install: got %v, want StatusInstalledNewer", got)
	}
	if got := classifyInstallStatus("1.1.5", "1.1.5.0", false); got != StatusInstalledNewer {
		t.Fatalf("same version different build: got %v, want StatusInstalledNewer", got)
	}
	if got := classifyInstallStatus("1.1.5", "1.1.4.0", false); got != StatusUpdateAvailable {
		t.Fatalf("newer binary vs older install: got %v, want StatusUpdateAvailable", got)
	}
	if got := classifyInstallStatus("1.1.5", "1.1.5.0", true); got != StatusAlreadyUpToDate {
		t.Fatalf("identical hash: got %v, want StatusAlreadyUpToDate", got)
	}

	sysRoot := os.Getenv("SystemRoot")
	if sysRoot != "" {
		cmdExe := filepath.Join(sysRoot, "System32", "cmd.exe")
		if _, err := os.Stat(cmdExe); err == nil {
			ver, err := ReadPEFileVersion(cmdExe)
			if err != nil {
				t.Fatalf("ReadPEFileVersion(%s) error: %v", cmdExe, err)
			}
			if ver == "" || CompareVersions(ver, "0.0.0.0") <= 0 {
				t.Fatalf("unexpected cmd.exe PE version %q", ver)
			}
		}
	}
}

func assertSamePath(t *testing.T, label, got, want string) {
	t.Helper()

	fiGot, errGot := os.Stat(got)
	fiWant, errWant := os.Stat(want)
	if errGot == nil && errWant == nil {
		if !os.SameFile(fiGot, fiWant) {
			t.Fatalf("%s path mismatch: got %q, want %q", label, got, want)
		}
		return
	}

	canonGot, errCanonGot := filepath.EvalSymlinks(got)
	canonWant, errCanonWant := filepath.EvalSymlinks(want)
	if errCanonGot == nil && errCanonWant == nil && strings.EqualFold(filepath.Clean(canonGot), filepath.Clean(canonWant)) {
		return
	}

	t.Fatalf("%s = %q (stat=%v), want %q (stat=%v)", label, got, errGot, want, errWant)
}
