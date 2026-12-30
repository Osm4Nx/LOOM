//go:build windows

package installer

import (
	"bytes"
	"os"
	"path/filepath"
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
	if gotTarget != targetExe {
		t.Fatalf("target = %q, want %q", gotTarget, targetExe)
	}
	if gotArgs != "--uninstall" {
		t.Fatalf("args = %q, want --uninstall", gotArgs)
	}
	if gotIcon != iconFile {
		t.Fatalf("icon = %q, want %q", gotIcon, iconFile)
	}
}
