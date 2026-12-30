package updater

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"loom/internal/strategy"
)

func TestCompareSemverAndIsNewer(t *testing.T) {
	cases := []struct {
		cand   string
		cur    string
		expect bool
	}{
		{"v1.1.1", "1.1.0", true},
		{"1.2.0", "1.1.9", true},
		{"2.0.0", "1.99.99", true},
		{"1.10.0", "1.2.0", true},
		{"v1.1.0", "1.1.0", false},
		{"1.0.9", "1.1.0", false},
		{"", "1.1.0", false},
	}
	for _, tc := range cases {
		if got := IsNewerVersion(tc.cand, tc.cur); got != tc.expect {
			t.Errorf("IsNewerVersion(%q, %q) = %v, want %v", tc.cand, tc.cur, got, tc.expect)
		}
	}
}

func TestParseSHA256Sums(t *testing.T) {
	wantHash := strings.Repeat("a1", 32)
	otherHash := strings.Repeat("b2", 32)

	content := fmt.Sprintf("# Loom checksums\r\n%s  Loom-v1.1.1.zip\r\n%s *dist\\loom.exe\r\n", otherHash, strings.ToUpper(wantHash))
	got, err := ParseSHA256Sums(content, "loom.exe")
	if err != nil {
		t.Fatalf("ParseSHA256Sums error: %v", err)
	}
	if got != wantHash {
		t.Fatalf("got %q, want %q", got, wantHash)
	}

	if _, err := ParseSHA256Sums("notahash  loom.exe\n", "loom.exe"); !errors.Is(err, ErrChecksumNotFound) {
		t.Fatalf("expected ErrChecksumNotFound for invalid hash line, got %v", err)
	}
	if _, err := ParseSHA256Sums(otherHash+"  other.zip\n", "loom.exe"); !errors.Is(err, ErrChecksumNotFound) {
		t.Fatalf("expected ErrChecksumNotFound for missing filename, got %v", err)
	}
}

func TestValidateDownloadURL(t *testing.T) {
	allowed := DefaultAllowedHosts
	okURLs := []string{
		"https://github.com/Osm4Nx/loom/releases/download/v1.1.1/loom.exe",
		"https://objects.githubusercontent.com/github-production-release-asset/1234",
		"https://release-assets.githubusercontent.com/file.bin",
	}
	for _, u := range okURLs {
		if err := ValidateDownloadURL(u, allowed); err != nil {
			t.Errorf("expected trusted URL %q to pass, got %v", u, err)
		}
	}

	badURLs := []string{
		"http://github.com/Osm4Nx/loom/releases/download/v1.1.1/loom.exe",
		"https://evil.example.com/loom.exe",
		"https://github.com.evil.com/loom.exe",
		"file:///C:/temp/loom.exe",
	}
	for _, u := range badURLs {
		if err := ValidateDownloadURL(u, allowed); !errors.Is(err, ErrUntrustedURL) {
			t.Errorf("expected ErrUntrustedURL for %q, got %v", u, err)
		}
	}
}

func TestShouldCheckAndSkipThrottle(t *testing.T) {
	u := New()
	now := time.Date(2026, 12, 30, 12, 0, 0, 0, time.UTC)

	if !u.ShouldCheck(nil, now, false) {
		t.Fatal("nil config should allow check")
	}

	disabled := false
	if u.ShouldCheck(&strategy.Config{AutoUpdate: &disabled}, now, false) {
		t.Fatal("auto_update=false should disable background check")
	}
	if !u.ShouldCheck(&strategy.Config{AutoUpdate: &disabled}, now, true) {
		t.Fatal("force=true should allow explicit CLI check")
	}

	recent := &strategy.Config{LastUpdateCheck: now.Add(-11 * time.Hour)}
	if u.ShouldCheck(recent, now, false) {
		t.Fatal("expected 12h throttle when checked 11h ago")
	}
	stale := &strategy.Config{LastUpdateCheck: now.Add(-13 * time.Hour)}
	if !u.ShouldCheck(stale, now, false) {
		t.Fatal("expected check allowed after 13h")
	}

	if u.ShouldPrompt(&strategy.Config{SkippedVersion: "v1.1.1"}, "1.1.1") {
		t.Fatal("skipped_version 1.1.1 should not prompt again")
	}
	if !u.ShouldPrompt(&strategy.Config{SkippedVersion: "1.1.1"}, "1.1.2") {
		t.Fatal("newer version 1.1.2 should prompt even when 1.1.1 skipped")
	}
}

func TestDownloadAndVerifySuccessAndTamperedSHA256(t *testing.T) {
	payload := []byte("MZ-fake-loom-v1.1.1-executable-payload")
	sum := sha256.Sum256(payload)
	validSumHex := hex.EncodeToString(sum[:])

	serveCorrupt := false
	var srv *httptest.Server
	srv = httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/repos/Osm4Nx/loom/releases/latest":
			_ = json.NewEncoder(w).Encode(map[string]any{
				"tag_name":   "v1.1.1",
				"html_url":   srv.URL + "/Osm4Nx/loom/releases/tag/v1.1.1",
				"draft":      false,
				"prerelease": false,
				"assets": []map[string]string{
					{"name": "loom.exe", "browser_download_url": srv.URL + "/download/loom.exe"},
					{"name": "SHA256SUMS.txt", "browser_download_url": srv.URL + "/download/SHA256SUMS.txt"},
				},
			})
		case "/download/SHA256SUMS.txt":
			_, _ = fmt.Fprintf(w, "%s  loom.exe\n", validSumHex)
		case "/download/loom.exe":
			if serveCorrupt {
				_, _ = w.Write([]byte("tampered-payload"))
				return
			}
			_, _ = w.Write(payload)
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()

	u := &Updater{
		CurrentVersion: "1.1.0",
		APIBaseURL:     srv.URL,
		RepoOwner:      "Osm4Nx",
		RepoName:       "loom",
		HTTPClient:     srv.Client(),
		DownloadClient: srv.Client(),
		AllowedHosts:   []string{"127.0.0.1"},
	}

	rel, err := u.CheckLatest(context.Background())
	if err != nil {
		t.Fatalf("CheckLatest error: %v", err)
	}
	if !rel.HasUpdate || rel.Version != "1.1.1" {
		t.Fatalf("unexpected release info: %+v", rel)
	}

	dir := t.TempDir()
	tmpPath, gotHex, sizeBytes, err := u.DownloadAndVerify(context.Background(), dir, rel)
	if err != nil {
		t.Fatalf("DownloadAndVerify error: %v", err)
	}
	if gotHex != validSumHex || sizeBytes != int64(len(payload)) {
		t.Fatalf("mismatch hex=%q size=%d", gotHex, sizeBytes)
	}
	gotBytes, err := os.ReadFile(tmpPath)
	if err != nil || string(gotBytes) != string(payload) {
		t.Fatalf("temp payload mismatch: err=%v", err)
	}

	// Tampered binary must return ErrChecksumMismatch and remove any temp files.
	serveCorrupt = true
	badDir := t.TempDir()
	_, _, _, err = u.DownloadAndVerify(context.Background(), badDir, rel)
	if !errors.Is(err, ErrChecksumMismatch) {
		t.Fatalf("expected ErrChecksumMismatch, got %v", err)
	}
	entries, _ := os.ReadDir(badDir)
	if len(entries) != 0 {
		t.Fatalf("expected failed download temp files cleaned up, left: %v", entries)
	}
}

func TestDownloadRejectsUntrustedHostAndRedirect(t *testing.T) {
	untrustedTarget := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte("evil"))
	}))
	defer untrustedTarget.Close()

	var srv *httptest.Server
	srv = httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/download/SHA256SUMS.txt":
			_, _ = fmt.Fprintf(w, "%s  loom.exe\n", strings.Repeat("c", 64))
		case "/download/loom.exe":
			http.Redirect(w, r, "https://untrusted.example.org/evil.exe", http.StatusFound)
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()

	u := &Updater{
		CurrentVersion: "1.1.0",
		DownloadClient: srv.Client(),
		AllowedHosts:   []string{"127.0.0.1"},
	}

	_, _, _, err := u.DownloadAndVerify(context.Background(), t.TempDir(), &ReleaseInfo{
		Version:   "1.1.1",
		SumsURL:   srv.URL + "/download/SHA256SUMS.txt",
		BinaryURL: srv.URL + "/download/loom.exe",
	})
	if !errors.Is(err, ErrUntrustedURL) {
		t.Fatalf("expected redirect to untrusted host to fail with ErrUntrustedURL, got %v", err)
	}
}

func TestAtomicSwapBinaryAndCleanupOld(t *testing.T) {
	dir := t.TempDir()
	curPath := filepath.Join(dir, "loom.exe")
	tmpPath := filepath.Join(dir, "loom-update-123.tmp")

	if err := os.WriteFile(curPath, []byte("old-1.1.0"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(tmpPath, []byte("new-1.1.1"), 0o644); err != nil {
		t.Fatal(err)
	}

	if err := AtomicSwapBinary(curPath, tmpPath); err != nil {
		t.Fatalf("AtomicSwapBinary error: %v", err)
	}

	gotCur, err := os.ReadFile(curPath)
	if err != nil || string(gotCur) != "new-1.1.1" {
		t.Fatalf("active exe content = %q err=%v, want new-1.1.1", gotCur, err)
	}
	gotOld, err := os.ReadFile(curPath + ".old")
	if err != nil || string(gotOld) != "old-1.1.0" {
		t.Fatalf("old backup content = %q err=%v, want old-1.1.0", gotOld, err)
	}
	if _, err := os.Stat(tmpPath); !os.IsNotExist(err) {
		t.Fatalf("expected temp file moved, got err=%v", err)
	}

	CleanupOldBinary(curPath)
	if _, err := os.Stat(curPath + ".old"); !os.IsNotExist(err) {
		t.Fatalf("expected .old file removed, got err=%v", err)
	}
}
