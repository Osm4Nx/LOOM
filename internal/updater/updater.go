package updater

import (
	"context"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"path"
	"strconv"
	"strings"
	"time"

	"loom/internal/strategy"
	"loom/internal/version"
)

const (
	DefaultAPIBaseURL      = "https://api.github.com"
	DefaultCheckInterval   = 12 * time.Hour
	DefaultCheckTimeout    = 4 * time.Second
	DefaultDownloadTimeout = 60 * time.Second
	MaxSumsSizeBytes       = 1 << 20  // 1 MiB
	MaxBinarySizeBytes     = 64 << 20 // 64 MiB

	DefaultBinaryAssetName = "loom.exe"
	DefaultSumsAssetName   = "SHA256SUMS.txt"
)

var DefaultAllowedHosts = []string{
	"github.com",
	"objects.githubusercontent.com",
	"release-assets.githubusercontent.com",
}

var (
	ErrChecksumMismatch = errors.New("updater: sha256 checksum mismatch")
	ErrChecksumNotFound = errors.New("updater: expected sha256 entry not found in SHA256SUMS.txt")
	ErrUntrustedURL     = errors.New("updater: download URL rejected (must be https on trusted GitHub host)")
	ErrAssetNotFound    = errors.New("updater: required release assets missing")
)

// ReleaseInfo describes a verified latest GitHub release candidate.
type ReleaseInfo struct {
	TagName   string
	Version   string
	BinaryURL string
	SumsURL   string
	HTMLURL   string
	HasUpdate bool
}

// Updater checks GitHub Releases and performs SHA256-verified self-updates.
type Updater struct {
	CurrentVersion string
	APIBaseURL     string
	RepoOwner      string
	RepoName       string
	HTTPClient     *http.Client
	DownloadClient *http.Client
	AllowedHosts   []string
	CheckInterval  time.Duration
	Now            func() time.Time
}

// New constructs an Updater configured for Osm4Nx/loom using version.Version.
func New() *Updater {
	return &Updater{
		CurrentVersion: version.Version,
		APIBaseURL:     DefaultAPIBaseURL,
		RepoOwner:      version.RepoOwner,
		RepoName:       version.RepoName,
		AllowedHosts:   append([]string(nil), DefaultAllowedHosts...),
		CheckInterval:  DefaultCheckInterval,
		Now:            time.Now,
	}
}

type githubReleasePayload struct {
	TagName    string `json:"tag_name"`
	HTMLURL    string `json:"html_url"`
	Draft      bool   `json:"draft"`
	Prerelease bool   `json:"prerelease"`
	Assets     []struct {
		Name               string `json:"name"`
		BrowserDownloadURL string `json:"browser_download_url"`
	} `json:"assets"`
}

func (u *Updater) currentVersion() string {
	if strings.TrimSpace(u.CurrentVersion) != "" {
		return u.CurrentVersion
	}
	return version.Version
}

func (u *Updater) apiBaseURL() string {
	if strings.TrimSpace(u.APIBaseURL) != "" {
		return strings.TrimRight(u.APIBaseURL, "/")
	}
	return DefaultAPIBaseURL
}

func (u *Updater) owner() string {
	if strings.TrimSpace(u.RepoOwner) != "" {
		return u.RepoOwner
	}
	return version.RepoOwner
}

func (u *Updater) repo() string {
	if strings.TrimSpace(u.RepoName) != "" {
		return u.RepoName
	}
	return version.RepoName
}

func (u *Updater) allowedHosts() []string {
	if len(u.AllowedHosts) > 0 {
		return u.AllowedHosts
	}
	return DefaultAllowedHosts
}

func (u *Updater) checkInterval() time.Duration {
	if u.CheckInterval > 0 {
		return u.CheckInterval
	}
	return DefaultCheckInterval
}

func (u *Updater) now() time.Time {
	if u.Now != nil {
		return u.Now()
	}
	return time.Now()
}

func (u *Updater) apiClient() *http.Client {
	if u.HTTPClient != nil {
		return u.HTTPClient
	}
	return &http.Client{Timeout: DefaultCheckTimeout}
}

func (u *Updater) downloadClient() *http.Client {
	hosts := u.allowedHosts()
	var c http.Client
	if u.DownloadClient != nil {
		c = *u.DownloadClient
		if c.Timeout <= 0 {
			c.Timeout = DefaultDownloadTimeout
		}
	} else {
		c = http.Client{Timeout: DefaultDownloadTimeout}
	}

	prevCheck := c.CheckRedirect
	c.CheckRedirect = func(req *http.Request, via []*http.Request) error {
		if len(via) >= 10 {
			return fmt.Errorf("%w: too many redirects", ErrUntrustedURL)
		}
		if err := ValidateDownloadURL(req.URL.String(), hosts); err != nil {
			return err
		}
		if prevCheck != nil {
			return prevCheck(req, via)
		}
		return nil
	}
	return &c
}

// NormalizeVersion trims spaces and an optional leading "v"/"V".
func NormalizeVersion(v string) string {
	v = strings.TrimSpace(v)
	v = strings.TrimPrefix(v, "v")
	v = strings.TrimPrefix(v, "V")
	return strings.TrimSpace(v)
}

// CompareSemver compares two dot-separated version strings numerically (-1, 0, +1).
func CompareSemver(a, b string) int {
	pa := parseSemverParts(a)
	pb := parseSemverParts(b)
	n := max(len(pa), len(pb))
	for i := 0; i < n; i++ {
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

func parseSemverParts(raw string) []int {
	v := NormalizeVersion(raw)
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

// IsNewerVersion reports whether candidate is strictly newer than current.
func IsNewerVersion(candidate, current string) bool {
	if NormalizeVersion(candidate) == "" {
		return false
	}
	return CompareSemver(candidate, current) > 0
}

// ValidateDownloadURL ensures rawURL uses https and targets an allowed GitHub host.
func ValidateDownloadURL(rawURL string, allowedHosts []string) error {
	u, err := url.Parse(strings.TrimSpace(rawURL))
	if err != nil {
		return fmt.Errorf("%w: %v", ErrUntrustedURL, err)
	}
	if !strings.EqualFold(u.Scheme, "https") {
		return fmt.Errorf("%w: scheme %q", ErrUntrustedURL, u.Scheme)
	}
	host := strings.ToLower(strings.TrimSpace(u.Hostname()))
	if host == "" {
		return fmt.Errorf("%w: missing host", ErrUntrustedURL)
	}
	if len(allowedHosts) == 0 {
		allowedHosts = DefaultAllowedHosts
	}
	for _, allowed := range allowedHosts {
		if host == strings.ToLower(strings.TrimSpace(allowed)) {
			return nil
		}
	}
	return fmt.Errorf("%w: host %q", ErrUntrustedURL, host)
}

// ParseSHA256Sums parses a GNU/sha256sum formatted text file and returns the lowercase
// 64-char hex digest matching targetFile.
func ParseSHA256Sums(content string, targetFile string) (string, error) {
	normalized := strings.ReplaceAll(content, "\r\n", "\n")
	for _, line := range strings.Split(normalized, "\n") {
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		fields := strings.Fields(line)
		if len(fields) < 2 {
			continue
		}
		hashHex := strings.ToLower(strings.TrimSpace(fields[0]))
		if !isValidSHA256Hex(hashHex) {
			continue
		}
		name := strings.TrimPrefix(fields[len(fields)-1], "*")
		name = path.Base(strings.ReplaceAll(name, `\`, "/"))
		if strings.EqualFold(name, targetFile) {
			return hashHex, nil
		}
	}
	return "", fmt.Errorf("%w: %s", ErrChecksumNotFound, targetFile)
}

func isValidSHA256Hex(s string) bool {
	if len(s) != 64 {
		return false
	}
	_, err := hex.DecodeString(s)
	return err == nil
}

// ShouldCheck returns whether a background update check should be sent now.
func (u *Updater) ShouldCheck(cfg *strategy.Config, now time.Time, force bool) bool {
	if force {
		return true
	}
	if !cfg.IsAutoUpdateEnabled() {
		return false
	}
	if cfg != nil && !cfg.LastUpdateCheck.IsZero() && now.Sub(cfg.LastUpdateCheck) < u.checkInterval() {
		return false
	}
	return true
}

// ShouldPrompt returns whether the candidate version should be offered to the user.
func (u *Updater) ShouldPrompt(cfg *strategy.Config, candidateVersion string) bool {
	if cfg == nil {
		return true
	}
	skipped := NormalizeVersion(cfg.SkippedVersion)
	if skipped == "" {
		return true
	}
	return CompareSemver(candidateVersion, skipped) != 0
}

// CheckLatest queries GitHub Releases latest endpoint and returns release metadata.
func (u *Updater) CheckLatest(ctx context.Context) (*ReleaseInfo, error) {
	endpoint := fmt.Sprintf("%s/repos/%s/%s/releases/latest", u.apiBaseURL(), u.owner(), u.repo())

	reqCtx, cancel := context.WithTimeout(ctx, DefaultCheckTimeout)
	defer cancel()

	req, err := http.NewRequestWithContext(reqCtx, http.MethodGet, endpoint, nil)
	if err != nil {
		return nil, fmt.Errorf("updater: build release request: %w", err)
	}
	req.Header.Set("User-Agent", "Loom/"+NormalizeVersion(u.currentVersion()))
	req.Header.Set("Accept", "application/vnd.github+json")

	resp, err := u.apiClient().Do(req)
	if err != nil {
		return nil, fmt.Errorf("updater: query latest release: %w", err)
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 4096))
		return nil, fmt.Errorf("updater: GitHub API returned HTTP %d", resp.StatusCode)
	}

	var payload githubReleasePayload
	if err := json.NewDecoder(io.LimitReader(resp.Body, MaxSumsSizeBytes)).Decode(&payload); err != nil {
		return nil, fmt.Errorf("updater: decode release JSON: %w", err)
	}

	if payload.Draft || payload.Prerelease || strings.TrimSpace(payload.TagName) == "" {
		return &ReleaseInfo{HasUpdate: false}, nil
	}

	ver := NormalizeVersion(payload.TagName)
	info := &ReleaseInfo{
		TagName:   payload.TagName,
		Version:   ver,
		HTMLURL:   payload.HTMLURL,
		HasUpdate: IsNewerVersion(ver, u.currentVersion()),
	}

	for _, a := range payload.Assets {
		switch {
		case strings.EqualFold(a.Name, DefaultBinaryAssetName):
			info.BinaryURL = a.BrowserDownloadURL
		case strings.EqualFold(a.Name, DefaultSumsAssetName):
			info.SumsURL = a.BrowserDownloadURL
		}
	}

	if info.HasUpdate {
		if info.BinaryURL == "" || info.SumsURL == "" {
			return nil, fmt.Errorf("%w: release %s missing %s or %s",
				ErrAssetNotFound, payload.TagName, DefaultBinaryAssetName, DefaultSumsAssetName)
		}
		if err := ValidateDownloadURL(info.BinaryURL, u.allowedHosts()); err != nil {
			return nil, err
		}
		if err := ValidateDownloadURL(info.SumsURL, u.allowedHosts()); err != nil {
			return nil, err
		}
	}

	return info, nil
}

// DownloadAndVerify downloads SHA256SUMS.txt and loom.exe into a temp file under targetDir
// and verifies the SHA256 digest before returning the temp file path.
func (u *Updater) DownloadAndVerify(ctx context.Context, targetDir string, rel *ReleaseInfo) (tmpPath string, shaHex string, sizeBytes int64, err error) {
	if rel == nil {
		return "", "", 0, errors.New("updater: nil release")
	}
	if err := ValidateDownloadURL(rel.SumsURL, u.allowedHosts()); err != nil {
		return "", "", 0, err
	}
	if err := ValidateDownloadURL(rel.BinaryURL, u.allowedHosts()); err != nil {
		return "", "", 0, err
	}

	client := u.downloadClient()

	sumsBytes, err := u.fetchSmallHTTPS(ctx, client, rel.SumsURL, MaxSumsSizeBytes)
	if err != nil {
		return "", "", 0, fmt.Errorf("updater: download %s: %w", DefaultSumsAssetName, err)
	}
	expectedHex, err := ParseSHA256Sums(string(sumsBytes), DefaultBinaryAssetName)
	if err != nil {
		return "", "", 0, err
	}

	dlCtx, cancel := context.WithTimeout(ctx, client.Timeout)
	defer cancel()

	req, err := http.NewRequestWithContext(dlCtx, http.MethodGet, rel.BinaryURL, nil)
	if err != nil {
		return "", "", 0, fmt.Errorf("updater: build binary request: %w", err)
	}
	req.Header.Set("User-Agent", "Loom/"+NormalizeVersion(u.currentVersion()))

	resp, err := client.Do(req)
	if err != nil {
		return "", "", 0, fmt.Errorf("updater: download %s: %w", DefaultBinaryAssetName, err)
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		return "", "", 0, fmt.Errorf("updater: binary download returned HTTP %d", resp.StatusCode)
	}

	if err := os.MkdirAll(targetDir, 0o755); err != nil {
		return "", "", 0, fmt.Errorf("updater: create download dir: %w", err)
	}
	tmp, err := os.CreateTemp(targetDir, "loom-update-*.tmp")
	if err != nil {
		return "", "", 0, fmt.Errorf("updater: create temp file: %w", err)
	}
	tmpName := tmp.Name()
	cleanup := true
	defer func() {
		if cleanup {
			_ = tmp.Close()
			_ = os.Remove(tmpName)
		}
	}()

	hasher := sha256.New()
	written, err := io.Copy(io.MultiWriter(tmp, hasher), io.LimitReader(resp.Body, MaxBinarySizeBytes+1))
	if err != nil {
		return "", "", 0, fmt.Errorf("updater: stream binary: %w", err)
	}
	if written == 0 || written > MaxBinarySizeBytes {
		return "", "", 0, fmt.Errorf("updater: invalid binary size %d bytes", written)
	}
	if err := tmp.Sync(); err != nil {
		return "", "", 0, fmt.Errorf("updater: sync temp binary: %w", err)
	}
	if err := tmp.Close(); err != nil {
		return "", "", 0, fmt.Errorf("updater: close temp binary: %w", err)
	}

	actualHex := hex.EncodeToString(hasher.Sum(nil))
	if subtle.ConstantTimeCompare([]byte(actualHex), []byte(expectedHex)) != 1 {
		return "", "", 0, fmt.Errorf("%w: expected %s got %s", ErrChecksumMismatch, expectedHex, actualHex)
	}

	cleanup = false
	return tmpName, actualHex, written, nil
}

func (u *Updater) fetchSmallHTTPS(ctx context.Context, client *http.Client, rawURL string, limit int64) ([]byte, error) {
	reqCtx, cancel := context.WithTimeout(ctx, client.Timeout)
	defer cancel()

	req, err := http.NewRequestWithContext(reqCtx, http.MethodGet, rawURL, nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("User-Agent", "Loom/"+NormalizeVersion(u.currentVersion()))

	resp, err := client.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("HTTP %d", resp.StatusCode)
	}
	data, err := io.ReadAll(io.LimitReader(resp.Body, limit+1))
	if err != nil {
		return nil, err
	}
	if int64(len(data)) > limit {
		return nil, fmt.Errorf("response exceeded %d bytes", limit)
	}
	return data, nil
}
