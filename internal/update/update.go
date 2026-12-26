// Package update implements zero-latency cached CLI update checks and
// SHA-256-verified self-upgrades (`nf upgrade`) for standalone nf binaries.
package update

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"runtime"
	"strconv"
	"strings"
	"time"

	"github.com/nostrface/nf-go/internal/cli"
	_ "github.com/nostrface/nf-go/internal/netutil"
)

const (
	DefaultReleasesURL = "https://nostrface.co/api/releases"
	CheckInterval      = 24 * time.Hour
	PassiveTimeout     = 2500 * time.Millisecond
)

var tagRe = regexp.MustCompile(`v[0-9]+\.[0-9]+\.[0-9]+(?:-[A-Za-z0-9.]+)?`)

// CacheFile is persisted at ~/.cache/nostrface/update-check.json.
type CacheFile struct {
	CheckedAt int64             `json:"checkedAt"`
	Latest    map[string]string `json:"latest"`
}

// UpgradeOptions configures Upgrade.
type UpgradeOptions struct {
	CurrentVersion string
	Flavor         string // "go"
	TargetVersion  string // optional explicit tag (e.g. "v0.1.3")
	Force          bool
	CheckOnly      bool
	ExecPath       string // optional override (defaults to resolved os.Executable)
	ReleasesURL    string // optional override for tests
	DownloadBase   string // optional override for tests (default GitHub releases download base)
	Client         *http.Client
	Stderr         io.Writer
}

// UpgradeResult is emitted as JSON on stdout by `nf upgrade`.
type UpgradeResult struct {
	OK              bool   `json:"ok"`
	Flavor          string `json:"flavor"`
	From            string `json:"from"`
	To              string `json:"to"`
	Updated         bool   `json:"updated"`
	UpdateAvailable bool   `json:"updateAvailable,omitempty"`
	Check           bool   `json:"check,omitempty"`
	Path            string `json:"path,omitempty"`
	Asset           string `json:"asset,omitempty"`
	SHA256          string `json:"sha256,omitempty"`
}

// NormalizeVersion strips any leading "v" and trims whitespace.
func NormalizeVersion(v string) string {
	return strings.TrimPrefix(strings.TrimSpace(v), "v")
}

// CompareSemver compares two semver strings (with or without leading "v").
// Returns 1 if a > b, -1 if a < b, 0 if equal.
func CompareSemver(a, b string) int {
	pa, preA := parseSemver(a)
	pb, preB := parseSemver(b)
	for i := 0; i < 3; i++ {
		if pa[i] > pb[i] {
			return 1
		}
		if pa[i] < pb[i] {
			return -1
		}
	}
	if preA == "" && preB != "" {
		return 1
	}
	if preA != "" && preB == "" {
		return -1
	}
	return strings.Compare(preA, preB)
}

func parseSemver(v string) ([3]int, string) {
	clean := NormalizeVersion(v)
	var pre string
	if idx := strings.IndexByte(clean, '-'); idx >= 0 {
		pre = clean[idx+1:]
		clean = clean[:idx]
	}
	if idx := strings.IndexByte(clean, '+'); idx >= 0 {
		clean = clean[:idx]
	}
	parts := strings.Split(clean, ".")
	var nums [3]int
	for i := 0; i < 3 && i < len(parts); i++ {
		n, _ := strconv.Atoi(parts[i])
		nums[i] = n
	}
	return nums, pre
}

// DisabledByEnv reports whether passive update checks are disabled via env.
func DisabledByEnv() bool {
	for _, k := range []string{"NF_NO_UPDATE_CHECK", "OW_NO_UPDATE_CHECK", "NO_UPDATE_NOTIFIER", "CI"} {
		v := strings.ToLower(strings.TrimSpace(os.Getenv(k)))
		if v == "1" || v == "true" || v == "yes" {
			return true
		}
	}
	return false
}

// CachePath returns the local update-check cache file path.
func CachePath() string {
	if xdg := strings.TrimSpace(os.Getenv("XDG_CACHE_HOME")); xdg != "" {
		return filepath.Join(xdg, "nostrface", "update-check.json")
	}
	if dir, err := os.UserCacheDir(); err == nil && dir != "" {
		return filepath.Join(dir, "nostrface", "update-check.json")
	}
	if home, err := os.UserHomeDir(); err == nil && home != "" {
		return filepath.Join(home, ".cache", "nostrface", "update-check.json")
	}
	return ""
}

func readCache(path string) *CacheFile {
	if path == "" {
		return nil
	}
	data, err := os.ReadFile(path)
	if err != nil {
		return nil
	}
	var c CacheFile
	if err := json.Unmarshal(data, &c); err != nil {
		return nil
	}
	if c.Latest == nil {
		c.Latest = map[string]string{}
	}
	return &c
}

func writeCache(path string, c *CacheFile) {
	if path == "" || c == nil {
		return
	}
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		return
	}
	b, err := json.Marshal(c)
	if err != nil {
		return
	}
	tmp := path + fmt.Sprintf(".tmp.%d", os.Getpid())
	if err := os.WriteFile(tmp, b, 0o644); err != nil {
		return
	}
	_ = atomicRename(tmp, path)
}

func atomicRename(src, dst string) error {
	clearReadOnly := func(p string) {
		if st, err := os.Lstat(p); err == nil && st.Mode()&os.ModeSymlink == 0 && st.Mode().Perm()&0o200 == 0 {
			_ = os.Chmod(p, st.Mode().Perm()|0o200)
		}
	}
	clearReadOnly(dst)
	err := os.Rename(src, dst)
	if err == nil {
		return nil
	}
	if _, serr := os.Lstat(src); errors.Is(serr, os.ErrNotExist) {
		return err
	}
	for _, d := range []time.Duration{
		25 * time.Millisecond,
		50 * time.Millisecond,
		100 * time.Millisecond,
		250 * time.Millisecond,
	} {
		time.Sleep(d)
		clearReadOnly(dst)
		if err = os.Rename(src, dst); err == nil {
			return nil
		}
		if _, serr := os.Lstat(src); errors.Is(serr, os.ErrNotExist) {
			return err
		}
	}
	return err
}

func repoForFlavor(flavor string) string {
	if strings.EqualFold(flavor, "rust") {
		return "nostrface/nf-rs"
	}
	return "nostrface/nf-go"
}

// ResolveLatest discovers the latest release tag for flavor ("go" or "rust"),
// querying the edge-cached nostrface.co/api/releases endpoint first and falling
// back to GitHub's rate-limit-free /releases/latest HEAD redirect.
func ResolveLatest(ctx context.Context, flavor, releasesURL string, client *http.Client) (string, error) {
	if client == nil {
		client = &http.Client{Timeout: 10 * time.Second}
	}
	if releasesURL == "" {
		if envURL := strings.TrimSpace(os.Getenv("NF_RELEASES_URL")); envURL != "" {
			releasesURL = envURL
		} else {
			releasesURL = DefaultReleasesURL
		}
	}

	// 1. Primary: edge-cached nostrface.co/api/releases
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, releasesURL, nil)
	if err == nil {
		req.Header.Set("User-Agent", cli.UserAgent())
		if res, rerr := client.Do(req); rerr == nil {
			body, _ := io.ReadAll(io.LimitReader(res.Body, 16*1024))
			_ = res.Body.Close()
			if res.StatusCode == http.StatusOK {
				var parsed map[string]any
				if json.Unmarshal(body, &parsed) == nil {
					if raw, ok := parsed[strings.ToLower(flavor)].(string); ok && tagRe.MatchString(raw) {
						return tagRe.FindString(raw), nil
					}
				}
			}
		}
	}

	// 2. Fallback: GitHub web redirect (no 60 req/hr API rate limit)
	noRedirect := *client
	noRedirect.CheckRedirect = func(*http.Request, []*http.Request) error {
		return http.ErrUseLastResponse
	}
	ghURL := fmt.Sprintf("https://github.com/%s/releases/latest", repoForFlavor(flavor))
	greq, err := http.NewRequestWithContext(ctx, http.MethodHead, ghURL, nil)
	if err != nil {
		return "", err
	}
	greq.Header.Set("User-Agent", cli.UserAgent())
	gres, err := noRedirect.Do(greq)
	if err != nil {
		return "", fmt.Errorf("failed to check latest release: %w", err)
	}
	_ = gres.Body.Close()
	if loc := gres.Header.Get("Location"); loc != "" {
		if tag := tagRe.FindString(loc); tag != "" {
			return tag, nil
		}
	}
	return "", fmt.Errorf("unable to determine latest release tag for %s", repoForFlavor(flavor))
}

func hasNostrProxyEnv() bool {
	return strings.TrimSpace(os.Getenv("NF_NOSTR_PROXY")) != ""
}

// CheckPassive reads the local 24h cache and prints a 1-line notice to stderr
// if a newer version is known. If the cache is stale, it kicks off a detached
// background refresh that never delays command execution or process exit.
// Outbound background phone-home is suppressed whenever NF_NOSTR_PROXY is active.
func CheckPassive(currentVersion, flavor string, stderr io.Writer) {
	if DisabledByEnv() || currentVersion == "" || currentVersion == "dev" {
		return
	}
	path := CachePath()
	cached := readCache(path)
	now := time.Now().Unix()
	if cached != nil {
		if latest := cached.Latest[flavor]; latest != "" && CompareSemver(latest, currentVersion) > 0 && stderr != nil {
			fmt.Fprintf(stderr, "[nf] update available: v%s -> %s (run: nf upgrade)\n",
				NormalizeVersion(currentVersion), latest)
		}
		if now-cached.CheckedAt < int64(CheckInterval.Seconds()) {
			return
		}
	}
	if hasNostrProxyEnv() {
		return
	}

	go func() {
		ctx, cancel := context.WithTimeout(context.Background(), PassiveTimeout)
		defer cancel()
		tag, err := ResolveLatest(ctx, flavor, "", &http.Client{Timeout: PassiveTimeout})
		if err != nil || tag == "" {
			return
		}
		c := readCache(path)
		if c == nil {
			c = &CacheFile{Latest: map[string]string{}}
		}
		c.CheckedAt = time.Now().Unix()
		c.Latest[flavor] = tag
		writeCache(path, c)
	}()
}

// AssetNameFor returns the Go release binary filename for the given OS/arch.
func AssetNameFor(goos, goarch string) (string, error) {
	switch goos {
	case "linux", "darwin":
		if goarch != "amd64" && goarch != "arm64" {
			return "", fmt.Errorf("unsupported arch %s/%s", goos, goarch)
		}
		return fmt.Sprintf("nf-%s-%s", goos, goarch), nil
	case "windows":
		if goarch != "amd64" && goarch != "arm64" {
			return "", fmt.Errorf("unsupported arch %s/%s", goos, goarch)
		}
		return fmt.Sprintf("nf-windows-%s.exe", goarch), nil
	default:
		return "", fmt.Errorf("unsupported OS %s", goos)
	}
}

func parseChecksumFor(sums, asset string) (string, bool) {
	for _, line := range strings.Split(sums, "\n") {
		fields := strings.Fields(line)
		if len(fields) < 2 {
			continue
		}
		name := strings.TrimPrefix(fields[1], "*")
		name = strings.TrimPrefix(name, "./")
		if name == asset {
			return strings.ToLower(fields[0]), true
		}
	}
	return "", false
}

// Upgrade checks for (or installs) the latest SHA-256-verified nf-go binary.
func Upgrade(ctx context.Context, opts UpgradeOptions) (*UpgradeResult, error) {
	flavor := opts.Flavor
	if flavor == "" {
		flavor = "go"
	}
	client := opts.Client
	if client == nil {
		client = &http.Client{Timeout: 120 * time.Second}
	}

	target := strings.TrimSpace(opts.TargetVersion)
	if target == "" {
		var err error
		target, err = ResolveLatest(ctx, flavor, opts.ReleasesURL, client)
		if err != nil {
			return nil, err
		}
	} else if !strings.HasPrefix(target, "v") {
		target = "v" + target
	}

	execPath := opts.ExecPath
	if execPath == "" {
		exe, err := os.Executable()
		if err != nil {
			return nil, fmt.Errorf("locate executable: %w", err)
		}
		if resolved, rerr := filepath.EvalSymlinks(exe); rerr == nil {
			execPath = resolved
		} else {
			execPath = exe
		}
	}

	// Update passive cache with what we just learned.
	if cp := CachePath(); cp != "" {
		c := readCache(cp)
		if c == nil {
			c = &CacheFile{Latest: map[string]string{}}
		}
		c.CheckedAt = time.Now().Unix()
		c.Latest[flavor] = target
		writeCache(cp, c)
	}

	fromVer := NormalizeVersion(opts.CurrentVersion)
	toVer := NormalizeVersion(target)

	if opts.CheckOnly {
		return &UpgradeResult{
			OK:              true,
			Flavor:          flavor,
			From:            fromVer,
			To:              toVer,
			Updated:         false,
			UpdateAvailable: fromVer != "" && CompareSemver(toVer, fromVer) > 0,
			Check:           true,
			Path:            execPath,
		}, nil
	}

	if !opts.Force && fromVer != "" && CompareSemver(toVer, fromVer) <= 0 {
		return &UpgradeResult{
			OK:      true,
			Flavor:  flavor,
			From:    fromVer,
			To:      toVer,
			Updated: false,
			Path:    execPath,
		}, nil
	}

	asset, err := AssetNameFor(runtime.GOOS, runtime.GOARCH)
	if err != nil {
		return nil, err
	}
	base := opts.DownloadBase
	if base == "" {
		base = fmt.Sprintf("https://github.com/%s/releases/download/%s", repoForFlavor(flavor), target)
	}
	base = strings.TrimRight(base, "/")

	if opts.Stderr != nil {
		fmt.Fprintf(opts.Stderr, "[nf] upgrading %s: v%s -> %s (%s)\n", flavor, fromVer, target, asset)
	}

	// 1. Fetch SHA256SUMS first.
	sumsBytes, err := httpGetBytes(ctx, client, base+"/SHA256SUMS", 64*1024)
	if err != nil {
		return nil, fmt.Errorf("fetch SHA256SUMS: %w", err)
	}
	expectedHash, ok := parseChecksumFor(string(sumsBytes), asset)
	if !ok {
		return nil, fmt.Errorf("asset %q not listed in SHA256SUMS", asset)
	}

	// 2. Stream binary to a temp file next to execPath while computing SHA-256.
	dir := filepath.Dir(execPath)
	tmpFile, err := os.CreateTemp(dir, ".nf-upgrade-*")
	if err != nil {
		return nil, fmt.Errorf("create temp file in %s: %w", dir, err)
	}
	tmpPath := tmpFile.Name()
	cleanupTmp := true
	defer func() {
		_ = tmpFile.Close()
		if cleanupTmp {
			_ = os.Remove(tmpPath)
		}
	}()

	req, err := http.NewRequestWithContext(ctx, http.MethodGet, base+"/"+asset, nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("User-Agent", cli.UserAgent())
	res, err := client.Do(req)
	if err != nil {
		return nil, fmt.Errorf("download %s: %w", asset, err)
	}
	defer res.Body.Close()
	if res.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("download %s: HTTP %d", asset, res.StatusCode)
	}

	h := sha256.New()
	if _, err := io.Copy(io.MultiWriter(tmpFile, h), res.Body); err != nil {
		return nil, fmt.Errorf("write %s: %w", asset, err)
	}
	if err := tmpFile.Close(); err != nil {
		return nil, err
	}

	actualHash := hex.EncodeToString(h.Sum(nil))
	if !strings.EqualFold(actualHash, expectedHash) {
		return nil, fmt.Errorf("SHA-256 mismatch for %s: expected %s, got %s", asset, expectedHash, actualHash)
	}
	if err := os.Chmod(tmpPath, 0o755); err != nil {
		return nil, err
	}

	// 3. Atomic swap into place (Windows requires moving running exe aside first).
	oldPath := execPath + ".old"
	backedUpOld := false
	if runtime.GOOS == "windows" {
		_ = os.Remove(oldPath)
		if err := atomicRename(execPath, oldPath); err != nil {
			if !errors.Is(err, os.ErrNotExist) {
				return nil, fmt.Errorf("backup old binary: %w", err)
			}
		} else {
			backedUpOld = true
		}
	}
	if err := atomicRename(tmpPath, execPath); err != nil {
		if backedUpOld {
			_ = os.Rename(oldPath, execPath)
		}
		return nil, fmt.Errorf("replace %s: %w", execPath, err)
	}
	cleanupTmp = false

	if opts.Stderr != nil {
		fmt.Fprintf(opts.Stderr, "[nf] upgraded %s to %s (sha256 ok)\n", execPath, target)
	}
	return &UpgradeResult{
		OK:      true,
		Flavor:  flavor,
		From:    fromVer,
		To:      toVer,
		Updated: true,
		Path:    execPath,
		Asset:   asset,
		SHA256:  actualHash,
	}, nil
}

func httpGetBytes(ctx context.Context, client *http.Client, rawURL string, maxBytes int64) ([]byte, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, rawURL, nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("User-Agent", cli.UserAgent())
	res, err := client.Do(req)
	if err != nil {
		return nil, err
	}
	defer res.Body.Close()
	if res.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("HTTP %d for %s", res.StatusCode, rawURL)
	}
	return io.ReadAll(io.LimitReader(res.Body, maxBytes))
}
