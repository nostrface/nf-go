package update

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"
)

func TestCompareSemver(t *testing.T) {
	cases := []struct {
		a, b string
		want int
	}{
		{"v0.1.2", "v0.1.2", 0},
		{"0.1.3", "v0.1.2", 1},
		{"v0.1.2", "v0.1.3", -1},
		{"v0.10.0", "v0.2.9", 1},
		{"v1.0.0", "v0.99.99", 1},
		{"v0.1.3-rc1", "v0.1.3", -1},
	}
	for _, tc := range cases {
		if got := CompareSemver(tc.a, tc.b); got != tc.want {
			t.Errorf("CompareSemver(%q, %q) = %d, want %d", tc.a, tc.b, got, tc.want)
		}
	}
}

func TestAssetNameForWindowsAmd64AndArm64(t *testing.T) {
	if got, err := AssetNameFor("windows", "amd64"); err != nil || got != "nf-windows-amd64.exe" {
		t.Fatalf("windows/amd64 = (%q, %v), want nf-windows-amd64.exe", got, err)
	}
	if got, err := AssetNameFor("windows", "arm64"); err != nil || got != "nf-windows-arm64.exe" {
		t.Fatalf("windows/arm64 = (%q, %v), want nf-windows-arm64.exe", got, err)
	}
	if _, err := AssetNameFor("windows", "386"); err == nil {
		t.Fatal("expected unsupported arch error for windows/386")
	}
}

func TestPassiveCheckPrintsFromCacheAndRespectsOptOut(t *testing.T) {
	cacheDir := t.TempDir()
	t.Setenv("XDG_CACHE_HOME", cacheDir)
	t.Setenv("NF_NO_UPDATE_CHECK", "")
	t.Setenv("NO_UPDATE_NOTIFIER", "")
	t.Setenv("CI", "")

	writeCache(CachePath(), &CacheFile{
		CheckedAt: time.Now().Unix(),
		Latest:    map[string]string{"go": "v0.2.0"},
	})

	var stderr bytes.Buffer
	CheckPassive("0.1.2", "go", &stderr)
	if !strings.Contains(stderr.String(), "update available: v0.1.2 -> v0.2.0") {
		t.Fatalf("expected update notice on stderr, got %q", stderr.String())
	}

	// Up-to-date binary prints nothing.
	stderr.Reset()
	CheckPassive("0.2.0", "go", &stderr)
	if stderr.Len() != 0 {
		t.Fatalf("expected empty stderr when up to date, got %q", stderr.String())
	}

	// Opt-out env prints nothing.
	t.Setenv("NF_NO_UPDATE_CHECK", "1")
	stderr.Reset()
	CheckPassive("0.1.2", "go", &stderr)
	if stderr.Len() != 0 {
		t.Fatalf("expected empty stderr with NF_NO_UPDATE_CHECK=1, got %q", stderr.String())
	}
}

func TestUpgradeDownloadsVerifiesAndReplacesBinary(t *testing.T) {
	cacheDir := t.TempDir()
	t.Setenv("XDG_CACHE_HOME", cacheDir)

	asset, err := AssetNameFor(runtime.GOOS, runtime.GOARCH)
	if err != nil {
		t.Skipf("unsupported test platform: %v", err)
	}
	newBin := []byte("#!/bin/sh\necho upgraded-nf-v0.2.0\n")
	sum := sha256.Sum256(newBin)
	sumHex := hex.EncodeToString(sum[:])

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/api/releases":
			_, _ = w.Write([]byte(`{"ok":true,"go":"v0.2.0","rust":"v0.2.0"}`))
		case "/dl/SHA256SUMS":
			_, _ = fmt.Fprintf(w, "%s  %s\n", sumHex, asset)
		case "/dl/" + asset:
			_, _ = w.Write(newBin)
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer srv.Close()

	binDir := t.TempDir()
	execPath := filepath.Join(binDir, "nf")
	if err := os.WriteFile(execPath, []byte("old-binary"), 0o755); err != nil {
		t.Fatal(err)
	}

	var stderr bytes.Buffer
	res, err := Upgrade(context.Background(), UpgradeOptions{
		CurrentVersion: "0.1.2",
		Flavor:         "go",
		ExecPath:       execPath,
		ReleasesURL:    srv.URL + "/api/releases",
		DownloadBase:   srv.URL + "/dl",
		Stderr:         &stderr,
	})
	if err != nil {
		t.Fatalf("Upgrade: %v", err)
	}
	if !res.Updated || res.To != "0.2.0" || res.SHA256 != sumHex {
		t.Fatalf("unexpected upgrade result: %+v", res)
	}
	got, err := os.ReadFile(execPath)
	if err != nil || !bytes.Equal(got, newBin) {
		t.Fatalf("binary not replaced cleanly: err=%v got=%q", err, got)
	}
}

func TestUpgradeRejectsTamperedSHA256(t *testing.T) {
	t.Setenv("XDG_CACHE_HOME", t.TempDir())
	asset, err := AssetNameFor(runtime.GOOS, runtime.GOARCH)
	if err != nil {
		t.Skipf("unsupported test platform: %v", err)
	}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/dl/SHA256SUMS":
			_, _ = fmt.Fprintf(w, "%s  %s\n", strings.Repeat("a", 64), asset)
		case "/dl/" + asset:
			_, _ = w.Write([]byte("tampered-bytes"))
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer srv.Close()

	execPath := filepath.Join(t.TempDir(), "nf")
	if err := os.WriteFile(execPath, []byte("original-binary"), 0o755); err != nil {
		t.Fatal(err)
	}
	_, err = Upgrade(context.Background(), UpgradeOptions{
		CurrentVersion: "0.1.2",
		Flavor:         "go",
		TargetVersion:  "v0.2.0",
		ExecPath:       execPath,
		DownloadBase:   srv.URL + "/dl",
	})
	if err == nil || !strings.Contains(err.Error(), "SHA-256 mismatch") {
		t.Fatalf("expected SHA-256 mismatch error, got %v", err)
	}
	got, _ := os.ReadFile(execPath)
	if string(got) != "original-binary" {
		t.Fatalf("original binary must remain untouched on tampered download, got %q", got)
	}
}
