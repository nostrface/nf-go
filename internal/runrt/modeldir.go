package runrt

import (
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
)

// execLookPath is a var so tests could swap it if needed; production uses exec.LookPath.
var execLookPath = exec.LookPath

// runtimeGOOS returns the platform used for OS-specific runtime fallbacks.
func runtimeGOOS() string { return runtime.GOOS }

// resolveRuntimeBin locates bin in PATH (converting exec.ErrDot relative hits
// to an absolute path via filepath.Abs) and, on Windows when bin == "ollama",
// probes %LOCALAPPDATA%\Programs\Ollama\ollama.exe if PATH lookup fails.
func resolveRuntimeBin(bin, goos string) (string, bool) {
	p, err := execLookPath(bin)
	if err == nil {
		return bin, true
	}
	if errors.Is(err, exec.ErrDot) && p != "" {
		if abs, aerr := filepath.Abs(p); aerr == nil {
			return abs, true
		}
	}
	if goos == "windows" && (strings.EqualFold(bin, "ollama") || strings.EqualFold(bin, "ollama.exe")) {
		if localAppData := strings.TrimSpace(os.Getenv("LOCALAPPDATA")); localAppData != "" {
			cand := filepath.Join(localAppData, "Programs", "Ollama", "ollama.exe")
			if st, serr := os.Stat(cand); serr == nil && !st.IsDir() {
				return cand, true
			}
		}
	}
	return "", false
}

// DefaultModelCacheDir resolves the local model cache directory for an
// infohash: $XDG_DATA_HOME/nostrface/models/<infohash>, or
// ~/.local/share/nostrface/models/<infohash> when XDG_DATA_HOME is unset
// (run.ts defaultModelCacheDir, lines 72-75).
func DefaultModelCacheDir(infoHashHex string, xdgDataHome string, homeDir string) string {
	base := xdgDataHome
	if base == "" {
		base = filepath.Join(homeDir, ".local", "share")
	}
	return filepath.Join(base, "nostrface", "models", strings.ToLower(infoHashHex))
}

// ResolveModelCacheDir resolves the model cache dir from the live environment
// (XDG_DATA_HOME env var or the current user's home directory).
func ResolveModelCacheDir(infoHashHex string) string {
	return DefaultModelCacheDir(infoHashHex, os.Getenv("XDG_DATA_HOME"), userHomeDir())
}

func userHomeDir() string {
	if h := strings.TrimSpace(os.Getenv("HOME")); h != "" {
		return h
	}
	if h := strings.TrimSpace(os.Getenv("USERPROFILE")); h != "" {
		return h
	}
	home, err := os.UserHomeDir()
	if err != nil {
		return ""
	}
	return home
}

// Cached reports whether the model dir already holds cached weights: the
// directory exists and contains at least one non-empty file. This is the
// cheap pre-check; callers still verify SHA-256 strictly before load.
func Cached(modelDir string) bool {
	entries, err := os.ReadDir(modelDir)
	if err != nil {
		return false
	}
	for _, e := range entries {
		if e.IsDir() {
			continue
		}
		info, err := e.Info()
		if err == nil && info.Size() > 0 {
			return true
		}
	}
	return false
}
