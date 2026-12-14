package runrt

import (
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
)

// execLookPath is a var so tests could swap it if needed; production uses exec.LookPath.
var execLookPath = exec.LookPath

// runtimeGOOS returns the platform used for darwin-only fallbacks.
func runtimeGOOS() string { return runtime.GOOS }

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
