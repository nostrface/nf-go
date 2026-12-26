package cmd

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/nostrface/nf-go/internal/cli"
)

// runMain drives the full cli.Main dispatch/validation path.
func runMain(t *testing.T, stdout, stderr *strings.Builder, argv ...string) (int, error) {
	t.Helper()
	return cli.Main(argv, stdout, stderr)
}

func isolatePledgeEnv(t *testing.T) string {
	t.Helper()
	tmp := t.TempDir()
	t.Setenv("HOME", tmp)
	t.Setenv("USERPROFILE", tmp)
	t.Setenv("NF_CONFIG_DIR", "")
	t.Setenv("XDG_DATA_HOME", filepath.Join(tmp, "data"))
	t.Setenv("XDG_CONFIG_HOME", filepath.Join(tmp, "config"))
	return tmp
}

func TestPledgeUninstall(t *testing.T) {
	isolatePledgeEnv(t)
	code, err, out := runHookCmd(t, "pledge", "--uninstall")
	if err != nil || code != 0 {
		t.Fatalf("pledge --uninstall failed: code=%d err=%v out=%s", code, err, out)
	}
	doc := decodeOut(t, out)
	if doc["ok"] != true || doc["uninstalled"] != true {
		t.Fatalf("expected uninstalled=true, got %s", out)
	}
	if _, ok := doc["removed"]; !ok {
		t.Fatalf("expected removed list, got %s", out)
	}
}

func TestPledgeDryRunShape(t *testing.T) {
	isolatePledgeEnv(t)
	dir := filepath.Join(t.TempDir(), "seeded")
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("user-agent") != cli.UserAgent() {
			w.WriteHeader(400)
			return
		}
		archives := []map[string]any{
			// healthy large archive (tier 4)
			{"modelId": "big/healthy", "infoHashHex": strings.Repeat("b", 40), "totalSize": 200 * 1024 * 1024, "seeders": 9, "leechers": 3},
			// endangered (tier 0) — must be picked first
			{"modelId": "org/endangered", "infoHashHex": strings.Repeat("a", 40), "totalSize": 100 * 1024 * 1024, "seeders": 1, "leechers": 5},
			// tiny stub <50MiB — skipped
			{"modelId": "tiny/stub", "infoHashHex": strings.Repeat("c", 40), "totalSize": 1024, "seeders": 0, "leechers": 0},
		}
		_ = json.NewEncoder(w).Encode(map[string]any{"archives": archives})
	}))
	defer srv.Close()

	code, err, out := runHookCmd(t, "pledge", "--dry-run", "--yes", "--disk", "1G",
		"--dir", dir, "--stats-url", srv.URL)
	if err != nil || code != 0 {
		t.Fatalf("pledge --dry-run failed: code=%d err=%v out=%s", code, err, out)
	}
	doc := decodeOut(t, out)
	if doc["ok"] != true || doc["dryRun"] != true {
		t.Fatalf("expected dryRun=true, got %s", out)
	}
	if doc["diskBudget"] != nil {
		t.Fatalf("dry-run output must not carry diskBudget, got %s", out)
	}
	cfg, _ := doc["config"].(map[string]any)
	if cfg == nil || cfg["diskBudgetHuman"] != "1.0 GiB" {
		t.Fatalf("expected config.diskBudgetHuman=1.0 GiB, got %v", cfg)
	}
	if cfg["uploadLimitHuman"] != "5.0 MiB/s" {
		t.Fatalf("expected default upload cap 5.0 MiB/s, got %v", cfg["uploadLimitHuman"])
	}
	planned, _ := doc["plannedDownloads"].([]any)
	if len(planned) != 2 {
		t.Fatalf("expected endangered + healthy archive planned, got %s", out)
	}
	item, _ := planned[0].(map[string]any)
	if item["modelId"] != "org/endangered" {
		t.Fatalf("expected endangered model picked first, got %v", item)
	}
	if doc["plannedBytes"] != float64(300*1024*1024) {
		t.Fatalf("expected plannedBytes=300MiB, got %v", doc["plannedBytes"])
	}
}

func TestPledgeFullFlowEngineUnavailable(t *testing.T) {
	isolatePledgeEnv(t)
	dir := filepath.Join(t.TempDir(), "seeded")

	// The pledge hands off into the cross-seed daemon loop; make the daemon
	// exit immediately so the offline test terminates.
	oldSignal := signalChan
	signalChan = func() <-chan os.Signal {
		c := make(chan os.Signal, 1)
		close(c)
		return c
	}
	defer func() { signalChan = oldSignal }()

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(500)
	}))
	defer srv.Close()

	code, err, out := runHookCmd(t, "pledge", "--yes", "--disk", "1G",
		"--dir", dir, "--stats-url", srv.URL)
	if err != nil {
		t.Fatalf("pledge returned error: %v (out=%s)", err, out)
	}
	if code != 0 {
		t.Fatalf("expected exit 0 (daemon clean stop), got %d; out=%s", code, out)
	}
	if !strings.Contains(out, `"mode": "pledge"`) {
		t.Fatalf("expected pledge mode JSON, got %s", out)
	}
	if !strings.Contains(out, `"stopped": true`) {
		t.Fatalf("expected clean watch-loop stop JSON from the cross-seed handoff, got %s", out)
	}
	// config was persisted
	cfgPath := filepath.Join(os.Getenv("XDG_CONFIG_HOME"), "nostrface", "seeder.json")
	if _, err := os.Stat(cfgPath); err != nil {
		t.Fatalf("expected persisted seeder.json at %s: %v", cfgPath, err)
	}
	b, _ := os.ReadFile(cfgPath)
	var cfg map[string]any
	if err := json.Unmarshal(b, &cfg); err != nil {
		t.Fatalf("seeder.json is not valid JSON: %v", err)
	}
	if cfg["diskBudgetBytes"] != float64(1024*1024*1024) {
		t.Fatalf("expected persisted diskBudgetBytes=1GiB, got %v", cfg["diskBudgetBytes"])
	}
	if cfg["uploadLimitBytes"] != float64(5*1024*1024) {
		t.Fatalf("expected default uploadLimitBytes=5MiB, got %v", cfg["uploadLimitBytes"])
	}
}

func TestPledgePickPledgeModelsOrdering(t *testing.T) {
	archives := []statsArchiveEntry{
		{ModelID: "a/healthy", InfoHashHex: "aa", TotalSize: 300 * 1024 * 1024, Seeders: 9, Leechers: 1},
		{ModelID: "b/endangered", InfoHashHex: "bb", TotalSize: 100 * 1024 * 1024, Seeders: 2, Leechers: 1},
		{ModelID: "c/dead-leechers", InfoHashHex: "cc", TotalSize: 100 * 1024 * 1024, Seeders: 0, Leechers: 4},
		{ModelID: "d/tiny", InfoHashHex: "dd", TotalSize: 1024, Seeders: 0, Leechers: 0},
		{ModelID: "e/dup", InfoHashHex: "bb", TotalSize: 100 * 1024 * 1024, Seeders: 2, Leechers: 9},
	}
	picked, used := pickPledgeModels(archives, 250*1024*1024, map[string]bool{})
	if len(picked) != 2 || picked[0].ModelID != "b/endangered" || picked[1].ModelID != "c/dead-leechers" {
		t.Fatalf("expected endangered then dead-with-leechers, got %v (used=%d)", picked, used)
	}
	if used != 200*1024*1024 {
		t.Fatalf("expected used=200MiB, got %d", used)
	}
	// already-seeded is skipped
	picked, _ = pickPledgeModels(archives, 250*1024*1024, map[string]bool{"b/endangered": true})
	if len(picked) != 1 || picked[0].ModelID != "c/dead-leechers" {
		t.Fatalf("expected already-seeded skip, got %v", picked)
	}
}

func TestPledgeSafeModelFolder(t *testing.T) {
	if got := safeModelFolder("org/name:v1"); got != "org__name__v1" {
		t.Fatalf("unexpected safeModelFolder result %q", got)
	}
	if got := safeModelFolder("///"); got != "model" {
		t.Fatalf("expected fallback 'model', got %q", got)
	}
}

func TestPledgeDispatchValidation(t *testing.T) {
	isolatePledgeEnv(t)
	var stdout, stderr strings.Builder
	code, err := runMain(t, &stdout, &stderr, "pledge", "--upload-limit", "bogus")
	if err == nil || !strings.Contains(err.Error(), `--upload-limit invalid rate "bogus" (e.g. 500K, 10M, 10MB/s)`) {
		t.Fatalf("expected reference upload-limit error, got code=%d err=%v", code, err)
	}
	stdout.Reset()
	stderr.Reset()
	code, err = runMain(t, &stdout, &stderr, "pledge", "--disk", "nope")
	if err == nil || !strings.Contains(err.Error(), `invalid disk size "nope"`) {
		t.Fatalf("expected invalid disk size error, got code=%d err=%v", code, err)
	}
	stdout.Reset()
	stderr.Reset()
	code, err = runMain(t, &stdout, &stderr, "pledge", "--bt-port", "99999")
	if err == nil || !strings.Contains(err.Error(), "--bt-port must be an integer between 1 and 65535") {
		t.Fatalf("expected bt-port error, got code=%d err=%v", code, err)
	}
	stdout.Reset()
	stderr.Reset()
	code, err = runMain(t, &stdout, &stderr, "pledge", "--max-conns", "5000")
	if err == nil || !strings.Contains(err.Error(), "--max-conns must be an integer between 1 and 500") {
		t.Fatalf("expected max-conns error, got code=%d err=%v", code, err)
	}
}

func TestPledgeNoArgsRunsReferenceFlow(t *testing.T) {
	// Reference semantics: pledge with no args is NOT a usage error — it
	// proceeds with defaults (non-interactive), fetches stats and hands off
	// to the cross-seed engine. Offline with --dry-run it exits 0 with the
	// dry-run JSON.
	isolatePledgeEnv(t)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(500)
	}))
	defer srv.Close()
	code, err, out := runHookCmd(t, "pledge", "--dry-run", "--yes", "--stats-url", srv.URL)
	if err != nil || code != 0 {
		t.Fatalf("expected exit 0 dry-run, got code=%d err=%v out=%s", code, err, out)
	}
	doc := decodeOut(t, out)
	if doc["ok"] != true || doc["dryRun"] != true {
		t.Fatalf("expected dry-run JSON, got %s", out)
	}
	if doc["config"] == nil {
		t.Fatalf("expected config block, got %s", out)
	}
}

func TestFmtSizeReference(t *testing.T) {
	cases := []struct {
		in   int64
		want string
	}{
		{512, "512 B"},
		{5 * 1024 * 1024, "5.0 MiB"},
		{50 * 1024 * 1024 * 1024, "50.0 GiB"},
		{1500 * 1024 * 1024, "1.5 GiB"},
	}
	for _, c := range cases {
		if got := fmtSize(c.in); got != c.want {
			t.Errorf("fmtSize(%d) = %q, want %q", c.in, got, c.want)
		}
	}
}

func TestWindowsHomeConfigAndWalkFilesExclusions(t *testing.T) {
	// C-2: native Windows shell where HOME is unset and USERPROFILE is set.
	winProfile := t.TempDir()
	t.Setenv("HOME", "")
	t.Setenv("USERPROFILE", winProfile)
	t.Setenv("NF_CONFIG_DIR", "")
	t.Setenv("XDG_CONFIG_HOME", "")
	t.Setenv("XDG_DATA_HOME", "")

	if got := userHomeDir(); got != winProfile {
		t.Fatalf("userHomeDir() with USERPROFILE only = %q, want %q", got, winProfile)
	}
	wantCfg := filepath.Join(winProfile, ".config", "nostrface", "seeder.json")
	if got := pledgeConfigPath(); got != wantCfg {
		t.Fatalf("pledgeConfigPath() = %q, want %q", got, wantCfg)
	}
	wantSeeded := filepath.Join(winProfile, ".local", "share", "nostrface", "seeded")
	if got := pledgeDefaultDir(); got != wantSeeded {
		t.Fatalf("pledgeDefaultDir() = %q, want %q", got, wantSeeded)
	}
	if got := expandTilde("~/models"); got != filepath.Join(winProfile, "models") {
		t.Fatalf("expandTilde(~/models) = %q", got)
	}
	if got := expandTilde(`~\models`); got != filepath.Join(winProfile, "models") {
		t.Fatalf("expandTilde(~\\models) = %q", got)
	}
	// Must NOT corrupt Windows 8.3 short paths containing '~' in the middle.
	if got := expandTilde(`C:\PROGRA~1\models`); got != `C:\PROGRA~1\models` {
		t.Fatalf("expandTilde corrupted 8.3 path: %q", got)
	}

	// Explicit NF_CONFIG_DIR wins over XDG_CONFIG_HOME and HOME/USERPROFILE.
	customCfg := filepath.Join(t.TempDir(), "nf-cfg")
	t.Setenv("NF_CONFIG_DIR", customCfg)
	if got := pledgeConfigPath(); got != filepath.Join(customCfg, "seeder.json") {
		t.Fatalf("NF_CONFIG_DIR pledgeConfigPath() = %q", got)
	}

	// C-3: walkFiles preserves .gitattributes while skipping .cache/huggingface,
	// Thumbs.db, desktop.ini, .DS_Store, and .git across platforms.
	root := t.TempDir()
	mustWrite := func(rel string) {
		p := filepath.Join(root, filepath.FromSlash(rel))
		if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, []byte("x"), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	mustWrite(".gitattributes")
	mustWrite("model.safetensors")
	mustWrite("sub/config.json")
	mustWrite(".cache/huggingface/download/meta.lock")
	mustWrite(".cache/huggingface/x.bin")
	mustWrite(".git/HEAD")
	mustWrite("Thumbs.db")
	mustWrite("sub/thumbs.db")
	mustWrite("desktop.ini")
	mustWrite("sub/Desktop.ini")
	mustWrite(".DS_Store")

	entries, err := walkFiles(root)
	if err != nil {
		t.Fatalf("walkFiles: %v", err)
	}
	var gotRels []string
	for _, e := range entries {
		gotRels = append(gotRels, e.rel)
	}
	wantRels := ".gitattributes,model.safetensors,sub/config.json"
	if strings.Join(gotRels, ",") != wantRels {
		t.Fatalf("walkFiles entries = %v, want [%s]", gotRels, wantRels)
	}
}