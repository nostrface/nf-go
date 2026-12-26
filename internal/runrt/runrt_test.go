package runrt

import (
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

func allBins(bin string) WhichFn {
	return func(string) bool { return true }
}

func noBins(string) bool { return false }

func onlyBins(names ...string) WhichFn {
	set := map[string]bool{}
	for _, n := range names {
		set[n] = true
	}
	return func(bin string) bool { return set[bin] }
}

func ggufEvent() ModelEvent {
	return ModelEvent{
		ModelID:     "org/model",
		Title:       "Org Model",
		InfoHashHex: "0123456789abcdef0123456789abcdef01234567",
		Formats:     []string{"gguf"},
		Files: []FileEntry{
			{Name: "model-q4_k_m.gguf", Size: 400},
			{Name: "model-q8_0.gguf", Size: 500},
			{Name: "mmproj-model-f16.gguf", Size: 100},
			{Name: "README.md", Size: 10},
		},
	}
}

// TestPlanRuntimeExplicitRuntimes is a table test over each explicitly
// requested runtime: exact bin/args/host/port/extra-args/endpoint.
func TestPlanRuntimeExplicitRuntimes(t *testing.T) {
	ev := ggufEvent()
	dir := "/models/cache/abc"
	cases := []struct {
		name     string
		opts     PlanOptions
		wantBin  string
		wantArgs []string
		wantEP   string
	}{
		{
			name:     "llama-server defaults",
			opts:     PlanOptions{Runtime: "llama-server", WhichFn: allBins("")},
			wantBin:  "llama-server",
			wantArgs: []string{"-m", filepath.Join(dir, "model-q4_k_m.gguf"), "--host", "127.0.0.1", "--port", "8080"},
			wantEP:   "http://127.0.0.1:8080/v1",
		},
		{
			name:     "llama-server custom host/port",
			opts:     PlanOptions{Runtime: "llama-server", Host: "0.0.0.0", Port: 9090, WhichFn: allBins("")},
			wantBin:  "llama-server",
			wantArgs: []string{"-m", filepath.Join(dir, "model-q4_k_m.gguf"), "--host", "0.0.0.0", "--port", "9090"},
			wantEP:   "http://0.0.0.0:9090/v1",
		},
		{
			name:     "llama-cli interactive",
			opts:     PlanOptions{Runtime: "llama-cli", WhichFn: allBins("")},
			wantBin:  "llama-cli",
			wantArgs: []string{"-m", filepath.Join(dir, "model-q4_k_m.gguf"), "-cnv"},
			wantEP:   "",
		},
		{
			name:     "ollama slug + modelfile",
			opts:     PlanOptions{Runtime: "ollama", WhichFn: allBins("")},
			wantBin:  "ollama",
			wantArgs: []string{"run", "nf-org-model-01234567"},
			wantEP:   "",
		},
		{
			name: "extra args forwarded last",
			opts: PlanOptions{
				Runtime:   "llama-server",
				Host:      "127.0.0.1",
				Port:      8080,
				ExtraArgs: []string{"--ctx-size", "4096", "--n-gpu-layers", "99"},
				WhichFn:   allBins(""),
			},
			wantBin: "llama-server",
			wantArgs: []string{
				"-m", filepath.Join(dir, "model-q4_k_m.gguf"),
				"--host", "127.0.0.1", "--port", "8080",
				"--ctx-size", "4096", "--n-gpu-layers", "99",
			},
			wantEP: "http://127.0.0.1:8080/v1",
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			res, err := PlanRuntime(ev, dir, tc.opts)
			if err != nil {
				t.Fatalf("PlanRuntime: %v", err)
			}
			p := res.Plan
			if p == nil {
				t.Fatal("expected a plan, got nil")
			}
			if p.Bin != tc.wantBin {
				t.Errorf("bin = %q, want %q", p.Bin, tc.wantBin)
			}
			if strings.Join(p.Args, "\x00") != strings.Join(tc.wantArgs, "\x00") {
				t.Errorf("args = %q, want %q", p.Args, tc.wantArgs)
			}
			if p.Endpoint != tc.wantEP {
				t.Errorf("endpoint = %q, want %q", p.Endpoint, tc.wantEP)
			}
			if res.Kind != KindGGUF {
				t.Errorf("kind = %q, want gguf", res.Kind)
			}
			if tc.name == "ollama slug + modelfile" {
				if p.OllamaModelName != "nf-org-model-01234567" {
					t.Errorf("ollamaModelName = %q", p.OllamaModelName)
				}
				wantMF := filepath.Join(dir, ".Modelfile.nostrface")
				if p.OllamaModelfilePath != wantMF {
					t.Errorf("modelfile = %q, want %q", p.OllamaModelfilePath, wantMF)
				}
			}
		})
	}
}

func TestPlanRuntimeMLXAndVLLM(t *testing.T) {
	dir := "/models/cache/def"
	t.Run("mlx format auto picks mlx_lm.server", func(t *testing.T) {
		ev := ModelEvent{
			ModelID: "org/mlx-model",
			Formats: []string{"mlx"},
			Files:   []FileEntry{{Name: "weights.safetensors", Size: 100}},
		}
		res, err := PlanRuntime(ev, dir, PlanOptions{WhichFn: onlyBins("mlx_lm.server")})
		if err != nil {
			t.Fatal(err)
		}
		if res.Kind != KindMLX {
			t.Fatalf("kind = %q, want mlx", res.Kind)
		}
		if res.Plan == nil || res.Plan.Bin != "mlx_lm.server" {
			t.Fatalf("plan = %+v, want mlx_lm.server", res.Plan)
		}
		want := []string{"--model", dir, "--host", "127.0.0.1", "--port", "8080"}
		if strings.Join(res.Plan.Args, "\x00") != strings.Join(want, "\x00") {
			t.Errorf("args = %q, want %q", res.Plan.Args, want)
		}
		if res.Plan.Endpoint != "http://127.0.0.1:8080/v1" {
			t.Errorf("endpoint = %q", res.Plan.Endpoint)
		}
	})
	t.Run("safetensors auto picks vllm", func(t *testing.T) {
		ev := ModelEvent{
			ModelID: "org/big-model",
			Formats: []string{"safetensors"},
			Files:   []FileEntry{{Name: "model.safetensors", Size: 100}},
		}
		res, err := PlanRuntime(ev, dir, PlanOptions{WhichFn: onlyBins("vllm"), GOOS: "linux"})
		if err != nil {
			t.Fatal(err)
		}
		if res.Kind != KindSafetensors || res.Plan == nil || res.Plan.Bin != "vllm" {
			t.Fatalf("res = %+v, want vllm/safetensors", res)
		}
		want := []string{"serve", dir, "--host", "127.0.0.1", "--port", "8080"}
		if strings.Join(res.Plan.Args, "\x00") != strings.Join(want, "\x00") {
			t.Errorf("args = %q, want %q", res.Plan.Args, want)
		}
	})
	t.Run("safetensors darwin falls back to mlx_lm.server", func(t *testing.T) {
		ev := ModelEvent{
			ModelID: "org/big-model",
			Formats: []string{"safetensors"},
			Files:   []FileEntry{{Name: "model.safetensors", Size: 100}},
		}
		res, err := PlanRuntime(ev, dir, PlanOptions{WhichFn: onlyBins("mlx_lm.server"), GOOS: "darwin"})
		if err != nil {
			t.Fatal(err)
		}
		if res.Plan == nil || res.Plan.Bin != "mlx_lm.server" {
			t.Fatalf("plan = %+v, want mlx_lm.server on darwin", res.Plan)
		}
	})
	t.Run("explicit mlx-lm and vllm use PATH probe name", func(t *testing.T) {
		ev := ModelEvent{
			ModelID: "org/x",
			Files:   []FileEntry{{Name: "model.safetensors", Size: 1}},
		}
		if _, err := PlanRuntime(ev, dir, PlanOptions{Runtime: "mlx-lm", WhichFn: noBins}); err == nil {
			t.Error("expected error when mlx_lm.server missing from PATH")
		}
		if _, err := PlanRuntime(ev, dir, PlanOptions{Runtime: "vllm", WhichFn: noBins}); err == nil {
			t.Error("expected error when vllm missing from PATH")
		}
	})
}

func TestPlanRuntimeAutoDetection(t *testing.T) {
	dir := "/models/cache/abc"
	ev := ggufEvent()
	t.Run("gguf prefers llama-server then llama-cli then ollama", func(t *testing.T) {
		res, _ := PlanRuntime(ev, dir, PlanOptions{WhichFn: onlyBins("ollama")})
		if res.Plan == nil || res.Plan.Runtime != RuntimeOllama {
			t.Fatalf("want ollama fallback, got %+v", res.Plan)
		}
		res, _ = PlanRuntime(ev, dir, PlanOptions{WhichFn: onlyBins("llama-cli", "ollama")})
		if res.Plan == nil || res.Plan.Runtime != RuntimeLlamaCLI {
			t.Fatalf("want llama-cli, got %+v", res.Plan)
		}
		res, _ = PlanRuntime(ev, dir, PlanOptions{WhichFn: onlyBins("llama-server", "llama-cli")})
		if res.Plan == nil || res.Plan.Runtime != RuntimeLlamaServer {
			t.Fatalf("want llama-server, got %+v", res.Plan)
		}
	})
	t.Run("chat reorders to llama-cli first", func(t *testing.T) {
		res, _ := PlanRuntime(ev, dir, PlanOptions{Chat: true, WhichFn: onlyBins("llama-server", "llama-cli")})
		if res.Plan == nil || res.Plan.Runtime != RuntimeLlamaCLI {
			t.Fatalf("want llama-cli with --chat, got %+v", res.Plan)
		}
	})
	t.Run("no gguf runtime installed yields hints", func(t *testing.T) {
		res, err := PlanRuntime(ev, dir, PlanOptions{WhichFn: noBins, GOOS: "darwin"})
		if err != nil {
			t.Fatal(err)
		}
		if res.Plan != nil {
			t.Fatalf("expected nil plan, got %+v", res.Plan)
		}
		if len(res.InstallHints) != 2 || !strings.Contains(res.InstallHints[0], "brew install llama.cpp") {
			t.Errorf("installHints = %q", res.InstallHints)
		}
	})
	t.Run("no gguf runtime installed on windows yields winget hint", func(t *testing.T) {
		res, err := PlanRuntime(ev, dir, PlanOptions{WhichFn: noBins, GOOS: "windows"})
		if err != nil {
			t.Fatal(err)
		}
		if res.Plan != nil {
			t.Fatalf("expected nil plan, got %+v", res.Plan)
		}
		if len(res.InstallHints) != 2 || !strings.Contains(res.InstallHints[0], "winget install ggml.llamacpp") {
			t.Errorf("windows installHints = %q", res.InstallHints)
		}
	})
	t.Run("mlx with nothing installed yields pip hint", func(t *testing.T) {
		ev := ModelEvent{ModelID: "org/mlx", Formats: []string{"mlx"}, Files: []FileEntry{{Name: "w.mlx", Size: 1}}}
		res, _ := PlanRuntime(ev, dir, PlanOptions{WhichFn: noBins})
		if res.Plan != nil || len(res.InstallHints) != 1 || !strings.Contains(res.InstallHints[0], "pip install mlx-lm") {
			t.Errorf("res = %+v", res)
		}
	})
	t.Run("unknown format yields detection hint", func(t *testing.T) {
		ev := ModelEvent{ModelID: "org/weird", Files: []FileEntry{{Name: "data.bin", Size: 1}}}
		res, _ := PlanRuntime(ev, dir, PlanOptions{WhichFn: allBins("")})
		if res.Kind != KindUnknown || res.Plan != nil ||
			!strings.Contains(res.InstallHints[0], "No GGUF, MLX, or safetensors") {
			t.Errorf("res = %+v", res)
		}
	})
}

func TestPlanRuntimeExplicitErrors(t *testing.T) {
	dir := "/models/cache/abc"
	t.Run("gguf runtime on non-gguf model", func(t *testing.T) {
		ev := ModelEvent{ModelID: "org/st", Files: []FileEntry{{Name: "model.safetensors", Size: 1}}}
		_, err := PlanRuntime(ev, dir, PlanOptions{Runtime: "llama-server", WhichFn: allBins("")})
		if err == nil || !strings.Contains(err.Error(), "requires a GGUF model") {
			t.Fatalf("err = %v", err)
		}
	})
	t.Run("missing binary", func(t *testing.T) {
		_, err := PlanRuntime(ggufEvent(), dir, PlanOptions{Runtime: "llama-server", WhichFn: noBins})
		if err == nil || !strings.Contains(err.Error(), "not found in PATH") {
			t.Fatalf("err = %v", err)
		}
	})
}

func TestPickGgufFile(t *testing.T) {
	files := []FileEntry{
		{Name: "mmproj-model.gguf", Size: 100},
		{Name: "model-q8_0.gguf", Size: 500},
		{Name: "model-q4_k_m.gguf", Size: 400},
		{Name: "README.md", Size: 10},
	}
	t.Run("prefers q4_k_m over q8_0", func(t *testing.T) {
		got, err := PickGgufFile(files, "")
		if err != nil || got != "model-q4_k_m.gguf" {
			t.Fatalf("got %q, err %v", got, err)
		}
	})
	t.Run("skips mmproj unless it is the only gguf", func(t *testing.T) {
		got, _ := PickGgufFile([]FileEntry{{Name: "only-mmproj.gguf", Size: 1}}, "")
		if got != "only-mmproj.gguf" {
			t.Fatalf("got %q", got)
		}
		got, _ = PickGgufFile([]FileEntry{{Name: "mmproj.gguf", Size: 1}, {Name: "real.gguf", Size: 2}}, "")
		if got != "real.gguf" {
			t.Fatalf("got %q", got)
		}
	})
	t.Run("first split preferred", func(t *testing.T) {
		split := []FileEntry{
			{Name: "m-00002-of-00002.gguf", Size: 900},
			{Name: "m-00001-of-00002.gguf", Size: 900},
		}
		got, _ := PickGgufFile(split, "")
		if got != "m-00001-of-00002.gguf" {
			t.Fatalf("got %q", got)
		}
	})
	t.Run("largest file fallback", func(t *testing.T) {
		got, _ := PickGgufFile([]FileEntry{
			{Name: "small.gguf", Size: 1},
			{Name: "big.gguf", Size: 2},
		}, "")
		if got != "big.gguf" {
			t.Fatalf("got %q", got)
		}
	})
	t.Run("no gguf returns empty", func(t *testing.T) {
		got, err := PickGgufFile([]FileEntry{{Name: "x.bin", Size: 1}}, "")
		if err != nil || got != "" {
			t.Fatalf("got %q, err %v", got, err)
		}
	})
	t.Run("explicit exact and basename match", func(t *testing.T) {
		got, _ := PickGgufFile(files, "model-q8_0.gguf")
		if got != "model-q8_0.gguf" {
			t.Fatalf("got %q", got)
		}
		got, _ = PickGgufFile(files, " MODEL-Q8_0.GGUF ")
		if got != "model-q8_0.gguf" {
			t.Fatalf("got %q", got)
		}
		got, _ = PickGgufFile([]FileEntry{{Name: "sub/dir/model-q8_0.gguf", Size: 1}}, "model-q8_0.gguf")
		if got != "sub/dir/model-q8_0.gguf" {
			t.Fatalf("basename match got %q", got)
		}
	})
	t.Run("explicit partial match", func(t *testing.T) {
		got, _ := PickGgufFile(files, "q4")
		if got != "model-q4_k_m.gguf" {
			t.Fatalf("got %q", got)
		}
	})
	t.Run("explicit no match errors", func(t *testing.T) {
		_, err := PickGgufFile(files, "missing")
		if err == nil || !strings.Contains(err.Error(), "not found among GGUF files") {
			t.Fatalf("err = %v", err)
		}
	})
}

// TestFileOverride covers the --file override selecting an entrypoint other
// than the auto-picked best file.
func TestFileOverride(t *testing.T) {
	ev := ModelEvent{
		ModelID:     "org/model",
		InfoHashHex: "0123456789abcdef0123456789abcdef01234567",
		Formats:     []string{"gguf"},
		Files: []FileEntry{
			{Name: "model-q4_k_m.gguf", Size: 400},
			{Name: "model-00001-of-00002.gguf", Size: 3000},
			{Name: "model-00002-of-00002.gguf", Size: 3000},
		},
	}
	dir := "/models/cache/abc"
	res, err := PlanRuntime(ev, dir, PlanOptions{
		Runtime: "llama-server",
		File:    "model-00001-of-00002.gguf",
		WhichFn: allBins(""),
	})
	if err != nil {
		t.Fatal(err)
	}
	want := filepath.Join(dir, "model-00001-of-00002.gguf")
	if res.Plan == nil || res.Plan.Entrypoint != want {
		t.Fatalf("entrypoint = %+v, want %q", res.Plan, want)
	}
	if res.Plan.Args[1] != want {
		t.Errorf("args = %q, want -m %q", res.Plan.Args, want)
	}
}

func TestSafeJoin(t *testing.T) {
	if got := SafeJoin("/dir", "sub/model.gguf"); got != filepath.Join("/dir", "sub/model.gguf") {
		t.Errorf("got %q", got)
	}
	badPaths := []string{
		"",
		".",
		"./model.gguf",
		"sub/./model.gguf",
		"sub/../escape.gguf",
		"../escape.gguf",
		"/abs/path.gguf",
		"../../etc/passwd",
		`sub\model.gguf`,
		"model\x00.gguf",
		"C:model.gguf",
		"model.gguf:Zone.Identifier",
		"sub/model.gguf:$DATA",
		"bad<name.gguf",
		"bad>name.gguf",
		`bad"name.gguf`,
		"bad|name.gguf",
		"bad?name.gguf",
		"bad*name.gguf",
		"CON",
		"PRN",
		"AUX",
		"NUL",
		"NUL.gguf",
		"sub/con.txt",
		"COM1",
		"COM9.gguf",
		"LPT1",
		"LPT9.bin",
	}
	for _, bad := range badPaths {
		if got := SafeJoin("/dir", bad); got != "" {
			t.Errorf("SafeJoin(/dir, %q) = %q, want empty", bad, got)
		}
	}
}

func TestResolveRuntimeBinErrDotAndWindowsOllamaFallback(t *testing.T) {
	ev := ggufEvent()
	dir := t.TempDir()

	// 1. exec.ErrDot is normalized to an absolute path via filepath.Abs.
	origLook := execLookPath
	t.Cleanup(func() { execLookPath = origLook })

	tmpExe := filepath.Join(dir, "llama-server.exe")
	execLookPath = func(file string) (string, error) {
		if file == "llama-server" {
			return tmpExe, exec.ErrDot
		}
		return "", exec.ErrNotFound
	}
	res, err := PlanRuntime(ev, dir, PlanOptions{GOOS: "windows"})
	if err != nil {
		t.Fatalf("PlanRuntime ErrDot: %v", err)
	}
	wantAbs, _ := filepath.Abs(tmpExe)
	if res.Plan == nil || res.Plan.Bin != wantAbs {
		t.Fatalf("expected ErrDot binary resolved to %q, got %+v", wantAbs, res.Plan)
	}

	// 2. Windows %LOCALAPPDATA%\Programs\Ollama\ollama.exe fallback when not in PATH.
	localAppData := t.TempDir()
	ollamaExe := filepath.Join(localAppData, "Programs", "Ollama", "ollama.exe")
	if err := os.MkdirAll(filepath.Dir(ollamaExe), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(ollamaExe, []byte("fake-ollama"), 0o755); err != nil {
		t.Fatal(err)
	}
	t.Setenv("LOCALAPPDATA", localAppData)
	execLookPath = func(string) (string, error) {
		return "", exec.ErrNotFound
	}

	res2, err := PlanRuntime(ev, dir, PlanOptions{GOOS: "windows"})
	if err != nil {
		t.Fatalf("PlanRuntime Windows Ollama fallback: %v", err)
	}
	if res2.Plan == nil || res2.Plan.Runtime != RuntimeOllama || res2.Plan.Bin != ollamaExe {
		t.Fatalf("expected Windows LOCALAPPDATA ollama.exe plan (%q), got %+v", ollamaExe, res2.Plan)
	}
}

func TestDefaultModelCacheDir(t *testing.T) {
	const hash = "ABCDEF0123456789ABCDEF0123456789ABCDEF01"
	t.Run("XDG_DATA_HOME override", func(t *testing.T) {
		got := DefaultModelCacheDir(hash, "/xdg/data", "/home/u")
		want := filepath.Join("/xdg/data", "nostrface", "models", strings.ToLower(hash))
		if got != want {
			t.Errorf("got %q, want %q", got, want)
		}
	})
	t.Run("homedir fallback ~/.local/share", func(t *testing.T) {
		got := DefaultModelCacheDir(hash, "", "/home/u")
		want := filepath.Join("/home/u", ".local", "share", "nostrface", "models", strings.ToLower(hash))
		if got != want {
			t.Errorf("got %q, want %q", got, want)
		}
	})
	t.Run("infohash lowercased", func(t *testing.T) {
		got := DefaultModelCacheDir("FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFF", "/xdg", "/home/u")
		if !strings.HasSuffix(filepath.ToSlash(got), "models/ffffffffffffffffffffffffffffffffffffffff") {
			t.Errorf("got %q", got)
		}
	})
}

func TestCached(t *testing.T) {
	dir := t.TempDir()
	if Cached(dir) {
		t.Error("empty dir should not be cached")
	}
	if Cached(filepath.Join(dir, "missing")) {
		t.Error("missing dir should not be cached")
	}
	if err := os.WriteFile(filepath.Join(dir, "weights.gguf"), []byte("data"), 0o644); err != nil {
		t.Fatal(err)
	}
	if !Cached(dir) {
		t.Error("dir with a non-empty file should be cached")
	}
	// Zero-byte file alone is not cached.
	dir2 := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir2, "empty"), []byte(""), 0o644); err != nil {
		t.Fatal(err)
	}
	if Cached(dir2) {
		t.Error("dir with only a zero-byte file should not be cached")
	}
}

func TestDryRunOutput(t *testing.T) {
	ev := ggufEvent()
	dir := "/models/cache/abc"
	t.Run("with planned runtime", func(t *testing.T) {
		res, err := PlanRuntime(ev, dir, PlanOptions{WhichFn: onlyBins("llama-server")})
		if err != nil {
			t.Fatal(err)
		}
		out := NewDryRunOutput(ev, dir, res, true)
		if !out.OK || !out.DryRun {
			t.Errorf("ok/dryRun = %v/%v", out.OK, out.DryRun)
		}
		if out.FormatKind != KindGGUF {
			t.Errorf("formatKind = %q", out.FormatKind)
		}
		if out.Runtime != RuntimeLlamaServer {
			t.Errorf("runtime = %q", out.Runtime)
		}
		wantCmd := []string{"llama-server", "-m", filepath.Join(dir, "model-q4_k_m.gguf"),
			"--host", "127.0.0.1", "--port", "8080"}
		if strings.Join(out.Command, "\x00") != strings.Join(wantCmd, "\x00") {
			t.Errorf("command = %q, want %q", out.Command, wantCmd)
		}
		if out.Endpoint == nil || *out.Endpoint != "http://127.0.0.1:8080/v1" {
			t.Errorf("endpoint = %v", out.Endpoint)
		}
		if !out.Cached || !out.Verified {
			t.Errorf("cached/verified = %v/%v", out.Cached, out.Verified)
		}
		b, err := DryRunJSON(out)
		if err != nil {
			t.Fatal(err)
		}
		var doc map[string]any
		if err := json.Unmarshal(b, &doc); err != nil {
			t.Fatalf("invalid JSON: %v", err)
		}
		if doc["dryRun"] != true || doc["formatKind"] != "gguf" {
			t.Errorf("doc = %v", doc)
		}
		if b[len(b)-1] != '\n' {
			t.Error("JSON must end with newline")
		}
	})
	t.Run("no runtime found: null command/endpoint + hints", func(t *testing.T) {
		res, err := PlanRuntime(ev, dir, PlanOptions{WhichFn: noBins, GOOS: "darwin"})
		if err != nil {
			t.Fatal(err)
		}
		out := NewDryRunOutput(ev, dir, res, false)
		if out.Command != nil || out.Endpoint != nil || out.Runtime != "" {
			t.Errorf("out = %+v, want nil command/endpoint/runtime", out)
		}
		if len(out.InstallHints) != 2 {
			t.Errorf("installHints = %q", out.InstallHints)
		}
	})
}
