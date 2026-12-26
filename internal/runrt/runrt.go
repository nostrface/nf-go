// Package runrt implements the runtime/model-dir logic behind `nf run`
// (spec §5 and apps/cli/src/run.ts). It resolves the model cache directory,
// picks the entrypoint file from a kind-2003 model event, auto-detects the
// installed local inference runtime (llama-server / llama-cli / mlx-lm /
// vllm / ollama), and constructs the exact command slice plus endpoint URL.
//
// The package performs no network access and no process execution: runtime
// detection is delegated to an injectable WhichFn and command construction is
// returned as a plain slice so tests can assert on it. Stdlib only.
package runrt

import (
	"fmt"
	"path/filepath"
	"regexp"
	"strings"
)

// RuntimeName is the set of supported local inference runtimes.
type RuntimeName string

const (
	RuntimeLlamaServer RuntimeName = "llama-server"
	RuntimeLlamaCLI    RuntimeName = "llama-cli"
	RuntimeMLXLM       RuntimeName = "mlx-lm"
	RuntimeVLLM        RuntimeName = "vllm"
	RuntimeOllama      RuntimeName = "ollama"
)

// RuntimeChoice is either "auto" or an explicit runtime name. It is an
// alias of RuntimeName so explicit choices can be written as RuntimeName
// constants when filling PlanOptions.
type RuntimeChoice = RuntimeName

const (
	RuntimeAuto RuntimeChoice = "auto"
)

// FormatKind is the detected weights format of the model.
type FormatKind string

const (
	KindGGUF        FormatKind = "gguf"
	KindMLX         FormatKind = "mlx"
	KindSafetensors FormatKind = "safetensors"
	KindUnknown     FormatKind = "unknown"
)

// FileEntry is a single file from the model event's `file` tags.
type FileEntry struct {
	Name string
	Size int64
}

// ModelEvent is the neutral view of a kind-2003 manifest that PlanRuntime
// needs. Callers convert from internal/nostr.ParsedModelEvent.
type ModelEvent struct {
	ModelID     string
	Title       string
	InfoHashHex string
	InfoHashV2  string
	Type        string // "model" | "dataset"
	Formats     []string
	Files       []FileEntry
}

// RuntimePlan is the decided runtime + argv to launch for a verified model dir.
type RuntimePlan struct {
	Runtime             RuntimeName
	Bin                 string
	Args                []string
	Entrypoint          string
	Endpoint            string // OpenAI-compatible endpoint, empty when interactive
	OllamaModelName     string
	OllamaModelfilePath string
}

// WhichFn reports whether an executable is available in PATH (run.ts
// defaultWhich, via `which`/`where`). Injected in tests.
type WhichFn func(bin string) bool

// PlanOptions mirrors the opts argument of planRuntime() in run.ts.
type PlanOptions struct {
	Runtime   string // "" or "auto" -> auto-detect; else an explicit RuntimeName
	File      string // --file override
	Host      string // default 127.0.0.1
	Port      int    // default 8080
	Chat      bool
	ExtraArgs []string // forwarded after `--`
	WhichFn   WhichFn  // nil -> DefaultWhich (exec.LookPath)
	GOOS      string   // "" defaults to runtime.GOOS
}

// PlanResult is the result of PlanRuntime.
type PlanResult struct {
	Plan         *RuntimePlan // nil when no runtime was found / applicable
	Kind         FormatKind
	InstallHints []string
}

// DefaultWhich checks PATH availability with exec.LookPath (including
// exec.ErrDot normalization and the Windows %LOCALAPPDATA%\Programs\Ollama
// fallback).
func DefaultWhich(bin string) bool {
	_, ok := resolveRuntimeBin(bin, runtimeGOOS())
	return ok
}

// ggufPrefRe is the quantization preference order from run.ts.
var ggufPrefRe = []*regexp.Regexp{
	regexp.MustCompile(`(?i)q4_k_m`),
	regexp.MustCompile(`(?i)iq4_nl`),
	regexp.MustCompile(`(?i)iq4_xs`),
	regexp.MustCompile(`(?i)q5_k_m`),
	regexp.MustCompile(`(?i)q6_k`),
	regexp.MustCompile(`(?i)q8_0`),
	regexp.MustCompile(`(?i)q4_0`),
}

var firstSplitRe = regexp.MustCompile(`(?i)-00001-of-\d+\.gguf$`)
var mmprojRe = regexp.MustCompile(`(?i)mmproj`)

func isDOSReservedSegment(seg string) bool {
	trimmed := strings.TrimRight(seg, ". ")
	stem := trimmed
	if dot := strings.IndexByte(stem, '.'); dot >= 0 {
		stem = stem[:dot]
	}
	switch strings.ToUpper(stem) {
	case "CON", "PRN", "AUX", "NUL",
		"COM1", "COM2", "COM3", "COM4", "COM5", "COM6", "COM7", "COM8", "COM9",
		"LPT1", "LPT2", "LPT3", "LPT4", "LPT5", "LPT6", "LPT7", "LPT8", "LPT9":
		return true
	}
	return false
}

func isValidRelPath(rel string) bool {
	if rel == "" || strings.HasPrefix(rel, "/") || strings.HasSuffix(rel, "/") {
		return false
	}
	if strings.ContainsAny(rel, "\x00\\:<>\"|?*") {
		return false
	}
	if filepath.IsAbs(rel) {
		return false
	}
	for _, seg := range strings.Split(rel, "/") {
		if seg == "" || seg == "." || seg == ".." {
			return false
		}
		if strings.HasSuffix(seg, " ") || strings.HasSuffix(seg, ".") {
			return false
		}
		if isDOSReservedSegment(seg) {
			return false
		}
	}
	return true
}

// SafeJoin resolves rel inside dir, rejecting absolute, drive/ADS (":"),
// backslash, null-byte, wildcard, DOS-device, or escaping paths
// (apps/cli/src/engine/store.ts safeJoin; path.resolve semantics).
// Returns "" when unsafe.
func SafeJoin(dir string, rel string) string {
	if dir == "" || !isValidRelPath(rel) {
		return ""
	}
	cleanDir := filepath.Clean(dir)
	joined := filepath.Join(cleanDir, filepath.FromSlash(rel))
	r, err := filepath.Rel(cleanDir, joined)
	if err != nil || r == "" || r == "." || strings.HasPrefix(r, "..") || filepath.IsAbs(r) {
		return ""
	}
	return joined
}

// PickGgufFile selects the best GGUF file from a model's file list,
// skipping mmproj helpers and preferring the first split, matching run.ts
// pickGgufFile. When explicit is non-empty it must match an exact (or
// basename) name, falling back to a substring match; otherwise an error
// is returned.
func PickGgufFile(files []FileEntry, explicit string) (string, error) {
	var ggufs []FileEntry
	for _, f := range files {
		if strings.HasSuffix(strings.ToLower(f.Name), ".gguf") {
			ggufs = append(ggufs, f)
		}
	}
	if len(ggufs) == 0 {
		return "", nil
	}

	if explicit != "" {
		clean := strings.ToLower(strings.TrimSpace(explicit))
		for _, f := range ggufs {
			l := strings.ToLower(f.Name)
			if l == clean || strings.ToLower(filepath.Base(f.Name)) == clean {
				return f.Name, nil
			}
		}
		for _, f := range ggufs {
			if strings.Contains(strings.ToLower(f.Name), clean) {
				return f.Name, nil
			}
		}
		names := make([]string, 0, len(ggufs))
		for _, f := range ggufs {
			names = append(names, f.Name)
		}
		return "", fmt.Errorf("run: --file %q not found among GGUF files: %s",
			explicit, strings.Join(names, ", "))
	}

	// Filter out multimodal projector files unless they are the only GGUF.
	var primary []FileEntry
	for _, f := range ggufs {
		if !mmprojRe.MatchString(filepath.Base(f.Name)) {
			primary = append(primary, f)
		}
	}
	pool := primary
	if len(pool) == 0 {
		pool = ggufs
	}

	// For split GGUFs always pick shard 00001.
	var firstSplits []FileEntry
	for _, f := range pool {
		if firstSplitRe.MatchString(f.Name) {
			firstSplits = append(firstSplits, f)
		}
	}
	candidates := firstSplits
	if len(candidates) == 0 {
		candidates = pool
	}

	for _, re := range ggufPrefRe {
		for _, f := range candidates {
			if re.MatchString(f.Name) {
				return f.Name, nil
			}
		}
	}
	// Fall back to the largest file.
	best := candidates[0]
	for _, f := range candidates[1:] {
		if f.Size > best.Size {
			best = f
		}
	}
	return best.Name, nil
}

func isMlxRepo(ev ModelEvent) bool {
	for _, f := range ev.Formats {
		if strings.ToLower(strings.TrimSpace(f)) == "mlx" {
			return true
		}
	}
	if mlxWordRe.MatchString(ev.ModelID) || mlxWordRe.MatchString(ev.Title) {
		return true
	}
	return false
}

var mlxWordRe = regexp.MustCompile(`(?i)\bmlx\b`)

// PlanRuntime decides which local inference runtime + argv to launch for a
// verified model directory (planRuntime in apps/cli/src/run.ts). It never
// executes anything; the returned PlanResult carries the exact command slice.
func PlanRuntime(ev ModelEvent, modelDir string, opts PlanOptions) (PlanResult, error) {
	has := opts.WhichFn
	if has == nil {
		has = DefaultWhich
	}
	host := opts.Host
	if host == "" {
		host = "127.0.0.1"
	}
	port := opts.Port
	if port == 0 {
		port = 8080
	}
	extra := opts.ExtraArgs
	wanted := opts.Runtime
	if wanted == "" {
		wanted = string(RuntimeAuto)
	}
	goos := opts.GOOS
	if goos == "" {
		goos = runtimeGOOS()
	}
	resolveBin := func(bin string) (string, bool) {
		if opts.WhichFn != nil {
			if has(bin) {
				return bin, true
			}
			return "", false
		}
		return resolveRuntimeBin(bin, goos)
	}

	ggufRel, err := PickGgufFile(ev.Files, opts.File)
	if err != nil {
		return PlanResult{}, err
	}
	hasSafetensors := false
	for _, f := range ev.Files {
		if strings.HasSuffix(strings.ToLower(f.Name), ".safetensors") {
			hasSafetensors = true
			break
		}
	}
	mlx := isMlxRepo(ev)

	kind := KindUnknown
	switch {
	case ggufRel != "":
		kind = KindGGUF
	case mlx:
		kind = KindMLX
	case hasSafetensors:
		kind = KindSafetensors
	}

	makeGgufPlan := func(rt RuntimeName, binPath string) *RuntimePlan {
		if ggufRel == "" {
			return nil
		}
		ggufAbs := SafeJoin(modelDir, ggufRel)
		if ggufAbs == "" {
			return nil
		}
		if binPath == "" {
			binPath = string(rt)
		}
		switch rt {
		case RuntimeLlamaServer:
			return &RuntimePlan{
				Runtime:    RuntimeLlamaServer,
				Bin:        binPath,
				Args:       append([]string{"-m", ggufAbs, "--host", host, "--port", itoa(port)}, extra...),
				Entrypoint: ggufAbs,
				Endpoint:   fmt.Sprintf("http://%s:%d/v1", host, port),
			}
		case RuntimeLlamaCLI:
			return &RuntimePlan{
				Runtime:    RuntimeLlamaCLI,
				Bin:        binPath,
				Args:       append([]string{"-m", ggufAbs, "-cnv"}, extra...),
				Entrypoint: ggufAbs,
			}
		case RuntimeOllama:
			slug := ollamaSlug(ev.ModelID, ev.InfoHashHex)
			return &RuntimePlan{
				Runtime:             RuntimeOllama,
				Bin:                 binPath,
				Args:                append([]string{"run", slug}, extra...),
				Entrypoint:          ggufAbs,
				OllamaModelName:     slug,
				OllamaModelfilePath: filepath.Join(modelDir, ".Modelfile.nostrface"),
			}
		}
		return nil
	}

	makeMlxPlan := func(binPath string) *RuntimePlan {
		if binPath == "" {
			binPath = "mlx_lm.server"
		}
		return &RuntimePlan{
			Runtime:    RuntimeMLXLM,
			Bin:        binPath,
			Args:       append([]string{"--model", modelDir, "--host", host, "--port", itoa(port)}, extra...),
			Entrypoint: modelDir,
			Endpoint:   fmt.Sprintf("http://%s:%d/v1", host, port),
		}
	}

	makeVllmPlan := func(binPath string) *RuntimePlan {
		if binPath == "" {
			binPath = "vllm"
		}
		return &RuntimePlan{
			Runtime:    RuntimeVLLM,
			Bin:        binPath,
			Args:       append([]string{"serve", modelDir, "--host", host, "--port", itoa(port)}, extra...),
			Entrypoint: modelDir,
			Endpoint:   fmt.Sprintf("http://%s:%d/v1", host, port),
		}
	}

	if wanted != string(RuntimeAuto) {
		switch RuntimeName(wanted) {
		case RuntimeLlamaServer, RuntimeLlamaCLI, RuntimeOllama:
			if ggufRel == "" {
				return PlanResult{}, fmt.Errorf("run: --runtime %s requires a GGUF model, but %s has no .gguf files", wanted, ev.ModelID)
			}
			rt := RuntimeName(wanted)
			binPath, ok := resolveBin(string(rt))
			if !ok {
				return PlanResult{}, fmt.Errorf("run: requested runtime %q was not found in PATH", rt)
			}
			return PlanResult{Plan: makeGgufPlan(rt, binPath), Kind: kind}, nil
		case RuntimeMLXLM:
			binPath, ok := resolveBin("mlx_lm.server")
			if !ok {
				return PlanResult{}, fmt.Errorf("run: requested runtime %q was not found in PATH", "mlx_lm.server")
			}
			return PlanResult{Plan: makeMlxPlan(binPath), Kind: kind}, nil
		case RuntimeVLLM:
			binPath, ok := resolveBin("vllm")
			if !ok {
				return PlanResult{}, fmt.Errorf("run: requested runtime %q was not found in PATH", "vllm")
			}
			return PlanResult{Plan: makeVllmPlan(binPath), Kind: kind}, nil
		default:
			return PlanResult{}, fmt.Errorf("run: unknown --runtime %q", wanted)
		}
	}

	// Auto-detect the best installed runtime for the model's format.
	if kind == KindGGUF {
		order := []RuntimeName{RuntimeLlamaServer, RuntimeLlamaCLI, RuntimeOllama}
		if opts.Chat {
			order = []RuntimeName{RuntimeLlamaCLI, RuntimeOllama, RuntimeLlamaServer}
		}
		for _, rt := range order {
			if binPath, ok := resolveBin(string(rt)); ok {
				return PlanResult{Plan: makeGgufPlan(rt, binPath), Kind: kind}, nil
			}
		}
		llamaHint := "brew install llama.cpp   # provides llama-server & llama-cli"
		if goos == "windows" {
			llamaHint = "winget install ggml.llamacpp   # provides llama-server & llama-cli"
		}
		return PlanResult{
			Kind: kind,
			InstallHints: []string{
				llamaHint,
				"https://ollama.com/download   # alternative GGUF runtime",
			},
		}, nil
	}

	if kind == KindMLX {
		if binPath, ok := resolveBin("mlx_lm.server"); ok {
			return PlanResult{Plan: makeMlxPlan(binPath), Kind: kind}, nil
		}
		return PlanResult{
			Kind:         kind,
			InstallHints: []string{"pip install mlx-lm   # provides mlx_lm.server (Apple Silicon)"},
		}, nil
	}

	if kind == KindSafetensors {
		if binPath, ok := resolveBin("vllm"); ok {
			return PlanResult{Plan: makeVllmPlan(binPath), Kind: kind}, nil
		}
		if goos == "darwin" {
			if binPath, ok := resolveBin("mlx_lm.server"); ok {
				return PlanResult{Plan: makeMlxPlan(binPath), Kind: kind}, nil
			}
		}
		return PlanResult{
			Kind: kind,
			InstallHints: []string{
				"pip install vllm   # OpenAI-compatible server for safetensors (Linux/CUDA)",
				"pip install mlx-lm   # Apple Silicon server for safetensors/MLX",
			},
		}, nil
	}

	return PlanResult{
		Kind:         kind,
		InstallHints: []string{"No GGUF, MLX, or safetensors weights detected in this archive."},
	}, nil
}

// ollamaSlug mirrors the slug construction in run.ts:
// nf-<sanitized modelId>-<first 8 chars of infohash>.
func ollamaSlug(modelID, infoHashHex string) string {
	re := regexp.MustCompile(`[^a-z0-9._-]+`)
	sanitized := re.ReplaceAllString(strings.ToLower(modelID), "-")
	hash := strings.ToLower(infoHashHex)
	if len(hash) > 8 {
		hash = hash[:8]
	}
	return fmt.Sprintf("nf-%s-%s", sanitized, hash)
}

func itoa(n int) string {
	if n == 0 {
		return "0"
	}
	neg := n < 0
	if neg {
		n = -n
	}
	var buf []byte
	for n > 0 {
		buf = append([]byte{byte('0' + n%10)}, buf...)
		n /= 10
	}
	if neg {
		buf = append([]byte{'-'}, buf...)
	}
	return string(buf)
}
