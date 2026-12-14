// Package catalog implements the import catalog clients and candidate
// selection logic behind `nf import <openface|pirateface>` (spec §4.4,
// apps/cli/src/import.ts).
//
// Two upstream sources are supported:
//
//   - OpenFace: GET https://openface.co/api/v1/snapshot/catalog.jsonl
//     (20s timeout, streaming JSONL decode, malformed lines skipped).
//   - PirateFace: base https://pirateface.co with /api/home,
//     /api/torrents?repos= and /api/models/<id>/detail requests.
//
// All HTTP access goes through an injectable base URL and timeout so tests
// never hit the real internet. stdlib only.
package catalog

import (
	"errors"
	"regexp"
	"strings"
	"time"

	"github.com/nostrface/nf-go/internal/hf"
)

// Upstream catalog defaults (apps/cli/src/import.ts:26-28).
const (
	OpenFaceCatalogURL      = "https://openface.co/api/v1/snapshot/catalog.jsonl"
	PirateFaceBaseURL       = "https://pirateface.co"
	SixtyFive29RegistryBase = "https://raw.githubusercontent.com/6529-Collections/6529-ai/main/pins/registry"
	DefaultTimeout          = 20 * time.Second
)

// Source identifies the import catalog origin.
type Source string

// Source values.
const (
	SourceOpenFace   Source = "openface"
	SourcePirateFace Source = "pirateface"
	Source6529       Source = "6529"
)

// Type is the neutral item kind (matches the CLI --type model|dataset).
type Type string

// Type values.
const (
	TypeModel   Type = "model"
	TypeDataset Type = "dataset"
)

// File is one payload file of a catalog entry.
type File struct {
	Name       string `json:"name"`
	Size       int64  `json:"size"`
	SHA256     string `json:"sha256,omitempty"`
	PiecesRoot string `json:"piecesRoot,omitempty"`
}

// ImportCandidate is the neutral record both catalogs map into: everything
// `nf import` needs to build a kind-2003 event and print its output.
type ImportCandidate struct {
	Source  Source `json:"source"`
	ModelID string `json:"modelId"` // "org/name"
	Org     string `json:"org"`     // first path segment of ModelID
	Title   string `json:"title"`
	Type    Type   `json:"type"`

	InfoHashV1   string `json:"infoHashV1"`
	InfoHashV2   string `json:"infoHashV2,omitempty"`
	Revision     string `json:"revision,omitempty"`
	Upstream     string `json:"upstream,omitempty"`
	License      string `json:"license,omitempty"`
	Architecture string `json:"architecture,omitempty"`
	Quantization string `json:"quantization,omitempty"`
	Params       string `json:"params,omitempty"`

	Formats      []string `json:"formats,omitempty"`
	TotalSize    int64    `json:"totalSize,omitempty"`
	Files        []File   `json:"files,omitempty"`
	Trackers     []string `json:"trackers,omitempty"`
	WebSeeds     []string `json:"webSeeds,omitempty"`
	FlatWebSeeds []string `json:"flatWebSeeds,omitempty"`
	Categories   []string `json:"categories,omitempty"`
	Description  string   `json:"description,omitempty"`

	UpstreamSeeders  *int `json:"upstreamSeeders,omitempty"`
	UpstreamLeechers *int `json:"upstreamLeechers,omitempty"`
}

// ---------------------------------------------------------------------------
// Metadata inference helpers (so imported items populate Search facets
// cleanly) — port of import.ts:68-126.
// ---------------------------------------------------------------------------

var archPatterns = []struct {
	re   *regexp.Regexp
	name string
}{
	{regexp.MustCompile(`(?i)\bdeepseek\b`), "deepseek"},
	{regexp.MustCompile(`(?i)\bqwen\b`), "qwen"},
	{regexp.MustCompile(`(?i)\bllama\b`), "llama"},
	{regexp.MustCompile(`(?i)\bmistral|mixtral|ministral\b`), "mistral"},
	{regexp.MustCompile(`(?i)\bgemma\b`), "gemma"},
	{regexp.MustCompile(`(?i)\bphi[-_ ]?[1-4]\b`), "phi"},
	{regexp.MustCompile(`(?i)\bflux\b`), "flux"},
	{regexp.MustCompile(`(?i)\bwhisper\b`), "whisper"},
	{regexp.MustCompile(`(?i)\bstarcoder\b`), "starcoder"},
	{regexp.MustCompile(`(?i)\byi[-_ ]`), "yi"},
	{regexp.MustCompile(`(?i)\bglm\b`), "glm"},
	{regexp.MustCompile(`(?i)\blfm\b`), "lfm"},
}

var quantRE = regexp.MustCompile(`(?i)\b(Q[2-8]_[0-9A-Z_]+|IQ[1-4]_[A-Z]+|FP16|BF16|FP8|FP4|NVFP4|INT8|INT4|AWQ|GPTQ|EXL2)\b`)
var paramsRE = regexp.MustCompile(`(?:^|[-_/ ])(\d+(?:\.\d+)?[BM])(?:[-_/ ]|$)`)
var multimodalRE = regexp.MustCompile(`(?i)multimodal|vision|image-to-text|text-to-image|image-generation|audio|video|speech|vlm`)

var hex40RE = regexp.MustCompile(`^[0-9a-f]{40}$`)
var hex64RE = regexp.MustCompile(`^[0-9a-f]{64}$`)
var httpRE = regexp.MustCompile(`^https?://`)
var flatHFSeedRE = regexp.MustCompile(`^https?://huggingface\.co/.+/resolve/`)

func isHex40(s string) bool { return hex40RE.MatchString(strings.ToLower(s)) }
func isHex64(s string) bool { return hex64RE.MatchString(strings.ToLower(s)) }

func inferArch(repoID string, tags []string) string {
	hay := repoID + " " + strings.Join(tags, " ")
	for _, p := range archPatterns {
		if p.re.MatchString(hay) {
			return p.name
		}
	}
	return ""
}

func inferQuant(repoID string, fileNames, tags []string) string {
	haystacks := make([]string, 0, len(fileNames)+len(tags)+1)
	haystacks = append(haystacks, repoID)
	for _, n := range fileNames {
		if len(haystacks) >= 9 {
			break
		}
		haystacks = append(haystacks, n)
	}
	haystacks = append(haystacks, tags...)
	for _, s := range haystacks {
		if m := quantRE.FindStringSubmatch(s); m != nil {
			return strings.ToUpper(m[1])
		}
	}
	return ""
}

func inferParams(repoID string, paramCount float64, paramLabel string) string {
	if label := strings.TrimSpace(paramLabel); label != "" {
		return strings.ToUpper(label)
	}
	if formatted := hf.FormatParams(paramCount); formatted != "" {
		return formatted
	}
	if m := paramsRE.FindStringSubmatch(repoID); m != nil {
		return strings.ToUpper(m[1])
	}
	return ""
}

func titleFromRepoID(repoID string) string {
	parts := strings.Split(repoID, "/")
	if len(parts) >= 2 {
		return strings.Join(parts[1:], "/")
	}
	return repoID
}

func orgFromRepoID(repoID string) string {
	if i := strings.Index(repoID, "/"); i > 0 {
		return repoID[:i]
	}
	return ""
}

func joinNonEmpty(parts ...string) string {
	kept := make([]string, 0, len(parts))
	for _, p := range parts {
		if p != "" {
			kept = append(kept, p)
		}
	}
	return strings.Join(kept, " ")
}

// ---------------------------------------------------------------------------
// Selection: --limit/--top, --type/--dataset, repos, --min-seeders
// (port of runImport's filter block, import.ts:566-580; cli.ts:459-500).
// ---------------------------------------------------------------------------

// FilterOptions mirrors the `nf import` flag surface relevant to selection.
type FilterOptions struct {
	Repos      []string // positional org/name filters
	Type       Type     // --type model|dataset
	Dataset    bool     // --dataset shorthand for Type=dataset
	MinSeeders *int     // --min-seeders N
}

// NormalizeType resolves the cli.ts semantics: --type wins, --dataset is the
// shorthand. Empty when neither is set.
func NormalizeType(typeFlag Type, dataset bool) Type {
	switch typeFlag {
	case TypeModel, TypeDataset:
		return typeFlag
	case "":
		if dataset {
			return TypeDataset
		}
		return ""
	default:
		return ""
	}
}

// Select applies repos/type/min-seeders filters, sorts by upstream seeders
// descending (so --limit picks the healthiest live swarms first) and slices
// to limit. limit <= 0 means "no limit".
func Select(cands []ImportCandidate, opts FilterOptions, limit int) []ImportCandidate {
	out := cands
	if len(opts.Repos) > 0 {
		want := make(map[string]struct{}, len(opts.Repos))
		for _, r := range opts.Repos {
			r = strings.TrimSpace(r)
			if r != "" {
				want[strings.ToLower(r)] = struct{}{}
			}
		}
		filtered := make([]ImportCandidate, 0, len(out))
		for _, c := range out {
			if _, ok := want[strings.ToLower(c.ModelID)]; ok {
				filtered = append(filtered, c)
			}
		}
		out = filtered
	}
	if t := opts.Type; t != "" {
		filtered := make([]ImportCandidate, 0, len(out))
		for _, c := range out {
			if c.Type == t {
				filtered = append(filtered, c)
			}
		}
		out = filtered
	}
	if opts.MinSeeders != nil && *opts.MinSeeders > 0 {
		min := *opts.MinSeeders
		filtered := make([]ImportCandidate, 0, len(out))
		for _, c := range out {
			seeds := 0
			if c.UpstreamSeeders != nil {
				seeds = *c.UpstreamSeeders
			}
			if seeds >= min {
				filtered = append(filtered, c)
			}
		}
		out = filtered
	}
	sortBySeedersDesc(out)
	if limit > 0 && len(out) > limit {
		out = out[:limit]
	}
	return out
}

func sortBySeedersDesc(cands []ImportCandidate) {
	// insertion sort: candidate lists are small (<= a few hundred) and this
	// keeps the package dependency-free and stable.
	for i := 1; i < len(cands); i++ {
		for j := i; j > 0 && seedRank(&cands[j]) > seedRank(&cands[j-1]); j-- {
			cands[j], cands[j-1] = cands[j-1], cands[j]
		}
	}
}

func seedRank(c *ImportCandidate) int {
	if c.UpstreamSeeders == nil {
		return -1
	}
	return *c.UpstreamSeeders
}

// ErrEmptySource is returned when the source argument is neither
// "openface" nor "pirateface".
var ErrEmptySource = errors.New("import: usage: nf import <openface|pirateface> [org/name ...]")

// ErrBadLimit is returned for a non-positive --limit/--top.
var ErrBadLimit = errors.New("import: --limit must be a positive integer")

// ErrBadType is returned when --type is neither model nor dataset.
var ErrBadType = errors.New("import: --type must be model or dataset")

// ValidateImportFlags mirrors cli.ts import validation.
func ValidateImportFlags(typeFlag Type, dataset bool, limit int) (Type, error) {
	if typeFlag != "" && typeFlag != TypeModel && typeFlag != TypeDataset {
		return "", ErrBadType
	}
	if limit != 0 && limit <= 0 {
		return "", ErrBadLimit
	}
	return typeFlag, nil
}
