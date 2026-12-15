// Package hf implements the Hugging Face API client used by hf-import and
// `publish --from-hf` (Go port of apps/cli/src/hf.ts, spec §4.3):
//
//	GET https://huggingface.co/api/{models|datasets}/<id>[/revision/<rev>]
//	    repo info (id, sha, tags, cardData, config.architectures,
//	    safetensors.parameters.total, siblings[].rfilename, pipeline_tag, gated)
//	GET https://huggingface.co/api/{models|datasets}/<id>/tree/<rev>?recursive=true
//	    per-file size + LFS sha256, paginated via `Link: <url>; rel="next"`
//
// The commit sha becomes the kind-2003 revision; the flat web seed
// https://huggingface.co/[datasets/]<id>/resolve/<sha>/ is pinned to that
// commit so the bytes cannot drift. Parsers are pure (unit-tested on
// fixtures); FetchHfRepo adds HTTP with a hard 10s timeout, HF_TOKEN
// passthrough and an injectable client for tests.
package hf

import (
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"regexp"
	"strings"
	"time"
)

// RepoType is the Hugging Face repo kind.
type RepoType string

const (
	// ModelRepo is a model repo.
	ModelRepo RepoType = "model"
	// DatasetRepo is a dataset repo.
	DatasetRepo RepoType = "dataset"
)

const (
	// Endpoint is the default Hugging Face endpoint.
	Endpoint = "https://huggingface.co"
	// TimeoutMs is the hard per-request timeout in milliseconds.
	TimeoutMs = 10_000
)

// File is one file in a repo.
type File struct {
	Name string
	// Size is null when HF omits it.
	Size *int64
	// SHA256 is the upstream LFS SHA-256 (hex), when the file is LFS-tracked.
	SHA256 string
	// GitOid is the git blob oid (sha1 hex) as reported by the tree API.
	GitOid string
}

// Import is kind-2003-ready metadata parsed from a repo.
type Import struct {
	ModelID string
	Title   string
	Type    RepoType
	// Revision is the upstream commit sha the metadata (and web seed) is
	// pinned to.
	Revision string
	// Upstream is https://huggingface.co/[datasets/]<id>.
	Upstream string
	// WebSeed is the flat web seed base pinned to Revision (trailing slash).
	WebSeed string
	// License is an SPDX-style license, when detectable from tags / card data.
	License string
	// Architecture is an architecture label, e.g. "llama" (models).
	Architecture string
	// Params is a parameter count label, e.g. "70B" (models).
	Params  string
	Files   []File
	Formats []string
	// TotalSize sums file sizes (null sizes count as 0).
	TotalSize int64
	Tags      []string
	Gated     bool
	Source    string
}

var idRE = regexp.MustCompile(`^(?:[A-Za-z0-9_.-]+\/)?[A-Za-z0-9_.-]+$`)

func encodeID(id string) string {
	parts := strings.Split(id, "/")
	for i, p := range parts {
		parts[i] = url.PathEscape(p)
	}
	return strings.Join(parts, "/")
}

func typePrefix(t RepoType) string {
	if t == DatasetRepo {
		return "datasets/"
	}
	return ""
}

// UpstreamURL returns https://huggingface.co/[datasets/]<id>.
func UpstreamURL(id string, t RepoType, endpoint string) string {
	if endpoint == "" {
		endpoint = Endpoint
	}
	return fmt.Sprintf("%s/%s%s", strings.TrimRight(endpoint, "/"), typePrefix(t), encodeID(id))
}

// ResolveBase returns the flat web seed base:
// https://huggingface.co/[datasets/]<id>/resolve/<rev>/
func ResolveBase(id, revision string, t RepoType, endpoint string) string {
	return UpstreamURL(id, t, endpoint) + "/resolve/" + url.PathEscape(revision) + "/"
}

// FormatParams normalizes a parameter count (HF safetensors.parameters.total).
func FormatParams(n float64) string {
	if !(n > 0) {
		return ""
	}
	switch {
	case n >= 1e9:
		return trimNum(n/1e9) + "B"
	case n >= 1e6:
		return trimNum(n/1e6) + "M"
	case n >= 1e3:
		return trimNum(n/1e3) + "K"
	}
	return fmt.Sprintf("%d", int64(n))
}

func trimNum(x float64) string {
	s := fmt.Sprintf("%.2f", x)
	s = regexp.MustCompile(`\.0+$`).ReplaceAllString(s, "")
	s = regexp.MustCompile(`(\.\d*?)0+$`).ReplaceAllString(s, "$1")
	return s
}

var licenseTagRE = regexp.MustCompile(`^license:([a-z0-9.+-]+)$`)

var bareLicenseRE = regexp.MustCompile(`^(?i:mit|apache-\d(\.\d)?|bsd-\d|gpl-\d(\.\d)?|agpl-\d(\.\d)?|lgpl|cc-by(-sa)?-\d(\.\d)?|unlicense|mpl-\d(\.\d)?|wtfpl)$`)

// DetectLicense detects an SPDX-ish license from HF tags (e.g.
// "license:apache-2.0", "mit", "cc-by-4.0").
func DetectLicense(tags []string) string {
	for _, t := range tags {
		if m := licenseTagRE.FindStringSubmatch(strings.ToLower(t)); m != nil {
			return m[1]
		}
	}
	for _, t := range tags {
		if bareLicenseRE.MatchString(t) {
			return strings.ToLower(t)
		}
	}
	return ""
}

var sha40RE = regexp.MustCompile(`^[0-9a-f]{40}$`)
var sha64RE = regexp.MustCompile(`^[0-9a-f]{64}$`)

// ParseRepoAPI parses `GET /api/{models|datasets}/<id>` body into
// kind-2003-ready metadata. Tolerant of missing fields; sizes are nil when
// HF omits them.
func ParseRepoAPI(body any, t RepoType, fallbackID, endpoint string) (*Import, error) {
	if t == "" {
		t = ModelRepo
	}
	if endpoint == "" {
		endpoint = Endpoint
	}
	m, ok := body.(map[string]any)
	if !ok {
		return nil, fmt.Errorf("hf-import: Hugging Face API returned no usable JSON")
	}
	modelID := ""
	if s, _ := m["modelId"].(string); s != "" {
		modelID = s
	} else if s, _ := m["id"].(string); s != "" {
		modelID = s
	}
	if modelID == "" {
		modelID = fallbackID
	}
	if modelID == "" {
		return nil, fmt.Errorf("hf-import: response has no %s id", t)
	}

	tags := []string{}
	if arr, ok := m["tags"].([]any); ok {
		for _, v := range arr {
			if s, ok := v.(string); ok {
				tags = append(tags, s)
			}
		}
	}
	card := map[string]any{}
	if c, ok := m["cardData"].(map[string]any); ok {
		card = c
	}

	var architecture, params string
	if t == ModelRepo {
		// architecture: config.architectures[0] lowercased, else config.model_type
		cfg, _ := m["config"].(map[string]any)
		if cfg != nil {
			if archs, ok := cfg["architectures"].([]any); ok && len(archs) > 0 {
				if s, ok := archs[0].(string); ok {
					architecture = strings.ToLower(s)
				}
			} else if s, ok := cfg["model_type"].(string); ok {
				architecture = strings.ToLower(s)
			}
		}
		if st, ok := m["safetensors"].(map[string]any); ok {
			if p, ok := st["parameters"].(map[string]any); ok {
				if total, ok := toFloat(p["total"]); ok {
					params = FormatParams(total)
				}
			}
		}
	}

	license := DetectLicense(tags)
	if license == "" {
		cl := cardLicense(card)
		if cl != "" && regexp.MustCompile(`^[a-z0-9.+-]+$`).MatchString(strings.ToLower(cl)) {
			license = strings.ToLower(cl)
		}
	}

	// file list: siblings[].rfilename with optional size
	files := []File{}
	totalSize := int64(0)
	if siblings, ok := m["siblings"].([]any); ok {
		for _, v := range siblings {
			s, ok := v.(map[string]any)
			if !ok {
				continue
			}
			name, ok := s["rfilename"].(string)
			if !ok {
				continue
			}
			var size *int64
			if f, ok := toFloat(s["size"]); ok {
				i := int64(f)
				size = &i
				totalSize += i
			}
			files = append(files, File{Name: name, Size: size})
		}
	}

	var title string
	if t == DatasetRepo {
		if pn, ok := card["pretty_name"].(string); ok && pn != "" {
			title = pn
		} else {
			title = modelID
		}
	} else {
		if pt, ok := m["pipeline_tag"].(string); ok {
			title = fmt.Sprintf("%s (%s)", modelID, pt)
		} else {
			title = modelID
		}
	}

	out := &Import{
		ModelID:      modelID,
		Title:        title,
		Type:         t,
		Upstream:     UpstreamURL(modelID, t, endpoint),
		License:      license,
		Architecture: architecture,
		Params:       params,
		Files:        files,
		Formats:      DetectFormats(fileNames(files), t),
		TotalSize:    totalSize,
		Tags:         tags,
		Source:       "huggingface.co",
	}
	if sha, ok := m["sha"].(string); ok && sha40RE.MatchString(strings.ToLower(sha)) {
		out.Revision = strings.ToLower(sha)
		out.WebSeed = ResolveBase(modelID, out.Revision, t, endpoint)
	}
	// hf.ts:202 — `if (o.gated !== undefined && o.gated !== false) out.gated = true;`
	// HF returns gated as the string "auto"/"manual" for gated repos, so any
	// present value other than boolean false marks the repo gated.
	if g, ok := m["gated"]; ok {
		if b, isBool := g.(bool); !isBool || b {
			out.Gated = true
		}
	}
	return out, nil
}

func cardLicense(card map[string]any) string {
	switch v := card["license"].(type) {
	case string:
		return v
	case []any:
		if len(v) > 0 {
			if s, ok := v[0].(string); ok {
				return s
			}
		}
	}
	return ""
}

func toFloat(v any) (float64, bool) {
	switch n := v.(type) {
	case float64:
		return n, true
	case int64:
		return float64(n), true
	case json.Number:
		f, err := n.Float64()
		return f, err == nil
	}
	return 0, false
}

// ParseTree parses one page of `GET /api/.../tree/<rev>?recursive=true`
// (files only).
func ParseTree(body any) ([]File, error) {
	arr, ok := body.([]any)
	if !ok {
		return nil, fmt.Errorf("hf-import: tree API returned non-array JSON")
	}
	out := []File{}
	for _, v := range arr {
		e, ok := v.(map[string]any)
		if !ok {
			continue
		}
		if ty, _ := e["type"].(string); ty != "file" {
			continue
		}
		path, ok := e["path"].(string)
		if !ok {
			continue
		}
		f := File{Name: path}
		if n, ok := toFloat(e["size"]); ok {
			i := int64(n)
			f.Size = &i
		}
		if oid, ok := e["oid"].(string); ok && sha40RE.MatchString(strings.ToLower(oid)) {
			f.GitOid = strings.ToLower(oid)
		}
		if lfs, ok := e["lfs"].(map[string]any); ok {
			if oid, ok := lfs["oid"].(string); ok {
				sha := strings.TrimPrefix(oid, "sha256:")
				if sha64RE.MatchString(strings.ToLower(sha)) {
					f.SHA256 = strings.ToLower(sha)
				}
			}
			if n, ok := toFloat(lfs["size"]); ok {
				i := int64(n)
				f.Size = &i
			}
		}
		out = append(out, f)
	}
	return out, nil
}

// MergeTree replaces the siblings-derived file list with tree-API files
// (sizes + LFS sha256), recomputing totals and formats.
func MergeTree(imp *Import, treeFiles []File) *Import {
	files := append([]File(nil), treeFiles...)
	sortFiles(files)
	total := int64(0)
	names := make([]string, 0, len(files))
	for _, f := range files {
		if f.Size != nil {
			total += *f.Size
		}
		names = append(names, f.Name)
	}
	imp.Files = files
	imp.TotalSize = total
	imp.Formats = DetectFormats(names, imp.Type)
	return imp
}

var nextLinkRE = regexp.MustCompile(`<([^>]+)>\s*;\s*rel="?next"?`)

// NextLink extracts the url from a `Link: <url>; rel="next"` header.
func NextLink(header string) string {
	if header == "" {
		return ""
	}
	for _, part := range strings.Split(header, ",") {
		if m := nextLinkRE.FindStringSubmatch(part); m != nil {
			return m[1]
		}
	}
	return ""
}

// Token returns the bearer token: explicit, else env HF_TOKEN (or
// HUGGING_FACE_HUB_TOKEN), else "".
func Token(explicit string) string {
	if explicit != "" {
		return explicit
	}
	if t := os.Getenv("HF_TOKEN"); t != "" {
		return t
	}
	return os.Getenv("HUGGING_FACE_HUB_TOKEN")
}

// FetchOptions controls FetchHfRepo.
type FetchOptions struct {
	Type RepoType
	// Revision is a branch/tag/commit to resolve; default the repo's default
	// branch.
	Revision  string
	TimeoutMS int
	// Token is the bearer token; default env HF_TOKEN (or
	// HUGGING_FACE_HUB_TOKEN).
	Token    string
	Endpoint string
	// SkipTree skips the tree call (no per-file sha256).
	SkipTree bool
	// HTTPClient is the transport to use (default: 10s timeout).
	HTTPClient *http.Client
}

type getPage struct {
	body any
	next string
}

func getJSON(client *http.Client, rawURL string) (*getPage, error) {
	req, err := http.NewRequest(http.MethodGet, rawURL, nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("accept", "application/json")
	res, err := client.Do(req)
	if err != nil {
		return nil, fmt.Errorf("hf-import: cannot reach huggingface.co (%s) — check your network or Tor/proxy setup", err)
	}
	defer res.Body.Close()
	switch res.StatusCode {
	case 404:
		return nil, fmt.Errorf("hf-import: not found on huggingface.co (HTTP 404)")
	case 401, 403:
		return nil, fmt.Errorf("hf-import: huggingface.co refused the request (HTTP %d) — gated or private repo? set HF_TOKEN", res.StatusCode)
	}
	if res.StatusCode < 200 || res.StatusCode > 299 {
		return nil, fmt.Errorf("hf-import: huggingface.co API error (HTTP %d)", res.StatusCode)
	}
	body, err := io.ReadAll(res.Body)
	if err != nil {
		return nil, fmt.Errorf("hf-import: reading response: %w", err)
	}
	var parsed any
	if err := json.Unmarshal(body, &parsed); err != nil {
		return nil, fmt.Errorf("hf-import: huggingface.co returned non-JSON body")
	}
	return &getPage{body: parsed, next: NextLink(res.Header.Get("link"))}, nil
}

// FetchHfRepo fetches repo info (+ recursive tree for LFS sha256) for a
// model or dataset.
func FetchHfRepo(id string, opts FetchOptions) (*Import, error) {
	if opts.Type == "" {
		opts.Type = ModelRepo
	}
	if !idRE.MatchString(id) {
		return nil, fmt.Errorf("hf-import: invalid %s id %q (expected org/name)", opts.Type, id)
	}
	endpoint := strings.TrimRight(opts.Endpoint, "/")
	if endpoint == "" {
		endpoint = Endpoint
	}
	timeout := opts.TimeoutMS
	if timeout == 0 {
		timeout = TimeoutMs
	}
	client := opts.HTTPClient
	if client == nil {
		client = &http.Client{Timeout: time.Duration(timeout) * time.Millisecond}
	}
	if tok := Token(opts.Token); tok != "" {
		client = withBearer(client, tok, endpoint)
	}

	api := fmt.Sprintf("%s/api/%ss/%s", endpoint, string(opts.Type), encodeID(id))
	infoURL := api
	if opts.Revision != "" {
		infoURL = api + "/revision/" + url.PathEscape(opts.Revision)
	}
	r, err := getJSON(client, infoURL)
	if err != nil {
		return nil, friendly404(err, opts.Type, id)
	}
	imp, err := ParseRepoAPI(r.body, opts.Type, id, endpoint)
	if err != nil {
		return nil, err
	}
	if opts.SkipTree {
		return imp, nil
	}

	treeRev := imp.Revision
	if treeRev == "" {
		treeRev = opts.Revision
	}
	if treeRev == "" {
		treeRev = "main"
	}
	next := fmt.Sprintf("%s/tree/%s?recursive=true", api, url.PathEscape(treeRev))
	treeFiles := []File{}
	for page := 0; next != "" && page < 1000; page++ {
		r, err := getJSON(client, next)
		if err != nil {
			return nil, err
		}
		files, perr := ParseTree(r.body)
		if perr != nil {
			return nil, perr
		}
		treeFiles = append(treeFiles, files...)
		next = r.next
	}
	return MergeTree(imp, treeFiles), nil
}

func friendly404(err error, t RepoType, id string) error {
	if err == nil {
		return nil
	}
	s := err.Error()
	if strings.Contains(s, "HTTP 404") {
		hint := ""
		if t != DatasetRepo {
			hint = " (is it a dataset? pass --dataset)"
		}
		return fmt.Errorf("hf-import: %s %q not found on huggingface.co (HTTP 404)%s", t, id, hint)
	}
	return err
}

// withBearer returns a shallow clone of client whose transport adds an
// Authorization: Bearer header ONLY for the configured endpoint's exact
// scheme+host (and never across redirects to third-party hosts or plaintext HF).
func withBearer(c *http.Client, token, endpoint string) *http.Client {
	base := c.Transport
	if base == nil {
		base = http.DefaultTransport
	}
	allowedScheme := "https"
	allowedHost := "huggingface.co"
	if eu, err := url.Parse(endpoint); err == nil && eu.Hostname() != "" {
		allowedScheme = strings.ToLower(eu.Scheme)
		allowedHost = strings.ToLower(eu.Host)
	}
	out := *c
	out.Transport = bearerTransport{
		base:          base,
		token:         token,
		allowedScheme: allowedScheme,
		allowedHost:   allowedHost,
	}
	return &out
}

type bearerTransport struct {
	base          http.RoundTripper
	token         string
	allowedScheme string
	allowedHost   string
}

func (t bearerTransport) RoundTrip(req *http.Request) (*http.Response, error) {
	r2 := req.Clone(req.Context())
	r2.Header.Del("Authorization")
	if r2.URL != nil && r2.URL.User == nil {
		scheme := strings.ToLower(r2.URL.Scheme)
		host := strings.ToLower(r2.URL.Host)
		hostname := strings.ToLower(r2.URL.Hostname())
		isDefaultHF := scheme == "https" && (hostname == "huggingface.co" || hostname == "hf.co")
		isConfiguredEndpoint := scheme == t.allowedScheme && host == t.allowedHost &&
			(scheme == "https" || hostname == "127.0.0.1" || hostname == "localhost" || hostname == "::1")
		if isDefaultHF || isConfiguredEndpoint {
			r2.Header.Set("Authorization", "Bearer "+t.token)
		}
	}
	return t.base.RoundTrip(r2)
}
