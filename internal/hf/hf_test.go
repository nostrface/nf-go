package hf

import (
	"net/http"
	"net/http/httptest"
	"os"
	"reflect"
	"strings"
	"testing"
)

func TestUpstreamAndResolveBase(t *testing.T) {
	cases := []struct {
		id, rev, ep string
		typ         RepoType
		up, res     string
	}{
		{"org/model", "", "", ModelRepo, "https://huggingface.co/org/model", ""},
		{"org/dset", "", "", DatasetRepo, "https://huggingface.co/datasets/org/dset", ""},
		{"org/model", "abc123", "", ModelRepo, "https://huggingface.co/org/model", "https://huggingface.co/org/model/resolve/abc123/"},
		{"org/dset", "deadbeef", "https://hf.example", DatasetRepo, "https://hf.example/datasets/org/dset", "https://hf.example/datasets/org/dset/resolve/deadbeef/"},
	}
	for _, c := range cases {
		if got := UpstreamURL(c.id, c.typ, c.ep); got != c.up {
			t.Errorf("UpstreamURL(%q,%q,%q) = %q, want %q", c.id, c.typ, c.ep, got, c.up)
		}
		if c.rev != "" {
			if got := ResolveBase(c.id, c.rev, c.typ, c.ep); got != c.res {
				t.Errorf("ResolveBase(%q,%q,%q,%q) = %q, want %q", c.id, c.rev, c.typ, c.ep, got, c.res)
			}
		}
	}
}

func TestFormatParams(t *testing.T) {
	cases := []struct {
		in   float64
		want string
	}{
		{0, ""}, {-5, ""}, {70e9, "70B"}, {7e9, "7B"}, {1.5e9, "1.5B"},
		{13e6, "13M"}, {700e3, "700K"}, {999, "999"},
	}
	for _, c := range cases {
		if got := FormatParams(c.in); got != c.want {
			t.Errorf("FormatParams(%v) = %q, want %q", c.in, got, c.want)
		}
	}
}

func TestDetectLicense(t *testing.T) {
	if got := DetectLicense([]string{"license:apache-2.0", "x"}); got != "apache-2.0" {
		t.Errorf("DetectLicense license: tag = %q, want apache-2.0", got)
	}
	if got := DetectLicense([]string{"MIT"}); got != "mit" {
		t.Errorf("DetectLicense bare = %q, want mit", got)
	}
	if got := DetectLicense([]string{"gguf", "arxiv"}); got != "" {
		t.Errorf("DetectLicense none = %q, want empty", got)
	}
}

func TestDetectFormats(t *testing.T) {
	// models: config.json / README.md are ignored; model weights count.
	got := DetectFormats([]string{
		"llama-7b.Q4_K_M.gguf", "config.json", "README.md", "tokenizer.json",
		"adapter.safetensors", "sub/dir/other.gguf", "notes.txt",
	}, ModelRepo)
	want := []string{"gguf", "safetensors"}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("DetectFormats(model) = %v, want %v", got, want)
	}
	// datasets: json/csv count.
	got = DetectFormats([]string{"data.jsonl", "train.csv", "model.gguf"}, DatasetRepo)
	want = []string{"csv", "gguf", "jsonl"}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("DetectFormats(dataset) = %v, want %v", got, want)
	}
}

func TestParseRepoAPI(t *testing.T) {
	body := map[string]any{
		"id":           "org/model",
		"sha":          "A" + strings.Repeat("b", 39),
		"tags":         []any{"license:mit", "region:us", 42},
		"pipeline_tag": "text-generation",
		"config":       map[string]any{"architectures": []any{"LlamaForCausalLM"}},
		"safetensors":  map[string]any{"parameters": map[string]any{"total": float64(7e9)}},
		"siblings": []any{
			map[string]any{"rfilename": "model.gguf"},
			map[string]any{"rfilename": "config.json", "size": float64(1234)},
			"garbage",
		},
		"gated": true,
	}
	imp, err := ParseRepoAPI(body, ModelRepo, "", Endpoint)
	if err != nil {
		t.Fatalf("ParseRepoAPI: %v", err)
	}
	if imp.ModelID != "org/model" || imp.Title != "org/model (text-generation)" {
		t.Errorf("id/title = %q / %q", imp.ModelID, imp.Title)
	}
	if imp.Revision != strings.ToLower("A"+strings.Repeat("b", 39)) {
		t.Errorf("revision = %q", imp.Revision)
	}
	if imp.WebSeed != "https://huggingface.co/org/model/resolve/"+strings.ToLower("A"+strings.Repeat("b", 39))+"/" {
		t.Errorf("webSeed = %q", imp.WebSeed)
	}
	if imp.License != "mit" || imp.Architecture != "llamaforcausallm" || imp.Params != "7B" {
		t.Errorf("license/arch/params = %q / %q / %q", imp.License, imp.Architecture, imp.Params)
	}
	if len(imp.Files) != 2 || imp.TotalSize != 1234 || !imp.Gated {
		t.Errorf("files/total/gated = %d / %d / %v", len(imp.Files), imp.TotalSize, imp.Gated)
	}
	if !reflect.DeepEqual(imp.Formats, []string{"gguf"}) {
		t.Errorf("formats = %v", imp.Formats)
	}
	if _, err := ParseRepoAPI("not-an-object", ModelRepo, "", Endpoint); err == nil {
		t.Error("expected error for non-object body")
	}
}

// TestParseRepoAPIGatedSemantics covers hf.ts:202: any present "gated" value
// other than boolean false marks the repo gated — HF returns the strings
// "auto"/"manual" for gated repos.
func TestParseRepoAPIGatedSemantics(t *testing.T) {
	cases := []struct {
		name  string
		gated any // value placed under "gated"; nil means the key is absent
		want  bool
	}{
		{"string auto", "auto", true},
		{"string manual", "manual", true},
		{"boolean true", true, true},
		{"boolean false", false, false},
		{"key absent", nil, false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			body := map[string]any{"id": "org/model"}
			if tc.gated != nil {
				body["gated"] = tc.gated
			}
			imp, err := ParseRepoAPI(body, ModelRepo, "", Endpoint)
			if err != nil {
				t.Fatalf("ParseRepoAPI: %v", err)
			}
			if imp.Gated != tc.want {
				t.Errorf("gated=%v (json %v), want %v", imp.Gated, tc.gated, tc.want)
			}
		})
	}
}

func TestParseTreeAndMerge(t *testing.T) {
	body := []any{
		map[string]any{
			"type": "file", "path": "model.gguf", "size": float64(50),
			"oid": strings.Repeat("a", 40),
			"lfs": map[string]any{
				"oid":  "sha256:" + strings.Repeat("c", 64),
				"size": float64(4242),
			},
		},
		map[string]any{"type": "directory", "path": "sub"},
		map[string]any{"type": "file", "path": "notes.txt", "size": float64(10)},
	}
	files, err := ParseTree(body)
	if err != nil {
		t.Fatalf("ParseTree: %v", err)
	}
	if len(files) != 2 {
		t.Fatalf("files = %d, want 2", len(files))
	}
	f := files[0]
	if f.Name != "model.gguf" || f.Size == nil || *f.Size != 4242 || f.SHA256 != strings.Repeat("c", 64) || f.GitOid != strings.Repeat("a", 40) {
		t.Errorf("file = %+v", f)
	}
	imp := &Import{Type: ModelRepo}
	MergeTree(imp, files)
	if imp.TotalSize != 4252 || !reflect.DeepEqual(imp.Formats, []string{"gguf"}) {
		t.Errorf("merged total/formats = %d / %v", imp.TotalSize, imp.Formats)
	}
}

func TestNextLink(t *testing.T) {
	got := NextLink(`<https://hf.example/api/x/tree/abc?cursor=2>; rel="next"`)
	want := "https://hf.example/api/x/tree/abc?cursor=2"
	if got != want {
		t.Errorf("NextLink = %q, want %q", got, want)
	}
	if NextLink(`<https://a>; rel="prev", <https://b>; rel="next"`) != "https://b" {
		t.Error("multi-part Link header")
	}
	if NextLink("") != "" || NextLink(`<https://a>; rel="prev"`) != "" {
		t.Error("empty/prev Link should yield empty")
	}
}

func TestFetchHfRepoHappyPath(t *testing.T) {
	const sha = "0123456789abcdef0123456789abcdef01234567"
	var authSeen string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		authSeen = r.Header.Get("Authorization")
		switch r.URL.Path {
		case "/api/models/org/model":
			w.Header().Set("Content-Type", "application/json")
			w.Write([]byte(`{"id":"org/model","sha":"` + sha + `","pipeline_tag":"text-generation",` +
				`"tags":["license:apache-2.0"],"siblings":[{"rfilename":"m.gguf"}]}`))
		case "/api/models/org/model/tree/" + sha:
			if r.URL.Query().Get("recursive") != "true" {
				t.Errorf("tree recursive query = %q", r.URL.Query().Get("recursive"))
			}
			w.Header().Set("Content-Type", "application/json")
			if r.URL.Query().Get("cursor") == "2" {
				// second page
				w.Write([]byte(`[{"type":"file","path":"b.txt","size":5}]`))
				return
			}
			w.Header().Set("Link", `<http://`+r.Host+`/api/models/org/model/tree/`+sha+`?cursor=2&recursive=true>; rel="next"`)
			w.Write([]byte(`[{"type":"file","path":"m.gguf","size":100,"lfs":{"oid":"sha256:` + strings.Repeat("d", 64) + `","size":100}}]`))
		default:
			t.Errorf("unexpected path %q", r.URL.Path)
			w.WriteHeader(500)
		}
	}))
	defer srv.Close()

	t.Setenv("HF_TOKEN", "tok123")
	imp, err := FetchHfRepo("org/model", FetchOptions{Endpoint: srv.URL})
	if err != nil {
		t.Fatalf("FetchHfRepo: %v", err)
	}
	if authSeen != "Bearer tok123" {
		t.Errorf("Authorization header = %q, want Bearer tok123", authSeen)
	}
	if imp.Revision != sha || imp.WebSeed != srv.URL+"/org/model/resolve/"+sha+"/" {
		t.Errorf("revision/webseed = %q / %q", imp.Revision, imp.WebSeed)
	}
	if len(imp.Files) != 2 || imp.TotalSize != 105 {
		t.Errorf("files/total = %d / %d, want 2 / 105 (paginated)", len(imp.Files), imp.TotalSize)
	}
}

func TestFetchHfRepoErrors(t *testing.T) {
	for _, tc := range []struct {
		status int
		want   string
		typ    RepoType
	}{
		{404, "(is it a dataset? pass --dataset)", ModelRepo},
		{404, "not found on huggingface.co (HTTP 404)", DatasetRepo},
		{401, "set HF_TOKEN", ModelRepo},
		{403, "set HF_TOKEN", ModelRepo},
		{500, "API error (HTTP 500)", ModelRepo},
	} {
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.WriteHeader(tc.status)
		}))
		_, err := FetchHfRepo("org/model", FetchOptions{Type: tc.typ, Endpoint: srv.URL})
		srv.Close()
		if err == nil || !strings.Contains(err.Error(), tc.want) {
			t.Errorf("status %d: err = %v, want substring %q", tc.status, err, tc.want)
		}
	}
}

func TestFetchHfRepoInvalidID(t *testing.T) {
	if _, err := FetchHfRepo("../../etc", FetchOptions{}); err == nil || !strings.Contains(err.Error(), "invalid model id") {
		t.Errorf("invalid id err = %v", err)
	}
}

func TestTokenEnvFallback(t *testing.T) {
	os.Setenv("HUGGING_FACE_HUB_TOKEN", "env2")
	defer os.Unsetenv("HUGGING_FACE_HUB_TOKEN")
	if got := Token(""); got != "env2" {
		t.Errorf("Token() = %q, want env2", got)
	}
	if got := Token("explicit"); got != "explicit" {
		t.Errorf("Token(explicit) = %q", got)
	}
}
