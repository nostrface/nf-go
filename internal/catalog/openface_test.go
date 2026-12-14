package catalog

import (
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

const (
	validInfohash  = "0123456789abcdef0123456789abcdef01234567"                         // 40 hex
	validInfohash2 = "abcdefabcdefabcdefabcdefabcdefabcdefabcdefabcdefabcdefabcdefabcd" // 64 hex
)

func openFaceLine(t *testing.T, repoID, repoType string, seeders int) string {
	t.Helper()
	entry := map[string]any{
		"manifest": map[string]any{
			"repo_id":          repoID,
			"repo_type":        repoType,
			"infohash_v1":      validInfohash,
			"infohash_v2":      validInfohash2,
			"revision":         "rev123",
			"license":          "mit",
			"tags":             []string{"text-generation", "task_categories:foo", "license:apache"},
			"trackers":         []string{"udp://tracker.example:1337"},
			"webseeds":         []string{"https://mirror.example/x", "https://huggingface.co/foo/bar/resolve/rev123/x.safetensors"},
			"total_size_bytes": 2048,
			"files": []any{
				map[string]any{"path": "model-Q4_K_M.gguf", "size_bytes": 2048, "sha256": strings.Repeat("ab", 32)},
			},
		},
		"seeder_count":       seeders,
		"tracker_leechers":   3,
		"verified_witnesses": 2,
	}
	b, err := json.Marshal(entry)
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

func TestParseOpenFaceJSONLToleratesMalformedLines(t *testing.T) {
	doc := strings.Join([]string{
		openFaceLine(t, "acme/llama-7b", "model", 5),
		"",                  // blank line skipped
		"{not json",         // malformed JSON skipped
		`{"repo_id":"x/y"}`, // incomplete entry skipped (no infohash)
		openFaceLine(t, "acme/ds", "dataset", 1),
		`{"manifest":{"repo_id":"a/b","infohash_v1":"zz"}}`, // bad hex40 skipped
	}, "\n")
	cands, err := ParseOpenFaceJSONL(strings.NewReader(doc))
	if err != nil {
		t.Fatal(err)
	}
	if len(cands) != 2 {
		t.Fatalf("want 2 candidates, got %d: %+v", len(cands), cands)
	}
	c := cands[0]
	if c.ModelID != "acme/llama-7b" || c.Org != "acme" || c.Title != "llama-7b" {
		t.Errorf("bad mapping: %+v", c)
	}
	if c.Type != TypeModel || c.InfoHashV1 != validInfohash || c.InfoHashV2 != validInfohash2 {
		t.Errorf("bad hash/type: %+v", c)
	}
	if c.License != "mit" || c.Revision != "rev123" {
		t.Errorf("bad license/revision: %+v", c)
	}
	if c.UpstreamSeeders == nil || *c.UpstreamSeeders != 5 {
		t.Errorf("seeders not mapped: %+v", c.UpstreamSeeders)
	}
	if c.UpstreamLeechers == nil || *c.UpstreamLeechers != 3 {
		t.Errorf("leechers not mapped")
	}
	if len(c.Formats) == 0 || c.Formats[0] != "gguf" {
		t.Errorf("formats: %v", c.Formats)
	}
	if len(c.FlatWebSeeds) != 1 || !strings.Contains(c.FlatWebSeeds[0], "/resolve/") {
		t.Errorf("flat webseeds: %v", c.FlatWebSeeds)
	}
	if len(c.WebSeeds) != 1 || c.WebSeeds[0] != "https://mirror.example/x" {
		t.Errorf("webseeds: %v", c.WebSeeds)
	}
	if c.Architecture != "llama" {
		t.Errorf("architecture: %q", c.Architecture)
	}
	if c.Quantization != "Q4_K_M" {
		t.Errorf("quantization: %q", c.Quantization)
	}
	// categories: prefix rules strip task_categories, skip license:
	if strings.Contains(strings.Join(c.Categories, ","), "task_categories") ||
		strings.Contains(strings.Join(c.Categories, ","), "license") {
		t.Errorf("categories should skip prefixed tags: %v", c.Categories)
	}
	if cds := cands[1]; cds.Type != TypeDataset {
		t.Errorf("dataset type not mapped: %+v", cds)
	}
}

func TestFetchOpenFaceOverHTTP(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/api/v1/snapshot/catalog.jsonl" {
			w.WriteHeader(404)
			return
		}
		fmt.Fprintln(w, openFaceLine(t, "acme/llama-7b", "model", 5))
		fmt.Fprintln(w, "garbage line")
	}))
	defer srv.Close()

	cands, err := FetchOpenFace(OpenFaceOptions{
		BaseURL: srv.URL + "/api/v1/snapshot/catalog.jsonl",
		Timeout: 2 * time.Second,
	})
	if err != nil {
		t.Fatal(err)
	}
	if len(cands) != 1 || cands[0].ModelID != "acme/llama-7b" {
		t.Fatalf("want 1 candidate, got %+v", cands)
	}
}

func TestFetchOpenFaceHTTPError(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(500)
	}))
	defer srv.Close()
	_, err := FetchOpenFace(OpenFaceOptions{BaseURL: srv.URL + "/catalog.jsonl"})
	if err == nil || !strings.Contains(err.Error(), "HTTP 500 for "+srv.URL) {
		t.Fatalf("want HTTP 500 error, got %v", err)
	}
}

func TestFetchOpenFaceTimeout(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		time.Sleep(300 * time.Millisecond)
		fmt.Fprintln(w, openFaceLine(t, "acme/x", "model", 1))
	}))
	defer srv.Close()
	_, err := FetchOpenFace(OpenFaceOptions{
		BaseURL: srv.URL + "/catalog.jsonl",
		Timeout: 50 * time.Millisecond,
	})
	if err == nil || !strings.HasPrefix(err.Error(), "timeout after") {
		t.Fatalf("want timeout error, got %v", err)
	}
}

func TestFetchOpenFaceFileFixture(t *testing.T) {
	dir := t.TempDir()
	p := filepath.Join(dir, "catalog.jsonl")
	if err := os.WriteFile(p, []byte(openFaceLine(t, "acme/llama-7b", "model", 5)+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	cands, err := FetchOpenFace(OpenFaceOptions{File: p})
	if err != nil {
		t.Fatal(err)
	}
	if len(cands) != 1 {
		t.Fatalf("want 1, got %d", len(cands))
	}
}
