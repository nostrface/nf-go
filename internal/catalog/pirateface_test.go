package catalog

import (
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

func TestExtractPirateFaceHomeRepos(t *testing.T) {
	home := map[string]any{
		"spotlights":   []any{map[string]any{"repoId": "acme/llama-7b"}},
		"makers":       []any{map[string]any{"id": "makerorg/qwen-14b"}, map[string]any{"id": "nopath"}},
		"creator":      map[string]any{"models": []any{map[string]any{"id": "creatororg/gemma-2b"}}},
		"needsSeeders": []any{map[string]any{"repoId": "acme/llama-7b"}, map[string]any{"repoId": "acme/ds"}},
	}
	got := ExtractPirateFaceHomeRepos(home)
	set := map[string]bool{}
	for _, g := range got {
		set[g] = true
	}
	if len(got) != 4 || !set["acme/llama-7b"] || !set["makerorg/qwen-14b"] ||
		!set["creatororg/gemma-2b"] || !set["acme/ds"] {
		t.Fatalf("want 4 unique ids, got %v", got)
	}
	if ExtractPirateFaceHomeRepos(nil) != nil {
		t.Fatal("nil home should return nil")
	}
}

func TestParsePirateFaceEntry(t *testing.T) {
	torrent := map[string]any{
		"infohash": validInfohash,
		"revision": "deadbeef",
		"seeders":  7,
		"leechers": 2,
		"hf":       true,
		"files": []any{
			map[string]any{"path": "model-Q8_0.gguf", "size": 4096, "sha256": strings.Repeat("cd", 32)},
		},
	}
	detail := map[string]any{
		"model": map[string]any{
			"name":      "Llama 7B",
			"revision":  "deadbeef",
			"license":   "llama2",
			"task":      "text-generation",
			"params":    float64(7e9),
			"hfBacked":  true,
			"sizeBytes": float64(4096),
		},
	}
	tb, _ := json.Marshal(torrent)
	db, _ := json.Marshal(detail)
	rec, ok := ParsePirateFaceEntry("acme/llama-7b", tb, db)
	if !ok {
		t.Fatal("expected ok")
	}
	if rec.Source != SourcePirateFace || rec.Type != TypeModel {
		t.Errorf("source/type: %+v", rec)
	}
	if rec.Title != "Llama 7B" || rec.InfoHashV1 != validInfohash {
		t.Errorf("title/hash: %+v", rec)
	}
	if rec.Upstream != "https://huggingface.co/acme/llama-7b" {
		t.Errorf("upstream: %q", rec.Upstream)
	}
	if len(rec.FlatWebSeeds) != 1 || rec.FlatWebSeeds[0] != "https://huggingface.co/acme/llama-7b/resolve/deadbeef/" {
		t.Errorf("flat webseeds: %v", rec.FlatWebSeeds)
	}
	if rec.License != "llama2" || rec.Params != "7B" {
		t.Errorf("license/params: %+v", rec)
	}
	if rec.UpstreamSeeders == nil || *rec.UpstreamSeeders != 7 {
		t.Errorf("seeders not mapped")
	}
	if len(rec.Categories) < 2 || rec.Categories[0] != "pirateface" || rec.Categories[1] != "text-generation" {
		t.Errorf("categories: %v", rec.Categories)
	}
	if len(rec.Files) != 1 || rec.Files[0].Name != "model-Q8_0.gguf" || rec.Files[0].Size != 4096 {
		t.Errorf("files: %+v", rec.Files)
	}
	if rec.Architecture != "llama" {
		t.Errorf("arch: %q", rec.Architecture)
	}
	// entry without infohash (and no magnet) is rejected
	bad, _ := json.Marshal(map[string]any{"seeders": 1})
	if _, ok := ParsePirateFaceEntry("x/y", bad, nil); ok {
		t.Fatal("expected rejection for missing infohash")
	}
}

func TestParsePirateFaceEntryMagnetFallback(t *testing.T) {
	magnet := "magnet:?xt=urn:btih:" + validInfohash +
		"&xt=urn:btmh:1220" + validInfohash2 +
		"&tr=udp%3A%2F%2Ftracker.example%3A1337&dn=foo"
	torrent, _ := json.Marshal(map[string]any{"magnet": magnet})
	rec, ok := ParsePirateFaceEntry("acme/mixtral-8x7b", torrent, nil)
	if !ok {
		t.Fatal("expected ok")
	}
	if rec.InfoHashV1 != validInfohash || rec.InfoHashV2 != validInfohash2 {
		t.Errorf("magnet hashes: %+v", rec)
	}
	if len(rec.Trackers) != 1 || rec.Trackers[0] != "udp://tracker.example:1337" {
		t.Errorf("trackers: %v", rec.Trackers)
	}
}

func TestFetchPirateFaceOverHTTP(t *testing.T) {
	torrent := map[string]any{
		"infohash": validInfohash,
		"seeders":  3,
		"files": []any{
			map[string]any{"path": "w.gguf", "size": 1024},
		},
	}
	tb, _ := json.Marshal(torrent)

	var homeCalls, torrentCalls, detailCalls int
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/api/home":
			homeCalls++
			w.Header().Set("Content-Type", "application/json")
			fmt.Fprint(w, `{"spotlights":[{"repoId":"acme/llama-7b"}],"needsSeeders":[{"repoId":"acme/ds"}]}`)
		case "/api/torrents":
			torrentCalls++
			// repos must be a comma-separated query
			repos := r.URL.Query().Get("repos")
			set := map[string]bool{}
			for _, p := range strings.Split(repos, ",") {
				set[p] = true
			}
			if len(set) != 2 || !set["acme/llama-7b"] || !set["acme/ds"] {
				t.Errorf("unexpected repos param: %q", repos)
			}
			w.Header().Set("Content-Type", "application/json")
			fmt.Fprintf(w, `{"torrents":{"acme/llama-7b":%s}}`, tb)
		case "/api/models/acme/llama-7b/detail":
			detailCalls++
			w.Header().Set("Content-Type", "application/json")
			fmt.Fprint(w, `{"model":{"name":"Llama 7B","license":"mit"}}`)
		default:
			w.WriteHeader(404)
		}
	}))
	defer srv.Close()

	recs, err := FetchPirateFace(PirateFaceOptions{BaseURL: srv.URL, Timeout: 2 * time.Second})
	if err != nil {
		t.Fatal(err)
	}
	if len(recs) != 1 || recs[0].ModelID != "acme/llama-7b" {
		t.Fatalf("want 1 record, got %+v", recs)
	}
	if homeCalls != 1 || torrentCalls != 1 || detailCalls != 1 {
		t.Errorf("call counts: home=%d torrents=%d detail=%d", homeCalls, torrentCalls, detailCalls)
	}
	if recs[0].Title != "Llama 7B" {
		t.Errorf("title not merged from detail: %+v", recs[0])
	}
}

func TestFetchPirateFaceExplicitReposSkipsHome(t *testing.T) {
	torrent := map[string]any{"infohash": validInfohash, "seeders": 1}
	tb, _ := json.Marshal(torrent)
	var homeCalls int
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/api/home":
			homeCalls++
			w.WriteHeader(404)
		case "/api/torrents":
			w.Header().Set("Content-Type", "application/json")
			fmt.Fprintf(w, `{"torrents":{"acme/x":%s}}`, tb)
		default:
			w.Header().Set("Content-Type", "application/json")
			fmt.Fprint(w, `{}`)
		}
	}))
	defer srv.Close()
	recs, err := FetchPirateFace(PirateFaceOptions{
		BaseURL: srv.URL,
		Repos:   []string{"acme/x"},
	})
	if err != nil {
		t.Fatal(err)
	}
	if homeCalls != 0 {
		t.Error("explicit repos should skip /api/home")
	}
	if len(recs) != 1 {
		t.Fatalf("want 1, got %d", len(recs))
	}
}

func TestFetchPirateFaceBatchFailureIsSkipped(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if strings.HasPrefix(r.URL.Path, "/api/torrents") {
			w.WriteHeader(503)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		fmt.Fprint(w, `{}`)
	}))
	defer srv.Close()
	recs, err := FetchPirateFace(PirateFaceOptions{
		BaseURL: srv.URL,
		Repos:   []string{"a/one", "b/two"},
	})
	if err != nil {
		t.Fatalf("batch failure should be skipped, not fatal: %v", err)
	}
	if len(recs) != 0 {
		t.Fatalf("want 0 records, got %d", len(recs))
	}
}

func TestFetchPirateFaceLimit(t *testing.T) {
	torrents := map[string]any{}
	for i := 0; i < 10; i++ {
		torrents[fmt.Sprintf("org/repo-%02d", i)] = map[string]any{
			"infohash": fmt.Sprintf("%040x", i),
			"seeders":  i,
		}
	}
	tb, _ := json.Marshal(torrents)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		switch r.URL.Path {
		case "/api/torrents":
			fmt.Fprintf(w, `{"torrents":%s}`, tb)
		default:
			fmt.Fprint(w, `{}`)
		}
	}))
	defer srv.Close()
	recs, err := FetchPirateFace(PirateFaceOptions{
		BaseURL: srv.URL,
		Repos:   []string{"org/repo-00", "org/repo-01", "org/repo-02", "org/repo-03"},
		Limit:   2,
	})
	if err != nil {
		t.Fatal(err)
	}
	if len(recs) != 2 {
		t.Fatalf("want 2 records (limit), got %d", len(recs))
	}
}
