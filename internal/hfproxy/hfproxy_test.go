package hfproxy

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/nostrface/nf-go/internal/nostr"
)

func shaHex(b []byte) string {
	s := sha256.Sum256(b)
	return hex.EncodeToString(s[:])
}

func signedEvent(t *testing.T, in nostr.ModelPublishInput) *nostr.ParsedModelEvent {
	t.Helper()
	sk, err := nostr.GenerateSecretKey()
	if err != nil {
		t.Fatal(err)
	}
	ts := int64(1750000000)
	in.CreatedAt = &ts
	ev, err := nostr.CreateModelEvent(in, sk)
	if err != nil {
		t.Fatal(err)
	}
	p, err := nostr.ParseModelEvent(ev)
	if err != nil {
		t.Fatal(err)
	}
	return p
}

func TestParsePathAndTraversalRejection(t *testing.T) {
	// Valid routes
	r, err := ParsePath("/health")
	if err != nil || r.Kind != "health" {
		t.Fatalf("/health => %+v %v", r, err)
	}
	r, err = ParsePath("/api/models/org/model")
	if err != nil || r.Kind != "repo-info" || r.RepoType != nostr.ModelTypeModel || r.RepoID != "org/model" {
		t.Fatalf("/api/models/org/model => %+v %v", r, err)
	}
	r, err = ParsePath("/api/datasets/org/ds/tree/main/sub")
	if err != nil || r.Kind != "tree" || r.RepoType != nostr.ModelTypeDataset || r.RepoID != "org/ds" || r.Revision != "main" || r.Subdir != "sub" {
		t.Fatalf("tree route => %+v %v", r, err)
	}
	r, err = ParsePath("/datasets/org/ds/resolve/main/data/train.parquet")
	if err != nil || r.Kind != "resolve" || r.RepoType != nostr.ModelTypeDataset || r.FilePath != "data/train.parquet" {
		t.Fatalf("dataset resolve => %+v %v", r, err)
	}
	r, err = ParsePath("/org/model/resolve/main/weights.bin")
	if err != nil || r.Kind != "resolve" || r.RepoType != nostr.ModelTypeModel || r.FilePath != "weights.bin" {
		t.Fatalf("model resolve => %+v %v", r, err)
	}

	// Traversal attempts MUST return ErrInvalidPath
	badPaths := []string{
		"/org/model/resolve/main/../secret.txt",
		"/org/model/resolve/main/%2e%2e/secret.txt",
		"/org/model/resolve/main/./config.json",
		"/org/model/resolve/main/%2e/config.json",
		"/org/model/resolve/main/a%5cb.bin",
		"/org/model/resolve/main/a\\b.bin",
		"/org/model/resolve/main/a%00b.bin",
		"/org/model/resolve/main/a%2fb.bin",
		"/org/model/resolve/main/%ZZbad",
	}
	for _, bp := range badPaths {
		if _, err := ParsePath(bp); err != ErrInvalidPath {
			t.Fatalf("path %q: err = %v, want ErrInvalidPath", bp, err)
		}
	}
}

func TestParseByteRange(t *testing.T) {
	r, unsat := ParseByteRange("bytes=0-4", 10)
	if unsat || r == nil || r.Start != 0 || r.End != 4 {
		t.Fatalf("bytes=0-4 => %+v %v", r, unsat)
	}
	r, unsat = ParseByteRange("bytes=-3", 10)
	if unsat || r == nil || r.Start != 7 || r.End != 9 {
		t.Fatalf("bytes=-3 => %+v %v", r, unsat)
	}
	r, unsat = ParseByteRange("bytes=6-", 10)
	if unsat || r == nil || r.Start != 6 || r.End != 9 {
		t.Fatalf("bytes=6- => %+v %v", r, unsat)
	}
	r, unsat = ParseByteRange("bytes=10-12", 10)
	if !unsat || r != nil {
		t.Fatalf("out-of-bounds range must be unsatisfiable: %+v %v", r, unsat)
	}
	r, unsat = ParseByteRange("bytes=0-1,2-3", 10)
	if !unsat {
		t.Fatal("multi-range must be unsatisfiable")
	}
}

func TestHFProxyEndToEndModelsDatasetsRangeCacheAndIPFS(t *testing.T) {
	t.Setenv("NF_ALLOW_LOOPBACK_WEBSEEDS", "1")
	payload := []byte("0123456789abcdefghijklmnopqrstuvwxyz")
	dsPayload := []byte("parquet-dataset-content-hello")
	cid := "bafybeigdyrzt5sfp7udm7hu76uh7y26nf3efuylqabf3oclgtqy55fbzdi"

	var webseedHits atomic.Int32
	webseedSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		webseedHits.Add(1)
		switch r.URL.Path {
		case "/model/weights.bin":
			_, _ = w.Write(payload)
		case "/model/only-ipfs.bin":
			http.Error(w, "gone", http.StatusNotFound)
		case "/ds/data/train.parquet":
			_, _ = w.Write(dsPayload)
		default:
			http.NotFound(w, r)
		}
	}))
	defer webseedSrv.Close()

	ipfsPayload := []byte("served-from-ipfs-gateway-verified")
	ipfsSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/ipfs/"+cid+"/only-ipfs.bin" {
			_, _ = w.Write(ipfsPayload)
			return
		}
		http.NotFound(w, r)
	}))
	defer ipfsSrv.Close()

	upstreamSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"upstream":true}`))
	}))
	defer upstreamSrv.Close()

	evModel := signedEvent(t, nostr.ModelPublishInput{
		Title:       "Demo Model",
		ModelID:     "acme/demo",
		InfoHashHex: strings.Repeat("a", 40),
		Type:        nostr.ModelTypeModel,
		Revision:    "abc1234567890",
		Formats:     []string{"safetensors"},
		Files: []nostr.ModelFile{
			{Name: "weights.bin", Size: int64(len(payload)), SHA256: shaHex(payload)},
			{Name: "only-ipfs.bin", Size: int64(len(ipfsPayload)), SHA256: shaHex(ipfsPayload)},
			{Name: "sub/config.json", Size: 2, SHA256: shaHex([]byte("{}"))},
		},
		FlatWebSeeds: []string{webseedSrv.URL + "/model/"},
		IPFSCIDs:     []string{cid},
	})
	evDataset := signedEvent(t, nostr.ModelPublishInput{
		Title:       "Demo Dataset",
		ModelID:     "acme/ds",
		InfoHashHex: strings.Repeat("b", 40),
		Type:        nostr.ModelTypeDataset,
		Revision:    "def9876543210",
		Formats:     []string{"parquet"},
		Files: []nostr.ModelFile{
			{Name: "data/train.parquet", Size: int64(len(dsPayload)), SHA256: shaHex(dsPayload)},
		},
		FlatWebSeeds: []string{webseedSrv.URL + "/ds/"},
	})

	cacheDir := t.TempDir()
	proxy, err := NewServer(Options{
		Host:             "127.0.0.1",
		CacheDir:         cacheDir,
		Relays:           []string{"ws://test"},
		P2P:              false,
		UpstreamFallback: true,
		UpstreamBase:     upstreamSrv.URL,
		IPFSGateways:     []string{ipfsSrv.URL + "/ipfs/"},
		LoadEvents: func(context.Context) ([]*nostr.ParsedModelEvent, error) {
			return []*nostr.ParsedModelEvent{evModel, evDataset}, nil
		},
		Log: io.Discard,
	})
	if err != nil {
		t.Fatal(err)
	}
	defer proxy.Close()

	ts := httptest.NewServer(proxy)
	defer ts.Close()

	// 1. /health
	resp, err := http.Get(ts.URL + "/health")
	if err != nil {
		t.Fatal(err)
	}
	var health map[string]any
	_ = json.NewDecoder(resp.Body).Decode(&health)
	resp.Body.Close()
	if resp.StatusCode != 200 || health["ok"] != true || health["indexedEvents"] != float64(2) {
		t.Fatalf("unexpected /health: status=%d body=%+v", resp.StatusCode, health)
	}

	// 2. /api/models/acme/demo & /api/datasets/acme/ds
	resp, err = http.Get(ts.URL + "/api/models/acme/demo")
	if err != nil {
		t.Fatal(err)
	}
	var info map[string]any
	_ = json.NewDecoder(resp.Body).Decode(&info)
	resp.Body.Close()
	if resp.StatusCode != 200 || info["id"] != "acme/demo" || info["modelId"] != "acme/demo" {
		t.Fatalf("unexpected repo-info: status=%d body=%+v", resp.StatusCode, info)
	}

	// 3. /api/models/acme/demo/tree/main (non-recursive vs recursive)
	resp, err = http.Get(ts.URL + "/api/models/acme/demo/tree/main")
	if err != nil {
		t.Fatal(err)
	}
	var tree []map[string]any
	_ = json.NewDecoder(resp.Body).Decode(&tree)
	resp.Body.Close()
	sawDir := false
	for _, item := range tree {
		if item["type"] == "directory" && item["path"] == "sub" {
			sawDir = true
		}
	}
	if !sawDir {
		t.Fatalf("expected directory entry 'sub' in non-recursive tree: %+v", tree)
	}

	// 4. HEAD resolve (does not trigger webseed download)
	beforeHits := webseedHits.Load()
	req, _ := http.NewRequest(http.MethodHead, ts.URL+"/acme/demo/resolve/main/weights.bin", nil)
	resp, err = http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != 200 || webseedHits.Load() != beforeHits {
		t.Fatalf("HEAD failed or unexpectedly fetched: status=%d hits=%d", resp.StatusCode, webseedHits.Load())
	}

	// 5. GET resolve + 206 Range + cache hit
	req, _ = http.NewRequest(http.MethodGet, ts.URL+"/acme/demo/resolve/main/weights.bin", nil)
	req.Header.Set("Range", "bytes=2-7")
	resp, err = http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	part, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	if resp.StatusCode != http.StatusPartialContent || string(part) != "234567" {
		t.Fatalf("206 range failed: status=%d body=%q", resp.StatusCode, string(part))
	}
	if resp.Header.Get("X-Nostrface-Source") != "http" || resp.Header.Get("X-Nostrface-Verified") != "sha256" {
		t.Fatalf("unexpected headers: source=%q verified=%q", resp.Header.Get("X-Nostrface-Source"), resp.Header.Get("X-Nostrface-Verified"))
	}

	// Second request hits local cache without hitting webseed
	hitsBeforeCache := webseedHits.Load()
	resp, err = http.Get(ts.URL + "/acme/demo/resolve/main/weights.bin")
	if err != nil {
		t.Fatal(err)
	}
	full, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	if resp.StatusCode != 200 || string(full) != string(payload) || resp.Header.Get("X-Nostrface-Source") != "cache" || webseedHits.Load() != hitsBeforeCache {
		t.Fatalf("cache hit failed: status=%d source=%q hitsDelta=%d", resp.StatusCode, resp.Header.Get("X-Nostrface-Source"), webseedHits.Load()-hitsBeforeCache)
	}

	// 6. IPFS gateway fallback when primary WebSeed returns 404
	resp, err = http.Get(ts.URL + "/acme/demo/resolve/main/only-ipfs.bin")
	if err != nil {
		t.Fatal(err)
	}
	gotIPFS, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	if resp.StatusCode != 200 || string(gotIPFS) != string(ipfsPayload) {
		t.Fatalf("IPFS fallback failed: status=%d body=%q", resp.StatusCode, string(gotIPFS))
	}

	// 7. Dataset resolve
	resp, err = http.Get(ts.URL + "/datasets/acme/ds/resolve/main/data/train.parquet")
	if err != nil {
		t.Fatal(err)
	}
	gotDS, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	if resp.StatusCode != 200 || string(gotDS) != string(dsPayload) {
		t.Fatalf("dataset resolve failed: status=%d body=%q", resp.StatusCode, string(gotDS))
	}

	// 8. Unindexed repo falls back to upstream
	resp, err = http.Get(ts.URL + "/api/models/unindexed/repo")
	if err != nil {
		t.Fatal(err)
	}
	upBody, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	if resp.StatusCode != 200 || resp.Header.Get("X-Nostrface-Source") != "upstream-hf" || !strings.Contains(string(upBody), `"upstream":true`) {
		t.Fatalf("upstream fallback failed: status=%d source=%q body=%q", resp.StatusCode, resp.Header.Get("X-Nostrface-Source"), string(upBody))
	}

	// 9. Path traversal rejected with 400 (never forwarded upstream!)
	resp, err = http.Get(ts.URL + "/acme/demo/resolve/main/%2e%2e/etc/passwd")
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusBadRequest {
		t.Fatalf("path traversal expected 400, got %d", resp.StatusCode)
	}
}

func TestHFProxyTamperedBytesReturns502AndNeverCaches(t *testing.T) {
	t.Setenv("NF_ALLOW_LOOPBACK_WEBSEEDS", "1")
	good := []byte("real weights")
	evil := []byte("corrupted mitm bytes")
	evilSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write(evil)
	}))
	defer evilSrv.Close()

	ev := signedEvent(t, nostr.ModelPublishInput{
		Title:        "Tampered Test",
		ModelID:      "acme/tampered",
		InfoHashHex:  strings.Repeat("c", 40),
		Type:         nostr.ModelTypeModel,
		Files:        []nostr.ModelFile{{Name: "weights.bin", Size: int64(len(good)), SHA256: shaHex(good)}},
		FlatWebSeeds: []string{evilSrv.URL + "/"},
	})

	cacheDir := t.TempDir()
	proxy, err := NewServer(Options{
		Host:             "127.0.0.1",
		CacheDir:         cacheDir,
		P2P:              false,
		UpstreamFallback: false,
		LoadEvents: func(context.Context) ([]*nostr.ParsedModelEvent, error) {
			return []*nostr.ParsedModelEvent{ev}, nil
		},
		Log: io.Discard,
	})
	if err != nil {
		t.Fatal(err)
	}
	defer proxy.Close()

	ts := httptest.NewServer(proxy)
	defer ts.Close()

	resp, err := http.Get(ts.URL + "/acme/tampered/resolve/main/weights.bin")
	if err != nil {
		t.Fatal(err)
	}
	body, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	if resp.StatusCode != http.StatusBadGateway {
		t.Fatalf("tampered bytes must return 502, got %d (%s)", resp.StatusCode, string(body))
	}
	// Verify corrupt bytes were NOT left cached on disk.
	cachedPath := filepath.Join(cacheDir, ev.InfoHashHex, "weights.bin")
	if _, err := os.Stat(cachedPath); !os.IsNotExist(err) {
		t.Fatalf("corrupt bytes must NEVER be cached on disk, found %s", cachedPath)
	}

	// Also verify --no-upstream returns 404 for unindexed repos
	resp, err = http.Get(ts.URL + "/api/models/other/unindexed")
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusNotFound {
		t.Fatalf("--no-upstream expected 404, got %d", resp.StatusCode)
	}

	// Verify Host header DNS-rebinding protection -> 403
	req, _ := http.NewRequest(http.MethodGet, ts.URL+"/health", nil)
	req.Host = "evil.example:8765"
	resp, err = http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusForbidden {
		t.Fatalf("non-loopback Host header expected 403, got %d", resp.StatusCode)
	}
}
