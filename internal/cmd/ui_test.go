package cmd

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/nostrface/nf-go/internal/cli"
	"github.com/nostrface/nf-go/internal/hfproxy"
	"github.com/nostrface/nf-go/internal/nostr"
)

type roundTripFunc func(*http.Request) (*http.Response, error)

func (f roundTripFunc) RoundTrip(r *http.Request) (*http.Response, error) {
	return f(r)
}

func newTestUIAndProxy(t *testing.T, loadEvents func(context.Context) ([]*nostr.ParsedModelEvent, error)) (*uiState, *hfproxy.Server, string) {
	t.Helper()
	tmp := t.TempDir()
	srv, err := hfproxy.NewServer(hfproxy.Options{
		Host:             "localhost",
		Port:             8765,
		Relays:           append([]string(nil), cli.DefaultCLIRelays...),
		CacheDir:         filepath.Join(tmp, "hf-cache"),
		P2P:              false,
		UpstreamFallback: false,
		LoadEvents: func(ctx context.Context) ([]*nostr.ParsedModelEvent, error) {
			if loadEvents != nil {
				return loadEvents(ctx)
			}
			return nil, nil
		},
		Log: io.Discard,
	})
	if err != nil {
		t.Fatalf("hfproxy.NewServer: %v", err)
	}
	t.Cleanup(srv.Close)

	ui, err := newUIState(loopbackEndpoint(8765), srv, tmp)
	if err != nil {
		t.Fatalf("newUIState: %v", err)
	}
	t.Cleanup(ui.Close)
	srv.SetUIHandler(ui)
	return ui, srv, tmp
}

func doUIReq(t *testing.T, h http.Handler, method, target, token string, body any, headers map[string]string) *httptest.ResponseRecorder {
	t.Helper()
	var rdr io.Reader
	if body != nil {
		raw, err := json.Marshal(body)
		if err != nil {
			t.Fatalf("json.Marshal: %v", err)
		}
		rdr = bytes.NewReader(raw)
	}
	req := httptest.NewRequest(method, target, rdr)
	req.Host = "localhost:8765"
	if token != "" {
		req.Header.Set("X-NF-Token", token)
	}
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	for k, v := range headers {
		req.Header.Set(k, v)
	}
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	return rec
}

func decodeBodyMap(t *testing.T, rec *httptest.ResponseRecorder) map[string]any {
	t.Helper()
	var out map[string]any
	if err := json.Unmarshal(rec.Body.Bytes(), &out); err != nil {
		t.Fatalf("decode JSON (%d %s): %v", rec.Code, rec.Body.String(), err)
	}
	return out
}

func TestUIRendersTokenAndAnimations(t *testing.T) {
	ui, srv, _ := newTestUIAndProxy(t, nil)
	if len(ui.token) != 32 {
		t.Fatalf("expected 32-hex session token, got %q", ui.token)
	}

	for _, path := range []string{"/", "/ui", "/ui/"} {
		rec := doUIReq(t, srv, http.MethodGet, path, "", nil, nil)
		if rec.Code != http.StatusOK {
			t.Fatalf("GET %s status=%d", path, rec.Code)
		}
		if cc := rec.Header().Get("Cache-Control"); cc != "no-store" {
			t.Fatalf("expected Cache-Control: no-store, got %q", cc)
		}
		html := rec.Body.String()
		if !strings.Contains(html, ui.token) {
			t.Fatalf("rendered HTML missing injected session token")
		}
		if strings.Contains(html, "__NF_SESSION_TOKEN__") {
			t.Fatalf("rendered HTML still contains unreplaced placeholder")
		}
		for _, needle := range []string{"nf-shades", "ow-pixel-sweep", "ow-bar-wave", "ow-pixel-dither"} {
			if !strings.Contains(html, needle) {
				t.Fatalf("rendered HTML missing expected UI asset token %q", needle)
			}
		}
	}

	fav := doUIReq(t, srv, http.MethodGet, "/favicon.svg", "", nil, nil)
	if fav.Code != http.StatusOK || !strings.Contains(fav.Header().Get("Content-Type"), "image/svg+xml") {
		t.Fatalf("unexpected favicon response: %d %s", fav.Code, fav.Header().Get("Content-Type"))
	}
}

func TestUISecurityGuardsAndCSRFToken(t *testing.T) {
	ui, srv, _ := newTestUIAndProxy(t, nil)

	// Missing X-NF-Token on POST -> 403
	rec := doUIReq(t, srv, http.MethodPost, "/api/local/nkey/generate", "", nil, nil)
	if rec.Code != http.StatusForbidden {
		t.Fatalf("expected 403 for missing token, got %d", rec.Code)
	}

	// Wrong X-NF-Token on POST -> 403
	rec = doUIReq(t, srv, http.MethodPost, "/api/local/nkey/generate", strings.Repeat("0", 32), nil, nil)
	if rec.Code != http.StatusForbidden {
		t.Fatalf("expected 403 for invalid token, got %d", rec.Code)
	}

	// Cross-site Origin -> 403
	rec = doUIReq(t, srv, http.MethodPost, "/api/local/nkey/generate", ui.token, nil, map[string]string{
		"Origin": "null",
	})
	if rec.Code != http.StatusForbidden {
		t.Fatalf("expected 403 for non-loopback Origin, got %d", rec.Code)
	}

	// Cross-site Sec-Fetch-Site -> 403
	rec = doUIReq(t, srv, http.MethodGet, "/api/local/status", "", nil, map[string]string{
		"Sec-Fetch-Site": "cross-site",
	})
	if rec.Code != http.StatusForbidden {
		t.Fatalf("expected 403 for Sec-Fetch-Site: cross-site, got %d", rec.Code)
	}

	// Non-loopback Host header (DNS rebinding guard) -> 403
	req := httptest.NewRequest(http.MethodGet, "/api/local/status", nil)
	req.Host = "rebind.invalid:8765"
	recDNS := httptest.NewRecorder()
	srv.ServeHTTP(recDNS, req)
	if recDNS.Code != http.StatusForbidden {
		t.Fatalf("expected 403 for non-loopback Host header, got %d", recDNS.Code)
	}
}

func TestUINKeyLifecycleAndScalarValidation(t *testing.T) {
	t.Setenv("NF_NSEC", "")
	t.Setenv("OW_NSEC", "")
	t.Setenv("NOSTR_NSEC", "")

	ui, srv, _ := newTestUIAndProxy(t, nil)

	// 1. Generate
	genRec := doUIReq(t, srv, http.MethodPost, "/api/local/nkey/generate", ui.token, nil, nil)
	if genRec.Code != http.StatusOK {
		t.Fatalf("generate failed: %d %s", genRec.Code, genRec.Body.String())
	}
	genBody := decodeBodyMap(t, genRec)
	nsec := asString(genBody["nsec"])
	npub := asString(genBody["npub"])
	pubkey := asString(genBody["pubkey"])
	if !strings.HasPrefix(nsec, "nsec1") || !strings.HasPrefix(npub, "npub1") || len(pubkey) != 64 {
		t.Fatalf("unexpected generated key payload: %+v", genBody)
	}
	st, err := os.Stat(ui.nkeyPath())
	if err != nil {
		t.Fatalf("stat nkey: %v", err)
	}
	if runtime.GOOS != "windows" {
		if perm := st.Mode().Perm(); perm != 0o600 {
			t.Fatalf("expected 0600 permissions on nkey, got %o", perm)
		}
	}

	// 2. Export
	expRec := doUIReq(t, srv, http.MethodPost, "/api/local/nkey/export", ui.token, nil, nil)
	if expRec.Code != http.StatusOK {
		t.Fatalf("export failed: %d", expRec.Code)
	}
	expBody := decodeBodyMap(t, expRec)
	if asString(expBody["nsec"]) != nsec || asString(expBody["npub"]) != npub {
		t.Fatalf("exported key mismatch: got %+v", expBody)
	}

	// 3. Clear
	clrRec := doUIReq(t, srv, http.MethodPost, "/api/local/nkey/clear", ui.token, nil, nil)
	if clrRec.Code != http.StatusOK {
		t.Fatalf("clear failed: %d", clrRec.Code)
	}
	expAfter := doUIReq(t, srv, http.MethodPost, "/api/local/nkey/export", ui.token, nil, nil)
	if expAfter.Code != http.StatusNotFound {
		t.Fatalf("expected 404 on export after clear, got %d", expAfter.Code)
	}

	// 4. Reject invalid secp256k1 scalars (0 and >= curve order n)
	for _, bad := range []string{strings.Repeat("0", 64), strings.Repeat("f", 64)} {
		badRec := doUIReq(t, srv, http.MethodPost, "/api/local/nkey/import", ui.token, map[string]any{"nsec": bad}, nil)
		if badRec.Code != http.StatusBadRequest {
			t.Fatalf("expected 400 for invalid scalar %s, got %d", bad[:8], badRec.Code)
		}
	}

	// 5. Re-import valid nsec
	impRec := doUIReq(t, srv, http.MethodPost, "/api/local/nkey/import", ui.token, map[string]any{"nsec": nsec}, nil)
	if impRec.Code != http.StatusOK {
		t.Fatalf("import failed: %d %s", impRec.Code, impRec.Body.String())
	}
	impBody := decodeBodyMap(t, impRec)
	if asString(impBody["npub"]) != npub || asString(impBody["pubkey"]) != pubkey {
		t.Fatalf("imported key mismatch: %+v", impBody)
	}
}

func TestUIRelaysPersistenceAndReset(t *testing.T) {
	ui, srv, _ := newTestUIAndProxy(t, nil)

	// Reject non-ws URL
	bad := doUIReq(t, srv, http.MethodPost, "/api/local/relays", ui.token, map[string]any{
		"relays": []string{"not-a-websocket-relay"},
	}, nil)
	if bad.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 for invalid relay URL, got %d", bad.Code)
	}

	r0 := cli.DefaultCLIRelays[0]
	r1 := cli.DefaultCLIRelays[1]

	// Save deduplicated & normalized relays to seeder.json
	saveRec := doUIReq(t, srv, http.MethodPost, "/api/local/relays", ui.token, map[string]any{
		"relays": []string{
			r0 + "/",
			strings.ToUpper(r0),
			r1 + "/",
		},
	}, nil)
	if saveRec.Code != http.StatusOK {
		t.Fatalf("save relays failed: %d %s", saveRec.Code, saveRec.Body.String())
	}
	loaded := loadSavedRelaysFromPath(ui.configPath)
	if len(loaded) != 2 || loaded[0] != r0 || loaded[1] != r1 {
		t.Fatalf("unexpected saved relays: %+v", loaded)
	}
	if got := srv.Relays(); len(got) != 2 || got[1] != r1 {
		t.Fatalf("proxy relays not updated: %+v", got)
	}

	// Reset restores all 3 default NostrFace relays
	resetRec := doUIReq(t, srv, http.MethodPost, "/api/local/relays", ui.token, map[string]any{
		"reset": true,
	}, nil)
	if resetRec.Code != http.StatusOK {
		t.Fatalf("reset relays failed: %d", resetRec.Code)
	}
	afterReset := srv.Relays()
	if len(afterReset) != 3 ||
		afterReset[0] != cli.DefaultCLIRelays[0] ||
		afterReset[1] != cli.DefaultCLIRelays[1] ||
		afterReset[2] != cli.DefaultCLIRelays[2] {
		t.Fatalf("expected 3 default relays after reset, got %+v", afterReset)
	}
}

func TestUIDiscoverOllamaModelsAndBlobs(t *testing.T) {
	tmp := t.TempDir()
	blobs := filepath.Join(tmp, "blobs")
	m1 := filepath.Join(tmp, "manifests", "registry.ollama.ai", "library", "llama3.2", "3b")
	m2 := filepath.Join(tmp, "manifests", "registry.ollama.ai", "huihui_ai", "qwen3-abliterated", "4b-v2")
	for _, dir := range []string{blobs, filepath.Dir(m1), filepath.Dir(m2)} {
		if err := os.MkdirAll(dir, 0o755); err != nil {
			t.Fatal(err)
		}
	}
	shaA := strings.Repeat("a", 64)
	shaB := strings.Repeat("b", 64)
	manifestA := `{"schemaVersion":2,"config":{"size":512},"layers":[{"mediaType":"application/vnd.ollama.image.model","digest":"sha256:` + shaA + `","size":2000000000}]}`
	manifestB := `{"schemaVersion":2,"config":{"size":256},"layers":[{"mediaType":"application/vnd.ollama.image.model","digest":"sha256:` + shaB + `","size":2600000000}]}`
	if err := os.WriteFile(m1, []byte(manifestA), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(m2, []byte(manifestB), 0o644); err != nil {
		t.Fatal(err)
	}
	blobFile := filepath.Join(blobs, "sha256-"+shaB)
	if err := os.WriteFile(blobFile, []byte("gguf-bytes"), 0o644); err != nil {
		t.Fatal(err)
	}

	roots := []scanRoot{{Kind: storeOllama, Dir: blobs}}
	found := discoverOllamaModels(roots, map[string]bool{shaA: true})
	if len(found) != 2 {
		t.Fatalf("expected 2 ollama models, got %d (%+v)", len(found), found)
	}
	if found[0]["name"] != "huihui_ai/qwen3-abliterated:4b-v2" || found[0]["matchedOnRelays"] != false {
		t.Fatalf("unexpected model[0]: %+v", found[0])
	}
	if found[1]["name"] != "llama3.2:3b" || found[1]["matchedOnRelays"] != true {
		t.Fatalf("unexpected model[1]: %+v", found[1])
	}
	if got := findOllamaBlobBySHA(roots, shaB); got != blobFile {
		t.Fatalf("expected blob path %q, got %q", blobFile, got)
	}
}

func TestUIStatsDiskCacheETagAndZeroNetworkStatus(t *testing.T) {
	var relayHits atomic.Int32
	var statsHits atomic.Int32
	var sawIfNoneMatch atomic.Value

	ui, srv, _ := newTestUIAndProxy(t, func(ctx context.Context) ([]*nostr.ParsedModelEvent, error) {
		relayHits.Add(1)
		return nil, nil
	})
	ui.httpClient = &http.Client{
		Transport: roundTripFunc(func(req *http.Request) (*http.Response, error) {
			n := statsHits.Add(1)
			inm := req.Header.Get("If-None-Match")
			sawIfNoneMatch.Store(inm)
			if n >= 2 && inm == `"etag-v1"` {
				hdr := make(http.Header)
				hdr.Set("ETag", `"etag-v1"`)
				return &http.Response{
					StatusCode: http.StatusNotModified,
					Header:     hdr,
					Body:       io.NopCloser(strings.NewReader("")),
				}, nil
			}
			body := `{"archives":[{"modelId":"deepseek-ai/DeepSeek-R1","title":"DeepSeek-R1","type":"model","totalSize":17179869184,"filesCount":4,"seeders":12,"leechers":1,"infoHashHex":"` + strings.Repeat("c", 40) + `","createdAt":1700000000}]}`
			hdr := make(http.Header)
			hdr.Set("Content-Type", "application/json")
			hdr.Set("ETag", `"etag-v1"`)
			return &http.Response{
				StatusCode: http.StatusOK,
				Header:     hdr,
				Body:       io.NopCloser(strings.NewReader(body)),
			}, nil
		}),
	}

	// 1. /api/local/status when cold makes ZERO remote stats or relay calls
	stCold := doUIReq(t, srv, http.MethodGet, "/api/local/status", "", nil, nil)
	if stCold.Code != http.StatusOK {
		t.Fatalf("status failed: %d", stCold.Code)
	}
	if statsHits.Load() != 0 || relayHits.Load() != 0 {
		t.Fatalf("expected 0 remote hits on /api/local/status, got stats=%d relay=%d", statsHits.Load(), relayHits.Load())
	}

	// 2. First /api/local/catalog fetches stats.json and persists disk cache + ETag
	cat1 := doUIReq(t, srv, http.MethodGet, "/api/local/catalog", "", nil, nil)
	if cat1.Code != http.StatusOK {
		t.Fatalf("catalog failed: %d", cat1.Code)
	}
	cat1Body := decodeBodyMap(t, cat1)
	if asInt64(cat1Body["count"]) != 1 || statsHits.Load() != 1 {
		t.Fatalf("expected 1 catalog item and 1 stats hit, got count=%v hits=%d", cat1Body["count"], statsHits.Load())
	}

	// 3. Second /api/local/catalog within 30m TTL uses cache (0 extra stats hits)
	ui.statsMu.Lock()
	ui.statsItems = nil
	ui.statsAt = time.Time{}
	ui.statsMu.Unlock()
	cat2 := doUIReq(t, srv, http.MethodGet, "/api/local/catalog", "", nil, nil)
	if cat2.Code != http.StatusOK || statsHits.Load() != 1 {
		t.Fatalf("expected disk TTL hit without HTTP request, statsHits=%d", statsHits.Load())
	}

	// 4. Expired disk cache sends If-None-Match and handles 304 Not Modified
	ui.saveStatsMeta(`"etag-v1"`, time.Now().Add(-2*uiStatsCacheTTL).Unix())
	ui.statsMu.Lock()
	ui.statsItems = nil
	ui.statsAt = time.Time{}
	ui.statsMu.Unlock()
	cat3 := doUIReq(t, srv, http.MethodGet, "/api/local/catalog", "", nil, nil)
	if cat3.Code != http.StatusOK || statsHits.Load() != 2 {
		t.Fatalf("expected conditional revalidation hit, statsHits=%d", statsHits.Load())
	}
	if gotINM, _ := sawIfNoneMatch.Load().(string); gotINM != `"etag-v1"` {
		t.Fatalf("expected If-None-Match %q, got %q", `"etag-v1"`, gotINM)
	}
	cat3Body := decodeBodyMap(t, cat3)
	if asInt64(cat3Body["count"]) != 1 {
		t.Fatalf("expected fallback item preserved on 304, got %+v", cat3Body)
	}

	// 5. Subsequent /api/local/status reads local cache with 0 network hits and computes swarmHealth
	beforeRelay := relayHits.Load()
	stWarm := doUIReq(t, srv, http.MethodGet, "/api/local/status", "", nil, nil)
	if stWarm.Code != http.StatusOK {
		t.Fatalf("warm status failed: %d", stWarm.Code)
	}
	if statsHits.Load() != 2 || relayHits.Load() != beforeRelay {
		t.Fatalf("status must not perform network I/O: stats=%d relay=%d->%d", statsHits.Load(), beforeRelay, relayHits.Load())
	}
	stBody := decodeBodyMap(t, stWarm)
	if asInt64(stBody["indexedEvents"]) != 1 {
		t.Fatalf("expected indexedEvents=1 from local disk cache, got %v", stBody["indexedEvents"])
	}

	// 6. Private-only relays skip stats.json fetch altogether
	privateRelay := strings.ReplaceAll(cli.DefaultCLIRelays[0], "nostrface.co", "local.invalid")
	ui.setRelays([]string{privateRelay})
	catPriv := doUIReq(t, srv, http.MethodGet, "/api/local/catalog?refresh=1", "", nil, nil)
	if catPriv.Code != http.StatusOK || statsHits.Load() != 2 {
		t.Fatalf("expected 0 stats hits when using private relay, statsHits=%d", statsHits.Load())
	}
}

func TestUIPersistedStateRoundTrip(t *testing.T) {
	ui, _, _ := newTestUIAndProxy(t, nil)
	ui.setCrossSeedPersisted(true)
	ui.upsertPublishedPersisted(persistedPublishedModel{
		ModelID:     "ollama/llama3.2-3b",
		InfoHash:    strings.Repeat("1", 40),
		TorrentPath: "/tmp/a.torrent",
		StageDir:    "/tmp/stage-a",
		TotalSize:   12345,
	})
	// Upsert with same ModelID replaces previous entry rather than duplicating
	ui.upsertPublishedPersisted(persistedPublishedModel{
		ModelID:     "ollama/llama3.2-3b",
		InfoHash:    strings.Repeat("2", 40),
		TorrentPath: "/tmp/b.torrent",
		StageDir:    "/tmp/stage-b",
		TotalSize:   67890,
	})
	st := ui.loadPersistedUIState()
	if !st.CrossSeedActive || len(st.PublishedModels) != 1 || st.PublishedModels[0].InfoHash != strings.Repeat("2", 40) {
		t.Fatalf("unexpected persisted UI state: %+v", st)
	}
}

func TestCompactCatalogIndexV2ParsingAndFallback(t *testing.T) {
	pk := strings.Repeat("a", 64)
	compactJSON := `{"v":2,"generatedAt":1770000000,"pubkeys":["` + pk + `"],"rows":[["deepseek-ai/DeepSeek-V4.1-Flash-1214",null,0,"` + strings.Repeat("1", 40) + `",null,null,1073741824,["safetensors"],"mit","deepseek_v3","fp8","763B",null,"main",0,0,1,128,["bafybeigdyrzt5sfp7udm7hu76uh7y26nf3efuylqabf3oclgtqy55fbzdi"],2,14,50,1769999900,0,1769990000]]}`

	entries, err := parseStatsArchivesBytes([]byte(compactJSON))
	if err != nil || len(entries) != 1 {
		t.Fatalf("expected 1 parsed pledge entry, got len=%d err=%v", len(entries), err)
	}
	if entries[0].ModelID != "deepseek-ai/DeepSeek-V4.1-Flash-1214" || entries[0].Seeders != 2 || entries[0].Leechers != 14 {
		t.Fatalf("unexpected entry: %+v", entries[0])
	}

	var requested []string
	ui, srv, _ := newTestUIAndProxy(t, func(ctx context.Context) ([]*nostr.ParsedModelEvent, error) {
		return nil, nil
	})
	ui.httpClient = &http.Client{
		Transport: roundTripFunc(func(req *http.Request) (*http.Response, error) {
			requested = append(requested, req.URL.String())
			if req.URL.String() == pledgeDefaultCatalogIndexURL {
				hdr := make(http.Header)
				hdr.Set("Content-Type", "application/json")
				hdr.Set("ETag", `"etag-v2"`)
				return &http.Response{
					StatusCode: http.StatusOK,
					Header:     hdr,
					Body:       io.NopCloser(strings.NewReader(compactJSON)),
				}, nil
			}
			return &http.Response{StatusCode: http.StatusNotFound, Header: make(http.Header), Body: io.NopCloser(strings.NewReader(""))}, nil
		}),
	}

	cat := doUIReq(t, srv, http.MethodGet, "/api/local/catalog", "", nil, nil)
	if cat.Code != http.StatusOK {
		t.Fatalf("catalog failed: %d", cat.Code)
	}
	body := decodeBodyMap(t, cat)
	if asInt64(body["count"]) != 1 {
		t.Fatalf("expected count=1 from compact v2 catalog, got %+v", body)
	}
	if len(requested) != 1 || requested[0] != pledgeDefaultCatalogIndexURL {
		t.Fatalf("expected first request to %s, got %v", pledgeDefaultCatalogIndexURL, requested)
	}

	// Verify disk cache reloads compact v2 cleanly after clearing in-memory cache
	ui.statsMu.Lock()
	ui.statsItems = nil
	ui.statsAt = time.Time{}
	ui.statsMu.Unlock()
	diskItems := ui.loadStatsArchivesLocalOnly()
	if len(diskItems) != 1 || asString(diskItems[0]["modelId"]) != "deepseek-ai/DeepSeek-V4.1-Flash-1214" || asInt64(diskItems[0]["filesCount"]) != 128 {
		t.Fatalf("expected compact v2 disk cache reload, got %+v", diskItems)
	}
}

func TestHFEndpointUsageByOS(t *testing.T) {
	if got := hfEndpointUsage("http://127.0.0.1:8765", "linux"); got != "export HF_ENDPOINT=http://127.0.0.1:8765" {
		t.Fatalf("linux usage = %q", got)
	}
	if got := hfEndpointUsage("http://127.0.0.1:8765", "darwin"); got != "export HF_ENDPOINT=http://127.0.0.1:8765" {
		t.Fatalf("darwin usage = %q", got)
	}
	if got := hfEndpointUsage("http://127.0.0.1:8765", "windows"); got != `$env:HF_ENDPOINT="http://127.0.0.1:8765"` {
		t.Fatalf("windows usage = %q", got)
	}
}
