package cmd

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/nostrface/nf-go/internal/hfproxy"
	"github.com/nostrface/nf-go/internal/nostr"
)

const (
	testIPFSCID1 = "bafybeigdyrzt5sfp7udm7hu76uh7y26nf3efuylqabf3oclgtqy55fbzdi"
	testIPFSCID2 = "QmYwAPJzv5CZsnA625s3Xf2nemtYgPpHdWEz79ojWnPbdG"
)

func sha256HexBytes(b []byte) string {
	s := sha256.Sum256(b)
	return hex.EncodeToString(s[:])
}

func TestPublishIPFSTagsAndSearchInfoSurfaceIPFSCIDs(t *testing.T) {
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "weights.gguf"), []byte("gguf-payload"), 0o644); err != nil {
		t.Fatal(err)
	}
	sk, _ := nostr.GenerateSecretKey()
	nsec := hex.EncodeToString(sk)

	cr := startCaptureRelay(t)
	code, err, out := runHookOut(t, "publish", dir,
		"--id", "acme/ipfs-model",
		"--ipfs", testIPFSCID1,
		"--ipfs", testIPFSCID2,
		"--no-default-trackers",
		"--relay", cr.url,
		"--nsec", nsec,
	)
	if err != nil || code != 0 {
		t.Fatalf("publish failed: code=%d err=%v out=%s", code, err, out)
	}
	pub := cr.published()
	if len(pub) != 1 {
		t.Fatalf("expected 1 published event, got %d", len(pub))
	}
	parsed, err := nostr.ParseModelEvent(pub[0])
	if err != nil {
		t.Fatalf("ParseModelEvent: %v", err)
	}
	if len(parsed.IPFSCIDs) != 2 || parsed.IPFSCIDs[0] != testIPFSCID1 || parsed.IPFSCIDs[1] != testIPFSCID2 {
		t.Fatalf("published event missing ipfs tags: %v", parsed.IPFSCIDs)
	}

	// Serve the published event back via fake relay and check search & info JSON
	relay2 := startFakeRelay(t, pub[0])
	code, err, searchOut := runHookOut(t, "search", "ipfs-model", "--relay", relay2)
	if err != nil || code != 0 {
		t.Fatalf("search failed: code=%d err=%v out=%s", code, err, searchOut)
	}
	if !strings.Contains(searchOut, testIPFSCID1) || !strings.Contains(searchOut, `"ipfsCids"`) {
		t.Fatalf("search output missing ipfsCids: %s", searchOut)
	}

	code, err, infoOut := runHookOut(t, "info", "acme/ipfs-model", "--relay", relay2)
	if err != nil || code != 0 {
		t.Fatalf("info failed: code=%d err=%v out=%s", code, err, infoOut)
	}
	if !strings.Contains(infoOut, testIPFSCID1) || !strings.Contains(infoOut, `"ipfsCids"`) {
		t.Fatalf("info output missing ipfsCids: %s", infoOut)
	}
}

func TestSeedStatusSliceTags(t *testing.T) {
	ev := buildModelEvent(t, "acme/sliced", strings.Repeat("a", 40), []nostr.ModelFile{
		{Name: "a.bin", Size: 10, SHA256: strings.Repeat("1", 64)},
	}, "")
	cr := startCaptureRelay(t, ev)
	sk, _ := nostr.GenerateSecretKey()

	code, err, out := runHookOut(t, "seed-status", "acme/sliced",
		"--slice", "s00",
		"--slice", "3",
		"--slice", "S0", // duplicate
		"--relay", cr.url,
		"--nsec", hex.EncodeToString(sk),
	)
	if err != nil || code != 0 {
		t.Fatalf("seed-status failed: code=%d err=%v out=%s", code, err, out)
	}
	pub := cr.published()
	if len(pub) != 1 {
		t.Fatalf("expected 1 kind:2005 event, got %d", len(pub))
	}
	st, err := nostr.ParseSeedingStatusEvent(pub[0])
	if err != nil {
		t.Fatalf("ParseSeedingStatusEvent: %v", err)
	}
	if len(st.Slices) != 2 || st.Slices[0] != "s00" || st.Slices[1] != "s03" {
		t.Fatalf("expected slices [s00 s03], got %v", st.Slices)
	}
	if st.Note != "seeding slices s00,s03" {
		t.Fatalf("unexpected default content: %q", st.Note)
	}
}

func TestPullSliceAndIPFSGatewayFallback(t *testing.T) {
	t.Setenv("NF_ALLOW_LOOPBACK_WEBSEEDS", "1")
	fileA := []byte("slice-zero-file-contents-11111111")
	fileB := []byte("slice-one-file-contents-22222222")

	// Failing webseed + working IPFS gateway
	badWebseed := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Error(w, "mirror down", http.StatusServiceUnavailable)
	}))
	defer badWebseed.Close()

	ipfsGw := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/ipfs/" + testIPFSCID1 + "/a-shard.safetensors":
			_, _ = w.Write(fileA)
		case "/ipfs/" + testIPFSCID1 + "/b-shard.safetensors":
			_, _ = w.Write(fileB)
		default:
			http.NotFound(w, r)
		}
	}))
	defer ipfsGw.Close()

	sk, _ := nostr.GenerateSecretKey()
	ts := time.Now().Unix()
	ev, err := nostr.CreateModelEvent(nostr.ModelPublishInput{
		Title:        "Sliced IPFS Model",
		ModelID:      "acme/sliced-ipfs",
		InfoHashHex:  strings.Repeat("d", 40),
		Type:         nostr.ModelTypeModel,
		Files: []nostr.ModelFile{
			{Name: "a-shard.safetensors", Size: int64(len(fileA)), SHA256: sha256HexBytes(fileA)},
			{Name: "b-shard.safetensors", Size: int64(len(fileB)), SHA256: sha256HexBytes(fileB)},
		},
		FlatWebSeeds: []string{badWebseed.URL + "/"},
		IPFSCIDs:     []string{testIPFSCID1},
		CreatedAt:    &ts,
	}, sk)
	if err != nil {
		t.Fatal(err)
	}
	relayURL := startFakeRelay(t, ev)

	// Pull only slice s00 (targetBytes = len(fileA) -> 2 slices) via IPFS fallback
	outDir := t.TempDir()
	var buf bytes.Buffer
	code, err := runDownloadCoreWithOpts("acme/sliced-ipfs", outDir, []string{relayURL}, "", nil, false, nil, false, downloadRunOpts{
		Slice:            "s00",
		SliceTargetBytes: int64(len(fileA)),
		IPFSGateways:     []string{ipfsGw.URL + "/ipfs/"},
	}, &buf)
	if err != nil || code != 0 {
		t.Fatalf("pull --slice s00 failed: code=%d err=%v out=%s", code, err, buf.String())
	}
	doc := decodeOut(t, buf.String())
	if doc["ok"] != true || doc["slice"] != "s00" || doc["totalSlices"] != float64(2) {
		t.Fatalf("unexpected slice output: %s", buf.String())
	}
	gotA, err := os.ReadFile(filepath.Join(outDir, "a-shard.safetensors"))
	if err != nil || !bytes.Equal(gotA, fileA) {
		t.Fatalf("a-shard mismatch: err=%v", err)
	}
	if _, err := os.Stat(filepath.Join(outDir, "b-shard.safetensors")); !os.IsNotExist(err) {
		t.Fatal("b-shard.safetensors (slice s01) must NOT be downloaded when --slice s00 is requested")
	}

	// Unknown slice returns exit 1 with availableSlices
	var errBuf bytes.Buffer
	code, err = runDownloadCoreWithOpts("acme/sliced-ipfs", t.TempDir(), []string{relayURL}, "", nil, false, nil, false, downloadRunOpts{
		Slice:            "s99",
		SliceTargetBytes: int64(len(fileA)),
	}, &errBuf)
	if err != nil || code != 1 {
		t.Fatalf("unknown slice expected code=1, got code=%d err=%v out=%s", code, err, errBuf.String())
	}
	errDoc := decodeOut(t, errBuf.String())
	if errDoc["ok"] != false || errDoc["availableSlices"] == nil {
		t.Fatalf("expected availableSlices in error JSON: %s", errBuf.String())
	}
}

func TestImport6529DryRunAndEnrich(t *testing.T) {
	shaWeight := strings.Repeat("e", 64)
	ev := buildModelEvent(t, "acme/6529-model", strings.Repeat("5", 40), []nostr.ModelFile{
		{Name: "model.safetensors", Size: 2 * 1024 * 1024, SHA256: shaWeight},
	}, "rev6529abc")

	regSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/index.json":
			_ = json.NewEncoder(w).Encode(map[string]any{
				"models": []any{
					map[string]any{"name": "acme-6529", "filesCid": testIPFSCID1, "totalBytes": 2097152},
				},
			})
		case "/manifests/acme-6529.json":
			_ = json.NewEncoder(w).Encode(map[string]any{
				"files": []any{
					map[string]any{
						"path":   "model.safetensors",
						"role":   "weights",
						"bytes":  float64(2 * 1024 * 1024),
						"sha256": shaWeight,
						"source": map[string]any{"repo": "acme/6529-model", "revision": "rev6529abc"},
					},
				},
			})
		default:
			http.NotFound(w, r)
		}
	}))
	defer regSrv.Close()

	cr := startCaptureRelay(t, ev)
	// 1. Dry-run
	code, err, dryOut := runHookOut(t, "import", "6529", "--dry-run", "--url", regSrv.URL, "--relay", cr.url)
	if err != nil || code != 0 {
		t.Fatalf("import 6529 --dry-run failed: code=%d err=%v out=%s", code, err, dryOut)
	}
	dryDoc := decodeOut(t, dryOut)
	if dryDoc["ok"] != true || dryDoc["source"] != "6529" || dryDoc["matched"] != float64(1) {
		t.Fatalf("unexpected dry-run output: %s", dryOut)
	}

	// 2. Live enrichment
	sk, _ := nostr.GenerateSecretKey()
	code, err, liveOut := runHookOut(t, "import", "6529", "--url", regSrv.URL, "--relay", cr.url, "--nsec", hex.EncodeToString(sk))
	if err != nil || code != 0 {
		t.Fatalf("import 6529 failed: code=%d err=%v out=%s", code, err, liveOut)
	}
	liveDoc := decodeOut(t, liveOut)
	if liveDoc["ok"] != true || liveDoc["published"] != float64(1) {
		t.Fatalf("unexpected live output: %s", liveOut)
	}
	pub := cr.published()
	if len(pub) != 1 {
		t.Fatalf("expected 1 enriched event published, got %d", len(pub))
	}
	enriched, err := nostr.ParseModelEvent(pub[0])
	if err != nil {
		t.Fatalf("ParseModelEvent(enriched): %v", err)
	}
	if !containsStr(enriched.IPFSCIDs, testIPFSCID1) || !containsStr(enriched.Categories, "ipfs-6529") {
		t.Fatalf("enriched event missing ipfsCid or ipfs-6529 category: cids=%v cats=%v", enriched.IPFSCIDs, enriched.Categories)
	}
}

func TestServeHFProxyLifecycle(t *testing.T) {
	sig := make(chan os.Signal, 1)
	done := make(chan error, 1)
	go func() {
		_, err := serveHFProxy(hfproxy.Options{
			Host:             "127.0.0.1",
			Port:             0,
			Relays:           []string{"ws://127.0.0.1:1"},
			CacheDir:         t.TempDir(),
			P2P:              false,
			UpstreamFallback: false,
		}, sig)
		done <- err
	}()
	time.Sleep(80 * time.Millisecond)
	sig <- syscall.SIGTERM
	select {
	case err := <-done:
		if err != nil {
			t.Fatalf("serveHFProxy returned error: %v", err)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("serveHFProxy did not shut down cleanly on SIGTERM")
	}
}
