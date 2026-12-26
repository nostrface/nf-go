package cmd

import (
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

	"github.com/gorilla/websocket"
	"github.com/nostrface/nf-go/internal/bt"
	"github.com/nostrface/nf-go/internal/nostr"
)

// crossSeedFixture writes a small file with known content and returns its
// absolute path, byte size and sha256.
func crossSeedFixture(t *testing.T, dir, name string) (string, int64, string) {
	t.Helper()
	content := []byte("nostrface cross-seed fixture " + name)
	abs := filepath.Join(dir, name)
	if err := os.MkdirAll(filepath.Dir(abs), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(abs, content, 0o644); err != nil {
		t.Fatal(err)
	}
	digest, err := sha256File(abs)
	if err != nil {
		t.Fatal(err)
	}
	return abs, int64(len(content)), digest
}

func modelEventWithFiles(t *testing.T, modelID, infoHash string, files []nostr.ModelFile) *nostr.Event {
	t.Helper()
	_, sk := testNsec(t)
	ev, err := nostr.CreateModelEvent(nostr.ModelPublishInput{
		Title:       "Test " + modelID,
		ModelID:     modelID,
		InfoHashHex: infoHash,
		Type:        nostr.ModelTypeModel,
		Files:       files,
	}, sk)
	if err != nil {
		t.Fatal(err)
	}
	return ev
}

// isolateCrossSeedEnv points HOME/XDG dirs at a temp dir and clears the
// store env vars so auto-discovery only sees test fixtures.
func isolateCrossSeedEnv(t *testing.T) string {
	t.Helper()
	tmp := t.TempDir()
	t.Setenv("HOME", tmp)
	t.Setenv("USERPROFILE", tmp)
	t.Setenv("NF_CONFIG_DIR", "")
	t.Setenv("XDG_DATA_HOME", filepath.Join(tmp, "data"))
	t.Setenv("XDG_CACHE_HOME", filepath.Join(tmp, "cache"))
	for _, k := range []string{"HF_HUB_CACHE", "HF_HOME", "OLLAMA_MODELS", "MODELSCOPE_CACHE"} {
		t.Setenv(k, "")
		os.Unsetenv(k)
	}
	return tmp
}

func TestCrossSeedNoStoresFound(t *testing.T) {
	isolateCrossSeedEnv(t)
	code, err, out := runHookCmd(t, "cross-seed", "--auto", "--no-dht")
	if err != nil || code != 0 {
		t.Fatalf("cross-seed --auto failed: code=%d err=%v out=%s", code, err, out)
	}
	doc := decodeOut(t, out)
	if doc["ok"] != true || doc["matchedCount"] != float64(0) {
		t.Fatalf("expected ok=true matchedCount=0, got %s", out)
	}
	if doc["message"] == nil {
		t.Fatalf("expected a 'no local model stores' message, got %s", out)
	}
}

func TestCrossSeedDryRunMatch(t *testing.T) {
	isolateCrossSeedEnv(t)
	dir := filepath.Join(t.TempDir(), "models")
	_, size, digest := crossSeedFixture(t, dir, "model.gguf")
	hash := strings.Repeat("e", 40)
	ev := modelEventWithFiles(t, "acme/fixture-model", hash, []nostr.ModelFile{
		{Name: "model.gguf", Size: size, SHA256: digest},
	})
	relay := startCaptureRelay(t, ev)

	code, err, out := runHookCmd(t, "cross-seed", "--auto", "--dry-run",
		"--dir", dir, "--relay", relay.url)
	if err != nil || code != 0 {
		t.Fatalf("cross-seed --dry-run failed: code=%d err=%v out=%s", code, err, out)
	}
	doc := decodeOut(t, out)
	if doc["ok"] != true || doc["matchedCount"] != float64(1) {
		t.Fatalf("expected matchedCount=1, got %s", out)
	}
	results := doc["results"].([]any)
	item := results[0].(map[string]any)
	if item["status"] != "would-seed" || item["modelId"] != "acme/fixture-model" {
		t.Fatalf("unexpected result item: %v", item)
	}
}

func TestCrossSeedLiveSeedingNonDaemon(t *testing.T) {
	isolateCrossSeedEnv(t)
	dir := filepath.Join(t.TempDir(), "models")
	abs, size, digest := crossSeedFixture(t, dir, "model.gguf")
	built, err := bt.CreateHybridTorrent(bt.Options{
		Name:        "engine-model",
		Files:       []bt.FileSource{{Path: "model.gguf", FilePath: abs, Size: size}},
		PieceLength: bt.SuggestPieceLength(size),
		SHA256:      true,
	})
	if err != nil {
		t.Fatal(err)
	}
	hash := built.InfoHashV1
	ev := modelEventWithFiles(t, "acme/engine-model", hash, []nostr.ModelFile{
		{Name: "model.gguf", Size: size, SHA256: digest},
	})
	relay := startCaptureRelay(t, ev)
	staging := filepath.Join(t.TempDir(), "staging")

	orig := signalChan
	signalChan = func() <-chan os.Signal {
		ch := make(chan os.Signal, 1)
		go func() {
			time.Sleep(150 * time.Millisecond)
			ch <- syscall.SIGINT
		}()
		return ch
	}
	t.Cleanup(func() { signalChan = orig })

	code, err, out := runHookCmd(t, "cross-seed", "--auto", "--no-dht",
		"--dir", dir, "--relay", relay.url, "--staging-dir", staging)
	if err != nil || code != 0 {
		t.Fatalf("expected clean exit 0, got code=%d err=%v out=%s", code, err, out)
	}
	dec := json.NewDecoder(strings.NewReader(out))
	var startDoc, stopDoc map[string]any
	if err := dec.Decode(&startDoc); err != nil {
		t.Fatalf("decode start doc: %v (out=%s)", err, out)
	}
	if err := dec.Decode(&stopDoc); err != nil {
		t.Fatalf("decode stop doc: %v (out=%s)", err, out)
	}
	if startDoc["ok"] != true || startDoc["seeding"] != true || startDoc["seedingCount"] != float64(1) {
		t.Fatalf("expected active seeding doc, got %v", startDoc)
	}
	if startDoc["engine"] != "anacrolix/torrent" {
		t.Fatalf("expected engine=anacrolix/torrent, got %v", startDoc["engine"])
	}
	if stopDoc["ok"] != true || stopDoc["stopped"] != true {
		t.Fatalf("expected clean stop doc, got %v", stopDoc)
	}
	results := startDoc["results"].([]any)
	item := results[0].(map[string]any)
	if item["status"] != "seeding" {
		t.Fatalf("expected staged status=seeding, got %v", item)
	}
	// the staging tree must contain a symlink (or hardlink fallback) for the matched file and a cached .nostrface.torrent
	link := filepath.Join(staging, hash, "model.gguf")
	origFi, oerr := os.Stat(abs)
	if oerr != nil {
		t.Fatalf("stat source %s: %v", abs, oerr)
	}
	fi, lerr := os.Lstat(link)
	if lerr != nil {
		t.Fatalf("expected staged link at %s: %v", link, lerr)
	}
	if fi.Mode()&os.ModeSymlink == 0 && !(fi.Mode().IsRegular() && os.SameFile(fi, origFi)) {
		t.Fatalf("expected staged symlink or hardlink at %s, mode=%v", link, fi.Mode())
	}
	if _, serr := os.Stat(filepath.Join(staging, hash, ".nostrface.torrent")); serr != nil {
		t.Fatalf("expected cached .nostrface.torrent: %v", serr)
	}
}

func TestCrossSeedDaemonCleanExit(t *testing.T) {
	isolateCrossSeedEnv(t)
	dir := filepath.Join(t.TempDir(), "models")
	if err := os.MkdirAll(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	staging := filepath.Join(t.TempDir(), "staging")

	// fake signal: deliver SIGINT after the daemon starts
	orig := signalChan
	signalChan = func() <-chan os.Signal {
		ch := make(chan os.Signal, 1)
		go func() {
			time.Sleep(150 * time.Millisecond)
			ch <- syscall.SIGINT
		}()
		return ch
	}
	t.Cleanup(func() { signalChan = orig })

	code, err, out := runHookCmd(t, "cross-seed", "--auto", "--daemon",
		"--upload-limit", "5M", "--dir", dir, "--staging-dir", staging,
		"--relay", "ws://127.0.0.1:1")
	if err != nil || code != 0 {
		t.Fatalf("daemon failed: code=%d err=%v out=%s", code, err, out)
	}
	// two consecutive JSON documents: startup + clean exit
	dec := json.NewDecoder(strings.NewReader(out))
	docs := []map[string]any{}
	for {
		var doc map[string]any
		if derr := dec.Decode(&doc); derr != nil {
			break
		}
		docs = append(docs, doc)
	}
	if len(docs) != 2 {
		t.Fatalf("expected 2 JSON documents, got %d (%s)", len(docs), out)
	}
	start := docs[0]
	if start["ok"] != true || start["daemon"] != true || start["uploadLimit"] != float64(5*1024*1024) {
		t.Fatalf("unexpected startup doc: %s", out)
	}
	if start["watchIntervalMs"] != float64(30*60*1000) {
		t.Fatalf("expected 30m default watch for --daemon, got %v", start["watchIntervalMs"])
	}
	exitDoc := docs[1]
	if exitDoc["ok"] != true || exitDoc["stopped"] != true || exitDoc["daemon"] != true {
		t.Fatalf("expected clean exit doc, got %s", out)
	}
}

// startDelayRelay starts a minimal NIP-01 websocket relay that accepts the
// handshake immediately but delays its EVENT/EOSE response to every REQ by
// delay, so the blocking relay fetch stays in-flight for the delay window.
func startDelayRelay(t *testing.T, delay time.Duration) string {
	t.Helper()
	up := websocket.Upgrader{CheckOrigin: func(*http.Request) bool { return true }}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		conn, err := up.Upgrade(w, r, nil)
		if err != nil {
			return
		}
		defer conn.Close()
		for {
			_, data, err := conn.ReadMessage()
			if err != nil {
				return
			}
			var msg []json.RawMessage
			if err := json.Unmarshal(data, &msg); err != nil || len(msg) < 3 {
				continue
			}
			var typ string
			if err := json.Unmarshal(msg[0], &typ); err != nil {
				continue
			}
			var subID string
			_ = json.Unmarshal(msg[1], &subID)
			if typ != "REQ" {
				continue
			}
			// Hold the fetch open: respond only after delay.
			time.Sleep(delay)
			eose, _ := json.Marshal([]any{"EOSE", subID})
			if err := conn.WriteMessage(websocket.TextMessage, eose); err != nil {
				return
			}
		}
	}))
	t.Cleanup(srv.Close)
	return "ws://" + strings.TrimPrefix(srv.URL, "http://") + "/"
}

// TestCrossSeedDaemonSignalDuringInitialFetch is the offline regression test
// for finding #7916: the signal handler must be installed BEFORE the
// blocking initial relay fetch, and SIGINT during that fetch must stop the
// daemon with a single clean-stop JSON document and exit 0 promptly
// (well under the relay delay / query timeout).
func TestCrossSeedDaemonSignalDuringInitialFetch(t *testing.T) {
	isolateCrossSeedEnv(t)
	dir := filepath.Join(t.TempDir(), "models")
	if err := os.MkdirAll(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	staging := filepath.Join(t.TempDir(), "staging")

	// Relay that keeps the initial fetch in flight for 3s.
	relayURL := startDelayRelay(t, 3*time.Second)

	// Injected signal: SIGINT 500ms after the handler is installed, i.e.
	// while the blocking initial fetch is still waiting on the relay.
	orig := signalChan
	signalChan = func() <-chan os.Signal {
		ch := make(chan os.Signal, 1)
		go func() {
			time.Sleep(500 * time.Millisecond)
			ch <- syscall.SIGINT
		}()
		return ch
	}
	t.Cleanup(func() { signalChan = orig })

	start := time.Now()
	code, err, out := runHookCmd(t, "cross-seed", "--auto", "--daemon",
		"--upload-limit", "5M", "--dir", dir, "--staging-dir", staging,
		"--relay", relayURL)
	elapsed := time.Since(start)

	if err != nil || code != 0 {
		t.Fatalf("daemon must exit 0 on SIGINT during initial fetch: code=%d err=%v out=%s", code, err, out)
	}
	doc := decodeOut(t, out)
	if doc["ok"] != true || doc["stopped"] != true || doc["daemon"] != true || doc["cycles"] != float64(0) {
		t.Fatalf("expected single clean-stop doc {ok,daemon,stopped:true,cycles:0}, got %s", out)
	}
	// Prompt stop: signal fires at 500ms, so the daemon must return almost
	// immediately — not after the 3s relay delay or the 10s query timeout.
	if elapsed > 2500*time.Millisecond {
		t.Fatalf("daemon did not stop promptly on SIGINT during initial fetch: elapsed=%v out=%s", elapsed, out)
	}
}

func TestCrossSeedInvalidUploadLimit(t *testing.T) {
	isolateCrossSeedEnv(t)
	code, err, out := runHookCmd(t, "cross-seed", "--auto", "--upload-limit", "bogus")
	if err == nil {
		t.Fatalf("expected error for invalid --upload-limit, out=%s", out)
	}
	if !strings.Contains(err.Error(), "--upload-limit") {
		t.Fatalf("expected --upload-limit in error, got %v", err)
	}
	if code != 0 {
		t.Fatalf("expected code 0 with error, got %d", code)
	}
}

func TestCrossSeedOllamaFastMatch(t *testing.T) {
	isolateCrossSeedEnv(t)
	dir := t.TempDir()
	content := []byte("ollama blob fixture")
	name := "sha256-" + digestOf(t, content)
	if err := os.WriteFile(filepath.Join(dir, name), content, 0o644); err != nil {
		t.Fatal(err)
	}
	hash := strings.Repeat("a", 40)
	ev := modelEventWithFiles(t, "acme/ollama-model", hash, []nostr.ModelFile{
		{Name: "blobs/" + name, Size: int64(len(content)), SHA256: digestOf(t, content)},
	})
	relay := startCaptureRelay(t, ev)

	code, err, out := runHookCmd(t, "cross-seed", "--auto", "--dry-run",
		"--dir", dir, "--relay", relay.url)
	if err != nil || code != 0 {
		t.Fatalf("cross-seed dry-run failed: code=%d err=%v out=%s", code, err, out)
	}
	doc := decodeOut(t, out)
	if doc["matchedCount"] != float64(1) {
		t.Fatalf("expected fast ollama match, got %s", out)
	}
	scan := doc["scan"].(map[string]any)
	if scan["ollamaFastMatches"] != float64(1) {
		t.Fatalf("expected ollamaFastMatches=1, got %v", scan)
	}
}

// digestOf returns the hex sha256 of b.
func digestOf(t *testing.T, b []byte) string {
	t.Helper()
	sum := sha256.Sum256(b)
	return hex.EncodeToString(sum[:])
}

// TestCrossSeedOpenAgentsRootDiscovery checks that the OpenAgents store
// ~/.openagents/models is auto-discovered with kind "openagents"
// (cross-seed.ts:48 StoreKind, :151 candidates.push).
func TestCrossSeedOpenAgentsRootDiscovery(t *testing.T) {
	home := isolateCrossSeedEnv(t)
	dir := filepath.Join(home, ".openagents", "models")
	if err := os.MkdirAll(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	roots := discoverCrossSeedRoots(true, nil)
	for _, r := range roots {
		if r.Kind == storeOpenAgents && r.Dir == dir {
			return
		}
	}
	t.Fatalf("openagents root not discovered: %+v", roots)
}

// TestCrossSeedScanSummaryListsRootsWithEmptyCatalog is a regression for
// finding #7939: when the relay catalog yields zero eligible events (blackhole
// relay), the dry-run scan summary must still list every discovered root in
// rootsScanned with the same kind/dir fields and ordering the TS reference
// emits (cross-seed.ts:243-253 builds summary.rootsScanned = roots before its
// early return).
func TestCrossSeedScanSummaryListsRootsWithEmptyCatalog(t *testing.T) {
	home := isolateCrossSeedEnv(t)
	openagentsDir := filepath.Join(home, ".openagents", "models")
	ollamaDir := filepath.Join(home, ".ollama", "models", "blobs")
	for _, d := range []string{openagentsDir, ollamaDir} {
		if err := os.MkdirAll(d, 0o755); err != nil {
			t.Fatal(err)
		}
	}
	relay := startCaptureRelay(t) // blackhole: EOSE only, no events

	code, err, out := runHookCmd(t, "cross-seed", "--auto", "--dry-run", "--relay", relay.url)
	if err != nil || code != 0 {
		t.Fatalf("cross-seed --dry-run failed: code=%d err=%v out=%s", code, err, out)
	}
	doc := decodeOut(t, out)
	if doc["ok"] != true || doc["matchedCount"] != float64(0) {
		t.Fatalf("expected ok=true matchedCount=0, got %s", out)
	}
	scan := doc["scan"].(map[string]any)
	for _, k := range []string{"filesVisited", "filesSizeMatched", "filesHashed", "ollamaFastMatches", "uniqueHashesFound"} {
		if scan[k] != float64(0) {
			t.Fatalf("expected %s=0 in empty-catalog scan, got %v", k, scan[k])
		}
	}
	roots := scan["rootsScanned"].([]any)
	if len(roots) != 2 {
		t.Fatalf("expected 2 rootsScanned entries, got %d: %v", len(roots), roots)
	}
	// Discovery ordering mirrors the TS candidate list: ollama before openagents.
	want := []struct{ kind, dir string }{
		{"ollama", ollamaDir},
		{"openagents", openagentsDir},
	}
	for i, w := range want {
		rm := roots[i].(map[string]any)
		if rm["kind"] != w.kind || rm["dir"] != w.dir {
			t.Fatalf("rootsScanned[%d] = %v, want kind=%s dir=%s", i, rm, w.kind, w.dir)
		}
	}

	// The normal non-empty path must still list roots.
	_, size, digest := crossSeedFixture(t, openagentsDir, "model.gguf")
	hash := strings.Repeat("c", 40)
	ev := modelEventWithFiles(t, "acme/empty-catalog-model", hash, []nostr.ModelFile{
		{Name: "model.gguf", Size: size, SHA256: digest},
	})
	relay2 := startCaptureRelay(t, ev)
	code, err, out = runHookCmd(t, "cross-seed", "--auto", "--dry-run", "--relay", relay2.url)
	if err != nil || code != 0 {
		t.Fatalf("cross-seed --dry-run (non-empty) failed: code=%d err=%v out=%s", code, err, out)
	}
	doc = decodeOut(t, out)
	if doc["matchedCount"] != float64(1) {
		t.Fatalf("expected matchedCount=1 on non-empty path, got %s", out)
	}
	scan = doc["scan"].(map[string]any)
	roots = scan["rootsScanned"].([]any)
	if len(roots) != 2 {
		t.Fatalf("expected 2 rootsScanned entries on non-empty path, got %d: %v", len(roots), roots)
	}
	found := false
	for _, r := range roots {
		rm := r.(map[string]any)
		if rm["kind"] == "openagents" && rm["dir"] == openagentsDir {
			found = true
		}
	}
	if !found {
		t.Fatalf("openagents root missing from non-empty path rootsScanned: %v", roots)
	}
}

// TestCrossSeedOpenAgentsScanMatch runs a full --auto --dry-run scan against
// a fake relay and checks that the openagents store appears in
// scan.rootsScanned and in the matched result's sources.
func TestCrossSeedOpenAgentsScanMatch(t *testing.T) {
	home := isolateCrossSeedEnv(t)
	dir := filepath.Join(home, ".openagents", "models")
	_, size, digest := crossSeedFixture(t, dir, "model.gguf")
	hash := strings.Repeat("b", 40)
	ev := modelEventWithFiles(t, "acme/openagents-model", hash, []nostr.ModelFile{
		{Name: "model.gguf", Size: size, SHA256: digest},
	})
	relay := startCaptureRelay(t, ev)

	code, err, out := runHookCmd(t, "cross-seed", "--auto", "--dry-run", "--relay", relay.url)
	if err != nil || code != 0 {
		t.Fatalf("cross-seed --dry-run failed: code=%d err=%v out=%s", code, err, out)
	}
	doc := decodeOut(t, out)
	if doc["ok"] != true || doc["matchedCount"] != float64(1) {
		t.Fatalf("expected ok=true matchedCount=1, got %s", out)
	}
	results := doc["results"].([]any)
	item := results[0].(map[string]any)
	sources := item["sources"].([]any)
	if len(sources) != 1 || sources[0] != "openagents" {
		t.Fatalf("expected sources=[openagents], got %v", sources)
	}
	scan := doc["scan"].(map[string]any)
	roots := scan["rootsScanned"].([]any)
	found := false
	for _, r := range roots {
		rm := r.(map[string]any)
		if rm["kind"] == "openagents" && rm["dir"] == dir {
			found = true
		}
	}
	if !found {
		t.Fatalf("openagents store missing from scan.rootsScanned: %v", roots)
	}
}

func TestCrossSeedEqualSizeDistinctFilesAndHardlinkRescan(t *testing.T) {
	isolateCrossSeedEnv(t)
	storeDir := t.TempDir()

	// C-1 regression: multiple distinct files with the EXACT same byte size
	// must get distinct fileDevInoKey values so scanLocalStoresForHashes hashes
	// all of them rather than skipping files 2..N as "already visited".
	c1 := []byte("equal-length-payload-one-1111111")
	c2 := []byte("equal-length-payload-two-2222222")
	c3 := []byte("equal-length-payload-thr-3333333")
	if len(c1) != len(c2) || len(c2) != len(c3) {
		t.Fatal("fixture lengths must match")
	}
	p1 := filepath.Join(storeDir, "a.bin")
	p2 := filepath.Join(storeDir, "b.bin")
	p3 := filepath.Join(storeDir, "c.bin")
	for p, b := range map[string][]byte{p1: c1, p2: c2, p3: c3} {
		if err := os.WriteFile(p, b, 0o644); err != nil {
			t.Fatal(err)
		}
	}
	d1, d2, d3 := digestOf(t, c1), digestOf(t, c2), digestOf(t, c3)
	rawEv := modelEventWithFiles(t, "acme/equal-size-shards", strings.Repeat("d", 40), []nostr.ModelFile{
		{Name: "a.bin", Size: int64(len(c1)), SHA256: d1},
		{Name: "b.bin", Size: int64(len(c2)), SHA256: d2},
		{Name: "c.bin", Size: int64(len(c3)), SHA256: d3},
	})
	parsedEv, err := nostr.ParseModelEvent(rawEv)
	if err != nil {
		t.Fatal(err)
	}

	byHash, summary := scanLocalStoresForHashes([]scanRoot{{storeCustom, storeDir}}, []*nostr.ParsedModelEvent{parsedEv}, map[string]string{})
	if summary.FilesSizeMatched != 3 || summary.FilesHashed != 3 || len(byHash) != 3 {
		t.Fatalf("expected all 3 equal-sized files hashed and matched, got summary=%+v matched=%d", summary, len(byHash))
	}

	// H-3 regression: when staging already contains a hardlink (os.Link) to the
	// exact same underlying file (Windows without Developer Mode), rescanning
	// must allow os.SameFile(lst, localStat) instead of refusing to overwrite.
	stagingRoot := t.TempDir()
	swarmDir := filepath.Join(stagingRoot, strings.ToLower(parsedEv.InfoHashHex))
	if err := os.MkdirAll(swarmDir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Link(p1, filepath.Join(swarmDir, "a.bin")); err != nil {
		t.Fatalf("os.Link setup: %v", err)
	}
	gotDir, err := stageCrossSeedSymlinks(stagingRoot, parsedEv, byHash)
	if err != nil || gotDir != swarmDir {
		t.Fatalf("stageCrossSeedSymlinks should accept existing os.SameFile hardlink: dir=%q err=%v", gotDir, err)
	}

	// Unrelated regular file at staging target MUST still be rejected.
	unrelated := filepath.Join(swarmDir, "b.bin")
	_ = os.Remove(unrelated)
	if err := os.WriteFile(unrelated, []byte("unrelated regular file"), 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := stageCrossSeedSymlinks(stagingRoot, parsedEv, byHash); err == nil || !strings.Contains(err.Error(), "refusing to overwrite non-symlink") {
		t.Fatalf("expected refusing to overwrite non-symlink for unrelated file, got %v", err)
	}
}
