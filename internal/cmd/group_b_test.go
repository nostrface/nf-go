package cmd

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/nostrface/nf-go/internal/bt"
	"github.com/nostrface/nf-go/internal/nostr"
)

// ---------------------------------------------------------------------------
// helpers
// ---------------------------------------------------------------------------

// runHookOut runs the hook and captures its stdout (runHookCmd in
// group_a_test.go already returns code, err, out).
func runHookOut(t *testing.T, command string, argv ...string) (int, error, string) {
	return runHookCmd(t, command, argv...)
}

// decodeOut is provided by group_a_test.go.

// testModelFile builds one file with a known sha256.
func testModelFile(t *testing.T, dir, name, content string) nostr.ModelFile {
	t.Helper()
	if err := os.WriteFile(filepath.Join(dir, name), []byte(content), 0o644); err != nil {
		t.Fatal(err)
	}
	sum := sha256.Sum256([]byte(content))
	return nostr.ModelFile{Name: name, Size: int64(len(content)), SHA256: hex.EncodeToString(sum[:])}
}

// buildModelEvent creates a signed kind-2003 event for dir's files.
func buildModelEvent(t *testing.T, modelID, infoHash string, files []nostr.ModelFile, revision string) *nostr.Event {
	t.Helper()
	sk, err := nostr.GenerateSecretKey()
	if err != nil {
		t.Fatal(err)
	}
	ts := time.Now().Unix()
	size := int64(0)
	for _, f := range files {
		size += f.Size
	}
	ev, err := nostr.CreateModelEvent(nostr.ModelPublishInput{
		Title:       "Test " + modelID,
		ModelID:     modelID,
		InfoHashHex: infoHash,
		Type:        nostr.ModelTypeModel,
		Revision:    revision,
		TotalSize:   &size,
		Files:       files,
		CreatedAt:   &ts,
	}, sk)
	if err != nil {
		t.Fatal(err)
	}
	return ev
}

// freePort returns a free TCP port on 127.0.0.1.
func freePort(t *testing.T) int {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	return ln.Addr().(*net.TCPAddr).Port
}

// ---------------------------------------------------------------------------
// seed
// ---------------------------------------------------------------------------

func TestSeedUnknownModelFakeRelay(t *testing.T) {
	ev := buildModelEvent(t, "acme/other", strings.Repeat("a", 40), []nostr.ModelFile{{Name: "x", Size: 1, SHA256: strings.Repeat("b", 64)}}, "")
	relayURL := startFakeRelay(t, ev)

	dir := t.TempDir()
	code, err, out := runHookOut(t, "seed", dir, "--id", "acme/unknown", "--relay", relayURL)
	if err != nil {
		t.Fatalf("unexpected hook error: %v", err)
	}
	if code != 1 {
		t.Fatalf("expected exit 1, got %d (out=%s)", code, out)
	}
	doc := decodeOut(t, out)
	if doc["ok"] != false || doc["error"] != "no kind-2003 event found for acme/unknown" {
		t.Fatalf("unexpected output: %s", out)
	}
}

func TestSeedNoV1InfoHash(t *testing.T) {
	// A v2-only event (64 hex) cannot seed with the v1 engine.
	ev := buildModelEvent(t, "acme/v2only", strings.Repeat("a", 64), []nostr.ModelFile{{Name: "x", Size: 1, SHA256: strings.Repeat("b", 64)}}, "")
	relayURL := startFakeRelay(t, ev)

	code, err, out := runHookOut(t, "seed", t.TempDir(), "--id", "acme/v2only", "--relay", relayURL)
	if err != nil {
		t.Fatalf("unexpected hook error: %v", err)
	}
	if code != 1 {
		t.Fatalf("expected exit 1, got %d (out=%s)", code, out)
	}
	doc := decodeOut(t, out)
	if doc["error"] != "event has no v1 infohash (x); cannot seed with the v1 engine" {
		t.Fatalf("unexpected output: %s", out)
	}
}

// TestSeedTorrentFileMatchAndSeeds builds a real hybrid torrent for a local
// dir, indexes it as a kind-2003 event on a fake relay, and verifies that
// `nf seed` matches the .torrent file, verifies pieces via anacrolix/torrent,
// and exits cleanly on SIGINT.
func TestSeedTorrentFileMatchAndSeeds(t *testing.T) {
	dir := t.TempDir()
	f1 := testModelFile(t, dir, "model.gguf", "weights one")
	f2 := testModelFile(t, dir, "readme.txt", "hello")

	built, err := bt.CreateHybridTorrent(bt.Options{
		Name: "test-model",
		Files: []bt.FileSource{
			{Path: "model.gguf", FilePath: filepath.Join(dir, "model.gguf"), Size: f1.Size},
			{Path: "readme.txt", FilePath: filepath.Join(dir, "readme.txt"), Size: f2.Size},
		},
		PieceLength: 16384,
		SHA256:      true,
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "test-model.torrent"), built.TorrentBytes, 0o644); err != nil {
		t.Fatal(err)
	}

	ev := buildModelEvent(t, "acme/test-model", built.InfoHashV1,
		[]nostr.ModelFile{
			{Name: "model.gguf", Size: f1.Size, SHA256: f1.SHA256},
			{Name: "readme.txt", Size: f2.Size, SHA256: f2.SHA256},
		}, "rev1")
	relayURL := startFakeRelay(t, ev)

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

	code, err, out := runHookOut(t, "seed", dir, "--id", "acme/test-model", "--relay", relayURL, "--no-dht")
	if err != nil {
		t.Fatalf("unexpected hook error: %v", err)
	}
	if code != 0 {
		t.Fatalf("expected exit 0, got %d (out=%s)", code, out)
	}
	dec := json.NewDecoder(strings.NewReader(out))
	var startDoc, stopDoc map[string]any
	if err := dec.Decode(&startDoc); err != nil {
		t.Fatalf("decode start doc: %v (out=%s)", err, out)
	}
	if err := dec.Decode(&stopDoc); err != nil {
		t.Fatalf("decode stop doc: %v (out=%s)", err, out)
	}
	if startDoc["ok"] != true || startDoc["seeding"] != true || startDoc["engine"] != "anacrolix/torrent" {
		t.Fatalf("unexpected start doc: %v", startDoc)
	}
	if stopDoc["ok"] != true || stopDoc["seeded"] != true || stopDoc["stopped"] != true {
		t.Fatalf("unexpected stop doc: %v", stopDoc)
	}
}

// TestSeedNoMetainfoMatch checks the TS metainfo-mismatch document.
func TestSeedNoMetainfoMatch(t *testing.T) {
	dir := t.TempDir()
	f := testModelFile(t, dir, "model.gguf", "weights")
	relayURL := startFakeRelay(t, buildModelEvent(t, "acme/test-model", strings.Repeat("c", 40),
		[]nostr.ModelFile{{Name: "model.gguf", Size: f.Size, SHA256: f.SHA256}}, ""))

	code, err, out := runHookOut(t, "seed", dir, "--id", "acme/test-model", "--relay", relayURL)
	if err != nil {
		t.Fatalf("unexpected hook error: %v", err)
	}
	if code != 1 {
		t.Fatalf("expected exit 1, got %d (out=%s)", code, out)
	}
	doc := decodeOut(t, out)
	errMsg, _ := doc["error"].(string)
	if !strings.HasPrefix(errMsg, "no metainfo matches the event infohash; pass --torrent <file>") {
		t.Fatalf("unexpected error: %s", out)
	}
	if doc["infoHash"] != strings.Repeat("c", 40) {
		t.Fatalf("expected infoHash in output, got %s", out)
	}
	if _, ok := doc["tried"]; !ok {
		t.Fatalf("expected tried[] in output, got %s", out)
	}
}

// TestSeedTamperedFilesRefuses checks the sha256 trust boundary.
func TestSeedTamperedFilesRefuses(t *testing.T) {
	dir := t.TempDir()
	f := testModelFile(t, dir, "model.gguf", "weights")

	built, err := bt.CreateHybridTorrent(bt.Options{
		Name:        "test-model",
		Files:       []bt.FileSource{{Path: "model.gguf", FilePath: filepath.Join(dir, "model.gguf"), Size: f.Size}},
		PieceLength: 16384,
		SHA256:      true,
	})
	if err != nil {
		t.Fatal(err)
	}
	// Event claims a different sha256 for the same file name.
	ev := buildModelEvent(t, "acme/test-model", built.InfoHashV1,
		[]nostr.ModelFile{{Name: "model.gguf", Size: f.Size, SHA256: strings.Repeat("d", 64)}}, "")
	relayURL := startFakeRelay(t, ev)

	code, err, out := runHookOut(t, "seed", dir, "--id", "acme/test-model", "--relay", relayURL)
	if err == nil {
		t.Fatalf("expected hook error (tampered), got code=%d out=%s", code, out)
	}
	if !strings.Contains(err.Error(), "local files differ from the event's sha256") {
		t.Fatalf("unexpected error: %v", err)
	}
}

// ---------------------------------------------------------------------------
// seed-hf-cache
// ---------------------------------------------------------------------------

// mkHfCache creates a fake HF hub cache with one complete snapshot.
func mkHfCache(t *testing.T, cacheDir, org, name, rev, content string) nostr.ModelFile {
	t.Helper()
	repo := filepath.Join(cacheDir, "models--"+org+"--"+name)
	snap := filepath.Join(repo, "snapshots", rev)
	if err := os.MkdirAll(filepath.Join(repo, "refs"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(repo, "refs", "main"), []byte(rev), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(snap, 0o755); err != nil {
		t.Fatal(err)
	}
	return testModelFile(t, snap, "model.gguf", content)
}

func TestSeedHfCacheEmptyDir(t *testing.T) {
	cacheDir := t.TempDir()
	code, err, out := runHookOut(t, "seed-hf-cache", cacheDir)
	if err != nil {
		t.Fatalf("unexpected hook error: %v", err)
	}
	if code != 0 {
		t.Fatalf("expected exit 0, got %d (out=%s)", code, out)
	}
	doc := decodeOut(t, out)
	if doc["ok"] != true || doc["scanned"] != float64(0) {
		t.Fatalf("unexpected output: %s", out)
	}
	if doc["message"] != "no complete Hugging Face snapshots found in cache" {
		t.Fatalf("unexpected message: %s", out)
	}
	if doc["cacheDir"] != cacheDir {
		t.Fatalf("expected cacheDir %q, got %v", cacheDir, doc["cacheDir"])
	}
}

func TestSeedHfCacheScanUnindexed(t *testing.T) {
	cacheDir := t.TempDir()
	mkHfCache(t, cacheDir, "acme", "test-model", "rev1", "weights one")

	code, err, out := runHookOut(t, "seed-hf-cache", cacheDir)
	if err != nil {
		t.Fatalf("unexpected hook error: %v", err)
	}
	if code != 0 {
		t.Fatalf("expected exit 0, got %d (out=%s)", code, out)
	}
	doc := decodeOut(t, out)
	if doc["scanned"] != float64(1) {
		t.Fatalf("expected scanned=1, got %s", out)
	}
	results, _ := doc["results"].([]any)
	if len(results) != 1 {
		t.Fatalf("expected 1 result, got %s", out)
	}
	r0, _ := results[0].(map[string]any)
	if r0["status"] != "unindexed" || r0["modelId"] != "acme/test-model" || r0["revision"] != "rev1" {
		t.Fatalf("unexpected result: %s", out)
	}
}

func TestSeedHfCacheDryRunWouldSeed(t *testing.T) {
	cacheDir := t.TempDir()
	mkHfCache(t, cacheDir, "acme", "test-model", "rev1", "weights one")

	// Event for the same repo/revision → dry-run would-seed (no engine needed).
	ev := buildModelEvent(t, "acme/test-model", strings.Repeat("a", 40),
		[]nostr.ModelFile{{Name: "model.gguf", Size: 11, SHA256: strings.Repeat("b", 64)}}, "rev1")
	relayURL := startFakeRelay(t, ev)

	code, err, out := runHookOut(t, "seed-hf-cache", cacheDir, "--dry-run", "--relay", relayURL)
	if err != nil {
		t.Fatalf("unexpected hook error: %v", err)
	}
	if code != 0 {
		t.Fatalf("expected exit 0, got %d (out=%s)", code, out)
	}
	doc := decodeOut(t, out)
	if doc["dryRun"] != true || doc["seedingCount"] != float64(0) {
		t.Fatalf("unexpected output: %s", out)
	}
	results, _ := doc["results"].([]any)
	r0, _ := results[0].(map[string]any)
	if r0["status"] != "would-seed" || r0["eventId"] != ev.ID {
		t.Fatalf("unexpected result: %s", out)
	}
}

func TestSeedHfCachePublishDryRunWouldPublish(t *testing.T) {
	cacheDir := t.TempDir()
	mkHfCache(t, cacheDir, "acme", "test-model", "rev1", "weights one")
	nsec, _ := testNsec(t)

	code, err, out := runHookOut(t, "seed-hf-cache", cacheDir, "--dry-run", "--publish", "--nsec", nsec)
	if err != nil {
		t.Fatalf("unexpected hook error: %v", err)
	}
	if code != 0 {
		t.Fatalf("expected exit 0, got %d (out=%s)", code, out)
	}
	doc := decodeOut(t, out)
	results, _ := doc["results"].([]any)
	r0, _ := results[0].(map[string]any)
	if r0["status"] != "would-publish" {
		t.Fatalf("unexpected result: %s", out)
	}
}

func TestSeedHfCachePublishMissingNsec(t *testing.T) {
	t.Setenv("NF_NO_SAVED_KEY", "1")
	t.Setenv("NF_NSEC", "")
	t.Setenv("OW_NSEC", "")
	code, err, out := runHookOut(t, "seed-hf-cache", t.TempDir(), "--publish")
	if err == nil {
		t.Fatalf("expected hook error, got code=%d out=%s", code, out)
	}
	if !strings.Contains(err.Error(), "--publish requires --nsec") {
		t.Fatalf("unexpected error: %v", err)
	}
}

func TestResolveHfCacheDirPrecedence(t *testing.T) {
	base := t.TempDir()
	hf1 := filepath.Join(base, "hf1")
	hfHome := filepath.Join(base, "hfhome")
	xdg := filepath.Join(base, "xdg")
	explicit := filepath.Join(base, "explicit")
	t.Setenv("HF_HUB_CACHE", hf1)
	t.Setenv("HF_HOME", hfHome)
	t.Setenv("XDG_CACHE_HOME", xdg)
	if got := resolveHfCacheDir(""); got != hf1 {
		t.Fatalf("HF_HUB_CACHE precedence: %s (want %s)", got, hf1)
	}
	os.Unsetenv("HF_HUB_CACHE")
	if got := resolveHfCacheDir(""); got != filepath.Join(hfHome, "hub") {
		t.Fatalf("HF_HOME precedence: %s", got)
	}
	os.Unsetenv("HF_HOME")
	if got := resolveHfCacheDir(""); got != filepath.Join(xdg, "huggingface", "hub") {
		t.Fatalf("XDG precedence: %s", got)
	}
	os.Unsetenv("XDG_CACHE_HOME")
	if got := resolveHfCacheDir(explicit); got != explicit {
		t.Fatalf("explicit precedence: %s (want %s)", got, explicit)
	}
}

// ---------------------------------------------------------------------------
// torznab
// ---------------------------------------------------------------------------

func TestTorznabInProcessCapsSearchStop(t *testing.T) {
	ev := buildModelEvent(t, "acme/test-model", strings.Repeat("a", 40),
		[]nostr.ModelFile{{Name: "model.gguf", Size: 7, SHA256: strings.Repeat("b", 64)}}, "rev1")
	relayURL := startFakeRelay(t, ev)
	port := freePort(t)
	sig := make(chan os.Signal, 1)

	var code int
	var herr error
	out := captureStdout(t, func() {
		go func() {
			// Wait for the listener, then probe caps + search.
			for i := 0; i < 100; i++ {
				c, derr := net.DialTimeout("tcp", fmt.Sprintf("127.0.0.1:%d", port), 200*time.Millisecond)
				if derr == nil {
					c.Close()
					break
				}
				time.Sleep(20 * time.Millisecond)
			}
			resp, gerr := http.Get(fmt.Sprintf("http://127.0.0.1:%d/api?t=caps", port))
			if gerr != nil {
				t.Errorf("caps GET: %v", gerr)
			} else {
				body, _ := io.ReadAll(resp.Body)
				resp.Body.Close()
				if !strings.Contains(string(body), `<category id="2000" name="AI Models"`) {
					t.Errorf("caps XML missing category: %s", body)
				}
			}
			resp2, gerr2 := http.Get(fmt.Sprintf("http://127.0.0.1:%d/api?t=search&q=test", port))
			if gerr2 != nil {
				t.Errorf("search GET: %v", gerr2)
			} else {
				body, _ := io.ReadAll(resp2.Body)
				resp2.Body.Close()
				if !strings.Contains(string(body), "acme/test-model") {
					t.Errorf("search RSS missing item: %s", body)
				}
			}
			sig <- syscall.SIGINT
		}()
		code, herr = serveTorznab("127.0.0.1", fmt.Sprintf("%d", port), []string{relayURL}, false, sig)
	})
	if herr != nil {
		t.Fatalf("unexpected error: %v", herr)
	}
	if code != 0 {
		t.Fatalf("expected clean exit 0, got %d", code)
	}
	var doc map[string]any
	if err := json.Unmarshal([]byte(out), &doc); err != nil {
		t.Fatalf("stdout not JSON: %q", out)
	}
	if doc["ok"] != true || !strings.Contains(fmt.Sprint(doc["torznab"]), "/api") {
		t.Fatalf("unexpected handle: %s", out)
	}
	if doc["note"] != "Ctrl-C to stop" {
		t.Fatalf("unexpected note: %s", out)
	}
}

// TestTorznabSubprocessSmoke is the acceptance smoke: the real binary
// prints the torznab URL against a fake relay, serves caps XML, and exits
// cleanly on SIGINT.
func TestTorznabSubprocessSmoke(t *testing.T) {
	rootAbs, err := filepath.Abs(filepath.Join("..", ".."))
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	ev := buildModelEvent(t, "acme/test-model", strings.Repeat("a", 40),
		[]nostr.ModelFile{{Name: "model.gguf", Size: 7, SHA256: strings.Repeat("b", 64)}}, "rev1")
	relayURL := startFakeRelay(t, ev)

	binName := "nostrface"
	if runtime.GOOS == "windows" {
		binName += ".exe"
	}
	bin := filepath.Join(dir, binName)
	build := exec.Command("go", "build", "-o", bin, "./cmd/nf")
	build.Dir = rootAbs
	if out, err := build.CombinedOutput(); err != nil {
		t.Fatalf("build binary: %v\n%s", err, out)
	}

	port := freePort(t)
	cmd := exec.Command(bin, "torznab", "--host", "127.0.0.1", "--port", fmt.Sprintf("%d", port), "--relay", relayURL)
	stdout, err := cmd.StdoutPipe()
	if err != nil {
		t.Fatal(err)
	}
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}

	line, rerr := readLine(stdout)
	if rerr != nil {
		t.Fatalf("read handle line: %v", rerr)
	}
	t.Logf("torznab handle line: %s", line)
	var doc map[string]any
	if err := json.Unmarshal([]byte(line), &doc); err != nil {
		t.Fatalf("handle line not JSON: %q", line)
	}
	urlStr, _ := doc["torznab"].(string)
	if doc["ok"] != true || urlStr == "" {
		t.Fatalf("unexpected handle: %s", line)
	}

	resp, gerr := http.Get(urlStr + "?t=caps")
	if gerr != nil {
		t.Fatalf("caps GET: %v", gerr)
	}
	body, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	if resp.StatusCode != 200 || !strings.Contains(string(body), "<caps>") {
		t.Fatalf("caps response unexpected: %d %s", resp.StatusCode, body)
	}
	t.Logf("caps XML:\n%s", body)

	if runtime.GOOS == "windows" {
		if err := cmd.Process.Kill(); err != nil {
			t.Fatal(err)
		}
	} else if err := cmd.Process.Signal(syscall.SIGINT); err != nil {
		t.Fatal(err)
	}
	waitErr := make(chan error, 1)
	go func() { waitErr <- cmd.Wait() }()
	select {
	case err := <-waitErr:
		if err != nil && runtime.GOOS != "windows" {
			t.Fatalf("unexpected exit after SIGINT: %v", err)
		}
	case <-time.After(10 * time.Second):
		_ = cmd.Process.Kill()
		t.Fatal("torznab did not exit cleanly after SIGINT")
	}
}

func readLine(r io.Reader) (string, error) {
	var buf []byte
	one := make([]byte, 1)
	for {
		n, err := r.Read(one)
		if n > 0 {
			if one[0] == '\n' {
				return string(buf), nil
			}
			buf = append(buf, one[0])
		}
		if err != nil {
			if len(buf) > 0 {
				return string(buf), nil
			}
			return "", err
		}
	}
}
