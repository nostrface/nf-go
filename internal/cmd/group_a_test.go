package cmd

import (
	"bytes"
	"encoding/hex"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"strconv"
	"strings"
	"sync"
	"testing"

	"github.com/gorilla/websocket"
	"github.com/nostrface/nf-go/internal/cli"
	"github.com/nostrface/nf-go/internal/nostr"
)

// ---------------------------------------------------------------------------
// helpers
// ---------------------------------------------------------------------------

// captureRelay is a minimal NIP-01 websocket relay that serves fixed events
// for every REQ and records published EVENTs.
type captureRelay struct {
	url string
	mu  sync.Mutex
	srv []*nostr.Event
}

func (c *captureRelay) published() []*nostr.Event {
	c.mu.Lock()
	defer c.mu.Unlock()
	out := make([]*nostr.Event, len(c.srv))
	copy(out, c.srv)
	return out
}

func startCaptureRelay(t *testing.T, serve ...*nostr.Event) *captureRelay {
	t.Helper()
	up := websocket.Upgrader{CheckOrigin: func(*http.Request) bool { return true }}
	c := &captureRelay{}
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
			if err := json.Unmarshal(data, &msg); err != nil || len(msg) < 2 {
				continue
			}
			var typ string
			if err := json.Unmarshal(msg[0], &typ); err != nil {
				continue
			}
			var subID string
			_ = json.Unmarshal(msg[1], &subID)
			switch typ {
			case "REQ":
				for _, e := range serve {
					b, err := nostr.MarshalJSONEvent(e)
					if err != nil {
						continue
					}
					frame, err := json.Marshal([]any{"EVENT", subID, json.RawMessage(b)})
					if err != nil {
						continue
					}
					if err := conn.WriteMessage(websocket.TextMessage, frame); err != nil {
						return
					}
				}
				eose, _ := json.Marshal([]any{"EOSE", subID})
				if err := conn.WriteMessage(websocket.TextMessage, eose); err != nil {
					return
				}
			case "EVENT":
				var ev nostr.Event
				if err := json.Unmarshal(msg[1], &ev); err != nil {
					continue
				}
				c.mu.Lock()
				c.srv = append(c.srv, &ev)
				c.mu.Unlock()
				ok, _ := json.Marshal([]any{"OK", ev.ID, true})
				if err := conn.WriteMessage(websocket.TextMessage, ok); err != nil {
					return
				}
			}
		}
	}))
	t.Cleanup(srv.Close)
	c.url = "ws://" + strings.TrimPrefix(srv.URL, "http://") + "/"
	return c
}

// startTrackerServer serves BEP-48 HTTP scrape responses for one infohash.
func startTrackerServer(t *testing.T, hashHex string, complete, downloaded, incomplete int64) string {
	t.Helper()
	raw, err := hex.DecodeString(hashHex)
	if err != nil {
		t.Fatal(err)
	}
	body := []byte("d5:filesd" + strconv.Itoa(len(raw)) + ":" + string(raw) +
		"d8:complete" + "i" + strconv.FormatInt(complete, 10) + "e" +
		"10:downloaded" + "i" + strconv.FormatInt(downloaded, 10) + "e" +
		"10:incomplete" + "i" + strconv.FormatInt(incomplete, 10) + "e" +
		"eee")
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/plain")
		_, _ = w.Write(body)
	}))
	t.Cleanup(srv.Close)
	return srv.URL + "/announce"
}

func captureStdout(t *testing.T, fn func()) string {
	t.Helper()
	old := os.Stdout
	r, w, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	os.Stdout = w
	done := make(chan string, 1)
	go func() {
		var buf bytes.Buffer
		_, _ = io.Copy(&buf, r)
		done <- buf.String()
	}()
	fn()
	_ = w.Close()
	os.Stdout = old
	return <-done
}

// runHookCmd invokes a registered hook with argv and captures its stdout.
func runHookCmd(t *testing.T, name string, argv ...string) (int, error, string) {
	t.Helper()
	args := cli.ParseArgs(argv)
	hook, ok := cli.Hooks[name]
	if !ok {
		t.Fatalf("no hook registered for %q", name)
	}
	var code int
	var herr error
	out := captureStdout(t, func() {
		code, herr = hook(args)
	})
	return code, herr, out
}

func testNsec(t *testing.T) (string, []byte) {
	t.Helper()
	sk, err := nostr.GenerateSecretKey()
	if err != nil {
		t.Fatal(err)
	}
	nsec, err := nostr.EncodeSecretKey(sk)
	if err != nil {
		t.Fatal(err)
	}
	return nsec, sk
}

func modelEvent(t *testing.T, modelID, infoHash string, trackers []string) (*nostr.Event, []byte) {
	t.Helper()
	sk, err := nostr.GenerateSecretKey()
	if err != nil {
		t.Fatal(err)
	}
	ev, err := nostr.CreateModelEvent(nostr.ModelPublishInput{
		Title:       "Test " + modelID,
		ModelID:     modelID,
		InfoHashHex: infoHash,
		Type:        nostr.ModelTypeModel,
		Trackers:    trackers,
	}, sk)
	if err != nil {
		t.Fatal(err)
	}
	return ev, sk
}

func decodeOut(t *testing.T, out string) map[string]any {
	t.Helper()
	var doc map[string]any
	if err := json.Unmarshal([]byte(out), &doc); err != nil {
		t.Fatalf("stdout is not a single JSON document (%q): %v", out, err)
	}
	return doc
}

// ---------------------------------------------------------------------------
// scrape
// ---------------------------------------------------------------------------

func TestScrapeOfflineNoTrackers(t *testing.T) {
	hash := strings.Repeat("a", 40)
	ev, _ := modelEvent(t, "acme/test-model", hash, nil)
	relay := startCaptureRelay(t, ev)
	nsec, _ := testNsec(t)

	code, err, out := runHookCmd(t, "scrape", "acme/test-model",
		"--relay", relay.url, "--no-default-trackers", "--timeout", "2s")
	if err != nil || code != 0 {
		t.Fatalf("scrape failed: code=%d err=%v out=%s", code, err, out)
	}
	doc := decodeOut(t, out)
	if doc["ok"] != true || doc["count"] != float64(1) {
		t.Fatalf("expected ok=true count=1, got %s", out)
	}
	results, ok := doc["results"].([]any)
	if !ok || len(results) != 1 {
		t.Fatalf("expected 1 result, got %s", out)
	}
	item := results[0].(map[string]any)
	if item["modelId"] != "acme/test-model" || item["infoHash"] != hash {
		t.Fatalf("unexpected item: %v", item)
	}
	if item["known"] != false || item["health"] != "endangered" {
		t.Fatalf("expected known=false health=endangered, got %v", item)
	}
	if _, has := doc["publish"]; has {
		t.Fatalf("publish must be absent without --publish, got %s", out)
	}
	_ = nsec
}

func TestScrapePublishLocalTracker(t *testing.T) {
	hash := strings.Repeat("b", 40)
	tracker := startTrackerServer(t, hash, 12, 100, 2)
	ev, _ := modelEvent(t, "acme/test-model", hash, []string{tracker})
	relay := startCaptureRelay(t, ev)
	nsec, _ := testNsec(t)

	code, err, out := runHookCmd(t, "scrape", "acme/test-model",
		"--relay", relay.url, "--no-default-trackers", "--timeout", "3s",
		"--publish", "--nsec", nsec)
	if err != nil || code != 0 {
		t.Fatalf("scrape --publish failed: code=%d err=%v out=%s", code, err, out)
	}
	doc := decodeOut(t, out)
	results := doc["results"].([]any)
	item := results[0].(map[string]any)
	if item["seeders"] != float64(12) || item["leechers"] != float64(2) || item["completed"] != float64(100) {
		t.Fatalf("unexpected counts: %v", item)
	}
	if item["health"] != "immortal" || item["known"] != true {
		t.Fatalf("expected health=immortal known=true, got %v", item)
	}
	pub := doc["publish"].(map[string]any)
	if pub["events"] != float64(1) || pub["accepted"] != float64(1) || pub["skipped"] != float64(0) {
		t.Fatalf("unexpected publish: %v", pub)
	}
	// the relay must have received a kind-2005 tracker-scrape event
	var found bool
	for _, got := range relay.published() {
		if got.Kind != 2005 {
			continue
		}
		for _, tag := range got.Tags {
			if len(tag) == 2 && tag[0] == "source" && tag[1] == "tracker-scrape" {
				found = true
			}
		}
	}
	if !found {
		t.Fatalf("no kind-2005 tracker-scrape event published to the relay")
	}
}

func TestBuildSwarmHealthEvent(t *testing.T) {
	sk, err := nostr.GenerateSecretKey()
	if err != nil {
		t.Fatal(err)
	}
	hash := strings.Repeat("c", 40)
	ev, err := buildSwarmHealthEvent(hash, strings.Repeat("d", 64), "acme/m", 7, 1, 3,
		[]string{"udp://tracker.example:1337/announce"}, sk)
	if err != nil {
		t.Fatal(err)
	}
	if ev.Kind != swarmHealthKind {
		t.Fatalf("kind = %d, want %d", ev.Kind, swarmHealthKind)
	}
	if !nostr.VerifyEvent(ev) {
		t.Fatal("signature does not verify")
	}
	want := [][]string{
		{"x", hash},
		{"i", "btmh:1220" + strings.Repeat("d", 64)},
		{"t", "acme/m"},
		{"source", "tracker-scrape"},
		{"seeders", "7"},
		{"leechers", "1"},
		{"completed", "3"},
		{"tracker", "udp://tracker.example:1337/announce"},
	}
	if len(ev.Tags) != len(want) {
		t.Fatalf("tags = %v, want %v", ev.Tags, want)
	}
	for i := range want {
		if ev.Tags[i][0] != want[i][0] || ev.Tags[i][1] != want[i][1] {
			t.Fatalf("tag[%d] = %v, want %v", i, ev.Tags[i], want[i])
		}
	}
	if _, err := buildSwarmHealthEvent("nothex", "", "", 0, 0, 0, nil, sk); err == nil {
		t.Fatal("expected invalid infohash error")
	}
}

// ---------------------------------------------------------------------------
// import
// ---------------------------------------------------------------------------

var importCatalogLine = `{"repo_id":"acme/imported-model","infohash_v1":"` + strings.Repeat("e", 40) +
	`","repo_type":"model","files":[{"path":"model.gguf","size_bytes":1024}],"seeder_count":5}`

func startCatalogServer(t *testing.T, lines ...string) string {
	t.Helper()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/jsonl")
		_, _ = io.WriteString(w, strings.Join(lines, "\n")+"\n")
	}))
	t.Cleanup(srv.Close)
	return srv.URL
}

func TestImportDryRunLocalCatalog(t *testing.T) {
	url := startCatalogServer(t, importCatalogLine, "{not-json")
	code, err, out := runHookCmd(t, "import", "openface", "--url", url, "--dry-run")
	if err != nil || code != 0 {
		t.Fatalf("import --dry-run failed: code=%d err=%v out=%s", code, err, out)
	}
	doc := decodeOut(t, out)
	if doc["ok"] != true || doc["dryRun"] != true || doc["source"] != "openface" {
		t.Fatalf("unexpected doc: %s", out)
	}
	if doc["matched"] != float64(1) || doc["selected"] != float64(1) {
		t.Fatalf("expected matched=1 selected=1, got %s", out)
	}
	items := doc["items"].([]any)
	item := items[0].(map[string]any)
	if item["modelId"] != "acme/imported-model" || item["type"] != "model" {
		t.Fatalf("unexpected item: %v", item)
	}
	if item["infoHashV1"] != strings.Repeat("e", 40) {
		t.Fatalf("unexpected infoHashV1: %v", item)
	}
	if item["upstreamSeeders"] != float64(5) {
		t.Fatalf("expected upstreamSeeders=5, got %v", item)
	}
}

func TestImportPublishLocalCatalog(t *testing.T) {
	url := startCatalogServer(t, importCatalogLine)
	relay := startCaptureRelay(t)
	nsec, _ := testNsec(t)

	code, err, out := runHookCmd(t, "import", "openface", "--url", url,
		"--nsec", nsec, "--relay", relay.url, "--timeout", "2s")
	if err != nil || code != 0 {
		t.Fatalf("import failed: code=%d err=%v out=%s", code, err, out)
	}
	doc := decodeOut(t, out)
	if doc["ok"] != true || doc["published"] != float64(1) {
		t.Fatalf("expected ok published=1, got %s", out)
	}
	items := doc["items"].([]any)
	item := items[0].(map[string]any)
	if item["status"] != "published" || item["eventId"] == nil {
		t.Fatalf("unexpected item: %v", item)
	}
	// the relay received a kind-2003 event
	var found bool
	for _, got := range relay.published() {
		if got.Kind == nostr.ModelEventKind {
			found = true
		}
	}
	if !found {
		t.Fatal("no kind-2003 event published to the relay")
	}
}

func TestImportSkipsExisting(t *testing.T) {
	url := startCatalogServer(t, importCatalogLine)
	existing, _ := modelEvent(t, "acme/imported-model", strings.Repeat("e", 40), nil)
	relay := startCaptureRelay(t, existing)
	nsec, _ := testNsec(t)

	code, err, out := runHookCmd(t, "import", "openface", "--url", url,
		"--nsec", nsec, "--relay", relay.url, "--timeout", "2s")
	if err != nil || code != 0 {
		t.Fatalf("import failed: code=%d err=%v out=%s", code, err, out)
	}
	doc := decodeOut(t, out)
	if doc["skippedExisting"] != float64(1) || doc["published"] != float64(0) {
		t.Fatalf("expected skippedExisting=1 published=0, got %s", out)
	}
	items := doc["items"].([]any)
	item := items[0].(map[string]any)
	if item["status"] != "skipped-existing" {
		t.Fatalf("unexpected item: %v", item)
	}
}

func TestImportMissingNsec(t *testing.T) {
	t.Setenv("NF_NO_SAVED_KEY", "1")
	t.Setenv("NF_NSEC", "")
	t.Setenv("OW_NSEC", "")
	url := startCatalogServer(t, importCatalogLine)
	code, err, _ := runHookCmd(t, "import", "openface", "--url", url)
	if err == nil || code != 0 {
		t.Fatalf("expected error exit, got code=%d err=%v", code, err)
	}
	if !strings.Contains(err.Error(), "--nsec") {
		t.Fatalf("unexpected error: %v", err)
	}
}

// ---------------------------------------------------------------------------
// social (comment / seed-status / report)
// ---------------------------------------------------------------------------

func TestSocialHooksFakeRelay(t *testing.T) {
	hash := strings.Repeat("f", 40)
	ev, _ := modelEvent(t, "acme/test-model", hash, nil)
	relay := startCaptureRelay(t, ev)
	nsec, _ := testNsec(t)

	// comment
	code, err, out := runHookCmd(t, "comment", "acme/test-model",
		"--content", "nice model", "--relay", relay.url, "--nsec", nsec)
	if err != nil || code != 0 {
		t.Fatalf("comment failed: code=%d err=%v out=%s", code, err, out)
	}
	doc := decodeOut(t, out)
	if doc["ok"] != true || doc["kind"] != float64(2004) || doc["modelEventId"] != ev.ID {
		t.Fatalf("unexpected comment doc: %s", out)
	}
	pub := doc["publish"].(map[string]any)
	if pub["accepted"] != true {
		t.Fatalf("expected accepted=true, got %v", pub)
	}
	event := doc["event"].(map[string]any)
	if event["content"] != "nice model" {
		t.Fatalf("unexpected event content: %v", event)
	}

	// seed-status (default content "seeding")
	code, err, out = runHookCmd(t, "seed-status", "acme/test-model",
		"--relay", relay.url, "--nsec", nsec)
	if err != nil || code != 0 {
		t.Fatalf("seed-status failed: code=%d err=%v out=%s", code, err, out)
	}
	doc = decodeOut(t, out)
	if doc["kind"] != float64(2005) {
		t.Fatalf("unexpected seed-status doc: %s", out)
	}
	event = doc["event"].(map[string]any)
	if event["content"] != "seeding" {
		t.Fatalf("expected content seeding, got %v", event["content"])
	}

	// report (content defaults to the type)
	code, err, out = runHookCmd(t, "report", "acme/test-model", "--type", "spam",
		"--relay", relay.url, "--nsec", nsec)
	if err != nil || code != 0 {
		t.Fatalf("report failed: code=%d err=%v out=%s", code, err, out)
	}
	doc = decodeOut(t, out)
	if doc["kind"] != float64(1984) {
		t.Fatalf("unexpected report doc: %s", out)
	}
	event = doc["event"].(map[string]any)
	if event["content"] != "spam" {
		t.Fatalf("expected content spam, got %v", event["content"])
	}
}

func TestSocialMissingFlags(t *testing.T) {
	hash := strings.Repeat("f", 40)
	ev, _ := modelEvent(t, "acme/test-model", hash, nil)
	relay := startCaptureRelay(t, ev)
	nsec, _ := testNsec(t)

	_, err, _ := runHookCmd(t, "comment", "acme/test-model", "--relay", relay.url, "--nsec", nsec)
	if err == nil || !strings.Contains(err.Error(), "--content is required") {
		t.Fatalf("expected --content error, got %v", err)
	}

	_, err, _ = runHookCmd(t, "report", "acme/test-model", "--relay", relay.url, "--nsec", nsec)
	if err == nil || !strings.Contains(err.Error(), "--type must be one of") {
		t.Fatalf("expected --type error, got %v", err)
	}
}

func TestSocialNoModelEvent(t *testing.T) {
	relay := startCaptureRelay(t) // serves nothing
	nsec, _ := testNsec(t)
	_, err, _ := runHookCmd(t, "comment", "acme/missing",
		"--content", "hi", "--relay", relay.url, "--nsec", nsec)
	if err == nil || !strings.Contains(err.Error(), "no kind-2003 event found for acme/missing") {
		t.Fatalf("expected no-model error, got %v", err)
	}
}
