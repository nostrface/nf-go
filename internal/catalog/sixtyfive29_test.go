package catalog

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/nostrface/nf-go/internal/nostr"
)

const (
	pinCID1 = "bafybeigdyrzt5sfp7udm7hu76uh7y26nf3efuylqabf3oclgtqy55fbzdi"
	pinCID2 = "QmYwAPJzv5CZsnA625s3Xf2nemtYgPpHdWEz79ojWnPbdG"
)

func makeSignedModel(t *testing.T, modelID, infoHash, revision string, files []nostr.ModelFile) *nostr.ParsedModelEvent {
	t.Helper()
	sk, err := nostr.GenerateSecretKey()
	if err != nil {
		t.Fatal(err)
	}
	ts := int64(1750000000)
	ev, err := nostr.CreateModelEvent(nostr.ModelPublishInput{
		Title:       modelID,
		ModelID:     modelID,
		InfoHashHex: infoHash,
		Type:        nostr.ModelTypeModel,
		Revision:    revision,
		Files:       files,
		CreatedAt:   &ts,
	}, sk)
	if err != nil {
		t.Fatal(err)
	}
	p, err := nostr.ParseModelEvent(ev)
	if err != nil {
		t.Fatal(err)
	}
	return p
}

func TestParse6529ManifestAndFetch(t *testing.T) {
	shaW1 := strings.Repeat("1", 64)
	shaTok := strings.Repeat("9", 64)

	manifest := map[string]any{
		"files": []any{
			map[string]any{
				"path":   "README.md",
				"role":   "docs",
				"bytes":  float64(120),
				"sha256": shaTok,
				"source": map[string]any{"repo": "other/readme-repo", "revision": "deadbeef"},
			},
			map[string]any{
				"path":   "tokenizer.json",
				"role":   "config",
				"bytes":  float64(4096),
				"sha256": shaTok,
			},
			map[string]any{
				"path":   "model-00001.safetensors",
				"role":   "weights",
				"bytes":  float64(2 * 1024 * 1024),
				"sha256": strings.ToUpper(shaW1),
				"source": map[string]any{"repo": "org/model-a", "revision": "rev1234567"},
			},
		},
	}

	rec := Parse6529Manifest("model-a", pinCID1, manifest, 0)
	if rec == nil {
		t.Fatal("Parse6529Manifest returned nil")
	}
	if rec.HFRepo != "org/model-a" || rec.HFRevision != "rev1234567" {
		t.Fatalf("weights repo/rev must win over README: %+v", rec)
	}
	if len(rec.FileSHA256s) != 1 || rec.FileSHA256s[0] != shaW1 {
		t.Fatalf("only weight sha256s should be indexed (no tokenizer.json): %v", rec.FileSHA256s)
	}

	// Invalid CID rejected
	if bad := Parse6529Manifest("bad", "not-a-cid", manifest, 0); bad != nil {
		t.Fatalf("expected nil for invalid CID, got %+v", bad)
	}

	// HTTP fetch test
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/index.json":
			_ = json.NewEncoder(w).Encode(map[string]any{
				"models": []any{
					map[string]any{"name": "model-a", "filesCid": pinCID1, "totalBytes": 2097152},
					map[string]any{"name": "bad-cid", "filesCid": "invalid"},
				},
			})
		case "/manifests/model-a.json":
			_ = json.NewEncoder(w).Encode(manifest)
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()

	pins, err := Fetch6529Pins(SixtyFive29Options{BaseURL: srv.URL, Limit: 10})
	if err != nil {
		t.Fatalf("Fetch6529Pins: %v", err)
	}
	if len(pins) != 1 || pins[0].FilesCID != pinCID1 || pins[0].HFRepo != "org/model-a" {
		t.Fatalf("unexpected pins: %+v", pins)
	}

	// Local fixture file test
	fixPath := filepath.Join(t.TempDir(), "6529.json")
	fixBytes, _ := json.Marshal(map[string]any{
		"models":    []any{map[string]any{"name": "model-a", "filesCid": pinCID1}},
		"manifests": map[string]any{"model-a": manifest},
	})
	if err := os.WriteFile(fixPath, fixBytes, 0o644); err != nil {
		t.Fatal(err)
	}
	filePins, err := Fetch6529Pins(SixtyFive29Options{File: fixPath})
	if err != nil || len(filePins) != 1 || filePins[0].FilesCID != pinCID1 {
		t.Fatalf("Fetch6529Pins(file) = %+v, err=%v", filePins, err)
	}
}

func TestMatch6529PinsStrictMatching(t *testing.T) {
	shaW1 := strings.Repeat("a", 64)
	shaW2 := strings.Repeat("b", 64)
	shaW3 := strings.Repeat("c", 64)
	shaTok := strings.Repeat("f", 64)

	pins := []Pin6529Record{
		{
			Name:        "exact-pin",
			FilesCID:    pinCID1,
			HFRepo:      "acme/llama-8b",
			HFRevision:  "rev-exact-111",
			FileSHA256s: []string{shaW1, shaW2},
		},
		{
			Name:        "sha-pin",
			FilesCID:    pinCID2,
			HFRepo:      "someone-else/reupload",
			HFRevision:  "rev-other-999",
			FileSHA256s: []string{shaW1, shaW2},
		},
	}

	// 1. Exact repo+revision match
	evExact := makeSignedModel(t, "acme/llama-8b", strings.Repeat("1", 40), "rev-exact-111", []nostr.ModelFile{
		{Name: "model.safetensors", Size: 2 * 1024 * 1024, SHA256: strings.Repeat("0", 64)},
	})
	// 2. Same repo, DIFFERENT revision -> must NOT match via repo+revision
	evWrongRev := makeSignedModel(t, "acme/llama-8b", strings.Repeat("2", 40), "rev-different-222", []nostr.ModelFile{
		{Name: "model.safetensors", Size: 2 * 1024 * 1024, SHA256: shaW3},
	})
	// 3. Full weight-shard SHA-256 match (all shards present in pin)
	evFullSha := makeSignedModel(t, "mirror/llama-8b-copy", strings.Repeat("3", 40), "", []nostr.ModelFile{
		{Name: "model-00001.safetensors", Size: 2 * 1024 * 1024, SHA256: shaW1},
		{Name: "model-00002.safetensors", Size: 2 * 1024 * 1024, SHA256: shaW2},
		{Name: "tokenizer.json", Size: 1024, SHA256: shaTok},
	})
	// 4. Fine-tune sharing 1 of 2 shards -> must NOT false-match!
	evPartialShard := makeSignedModel(t, "user/finetune-llama", strings.Repeat("4", 40), "", []nostr.ModelFile{
		{Name: "model-00001.safetensors", Size: 2 * 1024 * 1024, SHA256: shaW1},
		{Name: "model-00002.safetensors", Size: 2 * 1024 * 1024, SHA256: shaW3},
	})
	// 5. Event with only tokenizer.json matching sha -> must NOT false-match!
	evTokenizerOnly := makeSignedModel(t, "user/only-tokenizer", strings.Repeat("5", 40), "", []nostr.ModelFile{
		{Name: "tokenizer.json", Size: 2 * 1024 * 1024, SHA256: shaW1},
	})

	matches := Match6529Pins(pins, []*nostr.ParsedModelEvent{
		evExact, evWrongRev, evFullSha, evPartialShard, evTokenizerOnly,
	})

	got := map[string]string{}
	for _, m := range matches {
		got[m.Event.ModelID+"->"+m.Pin.FilesCID] = m.MatchedBy
	}

	if got["acme/llama-8b->"+pinCID1] != "repo+revision" {
		t.Fatalf("expected repo+revision match for acme/llama-8b, got %v", got)
	}
	if got["mirror/llama-8b-copy->"+pinCID1] != "sha256" || got["mirror/llama-8b-copy->"+pinCID2] != "sha256" {
		t.Fatalf("expected full weight-shard sha256 match for mirror/llama-8b-copy, got %v", got)
	}
	for k := range got {
		if strings.HasPrefix(k, "user/finetune-llama") {
			t.Fatalf("partial shard overlap false-matched: %v", got)
		}
		if strings.HasPrefix(k, "user/only-tokenizer") {
			t.Fatalf("tokenizer.json false-matched: %v", got)
		}
	}
	if len(matches) != 3 {
		t.Fatalf("expected exactly 3 matches (exact + 2 pins for full sha copy), got %d: %v", len(matches), got)
	}
}
