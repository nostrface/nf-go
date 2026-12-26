package cmd

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/gorilla/websocket"
	"github.com/nostrface/nf-go/internal/nostr"
)

// TestRunDryRunFakeRelaySmoke is an offline smoke check: a tiny NIP-01
// websocket relay serves a signed kind-2003 event, and the real binary
// resolves it and emits the run --dry-run document.
func TestRunDryRunFakeRelaySmoke(t *testing.T) {
	rootAbs, err := filepath.Abs(filepath.Join("..", "..")) // repo root from internal/cmd
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	modelDir := filepath.Join(dir, "models")
	if err := os.MkdirAll(modelDir, 0o755); err != nil {
		t.Fatal(err)
	}
	content := []byte("fake gguf weights for the dry-run smoke test")
	if err := os.WriteFile(filepath.Join(modelDir, "model.gguf"), content, 0o644); err != nil {
		t.Fatal(err)
	}
	sum := sha256.Sum256(content)

	sk, err := nostr.GenerateSecretKey()
	if err != nil {
		t.Fatal(err)
	}
	ts := time.Now().Unix()
	size := int64(len(content))
	ev, err := nostr.CreateModelEvent(nostr.ModelPublishInput{
		Title:       "Smoke Test Model",
		ModelID:     "acme/test-model",
		InfoHashHex: strings.Repeat("a", 40),
		Type:        nostr.ModelTypeModel,
		Formats:     []string{"gguf"},
		TotalSize:   &size,
		Files:       []nostr.ModelFile{{Name: "model.gguf", Size: size, SHA256: hex.EncodeToString(sum[:])}},
		CreatedAt:   &ts,
	}, sk)
	if err != nil {
		t.Fatalf("CreateModelEvent: %v", err)
	}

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

	cmd := exec.Command(bin, "run", "acme/test-model", "--dry-run", "--dir", modelDir, "--relay", relayURL)
	out, err := cmd.CombinedOutput()
	t.Logf("run --dry-run output:\n%s", out)
	var doc map[string]any
	if err := json.Unmarshal(out, &doc); err != nil {
		t.Fatalf("stdout is not JSON: %v\n%s", err, out)
	}
	if doc["dryRun"] != true || doc["ok"] != true {
		t.Fatalf("expected ok/dryRun true, got %s", out)
	}
	if doc["modelDir"] != modelDir {
		t.Fatalf("expected modelDir %q, got %v", modelDir, doc["modelDir"])
	}
	if doc["cached"] != true {
		t.Fatalf("expected cached true (weights hash-match), got %v", doc["cached"])
	}
}

// startFakeRelay starts a minimal NIP-01 websocket relay that serves the
// given events for every REQ and accepts published events.
func startFakeRelay(t *testing.T, events ...*nostr.Event) string {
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
			switch typ {
			case "REQ":
				for _, e := range events {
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
				ok, _ := json.Marshal([]any{"OK", subID, true})
				if err := conn.WriteMessage(websocket.TextMessage, ok); err != nil {
					return
				}
			}
		}
	}))
	t.Cleanup(srv.Close)
	return "ws://" + strings.TrimPrefix(srv.URL, "http://") + "/"
}
