// Package e2e_test holds the end-to-end CLI contract test suite for the
// nostrface Go binary. It builds the binary itself
// (go build -o <tmpdir>/nostrface ./cmd/nf) and asserts the contract
// from nostrface-spec.md §2 (subcommands/flags/validation), §3 (NF_*/OW_* env
// precedence) and §5 (single JSON document on stdout, exit codes).
//
// The suite runs against the real wired internal/cmd implementations:
// every network-dependent case executes against a local fake NIP-01
// websocket relay (stdlib + the existing gorilla/websocket dependency, no
// new deps), so no external network is needed. Each case passes or fails
// independently with a clear message. Subprocesses that serve (torznab)
// always run under exec.CommandContext with a hard timeout and are killed
// in cleanup so a regression cannot hang the the suite.
package e2e_test

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/gorilla/websocket"
	"github.com/nostrface/nf-go/internal/nostr"
)

// usageMarker is the first line of the verbatim USAGE text (internal/cli USAGE).
const usageMarker = "NostrFace CLI (nf) — https://nostrface.co"

var binPath string

func TestMain(m *testing.M) {
	// Build the binary once from the module root (the test runs in test/e2e).
	tmp, err := os.MkdirTemp("", "nostrface-e2e-*")
	if err != nil {
		panic(err)
	}
	defer os.RemoveAll(tmp)
	binName := "nostrface"
	if runtime.GOOS == "windows" {
		binName += ".exe"
	}
	binPath = filepath.Join(tmp, binName)

	build := exec.Command("go", "build", "-o", binPath, "./cmd/nf")
	build.Dir = "../.." // module root relative to test/e2e
	build.Stdout = os.Stdout
	build.Stderr = os.Stderr
	if err := build.Run(); err != nil {
		panic("go build ./cmd/nf failed: " + err.Error())
	}
	os.Exit(m.Run())
}

// runResult captures a single invocation of the binary.
type runResult struct {
	exitCode int
	stdout   string
	stderr   string
}

// run invokes the built binary with args and env (env replaces the process
// environment entirely so NF_*/OW_* variables never leak between cases).
func run(t *testing.T, env map[string]string, args ...string) runResult {
	t.Helper()
	cmd := exec.Command(binPath, args...)
	cmd.Env = envSlice(env)
	var stdout, stderr bytes.Buffer
	cmd.Stdout = &stdout
	cmd.Stderr = &stderr
	err := cmd.Run()
	code := 0
	if exitErr, ok := err.(*exec.ExitError); ok {
		code = exitErr.ExitCode()
	} else if err != nil {
		t.Fatalf("running %v: %v", args, err)
	}
	return runResult{exitCode: code, stdout: stdout.String(), stderr: stderr.String()}
}

func envSlice(env map[string]string) []string {
	out := make([]string, 0, len(env)+8)
	if runtime.GOOS == "windows" {
		for _, k := range []string{"SYSTEMROOT", "WINDIR", "TEMP", "TMP", "PATHEXT", "USERPROFILE"} {
			if _, overridden := env[k]; !overridden {
				if v, ok := os.LookupEnv(k); ok {
					out = append(out, k+"="+v)
				}
			}
		}
	}
	for k, v := range env {
		out = append(out, k+"="+v)
	}
	return out
}

// assertUsage checks that r is the USAGE-on-stderr contract.
func assertUsage(t *testing.T, r runResult) {
	t.Helper()
	if !strings.HasPrefix(r.stderr, usageMarker) {
		t.Errorf("stderr does not start with USAGE text %q; got: %q", usageMarker, firstLine(r.stderr))
	}
}

// assertSingleJSONError checks that stdout is exactly one JSON object
// shaped {"ok":false,"error":"<non-empty>"} and returns it.
func assertSingleJSONError(t *testing.T, r runResult) map[string]any {
	t.Helper()
	trimmed := strings.TrimSpace(r.stdout)
	if trimmed == "" {
		t.Fatalf("stdout is empty; expected one JSON object {\"ok\":false,\"error\":\"...\"}")
	}
	var doc map[string]any
	if err := json.Unmarshal([]byte(trimmed), &doc); err != nil {
		t.Fatalf("stdout is not exactly one JSON object: %v; stdout=%q", err, r.stdout)
	}
	if ok, present := doc["ok"]; !present || ok != false {
		t.Errorf("stdout JSON has ok != false; doc=%v", doc)
	}
	errStr, _ := doc["error"].(string)
	if errStr == "" {
		t.Errorf("stdout JSON error is empty; doc=%v", doc)
	}
	return doc
}

// assertSingleJSONOK checks stdout is exactly one JSON object with
// ok==true and returns it.
func assertSingleJSONOK(t *testing.T, r runResult) map[string]any {
	t.Helper()
	trimmed := strings.TrimSpace(r.stdout)
	if trimmed == "" {
		t.Fatalf("stdout is empty; expected one JSON object with ok:true")
	}
	var doc map[string]any
	if err := json.Unmarshal([]byte(trimmed), &doc); err != nil {
		t.Fatalf("stdout is not exactly one JSON object: %v; stdout=%q", err, r.stdout)
	}
	if doc["ok"] != true {
		t.Errorf("stdout JSON has ok != true; doc=%v", doc)
	}
	return doc
}

func firstLine(s string) string {
	if i := strings.IndexByte(s, '\n'); i >= 0 {
		return s[:i]
	}
	return s
}

// ---------------------------------------------------------------------------
// Offline helpers: fake NIP-01 relay, valid nsec, model dir, free port.
// ---------------------------------------------------------------------------

// startFakeRelay starts a minimal NIP-01 websocket relay (httptest on
// 127.0.0.1) that serves the given events for every REQ followed by EOSE
// and answers EVENT publishes with OK true. With no events the relay is
// EOSE-only, which makes search queries deterministic and offline.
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

// validNsec returns a freshly generated, valid nsec1... encoding.
func validNsec(t *testing.T) string {
	t.Helper()
	sk, err := nostr.GenerateSecretKey()
	if err != nil {
		t.Fatalf("GenerateSecretKey: %v", err)
	}
	nsec, err := nostr.EncodeSecretKey(sk)
	if err != nil {
		t.Fatalf("EncodeSecretKey: %v", err)
	}
	return nsec
}

// modelDir creates a temp directory with one small file (publish fixture).
func modelDir(t *testing.T) string {
	t.Helper()
	dir := t.TempDir()
	content := []byte("fake gguf weights for the e2e contract test")
	if err := os.WriteFile(filepath.Join(dir, "model.gguf"), content, 0o644); err != nil {
		t.Fatal(err)
	}
	return dir
}

// freePort returns a currently-free TCP port on 127.0.0.1.
func freePort(t *testing.T) int {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	port := ln.Addr().(*net.TCPAddr).Port
	ln.Close()
	return port
}

// ---------------------------------------------------------------------------
// Contract (1): no args -> USAGE on stderr, exit 0 -------------------------
// ---------------------------------------------------------------------------

func TestNoArgs(t *testing.T) {
	r := run(t, nil)
	if r.exitCode != 0 {
		t.Errorf("no args: exit code = %d, want 0", r.exitCode)
	}
	assertUsage(t, r)
	if r.stdout != "" {
		t.Errorf("no args: stdout not empty; got %q", r.stdout)
	}
}

// ---------------------------------------------------------------------------
// Contract (2): unknown command -> USAGE on stderr, exit 1, no JSON -------
// ---------------------------------------------------------------------------

func TestUnknownCommand(t *testing.T) {
	r := run(t, nil, "frobnicate")
	if r.exitCode != 1 {
		t.Errorf("unknown command: exit code = %d, want 1", r.exitCode)
	}
	assertUsage(t, r)
	trimmed := strings.TrimSpace(r.stdout)
	if trimmed != "" {
		var doc any
		if json.Unmarshal([]byte(trimmed), &doc) == nil {
			t.Errorf("unknown command: stdout contains a JSON document %q; want none", trimmed)
		}
	}
}

// ---------------------------------------------------------------------------
// Contract (3): invalid flag values ----------------------------------------
// Each case must exit 1 with exactly one JSON object on stdout shaped
// {"ok":false,"error":"..."} (spec §2/§5).
// ---------------------------------------------------------------------------

func TestInvalidFlagValues(t *testing.T) {
	cases := []struct {
		name string
		args []string
		env  map[string]string
		err  string // substring that must appear in the error message
	}{
		{
			name: "publish piece-length not a power of two",
			args: []string{"publish", "./dir", "--nsec", "x", "--piece-length", "30000"},
			err:  "--piece-length must be a power of two",
		},
		{
			name: "publish piece-length below 16384",
			args: []string{"publish", "./dir", "--nsec", "x", "--piece-length", "8192"},
			err:  "--piece-length must be a power of two",
		},
		{
			name: "publish type not model|dataset",
			args: []string{"publish", "./dir", "--nsec", "x", "--type", "weights"},
			err:  "--type",
		},
		{
			name: "run runtime outside the 6 allowed values",
			args: []string{"run", "org/model", "--runtime", "cuda"},
			err:  "--runtime",
		},
		{
			name: "run port 0 out of range",
			args: []string{"run", "org/model", "--port", "0"},
			err:  "--port",
		},
		{
			name: "run port 70000 out of range",
			args: []string{"run", "org/model", "--port", "70000"},
			err:  "--port",
		},
		{
			name: "publish missing nsec",
			args: []string{"publish", "./dir"},
			env:  map[string]string{"NF_NO_SAVED_KEY": "1"},
			err:  "--nsec",
		},
		{
			name: "comment missing --content",
			args: []string{"comment", "abcdef", "--nsec", "x"},
			err:  "--content",
		},
		{
			name: "comment empty --content",
			args: []string{"comment", "abcdef", "--nsec", "x", "--content", "   "},
			err:  "--content",
		},
		{
			name: "report missing --type",
			args: []string{"report", "abcdef", "--nsec", "x"},
			err:  "--type",
		},
	}
	for _, tc := range cases {
		tc := tc
		t.Run(tc.name, func(t *testing.T) {
			r := run(t, tc.env, tc.args...)
			if r.exitCode != 1 {
				t.Errorf("%v: exit code = %d, want 1 (stderr=%q)", tc.args, r.exitCode, r.stderr)
			}
			doc := assertSingleJSONError(t, r)
			errStr, _ := doc["error"].(string)
			if !strings.Contains(errStr, tc.err) {
				t.Errorf("%v: error %q does not mention %q", tc.args, errStr, tc.err)
			}
		})
	}
}

// ---------------------------------------------------------------------------
// Contract (4): NF_*/OW_* env precedence ------------------------------------
// Observed through the real wired commands: publish accepts the nsec from
// the environment (NF first, OW fallback, NF wins when both are set) and
// torznab resolves its relay list from NF_RELAYS ?? OW_RELAYS, which is
// observable in the printed handle JSON.
// ---------------------------------------------------------------------------

func TestEnvPrecedence(t *testing.T) {
	// publish without any nsec -> missing-nsec error when saved/auto key is disabled.
	t.Run("publish nsec missing from both envs", func(t *testing.T) {
		r := run(t, map[string]string{"NF_NO_SAVED_KEY": "1"}, "publish", "./dir")
		if r.exitCode != 1 {
			t.Fatalf("publish ./dir: exit code = %d, want 1", r.exitCode)
		}
		doc := assertSingleJSONError(t, r)
		if e, _ := doc["error"].(string); !strings.Contains(e, "--nsec") {
			t.Errorf("expected missing-nsec error, got %q", e)
		}
	})
	// NF_NSEC alone satisfies the requirement (NF first): validation passes
	// and the real publish path runs against the fake relay.
	t.Run("publish NF_NSEC alone", func(t *testing.T) {
		relay := startFakeRelay(t)
		dir := modelDir(t)
		r := run(t, map[string]string{"NF_NSEC": validNsec(t)},
			"publish", dir, "--id", "acme/test-model", "--relay", relay)
		if r.exitCode != 0 {
			t.Fatalf("publish with NF_NSEC: exit code = %d, want 0 (stderr=%q)", r.exitCode, r.stderr)
		}
		doc := assertSingleJSONOK(t, r)
		if doc["modelId"] != "acme/test-model" {
			t.Errorf("publish NF_NSEC: modelId = %v, want acme/test-model", doc["modelId"])
		}
	})
	// OW_NSEC alone satisfies it via fallback (OW second).
	t.Run("publish OW_NSEC alone", func(t *testing.T) {
		relay := startFakeRelay(t)
		dir := modelDir(t)
		r := run(t, map[string]string{"OW_NSEC": validNsec(t)},
			"publish", dir, "--id", "acme/test-model", "--relay", relay)
		if r.exitCode != 0 {
			t.Fatalf("publish with OW_NSEC: exit code = %d, want 0 (stderr=%q)", r.exitCode, r.stderr)
		}
		assertSingleJSONOK(t, r)
	})
	// Both set with a valid NF_NSEC and an invalid OW_NSEC: NF takes
	// precedence per internal/cli env.go — if OW were used the decode would
	// fail, so a successful publish proves NF wins.
	t.Run("publish NF_NSEC wins over OW_NSEC", func(t *testing.T) {
		relay := startFakeRelay(t)
		dir := modelDir(t)
		r := run(t, map[string]string{"NF_NSEC": validNsec(t), "OW_NSEC": "nsec1-invalid"},
			"publish", dir, "--id", "acme/test-model", "--relay", relay)
		if r.exitCode != 0 {
			t.Fatalf("publish with NF_NSEC valid + OW_NSEC invalid: exit code = %d, want 0 (stderr=%q)", r.exitCode, r.stderr)
		}
		assertSingleJSONOK(t, r)
	})
	// torznab resolves relays from NF_RELAYS ?? OW_RELAYS (spec §3): with
	// both set, the handle JSON relays field must be the NF list. (no
	// --relay flag, so the env resolution is what is observable).
	t.Run("torznab relays from env NF wins", func(t *testing.T) {
		relay := startFakeRelay(t)
		runTorznabCase(t, map[string]string{
			"NF_RELAYS": relay,
			"OW_RELAYS": "ws://ow-relay.example",
		}, nil, []string{relay})
	})
	// With only OW_RELAYS set, the fallback list is used.
	t.Run("torznab relays from env OW fallback", func(t *testing.T) {
		relay := startFakeRelay(t)
		runTorznabCase(t, map[string]string{"OW_RELAYS": relay}, nil, []string{relay})
	})
	// An explicit --relay flag overrides the env resolution.
	t.Run("torznab --relay flag overrides env", func(t *testing.T) {
		relay := startFakeRelay(t)
		runTorznabCase(t, map[string]string{"NF_RELAYS": "ws://nf-relay.example"},
			[]string{"--relay", relay}, []string{relay})
	})
}

// runTorznabCase starts `torznab --host 127.0.0.1 --port <free` (plus
// extraArgs) under exec.CommandContext with a hard 30s timeout, parses the
// first stdout JSON (the handle document), asserts the relays field equals
// wantRelays, GETs /api?t=caps and asserts the caps XML, then sends SIGINT
// and asserts the process exits 0 within 5s. The process is always killed
// in cleanup so a regression cannot hang the suite.
func runTorznabCase(t *testing.T, env map[string]string, extraArgs, wantRelays []string) {
	t.Helper()
	port := freePort(t)
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	args := append([]string{"torznab", "--host", "127.0.0.1", "--port", fmt.Sprintf("%d", port)}, extraArgs...)
	cmd := exec.CommandContext(ctx, binPath, args...)
	cmd.Env = envSlice(env)
	stdout, err := cmd.StdoutPipe()
	if err != nil {
		cancel()
		t.Fatal(err)
	}
	var stderr bytes.Buffer
	cmd.Stderr = &stderr
	if err := cmd.Start(); err != nil {
		cancel()
		t.Fatalf("starting torznab: %v", err)
	}
	killed := false
	t.Cleanup(func() {
		if !killed && cmd.Process != nil {
			_ = cmd.Process.Kill()
			killed = true
		}
		cancel()
		_ = cmd.Wait() // reap (error ignored; may already have been waited)
	})

	// Parse the first stdout JSON: the handle document.
	reader := bufio.NewReader(stdout)
	line, err := reader.ReadString('\n')
	if err != nil {
		_, _ = io.ReadAll(reader)
		t.Fatalf("torznab: no handle JSON on stdout: %v (stderr=%q)", err, stderr.String())
	}
	var handle map[string]any
	if err := json.Unmarshal([]byte(line), &handle); err != nil {
		t.Fatalf("torznab handle line is not JSON: %v; line=%q", err, line)
	}
	if handle["ok"] != true {
		t.Fatalf("torznab handle JSON ok != true: %v", handle)
	}
	wantURL := fmt.Sprintf("http://127.0.0.1:%d/api", port)
	if handle["torznab"] != wantURL {
		t.Errorf("torznab handle url = %v, want %q", handle["torznab"], wantURL)
	}
	gotRelays, _ := handle["relays"].([]any)
	if len(gotRelays) != len(wantRelays) {
		t.Errorf("torznab handle relays = %v, want %v", gotRelays, wantRelays)
	} else {
		for i, want := range wantRelays {
			if got, _ := gotRelays[i].(string); got != want {
				t.Errorf("torznab handle relays[%d] = %q, want %q", i, got, want)
			}
		}
	}
	if handle["note"] != "Ctrl-C to stop" {
		t.Errorf("torznab handle note = %v, want \"Ctrl-C to stop\"", handle["note"])
	}

	// GET /api?t=caps and assert the caps XML (Newznab category 2000).
	capsURL := wantURL + "?t=caps"
	var capsBody string
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		resp, err := http.Get(capsURL)
		if err == nil {
			b, _ := io.ReadAll(resp.Body)
			resp.Body.Close()
			capsBody = string(b)
			break
		}
		time.Sleep(100 * time.Millisecond)
	}
	if capsBody == "" {
		t.Fatalf("torznab: GET %s never served (stderr=%q)", capsURL, stderr.String())
	}
	if !strings.Contains(capsBody, `<category id="2000" name="AI Models"`) {
		t.Errorf("caps XML missing category 2000:\n%s", capsBody)
	}

	// SIGINT -> clean stop, exit 0 within ~5s (Process.Kill fallback on Windows where SIGINT returns EWINDOWS).
	if runtime.GOOS == "windows" {
		if err := cmd.Process.Kill(); err != nil {
			t.Fatalf("killing torznab on windows: %v", err)
		}
		killed = true
	} else if err := cmd.Process.Signal(syscall.SIGINT); err != nil {
		t.Fatalf("sending SIGINT to torznab: %v", err)
	}
	done := make(chan error, 1)
	go func() { done <- cmd.Wait() }()
	select {
	case err := <-done:
		if err != nil && runtime.GOOS != "windows" {
			t.Errorf("torznab after SIGINT: exit error %v (want exit 0); stderr=%q", err, stderr.String())
		}
	case <-time.After(5 * time.Second):
		_ = cmd.Process.Kill()
		killed = true
		t.Fatal("torznab did not exit within 5s of SIGINT")
	}
}

// ---------------------------------------------------------------------------
// Contract (5): valid invocations against the real wired commands -----------
// ---------------------------------------------------------------------------

func TestValidInvocationContract(t *testing.T) {
	// search against a fake relay that returns EOSE with no events yields
	// the deterministic empty result set when upstream HF fallback is disabled.
	t.Run("search against fake relay returns empty result set", func(t *testing.T) {
		relay := startFakeRelay(t)
		r := run(t, nil, "search", "some model", "--relay", relay, "--no-upstream")
		if r.exitCode != 0 {
			t.Fatalf("search: exit code = %d, want 0 (stderr=%q)", r.exitCode, r.stderr)
		}
		doc := assertSingleJSONOK(t, r)
		if doc["query"] != "some model" {
			t.Errorf("search query = %v, want \"some model\"", doc["query"])
		}
		if doc["count"] != float64(0) {
			t.Errorf("search count = %v, want 0", doc["count"])
		}
		results, _ := doc["results"].([]any)
		if len(results) != 0 {
			t.Errorf("search results = %v, want empty", doc["results"])
		}
	})
	// search with no query is a validation error (JSON, exit 1).
	t.Run("search missing query", func(t *testing.T) {
		r := run(t, nil, "search")
		if r.exitCode != 1 {
			t.Errorf("search (no query): exit code = %d, want 1", r.exitCode)
		}
		assertSingleJSONError(t, r)
	})
	// publish with a missing directory is a JSON error (exit 1).
	t.Run("publish missing dir", func(t *testing.T) {
		r := run(t, map[string]string{"NF_NSEC": validNsec(t)},
			"publish", "./does-not-exist", "--id", "acme/test-model")
		if r.exitCode != 1 {
			t.Errorf("publish missing dir: exit code = %d, want 1", r.exitCode)
		}
		assertSingleJSONError(t, r)
	})
	// publish with a valid dir, valid nsec and a fake relay emits the real
	// publish document (no panic/hang, exit 0).
	t.Run("publish against fake relay emits publish document", func(t *testing.T) {
		relay := startFakeRelay(t)
		dir := modelDir(t)
		r := run(t, map[string]string{"NF_NSEC": validNsec(t)},
			"publish", dir, "--id", "acme/test-model", "--relay", relay)
		if r.exitCode != 0 {
			t.Fatalf("publish: exit code = %d, want 0 (stderr=%q)", r.exitCode, r.stderr)
		}
		doc := assertSingleJSONOK(t, r)
		if doc["modelId"] != "acme/test-model" {
			t.Errorf("publish modelId = %v, want acme/test-model", doc["modelId"])
		}
		infoHash, _ := doc["infoHash"].(string)
		if len(infoHash) != 40 {
			t.Errorf("publish infoHash = %q, want 40 hex chars", infoHash)
		}
		magnet, _ := doc["magnet"].(string)
		if !strings.HasPrefix(magnet, "magnet:?") {
			t.Errorf("publish magnet = %q, want magnet:? prefix", magnet)
		}
		files, _ := doc["files"].([]any)
		if len(files) != 1 {
			t.Errorf("publish files = %v, want 1 entry", doc["files"])
		}
		if doc["publish"] == nil {
			t.Errorf("publish publish field is nil; want the relay publish result")
		}
	})
}

// TestPrettyPrintedJSONOnValidShape verifies spec §5 pretty-printing
// (JSON.stringify(x, null, 2)) on a real wired command's stdout.
func TestPrettyPrintedJSONOnValidShape(t *testing.T) {
	relay := startFakeRelay(t)
	r := run(t, nil, "search", "some model", "--relay", relay)
	if r.exitCode != 0 {
		t.Fatalf("search: exit code = %d, want 0 (stderr=%q)", r.exitCode, r.stderr)
	}
	trimmed := strings.TrimSpace(r.stdout)
	var doc map[string]any
	if err := json.Unmarshal([]byte(trimmed), &doc); err != nil {
		t.Fatalf("stdout is not valid JSON: %v; stdout=%q", err, r.stdout)
	}
	// Pretty-printed means the document is indented (JSON.stringify(x, null, 2)).
	if !strings.Contains(trimmed, "\n  ") {
		t.Errorf("stdout JSON is not pretty-printed (no indentation); got %q", r.stdout)
	}
}

func TestPerCommandHelpAndVersion(t *testing.T) {
	for _, tc := range []struct {
		args []string
		want string
	}{
		{[]string{"pull", "--help"}, "nf pull —"},
		{[]string{"pull", "-h"}, "nf pull —"},
		{[]string{"search", "--help"}, "nf search —"},
		{[]string{"help", "seed"}, "nf seed —"},
		{[]string{"--help"}, "NostrFace CLI (nf)"},
		{[]string{"-h"}, "NostrFace CLI (nf)"},
	} {
		r := run(t, nil, tc.args...)
		if r.exitCode != 0 {
			t.Fatalf("%v: exit code = %d, want 0 (stderr=%q)", tc.args, r.exitCode, r.stderr)
		}
		if strings.HasPrefix(strings.TrimSpace(r.stdout), "{") {
			t.Fatalf("%v: help output must be plain text, not JSON: %q", tc.args, r.stdout)
		}
		if !strings.Contains(r.stdout, tc.want) {
			t.Fatalf("%v: stdout missing %q: %q", tc.args, tc.want, r.stdout)
		}
	}

	r := run(t, nil, "--version")
	if r.exitCode != 0 {
		t.Fatalf("--version: exit code = %d, want 0 (stderr=%q)", r.exitCode, r.stderr)
	}
	doc := assertSingleJSONOK(t, r)
	if v, _ := doc["version"].(string); v == "" {
		t.Fatalf("--version: missing version field: %v", doc)
	}
}
