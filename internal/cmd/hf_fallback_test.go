package cmd

import (
	"bytes"
	"crypto/sha1"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/nostrface/nf-go/internal/nostr"
)

func gitBlobOidBytes(b []byte) string {
	h := sha1.New()
	fmt.Fprintf(h, "blob %d\x00", len(b))
	h.Write(b)
	return hex.EncodeToString(h.Sum(nil))
}

func sha256Bytes(b []byte) string {
	sum := sha256.Sum256(b)
	return hex.EncodeToString(sum[:])
}

func installMockHFTransport(t *testing.T, handler func(*http.Request) (*http.Response, error)) {
	t.Helper()
	prev := testHFHTTPClient
	testHFHTTPClient = &http.Client{Transport: roundTripFunc(handler)}
	t.Cleanup(func() { testHFHTTPClient = prev })
}

func jsonHTTPResp(status int, payload any) *http.Response {
	raw, _ := json.Marshal(payload)
	hdr := make(http.Header)
	hdr.Set("Content-Type", "application/json")
	return &http.Response{
		StatusCode: status,
		Header:     hdr,
		Body:       io.NopCloser(bytes.NewReader(raw)),
	}
}

func bytesHTTPResp(status int, data []byte) *http.Response {
	hdr := make(http.Header)
	hdr.Set("Content-Type", "application/octet-stream")
	return &http.Response{
		StatusCode:    status,
		Header:        hdr,
		ContentLength: int64(len(data)),
		Body:          io.NopCloser(bytes.NewReader(data)),
	}
}

func TestHFFallbackAcrossSubcommandsAndUI(t *testing.T) {
	t.Setenv("NF_RELAYS", "")
	t.Setenv("OW_RELAYS", "")
	t.Setenv("NF_NO_UPSTREAM", "")

	rev := strings.Repeat("d", 40)
	ggufBytes := []byte("fake-gguf-weights-payload-for-unarchived-hf-repo")
	ggufSHA := sha256Bytes(ggufBytes)
	ggufGitOid := strings.Repeat("1", 40)

	cfgBytes := []byte(`{"architectures":["LlamaForCausalLM"],"model_type":"llama"}`)
	cfgGitOid := gitBlobOidBytes(cfgBytes)

	repoPayload := map[string]any{
		"id":           "acme/unarchived-gguf",
		"modelId":      "acme/unarchived-gguf",
		"sha":          rev,
		"pipeline_tag": "text-generation",
		"tags":         []string{"gguf", "license:apache-2.0"},
		"config":       map[string]any{"architectures": []string{"LlamaForCausalLM"}},
		"siblings": []any{
			map[string]any{"rfilename": "config.json", "size": len(cfgBytes)},
			map[string]any{"rfilename": "model-Q4_K_M.gguf", "size": len(ggufBytes)},
		},
	}
	treePayload := []any{
		map[string]any{
			"type": "file",
			"path": "config.json",
			"size": len(cfgBytes),
			"oid":  cfgGitOid,
		},
		map[string]any{
			"type": "file",
			"path": "model-Q4_K_M.gguf",
			"size": len(ggufBytes),
			"oid":  ggufGitOid,
			"lfs": map[string]any{
				"oid":  "sha256:" + ggufSHA,
				"size": len(ggufBytes),
			},
		},
	}
	commitsPayload := []any{
		map[string]any{
			"id":        rev,
			"title":     "Upload GGUF weights",
			"createdAt": "2026-12-19T12:00:00Z",
		},
	}

	var serveTamperedConfig bool
	installMockHFTransport(t, func(req *http.Request) (*http.Response, error) {
		p := req.URL.Path
		switch {
		case p == "/api/models" && strings.Contains(req.URL.RawQuery, "search="):
			return jsonHTTPResp(http.StatusOK, []any{repoPayload}), nil
		case p == "/api/models/acme/unarchived-gguf":
			return jsonHTTPResp(http.StatusOK, repoPayload), nil
		case p == "/api/models/acme/unarchived-gguf/tree/"+rev:
			return jsonHTTPResp(http.StatusOK, treePayload), nil
		case p == "/api/models/acme/unarchived-gguf/commits/main":
			return jsonHTTPResp(http.StatusOK, commitsPayload), nil
		case p == "/acme/unarchived-gguf/resolve/"+rev+"/model-Q4_K_M.gguf":
			return bytesHTTPResp(http.StatusOK, ggufBytes), nil
		case p == "/acme/unarchived-gguf/resolve/"+rev+"/config.json":
			if serveTamperedConfig {
				bad := append([]byte(nil), cfgBytes...)
				bad[0] = 'X' // same byte length, wrong Git blob SHA-1!
				return bytesHTTPResp(http.StatusOK, bad), nil
			}
			return bytesHTTPResp(http.StatusOK, cfgBytes), nil
		default:
			return jsonHTTPResp(http.StatusNotFound, map[string]any{"error": "not found"}), nil
		}
	})

	// 1. `nf info` falls back to Hugging Face when relays are empty
	code, err, infoOut := runHookCmd(t, "info", "acme/unarchived-gguf", "--relays", "")
	if err != nil || code != 0 {
		t.Fatalf("info fallback failed: code=%d err=%v out=%s", code, err, infoOut)
	}
	infoDoc := decodeOut(t, infoOut)
	if infoDoc["ok"] != true || infoDoc["archived"] != false || infoDoc["source"] != "huggingface.co" || infoDoc["revision"] != rev {
		t.Fatalf("unexpected info output: %s", infoOut)
	}

	// `--no-upstream` disables fallback and returns exit 1
	codeNoUp, errNoUp, noUpOut := runHookCmd(t, "info", "acme/unarchived-gguf", "--relays", "", "--no-upstream")
	if errNoUp != nil || codeNoUp != 1 || !strings.Contains(noUpOut, "no kind-2003 event found") {
		t.Fatalf("expected --no-upstream to skip HF fallback: code=%d err=%v out=%s", codeNoUp, errNoUp, noUpOut)
	}

	// 2. `nf search` falls back to Hugging Face when relays return 0 hits
	code, err, searchOut := runHookCmd(t, "search", "unarchived-gguf", "--relays", "")
	if err != nil || code != 0 {
		t.Fatalf("search fallback failed: code=%d err=%v out=%s", code, err, searchOut)
	}
	searchDoc := decodeOut(t, searchOut)
	if searchDoc["count"] != float64(1) {
		t.Fatalf("expected 1 HF search hit, got %s", searchOut)
	}

	// 3. `nf revisions` falls back to Hugging Face commits API
	code, err, revOut := runHookCmd(t, "revisions", "acme/unarchived-gguf", "--relays", "")
	if err != nil || code != 0 {
		t.Fatalf("revisions fallback failed: code=%d err=%v out=%s", code, err, revOut)
	}
	revDoc := decodeOut(t, revOut)
	if revDoc["ok"] != true || revDoc["archived"] != false || revDoc["total"] != float64(1) {
		t.Fatalf("unexpected revisions fallback output: %s", revOut)
	}

	// 4. `nf run --dry-run` plans local runtime directly from unarchived HF repo
	runDir := t.TempDir()
	code, err, runOut := runHookCmd(t, "run", "acme/unarchived-gguf", "--dir", runDir, "--dry-run", "--relays", "")
	if err != nil || code != 0 {
		t.Fatalf("run --dry-run fallback failed: code=%d err=%v out=%s", code, err, runOut)
	}
	runDoc := decodeOut(t, runOut)
	if runDoc["ok"] != true || runDoc["dryRun"] != true || runDoc["formatKind"] != "gguf" {
		t.Fatalf("unexpected run --dry-run output: %s", runOut)
	}

	// 5. Tampered non-LFS file (wrong Git blob SHA-1) is rejected and deleted!
	serveTamperedConfig = true
	badPullDir := t.TempDir()
	codeBad, errBad, badOut := runHookCmd(t, "pull", "acme/unarchived-gguf", "--dir", badPullDir, "--no-p2p", "--relays", "")
	if errBad != nil || codeBad != 1 {
		t.Fatalf("expected tampered non-LFS pull to exit 1, got code=%d err=%v out=%s", codeBad, errBad, badOut)
	}
	if _, statErr := os.Stat(filepath.Join(badPullDir, "config.json")); !os.IsNotExist(statErr) {
		t.Fatalf("tampered non-LFS file must not remain on disk")
	}
	serveTamperedConfig = false

	// 6. `nf pull --publish` downloads LFS + non-LFS files, verifies both, packs BEP-47/52 torrent, and signs kind:2003 event!
	nsec, _ := testNsec(t)
	var publishedEvents []*nostr.Event
	prevPubHook := testPublishPoolHook
	testPublishPoolHook = func(relays []string, ev *nostr.Event) (nostr.PublishResult, error) {
		publishedEvents = append(publishedEvents, ev)
		return nostr.PublishResult{Accepted: true, AcceptedBy: relays}, nil
	}
	t.Cleanup(func() { testPublishPoolHook = prevPubHook })

	pullDir := filepath.Join(t.TempDir(), "unarchived-gguf")
	code, err, pullOut := runHookCmd(
		t,
		"pull",
		"acme/unarchived-gguf",
		"--dir", pullDir,
		"--no-p2p",
		"--publish",
		"--nsec", nsec,
		"--no-default-trackers",
		"--relays", "",
	)
	if err != nil || code != 0 {
		t.Fatalf("pull --publish failed: code=%d err=%v out=%s", code, err, pullOut)
	}
	pullDoc := decodeOut(t, pullOut)
	if pullDoc["ok"] != true || pullDoc["archived"] != true || pullDoc["source"] != "huggingface.co" {
		t.Fatalf("unexpected pull --publish output: %s", pullOut)
	}
	if ih := asString(pullDoc["infoHash"]); len(ih) != 40 {
		t.Fatalf("expected 40-hex infoHash after --publish packing, got %q", ih)
	}
	evRaw, _ := json.Marshal(pullDoc["event"])
	var signedEv nostr.Event
	if err := json.Unmarshal(evRaw, &signedEv); err != nil || !nostr.VerifyEvent(&signedEv) {
		t.Fatalf("expected valid signed kind:2003 event on pull --publish: err=%v out=%s", err, pullOut)
	}
	parsedEv, err := nostr.ParseModelEvent(&signedEv)
	if err != nil || parsedEv.Revision != rev || len(parsedEv.Files) != 2 {
		t.Fatalf("unexpected parsed published event: err=%v ev=%+v", err, parsedEv)
	}
	_ = publishedEvents

	// 7. `nf ui` `/api/local/hf-search` and `/api/local/slices` work seamlessly on unarchived HF repos
	_, srv, _ := newTestUIAndProxy(t, nil)
	hfSearchRec := doUIReq(t, srv, http.MethodGet, "/api/local/hf-search?q=unarchived-gguf", "", nil, nil)
	if hfSearchRec.Code != http.StatusOK {
		t.Fatalf("GET /api/local/hf-search status=%d body=%s", hfSearchRec.Code, hfSearchRec.Body.String())
	}
	hfSearchBody := decodeBodyMap(t, hfSearchRec)
	if asInt64(hfSearchBody["count"]) != 1 {
		t.Fatalf("expected 1 item from /api/local/hf-search, got %+v", hfSearchBody)
	}

	slicesRec := doUIReq(t, srv, http.MethodGet, "/api/local/slices?id=acme%2Funarchived-gguf", "", nil, nil)
	if slicesRec.Code != http.StatusOK {
		t.Fatalf("GET /api/local/slices status=%d body=%s", slicesRec.Code, slicesRec.Body.String())
	}
	slicesBody := decodeBodyMap(t, slicesRec)
	if slicesBody["source"] != "hf" || slicesBody["archived"] != false {
		t.Fatalf("expected hf unarchived slice metadata, got %+v", slicesBody)
	}
}
