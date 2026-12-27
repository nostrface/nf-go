package cmd

import (
	"context"
	"encoding/hex"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/nostrface/nf-go/internal/cli"
	"github.com/nostrface/nf-go/internal/download"
	"github.com/nostrface/nf-go/internal/hfproxy"
	"github.com/nostrface/nf-go/internal/nostr"
)

func makeSignedModelEvent(t *testing.T, sk []byte, createdAt int64, modelID, infoHash string, extraTags ...[]string) *nostr.Event {
	t.Helper()
	pk, err := nostr.PublicKey(sk)
	if err != nil {
		t.Fatalf("PublicKey: %v", err)
	}
	tags := [][]string{
		{"title", "Security Test Model"},
		{"d", modelID},
		{"x", infoHash},
	}
	tags = append(tags, extraTags...)
	ev, err := nostr.SignEvent(nostr.EventTemplate{
		Kind:      nostr.ModelEventKind,
		CreatedAt: createdAt,
		Tags:      tags,
		Content:   "",
	}, hex.EncodeToString(pk), sk)
	if err != nil {
		t.Fatalf("SignEvent: %v", err)
	}
	return ev
}

func TestSecurityAudit_RejectsNonHexInfoHashAndFutureTimestamp(t *testing.T) {
	sk, err := nostr.GenerateSecretKey()
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now().Unix()

	// H-2: traversal infohash must be rejected at parse time
	badHash := makeSignedModelEvent(t, sk, now, "evil/traversal", "../../etc/passwd")
	if _, err := nostr.ParseModelEvent(badHash); err == nil {
		t.Fatal("expected ParseModelEvent to reject non-hex infohash x=../../etc/passwd")
	}

	// H-1: far-future created_at must be rejected at parse time
	validHash := strings.Repeat("aa", 20)
	future := makeSignedModelEvent(t, sk, 4102444800, "evil/future", validHash)
	if _, err := nostr.ParseModelEvent(future); err == nil {
		t.Fatal("expected ParseModelEvent to reject far-future created_at")
	}

	// Valid event parses cleanly
	good := makeSignedModelEvent(t, sk, now, "good/model", validHash)
	p, err := nostr.ParseModelEvent(good)
	if err != nil || p.InfoHashHex != validHash {
		t.Fatalf("expected valid event to parse, got err=%v", err)
	}

	// Path traversal d-tag must be rejected
	badD := makeSignedModelEvent(t, sk, now, "../etc", validHash)
	if _, err := nostr.ParseModelEvent(badD); err == nil {
		t.Fatal("expected ParseModelEvent to reject traversal d-tag ../etc")
	}

	// Path traversal upstream URL is stripped to empty string
	if got := nostr.SanitizeUpstreamURL("https://huggingface.co/../etc"); got != "" {
		t.Fatalf("expected SanitizeUpstreamURL to strip traversal URL, got %q", got)
	}
	if got := nostr.SanitizeUpstreamURL("https://huggingface.co/Qwen/Qwen3-0.6B-FP8"); got == "" {
		t.Fatal("expected clean HF upstream URL to be preserved")
	}
}

func TestSecurityAudit_NpubAuthorNormalization(t *testing.T) {
	sk, err := nostr.GenerateSecretKey()
	if err != nil {
		t.Fatal(err)
	}
	pk, err := nostr.PublicKey(sk)
	if err != nil {
		t.Fatal(err)
	}
	pkHex := strings.ToLower(hex.EncodeToString(pk))
	npub, err := nostr.EncodePublicKey(pk)
	if err != nil {
		t.Fatal(err)
	}

	// L-4: normalizePubkey must convert npub1... to lowercase 64-hex
	got, err := normalizePubkey(npub)
	if err != nil {
		t.Fatalf("normalizePubkey(%s): %v", npub, err)
	}
	if got != pkHex {
		t.Fatalf("normalizePubkey(%s) = %q, want %q", npub, got, pkHex)
	}

	ev := makeSignedModelEvent(t, sk, time.Now().Unix(), "org/repo", strings.Repeat("bb", 20))
	p, err := nostr.ParseModelEvent(ev)
	if err != nil {
		t.Fatal(err)
	}
	sel, _, err := selectModelEvent([]*nostr.ParsedModelEvent{p}, "org/repo", "", []string{npub})
	if err != nil || sel == nil || sel.Event.ID != ev.ID {
		t.Fatalf("selectModelEvent with --author npub failed: sel=%v err=%v", sel, err)
	}

	// Also verify hfproxy.SelectProxyEvent honors npub1...
	psel := hfproxy.SelectProxyEvent([]*nostr.ParsedModelEvent{p}, nostr.ModelTypeModel, "org/repo", "", []string{npub})
	if psel == nil || psel.Event.ID != ev.ID {
		t.Fatalf("SelectProxyEvent with npub author failed: %v", psel)
	}
}

func TestSecurityAudit_SafeJoinBlocksEmptyDotAndWindowsDrive(t *testing.T) {
	dir := t.TempDir()
	for _, bad := range []string{"", ".", "./", "..", "../escape", "C:evil.pth", `C:\evil.pth`, `a\b`, "a\x00b"} {
		if p, ok := download.SafeJoin(dir, bad); ok {
			t.Fatalf("SafeJoin(%q, %q) unexpectedly succeeded: %q", dir, bad, p)
		}
	}
}

func TestSecurityAudit_ProxyRefusesUnhashedAndCrossSiteOrigin(t *testing.T) {
	sk, err := nostr.GenerateSecretKey()
	if err != nil {
		t.Fatal(err)
	}
	ev := makeSignedModelEvent(
		t, sk, time.Now().Unix(), "acme/nohash", strings.Repeat("cc", 20),
		[]string{"file", "weights.gguf", "10"},
		[]string{"webseed", "https://example.invalid/ws/"},
	)
	p, err := nostr.ParseModelEvent(ev)
	if err != nil {
		t.Fatal(err)
	}

	srv, err := hfproxy.NewServer(hfproxy.Options{
		Host:             "127.0.0.1",
		CacheDir:         t.TempDir(),
		UpstreamFallback: false,
		LoadEvents: func(context.Context) ([]*nostr.ParsedModelEvent, error) {
			return []*nostr.ParsedModelEvent{p}, nil
		},
	})
	if err != nil {
		t.Fatal(err)
	}

	// Cross-site Origin must be rejected with 403
	req := httptest.NewRequest(http.MethodGet, "http://127.0.0.1:8765/health", nil)
	req.Host = "127.0.0.1:8765"
	req.Header.Set("Origin", "https://evil.example")
	rec := httptest.NewRecorder()
	srv.ServeHTTP(rec, req)
	if rec.Code != http.StatusForbidden {
		t.Fatalf("expected 403 for cross-site Origin, got %d", rec.Code)
	}

	// Unhashed file must be refused (never served on size-only match)
	req2 := httptest.NewRequest(http.MethodGet, "http://127.0.0.1:8765/acme/nohash/resolve/main/weights.gguf", nil)
	req2.Host = "127.0.0.1:8765"
	rec2 := httptest.NewRecorder()
	srv.ServeHTTP(rec2, req2)
	if rec2.Code == http.StatusOK {
		t.Fatalf("expected unhashed file to be refused, got 200")
	}
	if !strings.Contains(rec2.Body.String(), "SHA-256") {
		t.Fatalf("expected SHA-256 refusal message, got: %s", rec2.Body.String())
	}
}

func TestSecurityAudit_VerifyFailsClosedOnNoHash(t *testing.T) {
	sk, err := nostr.GenerateSecretKey()
	if err != nil {
		t.Fatal(err)
	}
	ev := makeSignedModelEvent(
		t, sk, time.Now().Unix(), "acme/nohash", strings.Repeat("dd", 20),
		[]string{"file", "weights.gguf", "5"},
	)
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "weights.gguf"), []byte("hello"), 0o644); err != nil {
		t.Fatal(err)
	}
	evBytes, err := json.Marshal(ev)
	if err != nil {
		t.Fatal(err)
	}
	evPath := filepath.Join(dir, "event.json")
	if err := os.WriteFile(evPath, evBytes, 0o644); err != nil {
		t.Fatal(err)
	}

	code, err := runVerify(&cli.ParsedArgs{
		Flags: map[string][]string{
			"event-file": {evPath},
			"dir":        {dir},
		},
	})
	if err != nil {
		t.Fatalf("runVerify err: %v", err)
	}
	if code != 1 {
		t.Fatalf("expected runVerify exit 1 on noHashPublished, got %d", code)
	}
}
