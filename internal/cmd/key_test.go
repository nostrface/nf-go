package cmd

import (
	"bytes"
	"crypto/aes"
	"crypto/cipher"
	"crypto/ecdh"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/nostrface/nf-go/internal/cli"
	"github.com/nostrface/nf-go/internal/nostr"
)

func isolatedKeyEnv(t *testing.T) string {
	t.Helper()
	dir := t.TempDir()
	t.Setenv("NF_CONFIG_DIR", dir)
	t.Setenv("NF_NSEC", "")
	t.Setenv("OW_NSEC", "")
	t.Setenv("NF_NO_SAVED_KEY", "")
	t.Setenv("NF_NO_BROWSER", "")
	t.Setenv("SSH_CONNECTION", "")
	t.Setenv("SSH_TTY", "")
	t.Setenv("SSH_CLIENT", "")
	return dir
}

func makeTestKeyPair(t *testing.T) (sk []byte, nsec string, npub string, pubHex string) {
	t.Helper()
	var err error
	sk, err = generateSecretKey()
	if err != nil {
		t.Fatalf("generateSecretKey: %v", err)
	}
	nsec, err = nostr.EncodeSecretKey(sk)
	if err != nil {
		t.Fatalf("EncodeSecretKey: %v", err)
	}
	pk, err := nostr.PublicKey(sk)
	if err != nil {
		t.Fatalf("PublicKey: %v", err)
	}
	pubHex = strings.ToLower(hex.EncodeToString(pk))
	npub, err = nostr.EncodePublicKey(pk)
	if err != nil {
		t.Fatalf("EncodePublicKey: %v", err)
	}
	return sk, nsec, npub, pubHex
}

func TestResolveNsecPriority(t *testing.T) {
	cfgDir := isolatedKeyEnv(t)

	_, nsecFlag, npubFlag, _ := makeTestKeyPair(t)
	_, nsecFile, npubFile, _ := makeTestKeyPair(t)
	_, nsecNFEnv, npubNFEnv, _ := makeTestKeyPair(t)
	_, nsecOWEnv, npubOWEnv, _ := makeTestKeyPair(t)
	_, nsecNkey, npubNkey, _ := makeTestKeyPair(t)
	_, nsecLegacy, npubLegacy, _ := makeTestKeyPair(t)

	// 0. Empty config -> (nil, nil)
	rk, err := ResolveNsec("", "")
	if err != nil || rk != nil {
		t.Fatalf("empty ResolveNsec = (%v, %v), want (nil, nil)", rk, err)
	}

	// 5. Legacy publisher.key
	legacyPath := filepath.Join(cfgDir, "publisher.key")
	if err := os.WriteFile(legacyPath, []byte(nsecLegacy+"\n"), 0o600); err != nil {
		t.Fatalf("write legacy key: %v", err)
	}
	rk, err = ResolveNsec("", "")
	if err != nil || rk == nil || rk.Npub != npubLegacy || rk.Source != "publisher.key" || rk.Path != legacyPath {
		t.Fatalf("legacy fallback = (%+v, %v), want %s", rk, err, npubLegacy)
	}

	// 4. Saved nkey beats publisher.key
	nkeyPath := filepath.Join(cfgDir, "nkey")
	if err := os.WriteFile(nkeyPath, []byte(nsecNkey+"\n"), 0o600); err != nil {
		t.Fatalf("write nkey: %v", err)
	}
	rk, err = ResolveNsec("", "")
	if err != nil || rk == nil || rk.Npub != npubNkey || rk.Source != "nkey" || rk.Path != nkeyPath {
		t.Fatalf("nkey priority = (%+v, %v), want %s", rk, err, npubNkey)
	}

	// NF_NO_SAVED_KEY=1 skips saved keys
	t.Setenv("NF_NO_SAVED_KEY", "1")
	rk, err = ResolveNsec("", "")
	if err != nil || rk != nil {
		t.Fatalf("NF_NO_SAVED_KEY=1 should skip saved keys, got (%+v, %v)", rk, err)
	}
	t.Setenv("NF_NO_SAVED_KEY", "")

	// 3b. OW_NSEC beats saved nkey when NF_NSEC is unset
	os.Unsetenv("NF_NSEC")
	t.Setenv("OW_NSEC", nsecOWEnv)
	rk, err = ResolveNsec("", "")
	if err != nil || rk == nil || rk.Npub != npubOWEnv || rk.Source != "env:OW_NSEC" {
		t.Fatalf("OW_NSEC priority = (%+v, %v), want %s", rk, err, npubOWEnv)
	}

	// 3a. NF_NSEC beats OW_NSEC
	t.Setenv("NF_NSEC", nsecNFEnv)
	rk, err = ResolveNsec("", "")
	if err != nil || rk == nil || rk.Npub != npubNFEnv || rk.Source != "env:NF_NSEC" {
		t.Fatalf("NF_NSEC priority = (%+v, %v), want %s", rk, err, npubNFEnv)
	}

	// 2. --nsec-file beats env
	customFile := filepath.Join(t.TempDir(), "custom.key")
	if err := os.WriteFile(customFile, []byte(nsecFile+"\n"), 0o600); err != nil {
		t.Fatalf("write custom key: %v", err)
	}
	rk, err = ResolveNsec("", customFile)
	if err != nil || rk == nil || rk.Npub != npubFile || rk.Source != "nsec-file" || rk.Path != customFile {
		t.Fatalf("--nsec-file priority = (%+v, %v), want %s", rk, err, npubFile)
	}

	// 1. --nsec beats --nsec-file
	rk, err = ResolveNsec(nsecFlag, customFile)
	if err != nil || rk == nil || rk.Npub != npubFlag || rk.Source != "flag" {
		t.Fatalf("--nsec priority = (%+v, %v), want %s", rk, err, npubFlag)
	}
}

func TestKeyGenerateShowImportClear(t *testing.T) {
	cfgDir := isolatedKeyEnv(t)
	nkeyPath := filepath.Join(cfgDir, "nkey")

	// 1. `nf key show --json` when unconfigured
	var out, errb bytes.Buffer
	code, err := runKeyWithIO(cli.ParseArgs([]string{"show", "--json"}), strings.NewReader(""), &out, &errb)
	if err != nil || code != 0 {
		t.Fatalf("key show unconfigured: code=%d err=%v", code, err)
	}
	var showDoc map[string]any
	if err := json.Unmarshal(out.Bytes(), &showDoc); err != nil {
		t.Fatalf("unmarshal show: %v (out=%q)", err, out.String())
	}
	if showDoc["configured"] != false {
		t.Fatalf("expected configured=false, got %v", showDoc)
	}

	// 2. `nf key generate --json`
	out.Reset()
	code, err = runKeyWithIO(cli.ParseArgs([]string{"generate", "--json"}), strings.NewReader(""), &out, &errb)
	if err != nil || code != 0 {
		t.Fatalf("key generate: code=%d err=%v", code, err)
	}
	var genDoc map[string]any
	if err := json.Unmarshal(out.Bytes(), &genDoc); err != nil {
		t.Fatalf("unmarshal generate: %v", err)
	}
	genNpub, _ := genDoc["npub"].(string)
	if !strings.HasPrefix(genNpub, "npub1") {
		t.Fatalf("expected npub1..., got %q", genNpub)
	}
	st, err := os.Stat(nkeyPath)
	if err != nil {
		t.Fatalf("stat nkey: %v", err)
	}
	if runtime.GOOS != "windows" && st.Mode().Perm() != 0o600 {
		t.Fatalf("nkey perm = %o, want 0600", st.Mode().Perm())
	}

	// 3. `nf key generate` without --force refuses overwrite
	out.Reset()
	_, err = runKeyWithIO(cli.ParseArgs([]string{"generate"}), strings.NewReader(""), &out, &errb)
	if err == nil || !strings.Contains(err.Error(), "--force") {
		t.Fatalf("expected --force error on overwrite, got %v", err)
	}

	// 4. `nf key` (default show) omits nsec without --reveal
	out.Reset()
	code, err = runKeyWithIO(cli.ParseArgs([]string{"--json"}), strings.NewReader(""), &out, &errb)
	if err != nil || code != 0 {
		t.Fatalf("key show: code=%d err=%v", code, err)
	}
	showDoc = nil
	if err := json.Unmarshal(out.Bytes(), &showDoc); err != nil {
		t.Fatalf("unmarshal show: %v", err)
	}
	if showDoc["npub"] != genNpub || showDoc["source"] != "nkey" {
		t.Fatalf("unexpected show doc: %v", showDoc)
	}
	if _, hasNsec := showDoc["nsec"]; hasNsec {
		t.Fatalf("show without --reveal must omit nsec, got %v", showDoc)
	}

	// 5. `nf key show --reveal --json` includes nsec
	out.Reset()
	code, err = runKeyWithIO(cli.ParseArgs([]string{"show", "--reveal", "--json"}), strings.NewReader(""), &out, &errb)
	if err != nil || code != 0 {
		t.Fatalf("key show --reveal: code=%d err=%v", code, err)
	}
	showDoc = nil
	if err := json.Unmarshal(out.Bytes(), &showDoc); err != nil {
		t.Fatalf("unmarshal show --reveal: %v", err)
	}
	revealedNsec, _ := showDoc["nsec"].(string)
	if !strings.HasPrefix(revealedNsec, "nsec1") {
		t.Fatalf("expected revealed nsec1..., got %q", revealedNsec)
	}

	// 6. `nf key import` via stdin refuses without --force, succeeds with --force (hex -> canonical nsec1...)
	skImp, nsecImp, npubImp, _ := makeTestKeyPair(t)
	hexImp := hex.EncodeToString(skImp)
	out.Reset()
	_, err = runKeyWithIO(cli.ParseArgs([]string{"import"}), strings.NewReader(hexImp+"\n"), &out, &errb)
	if err == nil || !strings.Contains(err.Error(), "--force") {
		t.Fatalf("expected --force error on import overwrite, got %v", err)
	}
	out.Reset()
	code, err = runKeyWithIO(cli.ParseArgs([]string{"import", "--force", "--json"}), strings.NewReader(hexImp+"\n"), &out, &errb)
	if err != nil || code != 0 {
		t.Fatalf("key import --force: code=%d err=%v", code, err)
	}
	rawSaved, err := os.ReadFile(nkeyPath)
	if err != nil {
		t.Fatalf("read nkey: %v", err)
	}
	if string(rawSaved) != nsecImp+"\n" {
		t.Fatalf("saved nkey = %q, want canonical %q", string(rawSaved), nsecImp+"\n")
	}

	// 7. `nf key import --nsec-file --force`
	_, nsecImp2, npubImp2, _ := makeTestKeyPair(t)
	srcFile := filepath.Join(t.TempDir(), "import.key")
	if err := os.WriteFile(srcFile, []byte(nsecImp2+"\n"), 0o600); err != nil {
		t.Fatalf("write srcFile: %v", err)
	}
	out.Reset()
	code, err = runKeyWithIO(cli.ParseArgs([]string{"import", "--nsec-file", srcFile, "--force", "--json"}), strings.NewReader(""), &out, &errb)
	if err != nil || code != 0 {
		t.Fatalf("key import --nsec-file: code=%d err=%v", code, err)
	}
	var impDoc map[string]any
	if err := json.Unmarshal(out.Bytes(), &impDoc); err != nil {
		t.Fatalf("unmarshal import: %v", err)
	}
	if impDoc["npub"] != npubImp2 || impDoc["npub"] == npubImp {
		t.Fatalf("expected npub=%s, got %v", npubImp2, impDoc["npub"])
	}

	// 8. `nf key clear` removes nkey and is idempotent
	out.Reset()
	code, err = runKeyWithIO(cli.ParseArgs([]string{"clear", "--json"}), strings.NewReader(""), &out, &errb)
	if err != nil || code != 0 {
		t.Fatalf("key clear: code=%d err=%v", code, err)
	}
	if _, err := os.Stat(nkeyPath); !os.IsNotExist(err) {
		t.Fatalf("expected nkey to be removed, stat err = %v", err)
	}
	out.Reset()
	code, err = runKeyWithIO(cli.ParseArgs([]string{"clear", "--json"}), strings.NewReader(""), &out, &errb)
	if err != nil || code != 0 {
		t.Fatalf("key clear idempotent: code=%d err=%v", code, err)
	}
	var clrDoc map[string]any
	_ = json.Unmarshal(out.Bytes(), &clrDoc)
	if clrDoc["removed"] != false {
		t.Fatalf("second clear should report removed=false, got %v", clrDoc)
	}
}

// encryptBrowserPayload builds a browser-side nf-cli-auth-v1 encrypted
// envelope using ephemeral P-256 ECDH + RFC 5869 HKDF-SHA256 + AES-256-GCM.
func encryptBrowserPayload(t *testing.T, cliPubHex, state, code, nsec string) string {
	t.Helper()
	cliPubBytes, err := hex.DecodeString(cliPubHex)
	if err != nil {
		t.Fatalf("decode cliPubHex: %v", err)
	}
	cliPub, err := ecdh.P256().NewPublicKey(cliPubBytes)
	if err != nil {
		t.Fatalf("NewPublicKey(cliPub): %v", err)
	}
	browserPriv, err := ecdh.P256().GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("GenerateKey(browser): %v", err)
	}
	browserPubHex := strings.ToLower(hex.EncodeToString(browserPriv.PublicKey().Bytes()))
	shared, err := browserPriv.ECDH(cliPub)
	if err != nil {
		t.Fatalf("ECDH: %v", err)
	}
	aesKey := deriveLoginAESKey(shared, state, code)
	block, err := aes.NewCipher(aesKey)
	if err != nil {
		t.Fatalf("aes.NewCipher: %v", err)
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		t.Fatalf("cipher.NewGCM: %v", err)
	}
	iv := make([]byte, 12)
	if _, err := io.ReadFull(rand.Reader, iv); err != nil {
		t.Fatalf("rand iv: %v", err)
	}
	inner, err := json.Marshal(map[string]any{
		"v":     1,
		"state": state,
		"nsec":  nsec,
	})
	if err != nil {
		t.Fatalf("marshal inner: %v", err)
	}
	aad := []byte(state + ":" + browserPubHex)
	ct := gcm.Seal(nil, iv, inner, aad)
	env, err := json.Marshal(map[string]any{
		"v":     1,
		"state": state,
		"pub":   browserPubHex,
		"iv":    hex.EncodeToString(iv),
		"ct":    hex.EncodeToString(ct),
	})
	if err != nil {
		t.Fatalf("marshal envelope: %v", err)
	}
	return string(env)
}

func TestLoginCallbackHandler(t *testing.T) {
	cfgDir := isolatedKeyEnv(t)
	targetPath := filepath.Join(cfgDir, "nkey")
	state := "0123456789abcdef0123456789abcdef"
	code := "ABCDEF"
	_, nsec, npub, _ := makeTestKeyPair(t)

	newHandler := func(onSuccess func(*ResolvedKey), onAbort func(error)) (http.Handler, string) {
		cliPriv, err := ecdh.P256().GenerateKey(rand.Reader)
		if err != nil {
			t.Fatalf("GenerateKey: %v", err)
		}
		cliPubHex := strings.ToLower(hex.EncodeToString(cliPriv.PublicKey().Bytes()))
		h := newLoginCallbackHandler(loginCallbackConfig{
			ExpectedState:    state,
			ExpectedCode:     code,
			CLIPrivKey:       cliPriv,
			ConfiguredOrigin: "https://nostrface.co",
			TargetKeyPath:    targetPath,
			OnSuccess:        onSuccess,
			OnAbort:          onAbort,
		})
		return h, cliPubHex
	}

	// 1. PNA OPTIONS preflight with allowed origin
	t.Run("PNA OPTIONS preflight", func(t *testing.T) {
		h, _ := newHandler(nil, nil)
		req := httptest.NewRequest(http.MethodOptions, "/callback", nil)
		req.Header.Set("Origin", "https://nostrface.co")
		req.Header.Set("Access-Control-Request-Method", "POST")
		req.Header.Set("Access-Control-Request-Private-Network", "true")
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)

		if rec.Code != http.StatusNoContent {
			t.Fatalf("status = %d, want 204", rec.Code)
		}
		if got := rec.Header().Get("Access-Control-Allow-Origin"); got != "https://nostrface.co" {
			t.Fatalf("ACAO = %q", got)
		}
		if got := rec.Header().Get("Access-Control-Allow-Methods"); got != "POST, OPTIONS" {
			t.Fatalf("ACAM = %q", got)
		}
		if got := rec.Header().Get("Access-Control-Allow-Headers"); got != "Content-Type" {
			t.Fatalf("ACAH = %q", got)
		}
		if got := rec.Header().Get("Access-Control-Allow-Private-Network"); got != "true" {
			t.Fatalf("ACAPN = %q", got)
		}
		if got := rec.Header().Get("Vary"); got != "Origin" {
			t.Fatalf("Vary = %q", got)
		}
	})

	// 2. Bad origin rejected (no ACAO)
	t.Run("bad origin rejected", func(t *testing.T) {
		h, cliPubHex := newHandler(nil, nil)
		body := encryptBrowserPayload(t, cliPubHex, state, code, nsec)
		req := httptest.NewRequest(http.MethodPost, "/callback", strings.NewReader(body))
		req.Header.Set("Origin", "https://evil.example")
		req.Header.Set("Content-Type", "application/json")
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)

		if rec.Code != http.StatusForbidden {
			t.Fatalf("status = %d, want 403", rec.Code)
		}
		if got := rec.Header().Get("Access-Control-Allow-Origin"); got != "" {
			t.Fatalf("bad origin must not set ACAO, got %q", got)
		}
		if _, err := os.Stat(targetPath); !os.IsNotExist(err) {
			t.Fatalf("bad origin must not write nkey")
		}
	})

	// 3. Plaintext {state, nsec} rejected
	t.Run("plaintext payload rejected", func(t *testing.T) {
		h, _ := newHandler(nil, nil)
		body := fmt.Sprintf(`{"state":%q,"nsec":%q}`, state, nsec)
		req := httptest.NewRequest(http.MethodPost, "/callback", strings.NewReader(body))
		req.Header.Set("Origin", "https://nostrface.co")
		req.Header.Set("Content-Type", "application/json")
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)

		if rec.Code != http.StatusBadRequest {
			t.Fatalf("plaintext status = %d, want 400 (body=%s)", rec.Code, rec.Body.String())
		}
		if _, err := os.Stat(targetPath); !os.IsNotExist(err) {
			t.Fatalf("plaintext payload must not write nkey")
		}
	})

	// 4. Wrong state rejected
	t.Run("wrong state rejected", func(t *testing.T) {
		h, cliPubHex := newHandler(nil, nil)
		body := encryptBrowserPayload(t, cliPubHex, "ffffffffffffffffffffffffffffffff", code, nsec)
		req := httptest.NewRequest(http.MethodPost, "/callback", strings.NewReader(body))
		req.Header.Set("Origin", "https://nostrface.cx")
		req.Header.Set("Content-Type", "application/json")
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)

		if rec.Code != http.StatusForbidden {
			t.Fatalf("status = %d, want 403", rec.Code)
		}
		if _, err := os.Stat(targetPath); !os.IsNotExist(err) {
			t.Fatalf("wrong state must not write nkey")
		}
	})

	// 5. Oversized body (>4096 bytes) rejected
	t.Run("oversized body rejected", func(t *testing.T) {
		h, _ := newHandler(nil, nil)
		big := `{"v":1,"state":"` + state + `","ct":"` + strings.Repeat("a", 5000) + `"}`
		req := httptest.NewRequest(http.MethodPost, "/callback", strings.NewReader(big))
		req.Header.Set("Origin", "http://127.0.0.1:5173")
		req.Header.Set("Content-Type", "application/json")
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)

		if rec.Code != http.StatusRequestEntityTooLarge {
			t.Fatalf("status = %d, want 413", rec.Code)
		}
	})

	// 6. Wrong code returns 403, then retry with correct code succeeds with 200
	t.Run("wrong code then correct code succeeds", func(t *testing.T) {
		var gotKey *ResolvedKey
		h, cliPubHex := newHandler(func(rk *ResolvedKey) { gotKey = rk }, nil)

		// First attempt: wrong verification code
		badBody := encryptBrowserPayload(t, cliPubHex, state, "ZZZZZZ", nsec)
		reqBad := httptest.NewRequest(http.MethodPost, "/callback", strings.NewReader(badBody))
		reqBad.Header.Set("Origin", "https://nostrface.codeberg.page")
		reqBad.Header.Set("Content-Type", "application/json")
		recBad := httptest.NewRecorder()
		h.ServeHTTP(recBad, reqBad)
		if recBad.Code != http.StatusForbidden {
			t.Fatalf("wrong code status = %d, want 403 (body=%s)", recBad.Code, recBad.Body.String())
		}
		if _, err := os.Stat(targetPath); !os.IsNotExist(err) {
			t.Fatalf("wrong code must not write nkey")
		}

		// Second attempt: correct verification code
		goodBody := encryptBrowserPayload(t, cliPubHex, state, code, nsec)
		reqGood := httptest.NewRequest(http.MethodPost, "/callback", strings.NewReader(goodBody))
		reqGood.Header.Set("Origin", "https://nostrface.codeberg.page")
		reqGood.Header.Set("Content-Type", "application/json")
		recGood := httptest.NewRecorder()
		h.ServeHTTP(recGood, reqGood)

		if recGood.Code != http.StatusOK {
			t.Fatalf("status = %d, want 200 (body=%s)", recGood.Code, recGood.Body.String())
		}
		var resp map[string]any
		if err := json.Unmarshal(recGood.Body.Bytes(), &resp); err != nil {
			t.Fatalf("unmarshal response: %v", err)
		}
		if resp["ok"] != true || resp["npub"] != npub {
			t.Fatalf("unexpected response: %v (want npub=%s)", resp, npub)
		}
		if gotKey == nil || gotKey.Npub != npub {
			t.Fatalf("onSuccess callback did not receive resolved key")
		}
		raw, err := os.ReadFile(targetPath)
		if err != nil {
			t.Fatalf("read nkey: %v", err)
		}
		if string(raw) != nsec+"\n" {
			t.Fatalf("saved nkey = %q, want %q", string(raw), nsec+"\n")
		}
		st, err := os.Stat(targetPath)
		if err != nil {
			t.Fatalf("stat nkey: %v", err)
		}
		if runtime.GOOS != "windows" && st.Mode().Perm() != 0o600 {
			t.Fatalf("nkey perm = %o, want 0600", st.Mode().Perm())
		}
	})
}

func TestRunBrowserLoginLoopbackRoundTrip(t *testing.T) {
	cfgDir := isolatedKeyEnv(t)
	_, nsec, npub, _ := makeTestKeyPair(t)

	pr, pw, err := os.Pipe()
	if err != nil {
		t.Fatalf("os.Pipe: %v", err)
	}
	t.Cleanup(func() {
		_ = pr.Close()
		_ = pw.Close()
	})

	type result struct {
		rk  *ResolvedKey
		err error
	}
	resCh := make(chan result, 1)
	go func() {
		rk, err := runBrowserLogin(loginOptions{
			Origin:  "http://localhost:3000",
			NoOpen:  true,
			Timeout: 5 * time.Second,
		}, pw)
		resCh <- result{rk, err}
	}()

	buf := make([]byte, 4096)
	n, err := pr.Read(buf)
	if err != nil {
		t.Fatalf("read stderr: %v", err)
	}
	printed := string(buf[:n])

	// Verify URL format: #port=...&state=...&pub=04... and NO code= in URL!
	urlRe := regexp.MustCompile(`http://localhost:3000/cli-auth#port=(\d+)&state=([0-9a-f]{32})&pub=(04[0-9a-f]{128})`)
	um := urlRe.FindStringSubmatch(printed)
	if um == nil {
		t.Fatalf("did not find expected encrypted auth URL in stderr:\n%s", printed)
	}
	if strings.Contains(um[0], "code=") {
		t.Fatalf("auth URL must NEVER contain code=: %s", um[0])
	}
	port, state, cliPubHex := um[1], um[2], um[3]

	// Extract 6-char verification code (formatted XXX-XXX) from terminal output.
	codeRe := regexp.MustCompile(`Verification code:\s+([A-Z2-9]{3})-([A-Z2-9]{3})`)
	cm := codeRe.FindStringSubmatch(printed)
	if cm == nil {
		t.Fatalf("did not find Verification code XXX-XXX in stderr:\n%s", printed)
	}
	code := cm[1] + cm[2]
	for _, ch := range code {
		if !strings.ContainsRune(loginCodeAlphabet, ch) {
			t.Fatalf("code %q contains char outside alphabet", code)
		}
	}

	callbackURL := fmt.Sprintf("http://127.0.0.1:%s/callback", port)
	client := &http.Client{Timeout: 3 * time.Second}

	// 1. Wrong code -> 403, server stays alive
	badPayload := encryptBrowserPayload(t, cliPubHex, state, "222222", nsec)
	reqBad, _ := http.NewRequest(http.MethodPost, callbackURL, strings.NewReader(badPayload))
	reqBad.Header.Set("Origin", "http://localhost:3000")
	reqBad.Header.Set("Content-Type", "application/json")
	respBad, err := client.Do(reqBad)
	if err != nil {
		t.Fatalf("POST /callback (wrong code): %v", err)
	}
	respBad.Body.Close()
	if respBad.StatusCode != http.StatusForbidden {
		t.Fatalf("wrong code status = %d, want 403", respBad.StatusCode)
	}

	// 2. Retry with correct code -> 200 and clean shutdown
	goodPayload := encryptBrowserPayload(t, cliPubHex, state, code, nsec)
	reqGood, err := http.NewRequest(http.MethodPost, callbackURL, strings.NewReader(goodPayload))
	if err != nil {
		t.Fatalf("new request: %v", err)
	}
	reqGood.Header.Set("Origin", "http://localhost:3000")
	reqGood.Header.Set("Content-Type", "application/json")
	respGood, err := client.Do(reqGood)
	if err != nil {
		t.Fatalf("POST /callback (correct code): %v", err)
	}
	defer respGood.Body.Close()
	if respGood.StatusCode != http.StatusOK {
		t.Fatalf("callback status = %d, want 200", respGood.StatusCode)
	}

	select {
	case r := <-resCh:
		if r.err != nil {
			t.Fatalf("runBrowserLogin error: %v", r.err)
		}
		if r.rk == nil || r.rk.Npub != npub {
			t.Fatalf("got key %+v, want npub %s", r.rk, npub)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("timed out waiting for runBrowserLogin to shut down cleanly")
	}

	raw, err := os.ReadFile(filepath.Join(cfgDir, "nkey"))
	if err != nil || string(raw) != nsec+"\n" {
		t.Fatalf("saved nkey mismatch: err=%v content=%q", err, string(raw))
	}
}

func TestRunBrowserLoginThreeFailedAttemptsShutsDown(t *testing.T) {
	cfgDir := isolatedKeyEnv(t)
	_, nsec, _, _ := makeTestKeyPair(t)

	pr, pw, err := os.Pipe()
	if err != nil {
		t.Fatalf("os.Pipe: %v", err)
	}
	t.Cleanup(func() {
		_ = pr.Close()
		_ = pw.Close()
	})

	type result struct {
		rk  *ResolvedKey
		err error
	}
	resCh := make(chan result, 1)
	go func() {
		rk, err := runBrowserLogin(loginOptions{
			Origin:  "http://localhost:3000",
			NoOpen:  true,
			Timeout: 5 * time.Second,
		}, pw)
		resCh <- result{rk, err}
	}()

	buf := make([]byte, 4096)
	n, err := pr.Read(buf)
	if err != nil {
		t.Fatalf("read stderr: %v", err)
	}
	printed := string(buf[:n])
	urlRe := regexp.MustCompile(`http://localhost:3000/cli-auth#port=(\d+)&state=([0-9a-f]{32})&pub=(04[0-9a-f]{128})`)
	um := urlRe.FindStringSubmatch(printed)
	if um == nil {
		t.Fatalf("did not find auth URL in stderr:\n%s", printed)
	}
	port, state, cliPubHex := um[1], um[2], um[3]
	callbackURL := fmt.Sprintf("http://127.0.0.1:%s/callback", port)
	client := &http.Client{Timeout: 3 * time.Second}

	for attempt := 1; attempt <= 3; attempt++ {
		badPayload := encryptBrowserPayload(t, cliPubHex, state, "999999", nsec)
		req, _ := http.NewRequest(http.MethodPost, callbackURL, strings.NewReader(badPayload))
		req.Header.Set("Origin", "http://localhost:3000")
		req.Header.Set("Content-Type", "application/json")
		resp, err := client.Do(req)
		if err != nil {
			t.Fatalf("attempt %d POST /callback: %v", attempt, err)
		}
		respBody, _ := io.ReadAll(resp.Body)
		resp.Body.Close()
		if resp.StatusCode != http.StatusForbidden {
			t.Fatalf("attempt %d status = %d, want 403 (body=%s)", attempt, resp.StatusCode, string(respBody))
		}
		if attempt == 3 && !strings.Contains(string(respBody), "too many failed attempts; session closed") {
			t.Fatalf("attempt 3 body = %s, want session closed message", string(respBody))
		}
	}

	select {
	case r := <-resCh:
		if r.err == nil || !strings.Contains(r.err.Error(), "too many failed attempts") {
			t.Fatalf("expected too-many-failed-attempts error, got rk=%v err=%v", r.rk, r.err)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("timed out waiting for server shutdown after 3 failed attempts")
	}

	if _, err := os.Stat(filepath.Join(cfgDir, "nkey")); !os.IsNotExist(err) {
		t.Fatal("failed login session must not write nkey")
	}
}

func TestValidateLoginOrigin(t *testing.T) {
	valid := []struct {
		in   string
		want string
	}{
		{"", "https://nostrface.co"},
		{"https://nostrface.co/", "https://nostrface.co"},
		{"https://staging.nostrface.co:8443", "https://staging.nostrface.co:8443"},
		{"http://127.0.0.1:5173", "http://127.0.0.1:5173"},
		{"http://localhost:3000", "http://localhost:3000"},
	}
	for _, tc := range valid {
		got, err := validateLoginOrigin(tc.in)
		if err != nil || got != tc.want {
			t.Fatalf("validateLoginOrigin(%q) = (%q, %v), want (%q, nil)", tc.in, got, err, tc.want)
		}
	}
	invalid := []string{
		"http://nostrface.co",
		"http://evil.example",
		"https://nostrface.co/path",
		"javascript:alert(1)",
		"https://user:pass@nostrface.co",
	}
	for _, in := range invalid {
		if _, err := validateLoginOrigin(in); err == nil {
			t.Fatalf("validateLoginOrigin(%q) unexpectedly succeeded", in)
		}
	}
	// Verify url.Parse-safe origin allowlist rejects subdomain/spoof tricks
	if isAllowedLoginOrigin("https://nostrface.co.evil.com", "https://nostrface.co") {
		t.Fatal("spoofed origin must be rejected")
	}
	if !isAllowedLoginOrigin("https://custom.example", "https://custom.example") {
		t.Fatal("explicit --origin must be allowed")
	}
	_ = url.URL{}
}

func TestCanLaunchBrowserAndHeadlessAutoGen(t *testing.T) {
	cfgDir := isolatedKeyEnv(t)

	// 1. NF_NO_BROWSER=1 forces canLaunchBrowser() == false
	t.Setenv("NF_NO_BROWSER", "1")
	if canLaunchBrowser() {
		t.Fatal("canLaunchBrowser() must be false when NF_NO_BROWSER=1")
	}

	// SSH env also disables browser launch
	t.Setenv("NF_NO_BROWSER", "")
	t.Setenv("SSH_CONNECTION", "10.0.0.1 54321 10.0.0.2 22")
	if canLaunchBrowser() {
		t.Fatal("canLaunchBrowser() must be false under SSH_CONNECTION")
	}
	t.Setenv("SSH_CONNECTION", "")
	t.Setenv("NF_NO_BROWSER", "1")

	// 2. RequireSigningKey with NF_NO_SAVED_KEY=1 fails fast with strict error
	t.Setenv("NF_NO_SAVED_KEY", "1")
	var errBuf bytes.Buffer
	_, err := requireSigningKeyWithIO(cli.ParseArgs([]string{}), "publish", true, strings.NewReader(""), &errBuf)
	if err == nil {
		t.Fatal("expected error under NF_NO_SAVED_KEY=1")
	}
	for _, want := range []string{"--nsec", "--nsec-file", "NF_NSEC", "nf login", "nf key generate"} {
		if !strings.Contains(err.Error(), want) {
			t.Fatalf("error %q missing %q", err.Error(), want)
		}
	}
	if _, statErr := os.Stat(filepath.Join(cfgDir, "nkey")); !os.IsNotExist(statErr) {
		t.Fatal("NF_NO_SAVED_KEY=1 must not create nkey")
	}

	// 3. RequireSigningKey with NF_NO_BROWSER=1 (without NF_NO_SAVED_KEY) silently generates nkey + prints reminder to stderr
	t.Setenv("NF_NO_SAVED_KEY", "")
	errBuf.Reset()
	rk, err := requireSigningKeyWithIO(cli.ParseArgs([]string{}), "publish", true, strings.NewReader(""), &errBuf)
	if err != nil {
		t.Fatalf("headless RequireSigningKey failed: %v", err)
	}
	if rk == nil || !strings.HasPrefix(rk.Npub, "npub1") || rk.Source != "nkey" {
		t.Fatalf("unexpected resolved key: %+v", rk)
	}
	nkeyPath := filepath.Join(cfgDir, "nkey")
	st, err := os.Stat(nkeyPath)
	if err != nil {
		t.Fatalf("stat auto-generated nkey: %v", err)
	}
	if runtime.GOOS != "windows" && st.Mode().Perm() != 0o600 {
		t.Fatalf("auto-generated nkey perm = %o, want 0600", st.Mode().Perm())
	}
	notice := errBuf.String()
	for _, want := range []string{rk.Npub, nkeyPath, "chmod 600", "nf key show --reveal", "nf key import"} {
		if !strings.Contains(notice, want) {
			t.Fatalf("backup reminder missing %q:\n%s", want, notice)
		}
	}

	// 4. Subsequent `nf login` with NF_NO_BROWSER=1 sees existing key and does not overwrite
	var outBuf bytes.Buffer
	errBuf.Reset()
	code, err := runLoginWithIO(cli.ParseArgs([]string{}), &outBuf, &errBuf)
	if err != nil || code != 0 {
		t.Fatalf("headless login with existing key: code=%d err=%v", code, err)
	}
	for _, want := range []string{rk.Npub, "nf login --no-open", "nf key import"} {
		if !strings.Contains(outBuf.String(), want) {
			t.Fatalf("headless login existing key output missing %q:\n%s", want, outBuf.String())
		}
	}

	// 5. Remove nkey, run `nf login` with NF_NO_BROWSER=1 -> auto-generates & saves nkey
	_ = os.Remove(nkeyPath)
	outBuf.Reset()
	errBuf.Reset()
	code, err = runLoginWithIO(cli.ParseArgs([]string{}), &outBuf, &errBuf)
	if err != nil || code != 0 {
		t.Fatalf("headless login fresh key: code=%d err=%v", code, err)
	}
	for _, want := range []string{"npub1", nkeyPath, "chmod 600", "nf key show --reveal"} {
		if !strings.Contains(outBuf.String(), want) {
			t.Fatalf("headless login fresh output missing %q:\n%s", want, outBuf.String())
		}
	}
	if _, err := os.Stat(nkeyPath); err != nil {
		t.Fatalf("expected headless login to create nkey: %v", err)
	}
}

func TestProfileKeyResolutionPrefersNkeyAndCreatesNkey(t *testing.T) {
	cfgDir := isolatedKeyEnv(t)
	nkeyPath := filepath.Join(cfgDir, "nkey")
	legacyPath := filepath.Join(cfgDir, "publisher.key")

	// 1. Neither exists and no --key-file -> creates nkey (not publisher.key)
	sk, created, kp, err := loadOrCreateProfileSecretKey("", "", "")
	if err != nil {
		t.Fatalf("loadOrCreateProfileSecretKey fresh: %v", err)
	}
	if !created || kp != nkeyPath || len(sk) != 32 {
		t.Fatalf("got created=%v kp=%q len=%d, want true %q 32", created, kp, len(sk), nkeyPath)
	}
	if _, err := os.Stat(nkeyPath); err != nil {
		t.Fatalf("expected nkey to be created: %v", err)
	}
	if _, err := os.Stat(legacyPath); !os.IsNotExist(err) {
		t.Fatalf("expected publisher.key NOT to be created")
	}

	// 2. Write both nkey and publisher.key -> prefers nkey
	_, nsecNkey, _, _ := makeTestKeyPair(t)
	_, nsecLegacy, _, _ := makeTestKeyPair(t)
	_ = os.WriteFile(nkeyPath, []byte(nsecNkey+"\n"), 0o600)
	_ = os.WriteFile(legacyPath, []byte(nsecLegacy+"\n"), 0o600)

	sk2, created2, kp2, err := loadOrCreateProfileSecretKey("", "", "")
	if err != nil || created2 || kp2 != nkeyPath {
		t.Fatalf("expected nkey to win: created=%v kp=%q err=%v", created2, kp2, err)
	}
	gotNsec2, _ := nostr.EncodeSecretKey(sk2)
	if gotNsec2 != nsecNkey {
		t.Fatalf("profile loaded wrong key: got %s want %s", gotNsec2, nsecNkey)
	}

	// 3. Remove nkey -> falls back to legacy publisher.key
	_ = os.Remove(nkeyPath)
	sk3, created3, kp3, err := loadOrCreateProfileSecretKey("", "", "")
	if err != nil || created3 || kp3 != legacyPath {
		t.Fatalf("expected legacy publisher.key fallback: created=%v kp=%q err=%v", created3, kp3, err)
	}
	gotNsec3, _ := nostr.EncodeSecretKey(sk3)
	if gotNsec3 != nsecLegacy {
		t.Fatalf("profile loaded wrong legacy key: got %s want %s", gotNsec3, nsecLegacy)
	}
}
