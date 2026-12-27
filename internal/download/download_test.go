package download

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"testing"
)

func sha256Hex(b []byte) string {
	sum := sha256.Sum256(b)
	return hex.EncodeToString(sum[:])
}

// ---- WebSeedFileUrls ----

func TestWebSeedFileUrls(t *testing.T) {
	flat := WebSeed{URL: "https://huggingface.co/org/model/resolve/sha123/", Flat: true}
	got := WebSeedFileUrls(flat, "sub/weights.bin", "model")
	if len(got) != 1 || got[0] != "https://huggingface.co/org/model/resolve/sha123/sub/weights.bin" {
		t.Fatalf("flat seeds must only yield base+path, got %v", got)
	}

	legacy := WebSeed{URL: "https://seed.example.com/base/", Flat: false}
	got = WebSeedFileUrls(legacy, "model.gguf", "my model")
	want := []string{
		"https://seed.example.com/base/model.gguf",
		"https://seed.example.com/base/my%20model/model.gguf",
	}
	if len(got) != 2 || got[0] != want[0] || got[1] != want[1] {
		t.Fatalf("legacy seeds must yield base+path then BEP-19 base+<torrentName>/path, got %v", got)
	}

	// Legacy seed without trailing slash: no BEP-19 fallback (matches TS: url.endsWith("/")).
	noSlash := WebSeed{URL: "https://seed.example.com", Flat: false}
	got = WebSeedFileUrls(noSlash, "a.bin", "t")
	if len(got) != 1 || got[0] != "https://seed.example.com/a.bin" {
		t.Fatalf("unexpected candidates for seed without trailing slash: %v", got)
	}
}

// ---- token host scoping ----

func TestAuthHeadersForHostScoping(t *testing.T) {
	const tok = "hf_secret"
	for _, host := range []string{"https://huggingface.co/org/m/resolve/x/file.bin", "https://hf.co/short/file.bin"} {
		h := authHeadersFor(host, tok)
		if h.Get("Authorization") != "Bearer "+tok {
			t.Fatalf("host %s must receive the HF token, header=%q", host, h.Get("Authorization"))
		}
	}
	for _, u := range []string{
		"https://seed.example.com/base/file.bin",
		"http://127.0.0.1:9999/file.bin",
		"http://huggingface.co/org/m/resolve/x/file.bin",
		"https://huggingface.co:1@evil.example/file.bin",
		"https://HF.CO.evil.example/file.bin",
	} {
		if h := authHeadersFor(u, tok); h.Get("Authorization") != "" {
			t.Fatalf("host of %s must NOT receive the HF token, got %q", u, h.Get("Authorization"))
		}
	}
	if h := authHeadersFor("https://huggingface.co/x", ""); h.Get("Authorization") != "" {
		t.Fatal("empty token must never produce an Authorization header")
	}
}

// ---- download via httptest ----

func TestDownloadFileVerified(t *testing.T) {
	body := []byte("nostrface web seed payload 0123456789")
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprint(w, string(body))
	}))
	defer srv.Close()

	dir := t.TempDir()
	dest := filepath.Join(dir, "model.gguf")
	st, size, err := DownloadFile(context.Background(), srv.URL+"/model.gguf", dest, sha256Hex(body), Options{AllowLoopback: true})
	if err != nil {
		t.Fatalf("DownloadFile: %v", err)
	}
	if st != StatusVerified {
		t.Fatalf("status = %s, want verified", st)
	}
	got, err := os.ReadFile(dest)
	if err != nil || string(got) != string(body) {
		t.Fatalf("dest content mismatch: %q %v", got, err)
	}
	if size != int64(len(body)) {
		t.Fatalf("size = %d, want %d", size, len(body))
	}
	if _, err := os.Stat(dest + ".part"); !os.IsNotExist(err) {
		t.Fatal(".part file must be renamed away after success")
	}
}

func TestDownloadFileTampered(t *testing.T) {
	body := []byte("tampered-by-mitm payload")
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprint(w, string(body))
	}))
	defer srv.Close()

	dest := filepath.Join(t.TempDir(), "model.gguf")
	st, _, err := DownloadFile(context.Background(), srv.URL+"/model.gguf", dest, sha256Hex([]byte("expected-bytes")), Options{AllowLoopback: true})
	if err != nil {
		t.Fatalf("DownloadFile: %v", err)
	}
	if st != StatusTampered {
		t.Fatalf("status = %s, want tampered", st)
	}
}

func TestDownloadFileRangeResume(t *testing.T) {
	full := []byte("AAAAAAAAAA" + "BBBBBBBBBB" + "CCCCCCCCCC") // 30 bytes
	part1 := full[:10]
	var seenRange string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		seenRange = r.Header.Get("Range")
		if seenRange == "" {
			w.WriteHeader(http.StatusOK)
			fmt.Fprint(w, string(full))
			return
		}
		w.WriteHeader(http.StatusPartialContent)
		fmt.Fprint(w, string(full[10:]))
	}))
	defer srv.Close()

	dir := t.TempDir()
	dest := filepath.Join(dir, "nested", "model.bin")
	// Pre-existing partial download: resume must send Range: bytes=10-
	if err := os.MkdirAll(filepath.Dir(dest), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(dest+".part", part1, 0o644); err != nil {
		t.Fatal(err)
	}

	st, size, err := DownloadFile(context.Background(), srv.URL+"/model.bin", dest, sha256Hex(full), Options{AllowLoopback: true})
	if err != nil {
		t.Fatalf("DownloadFile: %v", err)
	}
	if seenRange != "bytes=10-" {
		t.Fatalf("Range header = %q, want bytes=10-", seenRange)
	}
	if st != StatusVerified {
		t.Fatalf("status = %s, want verified (resumed hash must include the existing part)", st)
	}
	if size != int64(len(full)) {
		t.Fatalf("size = %d, want %d", size, len(full))
	}
	got, err := os.ReadFile(dest)
	if err != nil || string(got) != string(full) {
		t.Fatalf("resumed content mismatch: %q %v", got, err)
	}
}

func TestDownloadFileMissing(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.NotFound(w, r)
	}))
	defer srv.Close()

	results := DownloadModelFiles(context.Background(),
		[]File{{Name: "model.gguf", Size: 10, Sha256: sha256Hex([]byte("x"))}},
		[]WebSeed{{URL: srv.URL + "/", Flat: true}},
		t.TempDir(), Options{AllowLoopback: true})
	if len(results) != 1 {
		t.Fatalf("want 1 result, got %d", len(results))
	}
	r := results[0]
	if r.Status != StatusMissing || r.Error == "" {
		t.Fatalf("want missing with error, got %+v", r)
	}
	if r.Expected != sha256Hex([]byte("x")) {
		t.Fatalf("expected hash missing from result: %+v", r)
	}
}

func TestDownloadModelFilesNoHashAndUnsafePath(t *testing.T) {
	results := DownloadModelFiles(context.Background(),
		[]File{
			{Name: "README.md", Size: 5, Sha256: ""},
			{Name: "../escape.gguf", Size: 5, Sha256: "abc"},
		},
		nil, t.TempDir(), Options{})
	if results[0].Status != StatusNoHashPublished {
		t.Fatalf("file without sha256 tag must be no-hash-published, got %+v", results[0])
	}
	if results[1].Status != StatusMissing || results[1].Error != "unsafe path in event" {
		t.Fatalf("escaping path must be missing with 'unsafe path in event', got %+v", results[1])
	}
}

// ---- verify aggregator ----

func TestVerifyAgainstEventAndSummarize(t *testing.T) {
	dir := t.TempDir()
	good := []byte("good bytes")
	bad := []byte("bad bytes")
	if err := os.MkdirAll(filepath.Join(dir, "sub"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "good.bin"), good, 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "sub", "bad.bin"), bad, 0o644); err != nil {
		t.Fatal(err)
	}

	results := VerifyAgainstEvent([]File{
		{Name: "good.bin", Size: int64(len(good)), Sha256: sha256Hex(good)},
		{Name: "sub/bad.bin", Size: int64(len(bad)), Sha256: sha256Hex([]byte("something else"))},
		{Name: "absent.bin", Size: 1, Sha256: "aaaa"},
		{Name: "nohash.bin", Size: 1, Sha256: ""},
	}, dir)

	sum := Summarize(results)
	if sum.Verified != 1 || sum.Tampered != 1 || sum.Missing != 1 || sum.NoHashPublished != 1 {
		t.Fatalf("summary = %+v, want {1,1,1,1}", sum)
	}
	if AllVerified(results) {
		t.Fatal("AllVerified must be false when anything is tampered/missing")
	}
	for _, r := range results {
		if r.Status == StatusVerified && r.Actual != sha256Hex(good) {
			t.Fatalf("verified result must carry the computed actual hash: %+v", r)
		}
	}
}

func TestSafeJoin(t *testing.T) {
	dir := t.TempDir()
	if p, ok := SafeJoin(dir, "sub/a.bin"); !ok || p != filepath.Join(dir, "sub/a.bin") {
		t.Fatalf("safe path rejected: %q %v", p, ok)
	}
	for _, bad := range []string{
		"",
		".",
		"./a.bin",
		"a/./b.bin",
		"a/../b.bin",
		"../evil",
		"a/../../evil",
		"/abs/path",
		"trailing/",
		`sub\a.bin`,
		"a\x00b",
		"C:evil",
		"file.gguf:stream",
		"sub/file.gguf:Zone.Identifier",
		"bad<name.bin",
		"bad>name.bin",
		`bad"name.bin`,
		"bad|name.bin",
		"bad?name.bin",
		"bad*name.bin",
		"CON",
		"PRN",
		"AUX",
		"NUL",
		"NUL.gguf",
		"sub/con.txt",
		"COM1",
		"COM9.bin",
		"LPT1",
		"LPT9.safetensors",
		"trailing.",
		"trailing ",
	} {
		if _, ok := SafeJoin(dir, bad); ok {
			t.Fatalf("unsafe path %q accepted", bad)
		}
	}
	// download.ts:192 — safeJoin rejects any rel starting with "..", so a
	// file literally named "..config" is unsafe (parity with TS startsWith).
	for _, bad := range []string{"..config", "..", "...weird"} {
		if _, ok := SafeJoin(dir, bad); ok {
			t.Fatalf("dot-prefix path %q must be rejected like TS rel.startsWith(\"..\")", bad)
		}
	}
	if _, ok := SafeJoin(dir, "models/..config"); !ok {
		t.Fatal("a..b-style interior dots are fine; models/..config should be accepted")
	}
	for _, okName := range []string{"config.json", "console.py", "auxiliary.bin", "null.txt", ".gitattributes"} {
		if _, ok := SafeJoin(dir, okName); !ok {
			t.Fatalf("legitimate path %q must be accepted", okName)
		}
	}
}

func TestAtomicRenameClearsReadOnlyDest(t *testing.T) {
	dir := t.TempDir()
	src := filepath.Join(dir, "weights.bin.part")
	dst := filepath.Join(dir, "weights.bin")
	if err := os.WriteFile(dst, []byte("old-readonly"), 0o444); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(dst, 0o444); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.Chmod(dst, 0o644) })

	if err := os.WriteFile(src, []byte("new-verified"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := AtomicRename(src, dst); err != nil {
		t.Fatalf("AtomicRename over read-only dst failed: %v", err)
	}
	got, err := os.ReadFile(dst)
	if err != nil || string(got) != "new-verified" {
		t.Fatalf("unexpected dst content: %q err=%v", got, err)
	}
}

// TestDownloadModelFilesNoSourceField pins the TS output shape:
// downloadModelFiles itself sets no `source` on per-file results
// (download.ts:197-217); the caller adds source:"http" only to verified
// results (download.ts:544).
func TestDownloadModelFilesNoSourceField(t *testing.T) {
	body := []byte("webseed parity payload")
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if strings.Contains(r.URL.Path, "gone") {
			http.Error(w, "nope", http.StatusNotFound)
			return
		}
		fmt.Fprint(w, string(body))
	}))
	defer srv.Close()

	results := DownloadModelFiles(context.Background(),
		[]File{
			{Name: "model.gguf", Size: int64(len(body)), Sha256: sha256Hex(body)},
			{Name: "gone.bin", Size: 3, Sha256: sha256Hex([]byte("other"))},
		},
		[]WebSeed{{URL: srv.URL, Flat: true}}, t.TempDir(), Options{AllowLoopback: true})
	if results[0].Status != StatusVerified {
		t.Fatalf("status = %s, want verified (%+v)", results[0].Status, results[0])
	}
	if results[0].Source != "" {
		t.Fatalf("verified result must carry no source field from downloadModelFiles, got %q", results[0].Source)
	}
	if results[1].Status != StatusMissing || results[1].Source != "" {
		t.Fatalf("missing result must be source-less, got %+v", results[1])
	}
}

func TestHFTokenFromEnv(t *testing.T) {
	os.Setenv("HF_TOKEN", "tok-a")
	defer os.Unsetenv("HF_TOKEN")
	os.Setenv("HUGGING_FACE_HUB_TOKEN", "tok-b")
	defer os.Unsetenv("HUGGING_FACE_HUB_TOKEN")
	if got := HFTokenFromEnv(); got != "tok-a" {
		t.Fatalf("HF_TOKEN must win, got %q", got)
	}
	os.Unsetenv("HF_TOKEN")
	if got := HFTokenFromEnv(); got != "tok-b" {
		t.Fatalf("fallback to HUGGING_FACE_HUB_TOKEN, got %q", got)
	}
	os.Unsetenv("HUGGING_FACE_HUB_TOKEN")
	if got := HFTokenFromEnv(); got != "" {
		t.Fatalf("empty expected, got %q", got)
	}
}

// Token flows end-to-end through DownloadFile against an httptest server
// whose URL is NOT an HF host, so no Authorization header must be sent.
func TestDownloadFileTokenNotSentToForeignHost(t *testing.T) {
	var sawAuth bool
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		sawAuth = r.Header.Get("Authorization") != ""
		fmt.Fprint(w, "payload")
	}))
	defer srv.Close()

	dest := filepath.Join(t.TempDir(), "f.bin")
	if _, _, err := DownloadFile(context.Background(), srv.URL+"/f.bin", dest, sha256Hex([]byte("payload")), Options{HFToken: "secret", AllowLoopback: true}); err != nil {
		t.Fatalf("DownloadFile: %v", err)
	}
	if sawAuth {
		t.Fatal("Authorization header leaked to a non-HF host")
	}
}

func TestDownloadModelFilesTamperedMirrorFailoverAndCleanup(t *testing.T) {
	good := []byte("verified fallback bytes from ipfs gateway")
	evilSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte("corrupt bytes from first mirror"))
	}))
	defer evilSrv.Close()
	goodSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write(good)
	}))
	defer goodSrv.Close()

	// 1. Fails over from tampered primary mirror to good fallback mirror
	dir1 := t.TempDir()
	res1 := DownloadModelFiles(context.Background(),
		[]File{{Name: "weights.bin", Size: int64(len(good)), Sha256: sha256Hex(good)}},
		[]WebSeed{
			{URL: evilSrv.URL + "/", Flat: true},
			{URL: goodSrv.URL + "/", Flat: true},
		},
		dir1, Options{AllowLoopback: true})
	if len(res1) != 1 || res1[0].Status != StatusVerified {
		t.Fatalf("expected failover to good mirror, got %+v", res1)
	}
	got, err := os.ReadFile(filepath.Join(dir1, "weights.bin"))
	if err != nil || string(got) != string(good) {
		t.Fatalf("unexpected file bytes after failover: %q err=%v", got, err)
	}

	// 2. When all mirrors are tampered, returns StatusTampered and leaves NO corrupt file on disk
	dir2 := t.TempDir()
	res2 := DownloadModelFiles(context.Background(),
		[]File{{Name: "weights.bin", Size: int64(len(good)), Sha256: sha256Hex(good)}},
		[]WebSeed{{URL: evilSrv.URL + "/", Flat: true}},
		dir2, Options{AllowLoopback: true})
	if len(res2) != 1 || res2[0].Status != StatusTampered {
		t.Fatalf("expected StatusTampered, got %+v", res2)
	}
	if _, err := os.Stat(filepath.Join(dir2, "weights.bin")); !os.IsNotExist(err) {
		t.Fatal("corrupt bytes must be removed when all mirrors fail SHA-256 verification")
	}
}

func makeRangeServer(t *testing.T, payload []byte) (*httptest.Server, *[]string, *sync.Mutex) {
	t.Helper()
	var mu sync.Mutex
	var ranges []string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		rng := r.Header.Get("Range")
		mu.Lock()
		ranges = append(ranges, rng)
		mu.Unlock()
		if !strings.HasPrefix(rng, "bytes=") {
			w.Header().Set("Content-Length", strconv.Itoa(len(payload)))
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write(payload)
			return
		}
		spec := strings.TrimPrefix(rng, "bytes=")
		parts := strings.SplitN(spec, "-", 2)
		start, err1 := strconv.Atoi(parts[0])
		end := len(payload) - 1
		if parts[1] != "" {
			var err2 error
			end, err2 = strconv.Atoi(parts[1])
			if err2 != nil {
				w.WriteHeader(http.StatusRequestedRangeNotSatisfiable)
				return
			}
		}
		if err1 != nil || start < 0 || end >= len(payload) || start > end {
			w.WriteHeader(http.StatusRequestedRangeNotSatisfiable)
			return
		}
		slice := payload[start : end+1]
		w.Header().Set("Content-Range", fmt.Sprintf("bytes %d-%d/%d", start, end, len(payload)))
		w.Header().Set("Content-Length", strconv.Itoa(len(slice)))
		w.WriteHeader(http.StatusPartialContent)
		_, _ = w.Write(slice)
	}))
	return srv, &ranges, &mu
}

func TestDownloadFileParallelRangeChunksAndCleansBitmap(t *testing.T) {
	payload := make([]byte, 200*1024+137)
	for i := range payload {
		payload[i] = byte((i*31 + 7) % 251)
	}
	srv, ranges, mu := makeRangeServer(t, payload)
	defer srv.Close()

	dir := t.TempDir()
	dest := filepath.Join(dir, "shard-00001.safetensors")
	var progress bytes.Buffer
	st, size, err := DownloadFile(context.Background(), srv.URL+"/shard.bin", dest, sha256Hex(payload), Options{
		FileSize:         int64(len(payload)),
		ParallelConns:    4,
		ChunkSize:        32 * 1024,
		MinParallelBytes: 64 * 1024,
		ProgressWriter:   &progress,
		ProgressLabel:    "[1/1] shard-00001.safetensors",
		AllowLoopback:    true,
	})
	if err != nil {
		t.Fatalf("DownloadFile parallel: %v", err)
	}
	if st != StatusVerified {
		t.Fatalf("status = %s, want verified", st)
	}
	if size != int64(len(payload)) {
		t.Fatalf("size = %d, want %d", size, len(payload))
	}
	got, err := os.ReadFile(dest)
	if err != nil || !bytes.Equal(got, payload) {
		t.Fatalf("downloaded bytes mismatch (err=%v, len=%d)", err, len(got))
	}
	if _, err := os.Stat(dest + ".part"); !os.IsNotExist(err) {
		t.Fatal(".part must be removed after parallel completion")
	}
	if _, err := os.Stat(dest + ".part.chunks"); !os.IsNotExist(err) {
		t.Fatal(".part.chunks bitmap must be cleaned up after parallel completion")
	}
	mu.Lock()
	gotRanges := append([]string(nil), (*ranges)...)
	mu.Unlock()
	// 1 probe (bytes=0-0) + 7 chunks (ceil(204937 / 32768) = 7)
	if len(gotRanges) != 8 {
		t.Fatalf("expected 1 probe + 7 chunk range requests = 8, got %d: %v", len(gotRanges), gotRanges)
	}
	if !strings.Contains(progress.String(), "parallel Range") || !strings.Contains(progress.String(), "verified") {
		t.Fatalf("expected progress output on ProgressWriter, got: %q", progress.String())
	}
}

func TestDownloadFileParallelResumeSkipsCompletedChunks(t *testing.T) {
	const chunkSize = 32 * 1024
	payload := make([]byte, 4*chunkSize)
	for i := range payload {
		payload[i] = byte((i*17 + 3) % 253)
	}
	srv, ranges, mu := makeRangeServer(t, payload)
	defer srv.Close()

	dir := t.TempDir()
	dest := filepath.Join(dir, "resume.safetensors")

	// Pre-populate .part with chunks 0 and 1 intact, chunks 2 and 3 zeroed.
	partial := make([]byte, len(payload))
	copy(partial[:2*chunkSize], payload[:2*chunkSize])
	if err := os.WriteFile(dest+".part", partial, 0o644); err != nil {
		t.Fatal(err)
	}
	bm := make([]byte, bitmapHeaderLen+4)
	copy(bm[:5], bitmapMagic[:])
	binary.BigEndian.PutUint64(bm[5:13], uint64(len(payload)))
	binary.BigEndian.PutUint64(bm[13:21], uint64(chunkSize))
	bm[bitmapHeaderLen+0] = 1
	bm[bitmapHeaderLen+1] = 1
	if err := os.WriteFile(dest+".part.chunks", bm, 0o644); err != nil {
		t.Fatal(err)
	}

	st, size, err := DownloadFile(context.Background(), srv.URL+"/resume.bin", dest, sha256Hex(payload), Options{
		FileSize:         int64(len(payload)),
		ParallelConns:    2,
		ChunkSize:        chunkSize,
		MinParallelBytes: chunkSize,
		ProgressWriter:   &bytes.Buffer{},
		AllowLoopback:    true,
	})
	if err != nil {
		t.Fatalf("DownloadFile parallel resume: %v", err)
	}
	if st != StatusVerified || size != int64(len(payload)) {
		t.Fatalf("got (%s, %d), want (verified, %d)", st, size, len(payload))
	}
	got, err := os.ReadFile(dest)
	if err != nil || !bytes.Equal(got, payload) {
		t.Fatalf("resumed bytes mismatch (err=%v)", err)
	}
	mu.Lock()
	gotRanges := append([]string(nil), (*ranges)...)
	mu.Unlock()
	// 1 probe + ONLY 2 remaining chunks (chunks 2 and 3)
	if len(gotRanges) != 3 {
		t.Fatalf("expected 1 probe + 2 remaining chunks = 3 requests, got %d: %v", len(gotRanges), gotRanges)
	}
}

func TestDownloadFileParallelFallbackWhenServerIgnoresRange(t *testing.T) {
	payload := make([]byte, 80*1024)
	for i := range payload {
		payload[i] = byte(i % 239)
	}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK) // ignores Range header
		_, _ = w.Write(payload)
	}))
	defer srv.Close()

	dest := filepath.Join(t.TempDir(), "norange.bin")
	st, size, err := DownloadFile(context.Background(), srv.URL+"/norange.bin", dest, sha256Hex(payload), Options{
		FileSize:         int64(len(payload)),
		ParallelConns:    4,
		ChunkSize:        16 * 1024,
		MinParallelBytes: 32 * 1024,
		ProgressWriter:   &bytes.Buffer{},
		AllowLoopback:    true,
	})
	if err != nil {
		t.Fatalf("DownloadFile fallback: %v", err)
	}
	if st != StatusVerified || size != int64(len(payload)) {
		t.Fatalf("got (%s, %d), want (verified, %d)", st, size, len(payload))
	}
}

func TestDownloadFileParallelMigratesLegacySequentialPart(t *testing.T) {
	const chunkSize = 32 * 1024
	payload := make([]byte, 4*chunkSize)
	for i := range payload {
		payload[i] = byte((i*19 + 11) % 251)
	}
	srv, ranges, mu := makeRangeServer(t, payload)
	defer srv.Close()

	dir := t.TempDir()
	dest := filepath.Join(dir, "legacy.safetensors")

	// Legacy sequential .part with 2.5 chunks written (no .part.chunks file).
	if err := os.WriteFile(dest+".part", payload[:2*chunkSize+chunkSize/2], 0o644); err != nil {
		t.Fatal(err)
	}

	var progress bytes.Buffer
	st, size, err := DownloadFile(context.Background(), srv.URL+"/legacy.bin", dest, sha256Hex(payload), Options{
		FileSize:         int64(len(payload)),
		ParallelConns:    2,
		ChunkSize:        chunkSize,
		MinParallelBytes: chunkSize,
		ProgressWriter:   &progress,
		AllowLoopback:    true,
	})
	if err != nil {
		t.Fatalf("DownloadFile legacy migration: %v", err)
	}
	if st != StatusVerified || size != int64(len(payload)) {
		t.Fatalf("got (%s, %d), want (verified, %d)", st, size, len(payload))
	}
	got, err := os.ReadFile(dest)
	if err != nil || !bytes.Equal(got, payload) {
		t.Fatalf("migrated bytes mismatch (err=%v)", err)
	}
	mu.Lock()
	gotRanges := append([]string(nil), (*ranges)...)
	mu.Unlock()
	// 1 probe + ONLY chunks 2 and 3 (chunks 0 and 1 preserved from legacy .part)
	if len(gotRanges) != 3 {
		t.Fatalf("expected 1 probe + 2 remaining chunks = 3 requests, got %d: %v", len(gotRanges), gotRanges)
	}
	if !strings.Contains(progress.String(), "resuming") {
		t.Fatalf("expected resuming log line, got %q", progress.String())
	}
}

func TestDownloadModelFilesLogsWarnOnSkippedFile(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusBadGateway)
	}))
	defer srv.Close()

	var progress bytes.Buffer
	res := DownloadModelFiles(
		context.Background(),
		[]File{{Name: "shard.bin", Size: 1024, Sha256: sha256Hex([]byte("x"))}},
		[]WebSeed{{URL: srv.URL + "/", Flat: true}},
		t.TempDir(),
		Options{ProgressWriter: &progress, AllowLoopback: true},
	)
	if len(res) != 1 || res[0].Status != StatusMissing {
		t.Fatalf("expected StatusMissing, got %+v", res)
	}
	if !strings.Contains(progress.String(), "[nf] warn: shard.bin skipped") {
		t.Fatalf("expected stderr warning on skipped file, got %q", progress.String())
	}
}

func TestDownloadFileSSRFGuard(t *testing.T) {
	// Ensure default behavior (no NF_ALLOW_LOOPBACK_WEBSEEDS) blocks loopback,
	// link-local/metadata, private networks, internal/local domains, non-HTTP(S)
	// schemes, and embedded userinfo.
	t.Setenv("NF_ALLOW_LOOPBACK_WEBSEEDS", "")

	var hits int
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits++
		_, _ = w.Write([]byte("secret-local-data"))
	}))
	defer srv.Close()

	blocked := []string{
		srv.URL + "/model.gguf",
		"http://169.254.169.254/latest/meta-data/",
		"http://127.0.0.1/secret",
		"http://127.0.0.1:8080/secret",
		"http://[::1]:8080/secret",
		"http://[::ffff:127.0.0.1]/secret",
		"http://[::ffff:169.254.169.254]/latest/meta-data/",
		"http://10.0.0.1/internal.bin",
		"http://172.16.0.1/internal.bin",
		"http://192.168.1.1/internal.bin",
		"http://100.64.0.1/cgnat.bin",
		"http://0.0.0.0/unspec.bin",
		"http://localhost/model.bin",
		"http://sub.localhost/model.bin",
		"http://printer.local/model.bin",
		"http://metadata.google.internal/computeMetadata/v1/",
		"file:///etc/passwd",
		"ftp://example.com/model.bin",
		"gopher://example.com/1",
		"https://user:pass@example.com/model.bin",
		"https://huggingface.co@evil.example/model.bin",
	}

	dest := filepath.Join(t.TempDir(), "blocked.bin")
	for _, rawURL := range blocked {
		if _, _, err := DownloadFile(context.Background(), rawURL, dest, sha256Hex([]byte("x")), Options{}); err == nil {
			t.Fatalf("expected SSRF guard to block %q by default", rawURL)
		}
	}
	if hits != 0 {
		t.Fatalf("blocked loopback server received %d requests, want 0", hits)
	}

	// Redirect from an allowed server to a cloud metadata endpoint must also be blocked.
	redirSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, "http://169.254.169.254/latest/meta-data/", http.StatusFound)
	}))
	defer redirSrv.Close()
	if _, _, err := DownloadFile(context.Background(), redirSrv.URL+"/model.bin", dest, sha256Hex([]byte("x")), Options{AllowLoopback: true}); err == nil {
		t.Fatal("expected redirect to 169.254.169.254 to be blocked even when AllowLoopback is true")
	}

	// NF_ALLOW_LOOPBACK_WEBSEEDS=1 permits loopback for local tests, while still
	// blocking metadata/private/non-HTTP(S)/userinfo URLs.
	t.Setenv("NF_ALLOW_LOOPBACK_WEBSEEDS", "1")
	goodDest := filepath.Join(t.TempDir(), "loopback-ok.bin")
	st, _, err := DownloadFile(context.Background(), srv.URL+"/model.gguf", goodDest, sha256Hex([]byte("secret-local-data")), Options{})
	if err != nil || st != StatusVerified {
		t.Fatalf("expected loopback download to succeed with NF_ALLOW_LOOPBACK_WEBSEEDS=1: st=%s err=%v", st, err)
	}
	for _, stillBlocked := range []string{
		"http://169.254.169.254/latest/meta-data/",
		"http://10.0.0.1/internal.bin",
		"http://metadata.google.internal/computeMetadata/v1/",
		"file:///etc/passwd",
		"https://user:pass@example.com/model.bin",
	} {
		if _, _, err := DownloadFile(context.Background(), stillBlocked, dest, sha256Hex([]byte("x")), Options{}); err == nil {
			t.Fatalf("expected %q to stay blocked even with NF_ALLOW_LOOPBACK_WEBSEEDS=1", stillBlocked)
		}
	}
}