// Package download implements the HTTP web-seed fetching path used by
// `nostrface download` and `nostrface verify` (apps/cli/src/download.ts,
// verify.ts; nostrface-spec.md §4.5).
//
// Per file, the candidate web-seed URLs are tried in order:
//
//	["webseed", base, "flat"]  → base + <relpath>            (HF resolve layout)
//	["webseed", base]          → base + <relpath>            (legacy layout),
//	                            then base + <torrentName>/<relpath> (BEP-19)
//
// Downloads stream into <dest>.part and resume via `Range: bytes=<n>-` when
// the partial file already exists and the server answers 206. Bytes are
// hashed with SHA-256 as they stream and compared with the kind-2003
// event's `sha256` tag (the trust boundary): mismatch → tampered.
//
// Authorization: Bearer $HF_TOKEN is attached only for hosts
// huggingface.co / hf.co (gated HF repos).
package download

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strings"
)

// WebSeed is a published `["webseed", url, "flat"]` event tag.
type WebSeed struct {
	URL  string
	Flat bool
}

// File is one entry of the event's file listing.
type File struct {
	Name   string
	Size   int64
	Sha256 string // "" when no hash is published for the file
}

// Status values for Result.
const (
	StatusVerified         = "verified"
	StatusTampered        = "tampered"
	StatusMissing        = "missing"
	StatusNoHashPublished = "no-hash-published"
)

// Result is the per-file outcome of a web-seed download or a verify pass.
type Result struct {
	Name     string `json:"name"`
	Status   string `json:"status"`
	Expected string `json:"expected,omitempty"`
	Actual   string `json:"actual,omitempty"`
	Size     int64  `json:"size,omitempty"`
	Error    string `json:"error,omitempty"`
	URL      string `json:"url,omitempty"`
	Source   string `json:"source,omitempty"` // "p2p" | "http"
}

// Options tunes downloadModelFiles / downloadFile.
type Options struct {
	// TorrentName is the torrent's display name, used for the BEP-19
	// base+<torrentName>/<relpath> fallback layout.
	TorrentName string
	// Client overrides the HTTP client used for fetching (nil = http.DefaultClient).
	Client *http.Client
	// HFToken overrides the HF token; empty = read from the environment.
	HFToken string
}

// HFTokenFromEnv returns the HF token used for gated repos
// (HF_TOKEN or HUGGING_FACE_HUB_TOKEN).
func HFTokenFromEnv() string {
	if t := os.Getenv("HF_TOKEN"); t != "" {
		return t
	}
	return os.Getenv("HUGGING_FACE_HUB_TOKEN")
}

// hfHosts are the only hosts that receive the Authorization header.
var hfHosts = map[string]bool{"huggingface.co": true, "hf.co": true}

func authHeadersFor(rawURL, token string) http.Header {
	h := http.Header{}
	if token == "" {
		return h
	}
	if u, err := url.Parse(rawURL); err == nil && hfHosts[strings.ToLower(u.Hostname())] {
		h.Set("Authorization", "Bearer "+token)
	}
	return h
}

// encodeURIComponent percent-encodes a single path segment the same way
// JavaScript's encodeURIComponent does.
func encodeURIComponent(s string) string {
	const unreserved = "-_.!~*'()"
	var b strings.Builder
	for i := 0; i < len(s); i++ {
		c := s[i]
		if (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') ||
			strings.IndexByte(unreserved, c) >= 0 {
			b.WriteByte(c)
		} else {
			fmt.Fprintf(&b, "%%%02X", c)
		}
	}
	return b.String()
}

func joinURL(base, encodedPath string) string {
	if strings.HasSuffix(base, "/") {
		return base + encodedPath
	}
	return base + "/" + encodedPath
}

// WebSeedFileUrls returns the candidate URLs for one file on one web seed.
func WebSeedFileUrls(seed WebSeed, filePath, torrentName string) []string {
	parts := strings.Split(filePath, "/")
	for i, p := range parts {
		parts[i] = encodeURIComponent(p)
	}
	enc := strings.Join(parts, "/")
	out := []string{joinURL(seed.URL, enc)}
	if !seed.Flat && torrentName != "" && strings.HasSuffix(seed.URL, "/") {
		out = append(out, seed.URL+encodeURIComponent(torrentName)+"/"+enc) // BEP-19 multi-file
	}
	return out
}

// DownloadFile streams url into destPath, resuming from destPath+".part"
// with `Range: bytes=<n>-` when a partial file exists, hashes the bytes with
// SHA-256 and returns the verification status against expectedSha256.
// Throws on HTTP failure.
func DownloadFile(ctx context.Context, url, destPath, expectedSha256 string, opts Options) (status string, size int64, err error) {
	client := opts.Client
	if client == nil {
		client = http.DefaultClient
	}
	token := opts.HFToken
	if token == "" {
		token = HFTokenFromEnv()
	}

	partPath := destPath + ".part"
	if err := os.MkdirAll(filepath.Dir(partPath), 0o755); err != nil {
		return "", 0, err
	}
	existing := int64(0)
	if st, err := os.Stat(partPath); err == nil {
		existing = st.Size()
	}

	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return "", 0, err
	}
	for k, vs := range authHeadersFor(url, token) {
		for _, v := range vs {
			req.Header.Add(k, v)
		}
	}
	if existing > 0 {
		req.Header.Set("Range", fmt.Sprintf("bytes=%d-", existing))
	}
	res, err := client.Do(req)
	if err != nil {
		return "", 0, err
	}
	defer res.Body.Close()
	if res.StatusCode != http.StatusPartialContent &&
		!(res.StatusCode >= 200 && res.StatusCode < 300) {
		return "", 0, fmt.Errorf("HTTP %d for %s", res.StatusCode, url)
	}
	resume := existing > 0 && res.StatusCode == http.StatusPartialContent

	hash := sha256.New()
	if resume {
		f, err := os.Open(partPath)
		if err != nil {
			return "", 0, err
		}
		if _, err := io.Copy(hash, f); err != nil {
			f.Close()
			return "", 0, err
		}
		f.Close()
	}

	flags := os.O_CREATE | os.O_WRONLY
	if resume {
		flags |= os.O_APPEND
	} else {
		flags |= os.O_TRUNC
	}
	out, err := os.OpenFile(partPath, flags, 0o644)
	if err != nil {
		return "", 0, err
	}
	var written int64
	if resume {
		written = existing
	}
	buf := make([]byte, 32*1024)
	for {
		n, rerr := res.Body.Read(buf)
		if n > 0 {
			hash.Write(buf[:n])
			written += int64(n)
			if _, werr := out.Write(buf[:n]); werr != nil {
				out.Close()
				return "", 0, werr
			}
		}
		if rerr == io.EOF {
			break
		}
		if rerr != nil {
			out.Close()
			return "", 0, rerr
		}
	}
	if err := out.Close(); err != nil {
		return "", 0, err
	}

	actual := hex.EncodeToString(hash.Sum(nil))
	if err := os.Rename(partPath, destPath); err != nil {
		return "", 0, err
	}
	if strings.EqualFold(actual, strings.ToLower(expectedSha256)) {
		status = StatusVerified
	} else {
		status = StatusTampered
	}
	return status, written, nil
}

// SafeJoin resolves name under dir, refusing paths that escape it
// (including absolute names, mirroring path.resolve semantics).
func SafeJoin(dir, name string) (string, bool) {
	base, err := filepath.Abs(dir)
	if err != nil {
		return "", false
	}
	joined := name
	if !filepath.IsAbs(name) {
		joined = filepath.Join(base, name)
	}
	abs, err := filepath.Abs(joined)
	if err != nil {
		return "", false
	}
	rel, err := filepath.Rel(base, abs)
	if err != nil {
		return "", false
	}
	// hf-192 parity: safeJoin rejects any relative path that starts with
	// ".." (e.g. "..config"), not only ".." and "../" components.
	if rel == "" || strings.HasPrefix(rel, "..") || filepath.IsAbs(rel) {
		return "", false
	}
	return abs, true
}

// DownloadModelFiles tries every web seed URL for every file and verifies
// the streamed SHA-256 against the event's sha256 tags.
func DownloadModelFiles(ctx context.Context, files []File, webSeeds []WebSeed, dir string, opts Options) []Result {
	results := make([]Result, 0, len(files))
	for _, f := range files {
		if f.Sha256 == "" {
			results = append(results, Result{Name: f.Name, Status: StatusNoHashPublished})
			continue
		}
		dest, ok := SafeJoin(dir, f.Name)
		if !ok {
			results = append(results, Result{
				Name: f.Name, Status: StatusMissing, Expected: f.Sha256, Error: "unsafe path in event",
			})
			continue
		}
		var candidates []string
		for _, w := range webSeeds {
			candidates = append(candidates, WebSeedFileUrls(w, f.Name, opts.TorrentName)...)
		}
		var lastErr string
		type tamperedInfo struct {
			size int64
			url  string
		}
		var lastTampered *tamperedInfo
		done := false
		for _, u := range candidates {
			status, size, err := DownloadFile(ctx, u, dest, f.Sha256, opts)
			if err != nil {
				lastErr = err.Error()
				continue
			}
			if status == StatusVerified {
				// download.ts:197-217 — downloadModelFiles sets no `source` field;
				// the caller (runDownload) adds source:"http" only to verified
				// results (download.ts:544).
				results = append(results, Result{
					Name: f.Name, Status: status, Size: size, Expected: f.Sha256, URL: u,
				})
				done = true
				break
			}
			// Mirror returned HTTP 200 with wrong bytes — discard and fail over to next WebSeed.
			lastTampered = &tamperedInfo{size: size, url: u}
			_ = os.Remove(dest)
		}
		if !done {
			if lastTampered != nil {
				results = append(results, Result{
					Name:     f.Name,
					Status:   StatusTampered,
					Size:     lastTampered.size,
					Expected: f.Sha256,
					URL:      lastTampered.url,
					Error:    "all webseed mirrors failed SHA-256 verification",
				})
			} else {
				results = append(results, Result{
					Name: f.Name, Status: StatusMissing, Expected: f.Sha256, Error: lastErr,
				})
			}
		}
	}
	return results
}