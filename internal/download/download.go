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
// For large files (>= 16 MiB by default) on servers supporting HTTP 206 Range
// requests, downloads fan out across parallel Range chunk workers (default 8,
// configurable via NF_WEBSEED_CONNS / OW_WEBSEED_CONNS) into <dest>.part with
// a crash-resumable <dest>.part.chunks bitmap. Smaller files or servers
// without Range support stream sequentially into <dest>.part and resume via
// `Range: bytes=<n>-`.
//
// Bytes are hashed with SHA-256 and compared with the kind-2003 event's
// `sha256` tag (the trust boundary): mismatch → tampered.
//
// Authorization: Bearer $HF_TOKEN is attached only for hosts
// huggingface.co / hf.co (gated HF repos).
package download

import (
	"context"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	// Ensure http.DefaultTransport honors ALL_PROXY (including socks5h://).
	_ "github.com/nostrface/nf-go/internal/netutil"
)

const (
	defaultParallelConns    = 8
	maxParallelConns        = 32
	defaultChunkSize        = 8 * 1024 * 1024  // 8 MiB per Range chunk
	defaultMinParallelBytes = 16 * 1024 * 1024 // 16 MiB threshold
	defaultProgressInterval = 5 * time.Second
	chunkRetries            = 3
	chunkCallTimeout        = 180 * time.Second
	probeRetries            = 3
	probeCallTimeout        = 30 * time.Second
	bitmapHeaderLen         = 5 + 8 + 8 // "NFCH1" + uint64(total) + uint64(chunkSize)
)

var bitmapMagic = [5]byte{'N', 'F', 'C', 'H', '1'}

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
	StatusVerified        = "verified"
	StatusTampered        = "tampered"
	StatusMissing         = "missing"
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

// Options tunes DownloadModelFiles / DownloadFile.
type Options struct {
	// TorrentName is the torrent's display name, used for the BEP-19
	// base+<torrentName>/<relpath> fallback layout.
	TorrentName string
	// Client overrides the HTTP client used for fetching (nil = http.DefaultClient).
	Client *http.Client
	// HFToken overrides the HF token; empty = read from the environment.
	HFToken string
	// FileSize is the expected byte length of the file being downloaded (0 = unknown).
	FileSize int64
	// ParallelConns overrides the number of parallel HTTP Range workers
	// (0 = read NF_WEBSEED_CONNS / OW_WEBSEED_CONNS, default 8; 1 = single stream).
	ParallelConns int
	// ChunkSize overrides the per-chunk byte size for parallel Range downloads
	// (0 = default 8 MiB).
	ChunkSize int64
	// MinParallelBytes overrides the minimum file size before parallel Range
	// downloads engage (0 = default 16 MiB).
	MinParallelBytes int64
	// ProgressWriter receives periodic human-readable progress lines (nil =
	// os.Stderr for files >= 1 MiB unless NF_NO_PROGRESS=1).
	ProgressWriter io.Writer
	// ProgressLabel overrides the file label shown in progress lines.
	ProgressLabel string
	// ProgressInterval overrides the periodic progress cadence (0 = 5s).
	ProgressInterval time.Duration
	// AllowLoopback permits loopback WebSeed URLs (127.0.0.1, ::1, localhost)
	// for local testing. Non-loopback private/link-local/metadata addresses,
	// non-HTTP(S) schemes, and embedded userinfo remain blocked.
	AllowLoopback bool
}

// HFTokenFromEnv returns the HF token used for gated repos
// (HF_TOKEN or HUGGING_FACE_HUB_TOKEN).
func HFTokenFromEnv() string {
	if t := os.Getenv("HF_TOKEN"); t != "" {
		return t
	}
	return os.Getenv("HUGGING_FACE_HUB_TOKEN")
}

// WebSeedConnsFromEnv returns the configured parallel HTTP Range concurrency.
func WebSeedConnsFromEnv() int {
	for _, k := range []string{"NF_WEBSEED_CONNS", "OW_WEBSEED_CONNS"} {
		if raw := strings.TrimSpace(os.Getenv(k)); raw != "" {
			if n, err := strconv.Atoi(raw); err == nil {
				if n < 1 {
					return 1
				}
				if n > maxParallelConns {
					return maxParallelConns
				}
				return n
			}
		}
	}
	return defaultParallelConns
}

func progressDisabledByEnv() bool {
	v := strings.ToLower(strings.TrimSpace(os.Getenv("NF_NO_PROGRESS")))
	return v == "1" || v == "true" || v == "yes"
}

// hfHosts are the only hosts that receive the Authorization header.
var hfHosts = map[string]bool{"huggingface.co": true, "hf.co": true}

var (
	cgnatPrefix       = netip.MustParsePrefix("100.64.0.0/10")
	thisNetPrefix     = netip.MustParsePrefix("0.0.0.0/8")
	benchmarkPrefix   = netip.MustParsePrefix("198.18.0.0/15")
	ipv6DiscardPrefix = netip.MustParsePrefix("100::/64")
)

func allowLoopbackWebSeeds(opts Options) bool {
	if opts.AllowLoopback {
		return true
	}
	v := strings.ToLower(strings.TrimSpace(os.Getenv("NF_ALLOW_LOOPBACK_WEBSEEDS")))
	return v == "1" || v == "true" || v == "yes"
}

func validateWebSeedAddr(addr netip.Addr, allowLoopback bool) error {
	if !addr.IsValid() {
		return errors.New("webseed URL blocked: invalid IP address")
	}
	addr = addr.Unmap()
	if addr.IsLoopback() {
		if allowLoopback {
			return nil
		}
		return fmt.Errorf("webseed URL blocked: loopback IP %s", addr)
	}
	if addr.IsUnspecified() ||
		addr.IsLinkLocalUnicast() ||
		addr.IsLinkLocalMulticast() ||
		addr.IsPrivate() ||
		addr.IsMulticast() ||
		addr.IsInterfaceLocalMulticast() ||
		cgnatPrefix.Contains(addr) ||
		thisNetPrefix.Contains(addr) ||
		benchmarkPrefix.Contains(addr) ||
		ipv6DiscardPrefix.Contains(addr) {
		return fmt.Errorf("webseed URL blocked: non-public IP %s", addr)
	}
	return nil
}

// ValidateWebSeedURL validates a WebSeed URL against SSRF before fetching:
// only http:// and https:// schemes are allowed, embedded userinfo is
// forbidden, localhost / .local / .internal hosts are blocked, and loopback,
// private, link-local, unspecified, or reserved IP literals are rejected.
// When allowLoopback is true (via Options.AllowLoopback or
// NF_ALLOW_LOOPBACK_WEBSEEDS=1), loopback hosts/IPs are permitted while all
// other restrictions stay enforced.
func ValidateWebSeedURL(rawURL string, allowLoopback bool) error {
	u, err := url.Parse(rawURL)
	if err != nil {
		return fmt.Errorf("webseed URL blocked: invalid URL: %w", err)
	}
	scheme := strings.ToLower(u.Scheme)
	if scheme != "http" && scheme != "https" {
		return fmt.Errorf("webseed URL blocked: unsupported scheme %q", u.Scheme)
	}
	if u.User != nil {
		return errors.New("webseed URL blocked: embedded userinfo is forbidden")
	}
	host := strings.TrimSpace(u.Hostname())
	if host == "" {
		return errors.New("webseed URL blocked: missing host")
	}
	lowerHost := strings.TrimSuffix(strings.ToLower(host), ".")
	if lowerHost == "" {
		return errors.New("webseed URL blocked: missing host")
	}
	if addr, err := netip.ParseAddr(lowerHost); err == nil {
		return validateWebSeedAddr(addr, allowLoopback)
	}
	if lowerHost == "localhost" || strings.HasSuffix(lowerHost, ".localhost") {
		if allowLoopback {
			return nil
		}
		return fmt.Errorf("webseed URL blocked: loopback host %q", host)
	}
	if lowerHost == "local" || strings.HasSuffix(lowerHost, ".local") ||
		lowerHost == "internal" || strings.HasSuffix(lowerHost, ".internal") {
		return fmt.Errorf("webseed URL blocked: private/internal host %q", host)
	}
	return nil
}

func proxyHostPort(u *url.URL) string {
	if u == nil {
		return ""
	}
	host := u.Hostname()
	if host == "" {
		return ""
	}
	port := u.Port()
	if port == "" {
		switch strings.ToLower(u.Scheme) {
		case "https":
			port = "443"
		case "socks5", "socks5h":
			port = "1080"
		default:
			port = "80"
		}
	}
	return net.JoinHostPort(host, port)
}

func authHeadersFor(rawURL, token string) http.Header {
	h := http.Header{}
	if token == "" {
		return h
	}
	u, err := url.Parse(rawURL)
	if err != nil {
		return h
	}
	// Require HTTPS, no userinfo (prevents https://huggingface.co@evil.com), and exact HF host.
	if !strings.EqualFold(u.Scheme, "https") || u.User != nil {
		return h
	}
	if hfHosts[strings.ToLower(u.Hostname())] {
		h.Set("Authorization", "Bearer "+token)
	}
	return h
}

func clientWithSafeRedirects(base *http.Client, allowLoopback bool) (*http.Client, func()) {
	if base == nil {
		base = http.DefaultClient
	}
	clone := *base
	cleanup := func() {}

	var baseTr *http.Transport
	if base.Transport == nil {
		if dt, ok := http.DefaultTransport.(*http.Transport); ok {
			baseTr = dt
		}
	} else if tr, ok := base.Transport.(*http.Transport); ok {
		baseTr = tr
	}
	if baseTr != nil {
		tr := baseTr.Clone()
		var proxyAddrs sync.Map
		origProxy := tr.Proxy
		if origProxy != nil {
			tr.Proxy = func(req *http.Request) (*url.URL, error) {
				pu, err := origProxy(req)
				if err == nil && pu != nil {
					if hp := proxyHostPort(pu); hp != "" {
						proxyAddrs.Store(hp, struct{}{})
					}
				}
				return pu, err
			}
		}
		origDial := tr.DialContext
		if origDial == nil {
			d := &net.Dialer{Timeout: 30 * time.Second, KeepAlive: 30 * time.Second}
			origDial = d.DialContext
		}
		tr.DialContext = func(ctx context.Context, network, addr string) (net.Conn, error) {
			if _, isProxy := proxyAddrs.Load(addr); isProxy {
				return origDial(ctx, network, addr)
			}
			host, port, err := net.SplitHostPort(addr)
			if err != nil {
				return nil, fmt.Errorf("webseed dial blocked: invalid address %q: %w", addr, err)
			}
			lowerHost := strings.TrimSuffix(strings.ToLower(host), ".")
			if ip, err := netip.ParseAddr(lowerHost); err == nil {
				if verr := validateWebSeedAddr(ip, allowLoopback); verr != nil {
					return nil, verr
				}
				return origDial(ctx, network, net.JoinHostPort(ip.Unmap().String(), port))
			}
			ips, err := net.DefaultResolver.LookupNetIP(ctx, "ip", host)
			if err != nil {
				return nil, err
			}
			if len(ips) == 0 {
				return nil, fmt.Errorf("webseed dial blocked: no IPs resolved for %q", host)
			}
			for _, ip := range ips {
				if verr := validateWebSeedAddr(ip, allowLoopback); verr != nil {
					return nil, fmt.Errorf("%w (resolved from %q)", verr, host)
				}
			}
			var lastErr error
			for _, ip := range ips {
				conn, derr := origDial(ctx, network, net.JoinHostPort(ip.Unmap().String(), port))
				if derr == nil {
					return conn, nil
				}
				lastErr = derr
			}
			return nil, lastErr
		}
		clone.Transport = tr
		cleanup = tr.CloseIdleConnections
	}

	origCheck := base.CheckRedirect
	clone.CheckRedirect = func(req *http.Request, via []*http.Request) error {
		if origCheck != nil {
			if err := origCheck(req, via); err != nil {
				return err
			}
		} else if len(via) >= 10 {
			return fmt.Errorf("stopped after 10 redirects")
		}
		if req.URL == nil {
			return errors.New("webseed redirect blocked: missing URL")
		}
		if err := ValidateWebSeedURL(req.URL.String(), allowLoopback); err != nil {
			return fmt.Errorf("redirect %w", err)
		}
		// Never forward Authorization to a non-HF or non-HTTPS redirect hop.
		if !strings.EqualFold(req.URL.Scheme, "https") || req.URL.User != nil || !hfHosts[strings.ToLower(req.URL.Hostname())] {
			req.Header.Del("Authorization")
		}
		return nil
	}
	return &clone, cleanup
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

func resolveProgressWriter(opts Options, fileSize int64) io.Writer {
	if opts.ProgressWriter != nil {
		return opts.ProgressWriter
	}
	if progressDisabledByEnv() {
		return io.Discard
	}
	if fileSize >= 1<<20 {
		return os.Stderr
	}
	return io.Discard
}

func humanBytes(n int64) string {
	const (
		kib = 1024
		mib = 1024 * kib
		gib = 1024 * mib
	)
	switch {
	case n >= gib:
		return fmt.Sprintf("%.2f GiB", float64(n)/float64(gib))
	case n >= mib:
		return fmt.Sprintf("%.1f MiB", float64(n)/float64(mib))
	case n >= kib:
		return fmt.Sprintf("%.1f KiB", float64(n)/float64(kib))
	default:
		return fmt.Sprintf("%d B", n)
	}
}

func humanDuration(d time.Duration) string {
	if d < 0 {
		d = 0
	}
	secs := int64(d.Round(time.Second) / time.Second)
	if secs < 60 {
		return fmt.Sprintf("%ds", secs)
	}
	if secs < 3600 {
		return fmt.Sprintf("%dm%02ds", secs/60, secs%60)
	}
	return fmt.Sprintf("%dh%02dm", secs/3600, (secs%3600)/60)
}

func parseContentRangeTotal(h string) (int64, bool) {
	// Format: "bytes 0-0/12345"
	slash := strings.LastIndexByte(h, '/')
	if slash < 0 || slash+1 >= len(h) {
		return 0, false
	}
	raw := strings.TrimSpace(h[slash+1:])
	if raw == "*" {
		return 0, false
	}
	n, err := strconv.ParseInt(raw, 10, 64)
	if err != nil || n <= 0 {
		return 0, false
	}
	return n, true
}

func probeRangeSupport(ctx context.Context, client *http.Client, rawURL, token string) (total int64, ok bool) {
	for attempt := 0; attempt < probeRetries; attempt++ {
		if ctx.Err() != nil {
			return 0, false
		}
		if attempt > 0 {
			select {
			case <-ctx.Done():
				return 0, false
			case <-time.After(time.Duration(attempt) * 500 * time.Millisecond):
			}
		}
		probeCtx, cancel := context.WithTimeout(ctx, probeCallTimeout)
		req, err := http.NewRequestWithContext(probeCtx, http.MethodGet, rawURL, nil)
		if err != nil {
			cancel()
			return 0, false
		}
		for k, vs := range authHeadersFor(rawURL, token) {
			for _, v := range vs {
				req.Header.Add(k, v)
			}
		}
		req.Header.Set("Range", "bytes=0-0")
		res, err := client.Do(req)
		if err != nil {
			cancel()
			continue
		}
		_, _ = io.Copy(io.Discard, io.LimitReader(res.Body, 4096))
		_ = res.Body.Close()
		cancel()
		if res.StatusCode == http.StatusPartialContent {
			if n, valid := parseContentRangeTotal(res.Header.Get("Content-Range")); valid {
				return n, true
			}
			return 0, false
		}
		// Definitive non-Range response (e.g. 200 OK or 4xx): don't retry.
		if res.StatusCode >= 200 && res.StatusCode < 500 && res.StatusCode != http.StatusTooManyRequests {
			return 0, false
		}
	}
	return 0, false
}

func openOrInitBitmap(bitmapPath, partPath string, total, chunkSize int64, numChunks int) (*os.File, []byte, error) {
	expectedLen := int64(bitmapHeaderLen + numChunks)
	pst, perr := os.Stat(partPath)
	// Reuse existing bitmap when .part already matches total size and the
	// bitmap header matches total + chunkSize.
	if perr == nil && pst.Size() == total {
		if data, rerr := os.ReadFile(bitmapPath); rerr == nil && int64(len(data)) == expectedLen {
			var magic [5]byte
			copy(magic[:], data[:5])
			gotTotal := int64(binary.BigEndian.Uint64(data[5:13]))
			gotChunk := int64(binary.BigEndian.Uint64(data[13:21]))
			if magic == bitmapMagic && gotTotal == total && gotChunk == chunkSize {
				f, oerr := os.OpenFile(bitmapPath, os.O_RDWR, 0o644)
				if oerr == nil {
					bm := make([]byte, numChunks)
					copy(bm, data[bitmapHeaderLen:])
					return f, bm, nil
				}
			}
		}
	}

	header := make([]byte, expectedLen)
	copy(header[:5], bitmapMagic[:])
	binary.BigEndian.PutUint64(header[5:13], uint64(total))
	binary.BigEndian.PutUint64(header[13:21], uint64(chunkSize))
	bm := make([]byte, numChunks)

	// Migrate a legacy sequential .part file (0 < size < total, no existing
	// bitmap) by marking all complete contiguous chunks from byte 0 as done.
	if perr == nil && pst.Size() > 0 && pst.Size() < total {
		if _, berr := os.Stat(bitmapPath); os.IsNotExist(berr) {
			complete := int(pst.Size() / chunkSize)
			if complete > numChunks {
				complete = numChunks
			}
			for i := 0; i < complete; i++ {
				bm[i] = 1
				header[bitmapHeaderLen+i] = 1
			}
		}
	}

	if err := os.WriteFile(bitmapPath, header, 0o644); err != nil {
		return nil, nil, err
	}
	f, err := os.OpenFile(bitmapPath, os.O_RDWR, 0o644)
	if err != nil {
		return nil, nil, err
	}
	return f, bm, nil
}

func sha256FileSized(path string) (string, int64, error) {
	f, err := os.Open(path)
	if err != nil {
		return "", 0, err
	}
	defer f.Close()
	h := sha256.New()
	n, err := io.Copy(h, f)
	if err != nil {
		return "", 0, err
	}
	return hex.EncodeToString(h.Sum(nil)), n, nil
}

func downloadFileParallel(
	ctx context.Context,
	client *http.Client,
	rawURL, destPath, expectedSha256, token string,
	total, chunkSize int64,
	conns int,
	progressW io.Writer,
	label string,
	interval time.Duration,
) (string, int64, error) {
	partPath := destPath + ".part"
	bitmapPath := destPath + ".part.chunks"
	if err := os.MkdirAll(filepath.Dir(partPath), 0o755); err != nil {
		return "", 0, err
	}

	numChunks := int((total + chunkSize - 1) / chunkSize)
	bmFile, bitmap, err := openOrInitBitmap(bitmapPath, partPath, total, chunkSize, numChunks)
	if err != nil {
		return "", 0, err
	}
	defer bmFile.Close()

	partFile, err := os.OpenFile(partPath, os.O_CREATE|os.O_RDWR, 0o644)
	if err != nil {
		return "", 0, err
	}
	if st, serr := partFile.Stat(); serr != nil || st.Size() != total {
		if terr := partFile.Truncate(total); terr != nil {
			_ = partFile.Close()
			return "", 0, terr
		}
	}

	var alreadyDone int64
	pending := make([]int, 0, numChunks)
	for i := 0; i < numChunks; i++ {
		start := int64(i) * chunkSize
		end := start + chunkSize
		if end > total {
			end = total
		}
		if bitmap[i] == 1 {
			alreadyDone += end - start
		} else {
			pending = append(pending, i)
		}
	}

	var doneBytes atomic.Int64
	doneBytes.Store(alreadyDone)
	var sessionBytes atomic.Int64
	started := time.Now()

	if progressW != io.Discard {
		if alreadyDone > 0 {
			fmt.Fprintf(progressW, "[nf] resuming %s (%s / %s already on disk, %dx Range)\n",
				label, humanBytes(alreadyDone), humanBytes(total), conns)
		} else {
			fmt.Fprintf(progressW, "[nf] pulling %s (%s, %dx parallel Range)\n",
				label, humanBytes(total), conns)
		}
	}

	// Periodic non-TTY progress reporter.
	stopProgress := make(chan struct{})
	var progressWG sync.WaitGroup
	if progressW != io.Discard && len(pending) > 0 {
		if interval <= 0 {
			interval = defaultProgressInterval
		}
		progressWG.Add(1)
		go func() {
			defer progressWG.Done()
			ticker := time.NewTicker(interval)
			defer ticker.Stop()
			for {
				select {
				case <-stopProgress:
					return
				case <-ctx.Done():
					return
				case <-ticker.C:
					cur := doneBytes.Load()
					elapsed := time.Since(started).Seconds()
					rate := 0.0
					if elapsed > 0 {
						rate = float64(sessionBytes.Load()) / elapsed
					}
					pct := 100.0 * float64(cur) / float64(total)
					eta := "—"
					if rate > 1 && cur < total {
						eta = humanDuration(time.Duration(float64(total-cur)/rate) * time.Second)
					}
					fmt.Fprintf(progressW, "[nf] %s: %s / %s (%.1f%%) · %.2f MB/s · ETA %s\n",
						label, humanBytes(cur), humanBytes(total), pct, rate/(1024*1024), eta)
				}
			}
		}()
	}

	workerCtx, cancelWorkers := context.WithCancel(ctx)
	defer cancelWorkers()

	jobs := make(chan int, len(pending))
	for _, idx := range pending {
		jobs <- idx
	}
	close(jobs)

	workers := conns
	if workers > len(pending) {
		workers = len(pending)
	}
	if workers < 1 && len(pending) > 0 {
		workers = 1
	}

	var firstErr error
	var errOnce sync.Once
	var wg sync.WaitGroup

	for w := 0; w < workers; w++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			buf := make([]byte, 64*1024)
			for idx := range jobs {
				if workerCtx.Err() != nil {
					return
				}
				start := int64(idx) * chunkSize
				end := start + chunkSize - 1
				if end >= total {
					end = total - 1
				}
				expectedLen := end - start + 1

				var chunkErr error
				for attempt := 0; attempt < chunkRetries; attempt++ {
					if workerCtx.Err() != nil {
						chunkErr = workerCtx.Err()
						break
					}
					if attempt > 0 {
						select {
						case <-workerCtx.Done():
							chunkErr = workerCtx.Err()
							break
						case <-time.After(time.Duration(attempt) * 500 * time.Millisecond):
						}
					}
					chunkErr = fetchAndWriteChunk(
						workerCtx, client, rawURL, token, partFile,
						start, end, expectedLen, buf, &doneBytes, &sessionBytes,
					)
					if chunkErr == nil {
						break
					}
				}
				if chunkErr != nil {
					errOnce.Do(func() {
						firstErr = chunkErr
						cancelWorkers()
					})
					return
				}
				if _, werr := bmFile.WriteAt([]byte{1}, int64(bitmapHeaderLen+idx)); werr != nil {
					errOnce.Do(func() {
						firstErr = werr
						cancelWorkers()
					})
					return
				}
			}
		}()
	}

	wg.Wait()
	close(stopProgress)
	progressWG.Wait()

	if closeErr := partFile.Close(); closeErr != nil && firstErr == nil {
		firstErr = closeErr
	}
	if firstErr != nil {
		return "", 0, firstErr
	}

	// Verify full SHA-256 sequentially from disk before committing rename.
	actual, hashedSize, err := sha256FileSized(partPath)
	if err != nil {
		return "", 0, err
	}
	_ = bmFile.Close()
	_ = os.Remove(bitmapPath)

	var status string
	if strings.EqualFold(actual, strings.ToLower(expectedSha256)) {
		if err := AtomicRename(partPath, destPath); err != nil {
			return "", 0, err
		}
		status = StatusVerified
	} else {
		_ = os.Remove(partPath)
		status = StatusTampered
	}
	if progressW != io.Discard {
		elapsed := time.Since(started).Seconds()
		rate := 0.0
		if elapsed > 0 {
			rate = float64(sessionBytes.Load()) / elapsed / (1024 * 1024)
		}
		fmt.Fprintf(progressW, "[nf] %s %s (%s, %.2f MB/s)\n", status, label, humanBytes(hashedSize), rate)
	}
	return status, hashedSize, nil
}

func fetchAndWriteChunk(
	ctx context.Context,
	client *http.Client,
	rawURL, token string,
	partFile *os.File,
	start, end, expectedLen int64,
	buf []byte,
	doneBytes, sessionBytes *atomic.Int64,
) error {
	chunkCtx, cancel := context.WithTimeout(ctx, chunkCallTimeout)
	defer cancel()
	req, err := http.NewRequestWithContext(chunkCtx, http.MethodGet, rawURL, nil)
	if err != nil {
		return err
	}
	for k, vs := range authHeadersFor(rawURL, token) {
		for _, v := range vs {
			req.Header.Add(k, v)
		}
	}
	req.Header.Set("Range", fmt.Sprintf("bytes=%d-%d", start, end))

	res, err := client.Do(req)
	if err != nil {
		return err
	}
	defer res.Body.Close()
	if res.StatusCode != http.StatusPartialContent {
		return fmt.Errorf("HTTP %d for Range %d-%d of %s", res.StatusCode, start, end, rawURL)
	}

	offset := start
	var written int64
	rollback := func() {
		if written > 0 {
			doneBytes.Add(-written)
			sessionBytes.Add(-written)
		}
	}
	for {
		n, rerr := res.Body.Read(buf)
		if n > 0 {
			if written+int64(n) > expectedLen {
				rollback()
				return fmt.Errorf("range chunk overflow for %s (%d-%d)", rawURL, start, end)
			}
			if _, werr := partFile.WriteAt(buf[:n], offset); werr != nil {
				rollback()
				return werr
			}
			offset += int64(n)
			written += int64(n)
			doneBytes.Add(int64(n))
			sessionBytes.Add(int64(n))
		}
		if rerr == io.EOF {
			break
		}
		if rerr != nil {
			rollback()
			return rerr
		}
	}
	if written != expectedLen {
		rollback()
		return fmt.Errorf("short range chunk for %s (%d-%d): got %d, want %d", rawURL, start, end, written, expectedLen)
	}
	return nil
}

// DownloadFile streams url into destPath, using parallel HTTP Range chunks for
// large files on Range-capable servers (or resuming sequentially from
// destPath+".part" with `Range: bytes=<n>-`), hashes the bytes with SHA-256,
// and returns the verification status against expectedSha256.
func DownloadFile(ctx context.Context, rawURL, destPath, expectedSha256 string, opts Options) (status string, size int64, err error) {
	allowLoopback := allowLoopbackWebSeeds(opts)
	if err := ValidateWebSeedURL(rawURL, allowLoopback); err != nil {
		return "", 0, err
	}
	client, cleanup := clientWithSafeRedirects(opts.Client, allowLoopback)
	defer cleanup()
	token := opts.HFToken
	if token == "" {
		token = HFTokenFromEnv()
	}

	conns := opts.ParallelConns
	if conns <= 0 {
		conns = WebSeedConnsFromEnv()
	}
	if conns > maxParallelConns {
		conns = maxParallelConns
	}
	chunkSize := opts.ChunkSize
	if chunkSize <= 0 {
		chunkSize = defaultChunkSize
	}
	minParallel := opts.MinParallelBytes
	if minParallel <= 0 {
		minParallel = defaultMinParallelBytes
	}

	label := opts.ProgressLabel
	if label == "" {
		label = filepath.Base(destPath)
	}
	progressW := resolveProgressWriter(opts, opts.FileSize)

	// Engage parallel Range chunks when concurrency > 1 and expected file size
	// meets the threshold (skipping extra probe for small files or unknown-size
	// direct single-file calls).
	if conns > 1 && opts.FileSize >= minParallel {
		if probedTotal, ok := probeRangeSupport(ctx, client, rawURL, token); ok && probedTotal >= minParallel {
			if opts.FileSize == 0 || probedTotal == opts.FileSize {
				return downloadFileParallel(
					ctx, client, rawURL, destPath, expectedSha256, token,
					probedTotal, chunkSize, conns, progressW, label, opts.ProgressInterval,
				)
			}
		}
	}

	// Single-stream download + Range resume path.
	partPath := destPath + ".part"
	_ = os.Remove(destPath + ".part.chunks")
	if err := os.MkdirAll(filepath.Dir(partPath), 0o755); err != nil {
		return "", 0, err
	}
	existing := int64(0)
	if st, err := os.Stat(partPath); err == nil {
		existing = st.Size()
	}
	if existing > 0 && opts.FileSize > 0 && existing >= opts.FileSize {
		if existing == opts.FileSize {
			if existingSha, hashedSz, herr := sha256FileSized(partPath); herr == nil && strings.EqualFold(existingSha, strings.ToLower(expectedSha256)) {
				if rerr := AtomicRename(partPath, destPath); rerr != nil {
					return "", 0, rerr
				}
				return StatusVerified, hashedSz, nil
			}
		}
		_ = os.Remove(partPath)
		existing = 0
	}

	doStreamReq := func(offset int64) (*http.Response, error) {
		r, rerr := http.NewRequestWithContext(ctx, http.MethodGet, rawURL, nil)
		if rerr != nil {
			return nil, rerr
		}
		for k, vs := range authHeadersFor(rawURL, token) {
			for _, v := range vs {
				r.Header.Add(k, v)
			}
		}
		if offset > 0 {
			r.Header.Set("Range", fmt.Sprintf("bytes=%d-", offset))
		}
		return client.Do(r)
	}

	res, err := doStreamReq(existing)
	if err != nil {
		return "", 0, err
	}
	if existing > 0 && res.StatusCode == http.StatusRequestedRangeNotSatisfiable {
		_ = res.Body.Close()
		if existingSha, hashedSz, herr := sha256FileSized(partPath); herr == nil &&
			strings.EqualFold(existingSha, strings.ToLower(expectedSha256)) &&
			(opts.FileSize <= 0 || hashedSz == opts.FileSize) {
			if rerr := AtomicRename(partPath, destPath); rerr != nil {
				return "", 0, rerr
			}
			return StatusVerified, hashedSz, nil
		}
		_ = os.Remove(partPath)
		existing = 0
		res, err = doStreamReq(0)
		if err != nil {
			return "", 0, err
		}
	}
	defer res.Body.Close()
	if res.StatusCode != http.StatusPartialContent &&
		!(res.StatusCode >= 200 && res.StatusCode < 300) {
		return "", 0, fmt.Errorf("HTTP %d for %s", res.StatusCode, rawURL)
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
	var sessionWritten int64
	started := time.Now()
	lastReport := started
	interval := opts.ProgressInterval
	if interval <= 0 {
		interval = defaultProgressInterval
	}
	totalHint := opts.FileSize
	if totalHint <= 0 && res.ContentLength > 0 {
		if resume {
			totalHint = existing + res.ContentLength
		} else {
			totalHint = res.ContentLength
		}
	}

	buf := make([]byte, 32*1024)
	for {
		n, rerr := res.Body.Read(buf)
		if n > 0 {
			hash.Write(buf[:n])
			written += int64(n)
			sessionWritten += int64(n)
			if _, werr := out.Write(buf[:n]); werr != nil {
				out.Close()
				return "", 0, werr
			}
			if progressW != io.Discard && time.Since(lastReport) >= interval {
				lastReport = time.Now()
				elapsed := lastReport.Sub(started).Seconds()
				rate := 0.0
				if elapsed > 0 {
					rate = float64(sessionWritten) / elapsed
				}
				if totalHint > 0 {
					pct := 100.0 * float64(written) / float64(totalHint)
					eta := "—"
					if rate > 1 && written < totalHint {
						eta = humanDuration(time.Duration(float64(totalHint-written)/rate) * time.Second)
					}
					fmt.Fprintf(progressW, "[nf] %s: %s / %s (%.1f%%) · %.2f MB/s · ETA %s\n",
						label, humanBytes(written), humanBytes(totalHint), pct, rate/(1024*1024), eta)
				} else {
					fmt.Fprintf(progressW, "[nf] %s: %s · %.2f MB/s\n",
						label, humanBytes(written), rate/(1024*1024))
				}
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
	if strings.EqualFold(actual, strings.ToLower(expectedSha256)) {
		if err := AtomicRename(partPath, destPath); err != nil {
			return "", 0, err
		}
		status = StatusVerified
	} else {
		_ = os.Remove(partPath)
		status = StatusTampered
	}
	if progressW != io.Discard {
		elapsed := time.Since(started).Seconds()
		rate := 0.0
		if elapsed > 0 {
			rate = float64(sessionWritten) / elapsed / (1024 * 1024)
		}
		fmt.Fprintf(progressW, "[nf] %s %s (%s, %.2f MB/s)\n", status, label, humanBytes(written), rate)
	}
	return status, written, nil
}

// AtomicRename renames src over dst, clearing any read-only attribute on an
// existing dst and retrying with short backoff (25ms..250ms) for transient
// Windows Defender / antivirus / indexer sharing locks.
func AtomicRename(src, dst string) error {
	clearReadOnly := func(p string) {
		if st, err := os.Lstat(p); err == nil && st.Mode()&os.ModeSymlink == 0 && st.Mode().Perm()&0o200 == 0 {
			_ = os.Chmod(p, st.Mode().Perm()|0o200)
		}
	}
	clearReadOnly(dst)
	err := os.Rename(src, dst)
	if err == nil {
		return nil
	}
	if _, serr := os.Lstat(src); errors.Is(serr, os.ErrNotExist) {
		return err
	}
	for _, d := range []time.Duration{
		25 * time.Millisecond,
		50 * time.Millisecond,
		100 * time.Millisecond,
		250 * time.Millisecond,
	} {
		time.Sleep(d)
		clearReadOnly(dst)
		if err = os.Rename(src, dst); err == nil {
			return nil
		}
		if _, serr := os.Lstat(src); errors.Is(serr, os.ErrNotExist) {
			return err
		}
	}
	return err
}

func isDOSReservedName(seg string) bool {
	trimmed := strings.TrimRight(seg, ". ")
	stem := trimmed
	if dot := strings.IndexByte(stem, '.'); dot >= 0 {
		stem = stem[:dot]
	}
	switch strings.ToUpper(stem) {
	case "CON", "PRN", "AUX", "NUL",
		"COM1", "COM2", "COM3", "COM4", "COM5", "COM6", "COM7", "COM8", "COM9",
		"LPT1", "LPT2", "LPT3", "LPT4", "LPT5", "LPT6", "LPT7", "LPT8", "LPT9":
		return true
	}
	return false
}

func isValidRelPath(name string) bool {
	if name == "" || strings.HasPrefix(name, "/") || strings.HasSuffix(name, "/") {
		return false
	}
	if strings.ContainsAny(name, "\x00\\:<>\"|?*") {
		return false
	}
	if filepath.IsAbs(name) {
		return false
	}
	for _, seg := range strings.Split(name, "/") {
		if seg == "" || seg == "." || seg == ".." {
			return false
		}
		if strings.HasSuffix(seg, " ") || strings.HasSuffix(seg, ".") {
			return false
		}
		if isDOSReservedName(seg) {
			return false
		}
	}
	return true
}

// SafeJoin resolves name under dir, refusing empty paths, "."/".." segments,
// absolute/drive-letter/ADS (":") paths, null bytes, backslashes, Windows
// wildcard/illegal chars (< > " | ? *), DOS device basenames, or escaping paths.
func SafeJoin(dir, name string) (string, bool) {
	if dir == "" || !isValidRelPath(name) {
		return "", false
	}
	base, err := filepath.Abs(dir)
	if err != nil {
		return "", false
	}
	abs, err := filepath.Abs(filepath.Join(base, filepath.FromSlash(name)))
	if err != nil {
		return "", false
	}
	rel, err := filepath.Rel(base, abs)
	if err != nil {
		return "", false
	}
	// Reject empty, "." (dir itself), or any path starting with ".." (e.g. "..config").
	if rel == "" || rel == "." || strings.HasPrefix(rel, "..") || filepath.IsAbs(rel) {
		return "", false
	}
	return abs, true
}

// DownloadModelFiles tries every web seed URL for every file and verifies
// the streamed SHA-256 against the event's sha256 tags.
func DownloadModelFiles(ctx context.Context, files []File, webSeeds []WebSeed, dir string, opts Options) []Result {
	results := make([]Result, 0, len(files))
	totalFiles := len(files)
	for i, f := range files {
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
		fileOpts := opts
		fileOpts.FileSize = f.Size
		if fileOpts.ProgressLabel == "" {
			fileOpts.ProgressLabel = fmt.Sprintf("[%d/%d] %s", i+1, totalFiles, f.Name)
		}

		var lastErr string
		type tamperedInfo struct {
			size int64
			url  string
		}
		var lastTampered *tamperedInfo
		done := false
		for _, u := range candidates {
			status, size, err := DownloadFile(ctx, u, dest, f.Sha256, fileOpts)
			if err != nil {
				lastErr = err.Error()
				continue
			}
			if status == StatusVerified && size == f.Size {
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
			warnW := resolveProgressWriter(fileOpts, f.Size)
			if lastTampered != nil {
				if warnW != io.Discard {
					fmt.Fprintf(warnW, "[nf] warn: %s failed SHA-256 on all mirrors (last: %s)\n", f.Name, lastTampered.url)
				}
				results = append(results, Result{
					Name:     f.Name,
					Status:   StatusTampered,
					Size:     lastTampered.size,
					Expected: f.Sha256,
					URL:      lastTampered.url,
					Error:    "all webseed mirrors failed SHA-256 verification",
				})
			} else {
				if warnW != io.Discard {
					fmt.Fprintf(warnW, "[nf] warn: %s skipped (%s)\n", f.Name, lastErr)
				}
				results = append(results, Result{
					Name: f.Name, Status: StatusMissing, Expected: f.Sha256, Error: lastErr,
				})
			}
		}
	}
	return results
}
