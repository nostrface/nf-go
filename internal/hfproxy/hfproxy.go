// Package hfproxy implements the local Hugging Face Hub-compatible HF_ENDPOINT
// proxy (`nf serve` / `nf hf-proxy`), mirroring apps/cli/src/hf-proxy.ts.
//
// Supported endpoints:
//   - GET  /health, /healthz
//   - GET  /api/{models|datasets}/{repo}[/revision/{rev}]
//   - GET  /api/{models|datasets}/{repo}/tree/{rev}[/{subdir}]
//   - HEAD /[datasets/|models/]{repo}/resolve/{rev}/{path}
//   - GET  /[datasets/|models/]{repo}/resolve/{rev}/{path}  (200 + 206 Range)
//
// Indexed files are fetched via BitTorrent P2P (BEP-47/52 single-file selective
// fetch) with automatic fallback to BEP-19 WebSeeds, flat HF mirrors, and IPFS
// gateways — and ALWAYS SHA-256 verified against the signed kind-2003 event
// before bytes are cached or served. Unindexed repos transparently proxy to
// https://huggingface.co unless UpstreamFallback is false (`--no-upstream`).
package hfproxy

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/nostrface/nf-go/internal/bt"
	"github.com/nostrface/nf-go/internal/download"
	"github.com/nostrface/nf-go/internal/nostr"
)

// DefaultUpstream is the default Hugging Face Hub origin for unindexed repos.
const DefaultUpstream = "https://huggingface.co"

var (
	// ErrInvalidPath is returned by ParsePath when a path contains traversal
	// sequences (".", "..", "\", "\0", encoded slashes) or invalid escapes.
	ErrInvalidPath = errors.New("invalid path")
	// ErrNotMatched is returned by ParsePath when a clean path does not match
	// any handled HF_ENDPOINT route.
	ErrNotMatched = errors.New("route not matched")
)

var (
	v1HexRe = regexp.MustCompile(`^[0-9a-fA-F]{40}$`)
	v2HexRe = regexp.MustCompile(`^[0-9a-fA-F]{64}$`)
)

// DefaultCacheDir returns $XDG_CACHE_HOME/nostrface/hf-proxy or
// ~/.cache/nostrface/hf-proxy.
func DefaultCacheDir() string {
	if xdg := strings.TrimSpace(os.Getenv("XDG_CACHE_HOME")); xdg != "" {
		return filepath.Join(xdg, "nostrface", "hf-proxy")
	}
	home := strings.TrimSpace(os.Getenv("HOME"))
	if home == "" {
		home = strings.TrimSpace(os.Getenv("USERPROFILE"))
	}
	if home == "" {
		if h, err := os.UserHomeDir(); err == nil && strings.TrimSpace(h) != "" {
			home = h
		}
	}
	if home == "" {
		home = os.TempDir()
	}
	return filepath.Join(home, ".cache", "nostrface", "hf-proxy")
}

// Options configures a local HF_ENDPOINT proxy server.
type Options struct {
	Host             string
	Port             int
	Relays           []string
	CacheDir         string
	Authors          []string
	P2P              bool
	PeerTimeout      time.Duration
	StallTimeout     time.Duration
	UpstreamFallback bool
	UpstreamBase     string
	CacheTTL         time.Duration
	EngineOptions    bt.EngineOptions
	IPFSGateways     []string
	// Optional embedded local web UI handler (`nf ui` / `nf serve --ui`).
	UIHandler http.Handler
	// Test hooks (nil => production defaults).
	LoadEvents func(ctx context.Context) ([]*nostr.ParsedModelEvent, error)
	HTTPClient *http.Client
	Log        io.Writer
}

// Route represents a parsed HF_ENDPOINT request route.
type Route struct {
	Kind     string          // "health" | "repo-info" | "tree" | "resolve"
	RepoType nostr.ModelType // "model" | "dataset"
	RepoID   string
	Revision string
	Subdir   string
	FilePath string
}

// ByteRange represents a validated inclusive byte range [Start, End].
type ByteRange struct {
	Start int64
	End   int64
}

var loopbackHosts = map[string]bool{
	"127.0.0.1": true,
	"localhost": true,
	"::1":       true,
	"[::1]":     true,
}

func isLoopbackBind(host string) bool {
	return loopbackHosts[strings.ToLower(strings.TrimSpace(host))]
}

// OfficialNostrFacePubkey is the verified _@nostrface.co indexer pubkey.
const OfficialNostrFacePubkey = "abab7fb1838a7aa61cedb1398107651aba219b79c5835eb0c70b58a676d46742"

var strictInfoHashRe = regexp.MustCompile(`^[0-9a-f]{40}([0-9a-f]{24})?$`)

func isAllowedOrigin(r *http.Request) bool {
	if sfs := strings.ToLower(strings.TrimSpace(r.Header.Get("Sec-Fetch-Site"))); sfs == "cross-site" {
		return false
	}
	origin := strings.TrimSpace(r.Header.Get("Origin"))
	if origin == "" {
		return true
	}
	u, err := url.Parse(origin)
	if err != nil {
		return false
	}
	return loopbackHosts[strings.ToLower(u.Hostname())]
}

func isAllowedHostHeader(hostHeader string) bool {
	if hostHeader == "" {
		return true
	}
	trimmed := strings.ToLower(strings.TrimSpace(hostHeader))
	if strings.HasPrefix(trimmed, "[::1]") {
		return true
	}
	bare := trimmed
	if h, _, err := net.SplitHostPort(trimmed); err == nil {
		bare = h
	}
	return loopbackHosts[bare]
}

func contentTypeForPath(filePath string) string {
	lower := strings.ToLower(filePath)
	if strings.HasSuffix(lower, ".json") {
		return "application/json; charset=utf-8"
	}
	if strings.HasSuffix(lower, ".md") || strings.HasSuffix(lower, ".txt") || strings.HasSuffix(lower, ".py") {
		return "text/plain; charset=utf-8"
	}
	return "application/octet-stream"
}

func sendJSON(w http.ResponseWriter, status int, body any) {
	b, err := json.Marshal(body)
	if err != nil {
		b = []byte(`{"error":"json marshal failed"}`)
		status = http.StatusInternalServerError
	}
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.Header().Set("Content-Length", strconv.Itoa(len(b)))
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(status)
	_, _ = w.Write(b)
}

// ParsePath parses a raw HTTP path into a structured HF_ENDPOINT Route.
// It rejects any path traversal segments (".", "..", "/", "\", "\0" after URL
// decoding) or malformed percent-encoding with ErrInvalidPath.
func ParsePath(rawPath string) (Route, error) {
	if rawPath == "/health" || rawPath == "/healthz" {
		return Route{Kind: "health"}, nil
	}
	if strings.ContainsAny(rawPath, "\\\x00") {
		return Route{}, ErrInvalidPath
	}

	rawSegs := strings.Split(rawPath, "/")
	segs := make([]string, 0, len(rawSegs))
	for _, s := range rawSegs {
		if s == "" {
			continue
		}
		d, err := url.PathUnescape(s)
		if err != nil {
			return Route{}, ErrInvalidPath
		}
		if d == "." || d == ".." || strings.ContainsAny(d, "/\\\x00") {
			return Route{}, ErrInvalidPath
		}
		segs = append(segs, d)
	}
	if len(segs) == 0 {
		return Route{}, ErrNotMatched
	}

	// /api/{models|datasets}/{org}/{repo}[/revision/{rev} | /tree/{rev}[/{subdir...}]]
	if segs[0] == "api" && len(segs) >= 3 && (segs[1] == "models" || segs[1] == "datasets") {
		repoType := nostr.ModelTypeModel
		if segs[1] == "datasets" {
			repoType = nostr.ModelTypeDataset
		}
		rest := segs[2:]
		treeIdx := indexOf(rest, "tree")
		if treeIdx >= 1 && len(rest) > treeIdx+1 {
			return Route{
				Kind:     "tree",
				RepoType: repoType,
				RepoID:   strings.Join(rest[:treeIdx], "/"),
				Revision: rest[treeIdx+1],
				Subdir:   strings.Join(rest[treeIdx+2:], "/"),
			}, nil
		}
		revIdx := indexOf(rest, "revision")
		if revIdx >= 1 && len(rest) == revIdx+2 {
			return Route{
				Kind:     "repo-info",
				RepoType: repoType,
				RepoID:   strings.Join(rest[:revIdx], "/"),
				Revision: rest[revIdx+1],
			}, nil
		}
		if len(rest) == 1 || len(rest) == 2 {
			return Route{
				Kind:     "repo-info",
				RepoType: repoType,
				RepoID:   strings.Join(rest, "/"),
			}, nil
		}
		return Route{}, ErrNotMatched
	}

	// /[datasets/|models/]{org}/{repo}/resolve/{rev}/{filePath...}
	repoType := nostr.ModelTypeModel
	offset := 0
	if segs[0] == "datasets" {
		repoType = nostr.ModelTypeDataset
		offset = 1
	} else if segs[0] == "models" {
		repoType = nostr.ModelTypeModel
		offset = 1
	}
	rest := segs[offset:]
	resolveIdx := indexOf(rest, "resolve")
	if resolveIdx >= 1 && len(rest) >= resolveIdx+3 {
		return Route{
			Kind:     "resolve",
			RepoType: repoType,
			RepoID:   strings.Join(rest[:resolveIdx], "/"),
			Revision: rest[resolveIdx+1],
			FilePath: strings.Join(rest[resolveIdx+2:], "/"),
		}, nil
	}

	return Route{}, ErrNotMatched
}

func indexOf(ss []string, target string) int {
	for i, s := range ss {
		if s == target {
			return i
		}
	}
	return -1
}

// ParseByteRange parses a single RFC 9110 `Range: bytes=...` header.
// Returns (nil, false) when no valid bytes= header is present,
// (nil, true) when unsatisfiable (HTTP 416), or (&ByteRange, false) on success.
func ParseByteRange(rangeHeader string, totalSize int64) (*ByteRange, bool) {
	trimmed := strings.TrimSpace(rangeHeader)
	if trimmed == "" {
		return nil, false
	}
	if len(trimmed) < 6 || !strings.EqualFold(trimmed[:6], "bytes=") {
		return nil, false
	}
	spec := strings.TrimSpace(trimmed[6:])
	if strings.Contains(spec, ",") {
		return nil, true
	}
	dash := strings.IndexByte(spec, '-')
	if dash < 0 || totalSize <= 0 {
		return nil, true
	}
	a := strings.TrimSpace(spec[:dash])
	b := strings.TrimSpace(spec[dash+1:])

	if a == "" && b != "" {
		suffix, err := strconv.ParseInt(b, 10, 64)
		if err != nil || suffix <= 0 {
			return nil, true
		}
		l := suffix
		if l > totalSize {
			l = totalSize
		}
		return &ByteRange{Start: totalSize - l, End: totalSize - 1}, false
	}
	if a == "" {
		return nil, true
	}
	start, err := strconv.ParseInt(a, 10, 64)
	if err != nil || start < 0 || start >= totalSize {
		return nil, true
	}
	end := totalSize - 1
	if b != "" {
		parsedEnd, err := strconv.ParseInt(b, 10, 64)
		if err != nil || parsedEnd < start {
			return nil, true
		}
		end = parsedEnd
		if end >= totalSize {
			end = totalSize - 1
		}
	}
	return &ByteRange{Start: start, End: end}, false
}

// SelectProxyEvent picks the best matching kind-2003 event for (repoType, repoId, revision).
func SelectProxyEvent(
	events []*nostr.ParsedModelEvent,
	repoType nostr.ModelType,
	repoID string,
	revision string,
	authors []string,
) *nostr.ParsedModelEvent {
	wantID := strings.ToLower(repoID)
	var authorSet map[string]bool
	if len(authors) > 0 {
		authorSet = make(map[string]bool, len(authors))
		for _, a := range authors {
			s := strings.TrimSpace(a)
			if s == "" {
				continue
			}
			if strings.HasPrefix(s, "npub1") {
				if b, err := nostr.DecodePublicKey(s); err == nil {
					authorSet[strings.ToLower(hex.EncodeToString(b))] = true
					continue
				}
			}
			authorSet[strings.ToLower(s)] = true
		}
	}

	var matches []*nostr.ParsedModelEvent
	for _, ev := range events {
		if ev == nil || ev.Event == nil {
			continue
		}
		if ev.Type != repoType {
			continue
		}
		if strings.ToLower(ev.ModelID) != wantID {
			continue
		}
		if authorSet != nil && !authorSet[strings.ToLower(ev.Event.Pubkey)] {
			continue
		}
		matches = append(matches, ev)
	}
	if len(matches) == 0 {
		return nil
	}

	rev := strings.ToLower(strings.TrimSpace(revision))
	if rev != "" && rev != "main" && rev != "master" {
		var exact []*nostr.ParsedModelEvent
		for _, ev := range matches {
			if (ev.Revision != "" && strings.HasPrefix(strings.ToLower(ev.Revision), rev)) ||
				strings.HasPrefix(strings.ToLower(ev.InfoHashHex), rev) {
				exact = append(exact, ev)
			}
		}
		if len(exact) == 0 {
			return nil
		}
		matches = exact
	}

	// Prefer official NostrFace publisher (when no explicit allowlist), then
	// events with SHA-256 file hashes published, then newest timestamp.
	sort.SliceStable(matches, func(i, j int) bool {
		if authorSet == nil {
			aTrusted := strings.EqualFold(matches[i].Event.Pubkey, OfficialNostrFacePubkey)
			bTrusted := strings.EqualFold(matches[j].Event.Pubkey, OfficialNostrFacePubkey)
			if aTrusted != bTrusted {
				return aTrusted
			}
		}
		aHash := hasAnySHA256(matches[i])
		bHash := hasAnySHA256(matches[j])
		if aHash != bHash {
			return aHash
		}
		return matches[i].Event.CreatedAt > matches[j].Event.CreatedAt
	})
	return matches[0]
}

func hasAnySHA256(ev *nostr.ParsedModelEvent) bool {
	for _, f := range ev.Files {
		if f.SHA256 != "" {
			return true
		}
	}
	return false
}

// BuildHFRepoInfoJSON synthesizes Hugging Face Hub `/api/{models|datasets}/{id}`
// JSON from a signed kind-2003 event.
func BuildHFRepoInfoJSON(ev *nostr.ParsedModelEvent) map[string]any {
	sha := ev.Revision
	if sha == "" {
		sha = ev.InfoHashHex
	}
	seenTag := map[string]bool{}
	tags := []string{}
	addTag := func(t string) {
		if t != "" && !seenTag[t] {
			seenTag[t] = true
			tags = append(tags, t)
		}
	}
	for _, f := range ev.Formats {
		addTag(f)
	}
	for _, c := range ev.Categories {
		addTag(c)
	}
	if ev.License != "" {
		addTag("license:" + ev.License)
	}
	if ev.Architecture != "" {
		addTag(ev.Architecture)
	}

	siblings := make([]map[string]any, 0, len(ev.Files))
	for _, f := range ev.Files {
		sib := map[string]any{
			"rfilename": f.Name,
			"size":      f.Size,
		}
		if f.SHA256 != "" {
			sib["blobId"] = f.SHA256
			sib["lfs"] = map[string]any{
				"sha256":      f.SHA256,
				"size":        f.Size,
				"pointerSize": 135,
			}
		}
		siblings = append(siblings, sib)
	}

	nfMeta := map[string]any{
		"eventId":  ev.Event.ID,
		"pubkey":   ev.Event.Pubkey,
		"infoHash": ev.InfoHashHex,
	}
	if ev.InfoHashV2 != "" {
		nfMeta["infoHashV2"] = ev.InfoHashV2
	}

	out := map[string]any{
		"id":        ev.ModelID,
		"sha":       sha,
		"private":   false,
		"gated":     false,
		"disabled":  false,
		"tags":      tags,
		"siblings":  siblings,
		"nostrface": nfMeta,
	}
	if ev.Type == nostr.ModelTypeModel {
		out["modelId"] = ev.ModelID
	}
	return out
}

// BuildHFTreeJSON synthesizes Hugging Face Hub `/api/{models|datasets}/{id}/tree/{rev}[/{dir}]` JSON.
func BuildHFTreeJSON(ev *nostr.ParsedModelEvent, subdir string, recursive bool) []map[string]any {
	prefix := strings.Trim(subdir, "/")
	prefixSlash := ""
	if prefix != "" {
		prefixSlash = prefix + "/"
	}
	out := []map[string]any{}
	seenDirs := map[string]bool{}

	for _, f := range ev.Files {
		clean := strings.TrimLeft(f.Name, "/")
		if prefixSlash != "" && !strings.HasPrefix(clean, prefixSlash) {
			continue
		}
		rel := clean
		if prefixSlash != "" {
			rel = strings.TrimPrefix(clean, prefixSlash)
		}
		if rel == "" {
			continue
		}
		if slash := strings.IndexByte(rel, '/'); !recursive && slash >= 0 {
			dirName := rel[:slash]
			dirPath := dirName
			if prefix != "" {
				dirPath = prefix + "/" + dirName
			}
			if !seenDirs[dirPath] {
				seenDirs[dirPath] = true
				out = append(out, map[string]any{
					"type": "directory",
					"path": dirPath,
				})
			}
			continue
		}
		oid := f.SHA256
		if oid == "" {
			oid = ev.InfoHashHex
		}
		entry := map[string]any{
			"type": "file",
			"path": clean,
			"size": f.Size,
			"oid":  oid,
		}
		if f.SHA256 != "" {
			entry["lfs"] = map[string]any{
				"oid":         f.SHA256,
				"size":        f.Size,
				"pointerSize": 135,
			}
		}
		out = append(out, entry)
	}
	return out
}

type fetchOutcome struct {
	localPath string
	source    string // "cache" | "p2p" | "http"
	err       error
}

type flightCall struct {
	done chan struct{}
	res  fetchOutcome
}

// Server is an http.Handler implementing the local HF_ENDPOINT proxy.
type Server struct {
	opts       Options
	host       string
	cacheDir   string
	upstream   string
	httpClient *http.Client
	log        io.Writer

	relaysMu sync.RWMutex
	relays   []string

	uiMu      sync.RWMutex
	uiHandler http.Handler

	eventsMu     sync.Mutex
	cachedEvents []*nostr.ParsedModelEvent
	cachedAt     time.Time

	engineMu     sync.Mutex
	sharedEngine *bt.Engine
	engineTried  bool

	flightMu sync.Mutex
	inFlight map[string]*flightCall
}

// NewServer constructs a configured HF_ENDPOINT proxy handler.
func NewServer(opts Options) (*Server, error) {
	host := opts.Host
	if host == "" {
		host = "127.0.0.1"
	}
	cacheDir := opts.CacheDir
	if cacheDir == "" {
		cacheDir = DefaultCacheDir()
	}
	absCache, err := filepath.Abs(cacheDir)
	if err != nil {
		return nil, err
	}
	if err := os.MkdirAll(absCache, 0o755); err != nil {
		return nil, err
	}
	upstream := strings.TrimRight(opts.UpstreamBase, "/")
	if upstream == "" {
		upstream = DefaultUpstream
	}
	if opts.CacheTTL <= 0 {
		opts.CacheTTL = 30 * time.Second
	}
	if opts.PeerTimeout <= 0 {
		opts.PeerTimeout = 10 * time.Second
	}
	if opts.StallTimeout <= 0 {
		opts.StallTimeout = 30 * time.Second
	}
	client := opts.HTTPClient
	if client == nil {
		client = &http.Client{Timeout: 60 * time.Second}
	}
	logW := opts.Log
	if logW == nil {
		logW = os.Stderr
	}
	return &Server{
		opts:       opts,
		host:       host,
		cacheDir:   absCache,
		upstream:   upstream,
		httpClient: client,
		log:        logW,
		relays:     append([]string(nil), opts.Relays...),
		uiHandler:  opts.UIHandler,
		inFlight:   map[string]*flightCall{},
	}, nil
}

// CacheDir returns the resolved absolute cache directory.
func (s *Server) CacheDir() string { return s.cacheDir }

// SetUIHandler attaches or replaces the local web UI handler.
func (s *Server) SetUIHandler(h http.Handler) {
	s.uiMu.Lock()
	s.uiHandler = h
	s.uiMu.Unlock()
}

// Relays returns a copy of the currently configured Nostr relay URLs.
func (s *Server) Relays() []string {
	s.relaysMu.RLock()
	defer s.relaysMu.RUnlock()
	return append([]string(nil), s.relays...)
}

// SetRelays updates the active relay list and invalidates the cached relay catalog.
func (s *Server) SetRelays(next []string) {
	s.relaysMu.Lock()
	s.relays = append([]string(nil), next...)
	s.relaysMu.Unlock()
	s.InvalidateCatalog()
}

// InvalidateCatalog marks the in-memory relay catalog stale so the next GetEvents refreshes.
func (s *Server) InvalidateCatalog() {
	s.eventsMu.Lock()
	s.cachedAt = time.Time{}
	s.eventsMu.Unlock()
}

// GetCachedEventsOnly returns currently cached relay events without making network requests.
func (s *Server) GetCachedEventsOnly() []*nostr.ParsedModelEvent {
	s.eventsMu.Lock()
	defer s.eventsMu.Unlock()
	return append([]*nostr.ParsedModelEvent(nil), s.cachedEvents...)
}

// GetEvents fetches (or returns TTL-cached) parsed kind-2003 relay events.
func (s *Server) GetEvents(ctx context.Context, force bool) ([]*nostr.ParsedModelEvent, error) {
	if force {
		s.InvalidateCatalog()
	}
	return s.getEvents(ctx)
}

// Close tears down any lazily started BitTorrent engine.
func (s *Server) Close() {
	s.engineMu.Lock()
	defer s.engineMu.Unlock()
	if s.sharedEngine != nil {
		s.sharedEngine.Close()
		s.sharedEngine = nil
	}
}

func (s *Server) getEvents(ctx context.Context) ([]*nostr.ParsedModelEvent, error) {
	s.eventsMu.Lock()
	if len(s.cachedEvents) > 0 && !s.cachedAt.IsZero() && time.Since(s.cachedAt) < s.opts.CacheTTL {
		evs := s.cachedEvents
		s.eventsMu.Unlock()
		return evs, nil
	}
	s.eventsMu.Unlock()

	var evs []*nostr.ParsedModelEvent
	var err error
	if s.opts.LoadEvents != nil {
		evs, err = s.opts.LoadEvents(ctx)
	} else {
		evs, err = queryRelayEvents(s.Relays())
	}
	if err != nil {
		return nil, err
	}
	s.eventsMu.Lock()
	s.cachedEvents = evs
	s.cachedAt = time.Now()
	s.eventsMu.Unlock()
	return evs, nil
}

func queryRelayEvents(relays []string) ([]*nostr.ParsedModelEvent, error) {
	if len(relays) == 0 {
		return nil, nil
	}
	pool := nostr.NewRelayPool(relays, 8000)
	if err := pool.Connect(); err != nil {
		return nil, err
	}
	defer pool.Close()
	raw, err := pool.Query(map[string]any{"kinds": []int{nostr.ModelEventKind}, "limit": 3000})
	if err != nil {
		return nil, err
	}
	out := make([]*nostr.ParsedModelEvent, 0, len(raw))
	for _, ev := range raw {
		if parsed, perr := nostr.ParseModelEvent(ev); perr == nil {
			out = append(out, parsed)
		}
	}
	return out, nil
}

func (s *Server) getEngine() *bt.Engine {
	if !s.opts.P2P {
		return nil
	}
	s.engineMu.Lock()
	defer s.engineMu.Unlock()
	if s.sharedEngine != nil {
		return s.sharedEngine
	}
	if s.engineTried {
		return nil
	}
	s.engineTried = true
	eng, err := bt.NewEngine(s.opts.EngineOptions)
	if err != nil {
		fmt.Fprintf(s.log, "hf-proxy: p2p engine unavailable (%v); using WebSeeds/IPFS\n", err)
		return nil
	}
	s.sharedEngine = eng
	return eng
}

func magnetForProxyEvent(ev *nostr.ParsedModelEvent) string {
	v1 := ""
	if v1HexRe.MatchString(ev.InfoHashHex) {
		v1 = strings.ToLower(ev.InfoHashHex)
	}
	v2 := ev.InfoHashV2
	if v2 == "" && v2HexRe.MatchString(ev.InfoHashHex) {
		v2 = strings.ToLower(ev.InfoHashHex)
	}
	var bep19 []string
	for _, w := range ev.WebSeedEntries {
		if !w.Flat {
			bep19 = append(bep19, w.URL)
		}
	}
	m, _ := bt.CreateMagnet(bt.MagnetOptions{
		InfoHashV1: v1,
		InfoHashV2: v2,
		Name:       ev.ModelID,
		Trackers:   ev.Trackers,
		WebSeeds:   bep19,
		Length:     ev.TotalSize,
	})
	return m
}

func sha256FileHex(p string) (string, error) {
	f, err := os.Open(p)
	if err != nil {
		return "", err
	}
	defer f.Close()
	h := sha256.New()
	if _, err := io.Copy(h, f); err != nil {
		return "", err
	}
	return hex.EncodeToString(h.Sum(nil)), nil
}

func (s *Server) ensureVerifiedFile(ctx context.Context, ev *nostr.ParsedModelEvent, fileEntry nostr.ParsedModelFile) (string, string, error) {
	infoHash := strings.ToLower(ev.InfoHashHex)
	if !strictInfoHashRe.MatchString(infoHash) {
		return "", "", fmt.Errorf("invalid infohash: %q", ev.InfoHashHex)
	}
	if fileEntry.SHA256 == "" {
		return "", "", fmt.Errorf("refusing to serve %s without a published SHA-256 hash", fileEntry.Name)
	}
	modelDir := filepath.Join(s.cacheDir, infoHash)
	dest, ok := download.SafeJoin(modelDir, fileEntry.Name)
	if !ok {
		return "", "", fmt.Errorf("unsafe file path: %s", fileEntry.Name)
	}

	flightKey := infoHash + ":" + fileEntry.Name
	s.flightMu.Lock()
	if existing, ok := s.inFlight[flightKey]; ok {
		s.flightMu.Unlock()
		<-existing.done
		return existing.res.localPath, existing.res.source, existing.res.err
	}
	call := &flightCall{done: make(chan struct{})}
	s.inFlight[flightKey] = call
	s.flightMu.Unlock()

	defer func() {
		s.flightMu.Lock()
		delete(s.inFlight, flightKey)
		s.flightMu.Unlock()
		close(call.done)
	}()

	localPath, source, err := s.fetchAndVerifyFile(ctx, ev, fileEntry, modelDir, dest)
	call.res = fetchOutcome{localPath: localPath, source: source, err: err}
	return localPath, source, err
}

func (s *Server) fetchAndVerifyFile(ctx context.Context, ev *nostr.ParsedModelEvent, fileEntry nostr.ParsedModelFile, modelDir, dest string) (string, string, error) {
	if fileEntry.SHA256 == "" {
		return "", "", fmt.Errorf("refusing to serve %s without a published SHA-256 hash", fileEntry.Name)
	}
	// 1. Check local cache first (re-verify SHA-256 against signed event).
	if st, err := os.Stat(dest); err == nil && st.Mode().IsRegular() {
		sizeMatch := fileEntry.Size == 0 || st.Size() == fileEntry.Size
		if sizeMatch {
			if actual, herr := sha256FileHex(dest); herr == nil && strings.EqualFold(actual, fileEntry.SHA256) {
				return dest, "cache", nil
			}
		}
		// Never keep corrupt cached bytes.
		_ = os.Remove(dest)
	}

	if err := os.MkdirAll(modelDir, 0o755); err != nil {
		return "", "", err
	}

	// 2. Try BEP-47/52 single-file P2P fetch first.
	if s.opts.P2P && v1HexRe.MatchString(ev.InfoHashHex) {
		if eng := s.getEngine(); eng != nil {
			fres, ferr := eng.Fetch(ctx, bt.FetchOptions{
				Magnet:          magnetForProxyEvent(ev),
				Dir:             modelDir,
				Trackers:        ev.Trackers,
				SelectFiles:     []string{fileEntry.Name},
				MetadataTimeout: s.opts.PeerTimeout,
				StallTimeout:    s.opts.StallTimeout,
			})
			if ferr != nil {
				fmt.Fprintf(s.log, "hf-proxy: p2p fetch error for %s/%s: %v\n", ev.ModelID, fileEntry.Name, ferr)
			} else if fres != nil && fres.Complete {
				if st, serr := os.Stat(dest); serr == nil && st.Mode().IsRegular() {
					if fileEntry.SHA256 == "" {
						return dest, "p2p", nil
					}
					if actual, herr := sha256FileHex(dest); herr == nil && strings.EqualFold(actual, fileEntry.SHA256) {
						return dest, "p2p", nil
					}
					// P2P bytes failed SHA-256 check; remove before HTTP fallback.
					_ = os.Remove(dest)
				}
			}
		}
	}

	// 3. Fallback to BEP-19 WebSeeds + flat HF + IPFS gateways (SHA-256 verified).
	seeds := make([]download.WebSeed, 0, len(ev.WebSeedEntries)+len(ev.IPFSCIDs)*len(nostr.DefaultIPFSGateways))
	for _, w := range ev.WebSeedEntries {
		seeds = append(seeds, download.WebSeed{URL: w.URL, Flat: w.Flat})
	}
	for _, cid := range ev.IPFSCIDs {
		for _, u := range nostr.IPFSGatewayURLs(cid, "", s.opts.IPFSGateways) {
			seeds = append(seeds, download.WebSeed{URL: u, Flat: true})
		}
	}
	if len(seeds) == 0 {
		return "", "", fmt.Errorf("no webseeds or reachable P2P peers for %s/%s", ev.ModelID, fileEntry.Name)
	}

	if fileEntry.SHA256 != "" {
		res := download.DownloadModelFiles(ctx, []download.File{{
			Name:   fileEntry.Name,
			Size:   fileEntry.Size,
			Sha256: fileEntry.SHA256,
		}}, seeds, modelDir, download.Options{Client: s.httpClient})
		if len(res) == 0 || res[0].Status != download.StatusVerified {
			_ = os.Remove(dest)
			if len(res) > 0 && res[0].Status == download.StatusTampered {
				return "", "", fmt.Errorf("SHA-256 mismatch for %s (expected %s)", fileEntry.Name, res[0].Expected)
			}
			detail := "unknown"
			if len(res) > 0 {
				if res[0].Error != "" {
					detail = res[0].Error
				} else {
					detail = res[0].Status
				}
			}
			return "", "", fmt.Errorf("failed to fetch %s (%s)", fileEntry.Name, detail)
		}
		return dest, "http", nil
	}

	// Unhashed file (no sha256 tag in event): stream directly from candidate seeds.
	if err := s.downloadUnhashed(ctx, fileEntry, seeds, dest); err != nil {
		_ = os.Remove(dest)
		return "", "", err
	}
	return dest, "http", nil
}

func (s *Server) downloadUnhashed(ctx context.Context, f nostr.ParsedModelFile, seeds []download.WebSeed, dest string) error {
	if err := os.MkdirAll(filepath.Dir(dest), 0o755); err != nil {
		return err
	}
	var lastErr error
	for _, w := range seeds {
		for _, u := range download.WebSeedFileUrls(w, f.Name, "") {
			req, err := http.NewRequestWithContext(ctx, http.MethodGet, u, nil)
			if err != nil {
				lastErr = err
				continue
			}
			resp, err := s.httpClient.Do(req)
			if err != nil {
				lastErr = err
				continue
			}
			if resp.StatusCode < 200 || resp.StatusCode >= 300 {
				resp.Body.Close()
				lastErr = fmt.Errorf("HTTP %d for %s", resp.StatusCode, u)
				continue
			}
			part := dest + ".part"
			out, err := os.OpenFile(part, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o644)
			if err != nil {
				resp.Body.Close()
				return err
			}
			n, cerr := io.Copy(out, resp.Body)
			resp.Body.Close()
			closeErr := out.Close()
			if cerr != nil {
				_ = os.Remove(part)
				lastErr = cerr
				continue
			}
			if closeErr != nil {
				_ = os.Remove(part)
				lastErr = closeErr
				continue
			}
			if f.Size > 0 && n != f.Size {
				_ = os.Remove(part)
				lastErr = fmt.Errorf("size mismatch for %s (expected %d, got %d)", f.Name, f.Size, n)
				continue
			}
			return download.AtomicRename(part, dest)
		}
	}
	if lastErr != nil {
		return lastErr
	}
	return fmt.Errorf("failed to fetch %s", f.Name)
}

func (s *Server) proxyUpstream(w http.ResponseWriter, r *http.Request) {
	if !s.opts.UpstreamFallback {
		sendJSON(w, http.StatusNotFound, map[string]any{
			"error": "Repository not found on NostrFace relays (upstream fallback disabled)",
		})
		return
	}
	rawURI := r.URL.RequestURI()
	target := s.upstream + rawURI
	method := http.MethodGet
	if r.Method == http.MethodHead {
		method = http.MethodHead
	}
	req, err := http.NewRequestWithContext(r.Context(), method, target, nil)
	if err != nil {
		sendJSON(w, http.StatusBadGateway, map[string]any{"error": err.Error()})
		return
	}
	req.Header.Set("User-Agent", "nostrface-hf-proxy/0.2")
	if rng := r.Header.Get("Range"); rng != "" {
		req.Header.Set("Range", rng)
	}
	if acc := r.Header.Get("Accept"); acc != "" {
		req.Header.Set("Accept", acc)
	}

	resp, err := s.httpClient.Do(req)
	if err != nil {
		sendJSON(w, http.StatusGatewayTimeout, map[string]any{
			"error":   "UpstreamUnavailable",
			"message": err.Error(),
		})
		return
	}
	defer resp.Body.Close()

	w.Header().Set("X-Nostrface-Source", "upstream-hf")
	for _, h := range []string{
		"Content-Type",
		"Content-Length",
		"Content-Range",
		"Accept-Ranges",
		"Etag",
		"X-Repo-Commit",
		"X-Linked-Size",
		"X-Linked-Etag",
	} {
		if v := resp.Header.Get(h); v != "" {
			w.Header().Set(h, v)
		}
	}
	w.WriteHeader(resp.StatusCode)
	if method == http.MethodHead {
		return
	}
	_, _ = io.Copy(w, resp.Body)
}

// ServeHTTP handles incoming Hugging Face Hub HTTP requests.
func isLocalUIPath(p string) bool {
	return p == "/" || p == "/ui" || p == "/ui/" ||
		p == "/favicon.ico" || p == "/favicon.svg" ||
		strings.HasPrefix(p, "/api/local/")
}

func (s *Server) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if isLoopbackBind(s.host) && (!isAllowedHostHeader(r.Host) || !isAllowedOrigin(r)) {
		sendJSON(w, http.StatusForbidden, map[string]any{"error": "Forbidden host or cross-site origin"})
		return
	}

	rawPath := r.URL.EscapedPath()
	if r.RequestURI != "" {
		uriPath := r.RequestURI
		if q := strings.IndexByte(uriPath, '?'); q >= 0 {
			uriPath = uriPath[:q]
		}
		// Only use RequestURI path if it's a relative origin-form path.
		if strings.HasPrefix(uriPath, "/") {
			rawPath = uriPath
		}
	}

	s.uiMu.RLock()
	uiH := s.uiHandler
	s.uiMu.RUnlock()
	if uiH != nil && isLocalUIPath(rawPath) {
		uiH.ServeHTTP(w, r)
		return
	}

	if r.Method != http.MethodGet && r.Method != http.MethodHead {
		sendJSON(w, http.StatusMethodNotAllowed, map[string]any{
			"error": "Method not allowed (read-only HF_ENDPOINT proxy)",
		})
		return
	}

	route, perr := ParsePath(rawPath)
	if errors.Is(perr, ErrInvalidPath) {
		sendJSON(w, http.StatusBadRequest, map[string]any{"error": "Invalid path"})
		return
	}
	if perr != nil {
		s.proxyUpstream(w, r)
		return
	}

	if route.Kind == "health" {
		evs, _ := s.getEvents(r.Context())
		relays := s.Relays()
		if relays == nil {
			relays = []string{}
		}
		sendJSON(w, http.StatusOK, map[string]any{
			"ok":               true,
			"service":          "nostrface-hf-proxy",
			"relays":           relays,
			"cacheDir":         s.cacheDir,
			"p2p":              s.opts.P2P,
			"upstreamFallback": s.opts.UpstreamFallback,
			"indexedEvents":    len(evs),
		})
		return
	}

	events, err := s.getEvents(r.Context())
	if err != nil {
		sendJSON(w, http.StatusInternalServerError, map[string]any{"error": err.Error()})
		return
	}

	ev := SelectProxyEvent(events, route.RepoType, route.RepoID, route.Revision, s.opts.Authors)
	if ev == nil {
		s.proxyUpstream(w, r)
		return
	}

	if route.Kind == "repo-info" {
		sendJSON(w, http.StatusOK, BuildHFRepoInfoJSON(ev))
		return
	}

	if route.Kind == "tree" {
		rec := r.URL.Query().Get("recursive")
		recursive := rec == "true" || rec == "1"
		sendJSON(w, http.StatusOK, BuildHFTreeJSON(ev, route.Subdir, recursive))
		return
	}

	// route.Kind == "resolve"
	var fileEntry *nostr.ParsedModelFile
	for i := range ev.Files {
		if ev.Files[i].Name == route.FilePath {
			fileEntry = &ev.Files[i]
			break
		}
	}
	if fileEntry == nil {
		sendJSON(w, http.StatusNotFound, map[string]any{
			"error": fmt.Sprintf("File %s not found in %s", route.FilePath, ev.ModelID),
		})
		return
	}

	commitSha := ev.Revision
	if commitSha == "" {
		commitSha = ev.InfoHashHex
	}
	etagVal := fileEntry.SHA256
	if etagVal == "" {
		etagVal = fmt.Sprintf("%s-%d", ev.InfoHashHex, fileEntry.Size)
	}
	etag := `"` + etagVal + `"`

	setBaseHeaders := func() {
		w.Header().Set("Content-Type", contentTypeForPath(fileEntry.Name))
		w.Header().Set("Accept-Ranges", "bytes")
		w.Header().Set("ETag", etag)
		w.Header().Set("X-Repo-Commit", commitSha)
		w.Header().Set("X-Linked-Size", strconv.FormatInt(fileEntry.Size, 10))
		w.Header().Set("X-Linked-Etag", etag)
		w.Header().Set("X-Nostrface-Infohash", ev.InfoHashHex)
	}

	if r.Method == http.MethodHead {
		setBaseHeaders()
		w.Header().Set("Content-Length", strconv.FormatInt(fileEntry.Size, 10))
		w.WriteHeader(http.StatusOK)
		return
	}

	localPath, source, err := s.ensureVerifiedFile(r.Context(), ev, *fileEntry)
	if err != nil {
		fmt.Fprintf(s.log, "hf-proxy: fetch/verify failed for %s/%s: %v\n", ev.ModelID, fileEntry.Name, err)
		sendJSON(w, http.StatusBadGateway, map[string]any{
			"error":   "DownloadVerificationError",
			"message": err.Error(),
		})
		return
	}

	f, err := os.Open(localPath)
	if err != nil {
		sendJSON(w, http.StatusInternalServerError, map[string]any{"error": err.Error()})
		return
	}
	defer f.Close()

	st, err := f.Stat()
	if err != nil {
		sendJSON(w, http.StatusInternalServerError, map[string]any{"error": err.Error()})
		return
	}
	totalSize := st.Size()

	rng, unsatisfiable := ParseByteRange(r.Header.Get("Range"), totalSize)
	if unsatisfiable {
		w.Header().Set("Content-Range", fmt.Sprintf("bytes */%d", totalSize))
		w.WriteHeader(http.StatusRequestedRangeNotSatisfiable)
		return
	}

	setBaseHeaders()
	w.Header().Set("X-Nostrface-Source", source)
	if fileEntry.SHA256 != "" {
		w.Header().Set("X-Nostrface-Verified", "sha256")
	} else {
		w.Header().Set("X-Nostrface-Verified", "size")
	}

	if rng != nil {
		length := rng.End - rng.Start + 1
		if _, err := f.Seek(rng.Start, io.SeekStart); err != nil {
			sendJSON(w, http.StatusInternalServerError, map[string]any{"error": err.Error()})
			return
		}
		w.Header().Set("Content-Length", strconv.FormatInt(length, 10))
		w.Header().Set("Content-Range", fmt.Sprintf("bytes %d-%d/%d", rng.Start, rng.End, totalSize))
		w.WriteHeader(http.StatusPartialContent)
		_, _ = io.CopyN(w, f, length)
		return
	}

	w.Header().Set("Content-Length", strconv.FormatInt(totalSize, 10))
	w.WriteHeader(http.StatusOK)
	_, _ = io.Copy(w, f)
}
