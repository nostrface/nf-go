package cmd

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/subtle"
	_ "embed"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"sort"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/nostrface/nf-go/internal/bt"
	"github.com/nostrface/nf-go/internal/cli"
	hfgo "github.com/nostrface/nf-go/internal/hf"
	"github.com/nostrface/nf-go/internal/hfproxy"
	"github.com/nostrface/nf-go/internal/nostr"
)

//go:embed ui_assets/index.html
var embeddedUIHTML string

const (
	uiStatsCacheTTL  = 30 * time.Minute
	uiSliceTargetB   = int64(8) * 1024 * 1024 * 1024
	uiMaxBodyBytes   = 256 * 1024
	uiFaviconSVGData = `<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 24 24"><rect x="1.5" y="1.5" width="21" height="21" rx="4" fill="#39ff88"/><rect x="4" y="4" width="16" height="16" rx="2" fill="#07090b"/><rect x="7" y="8.5" width="3" height="3" rx="0.5" fill="#39ff88"/><rect x="14" y="8.5" width="3" height="3" rx="0.5" fill="#39ff88"/><rect x="8.5" y="15" width="7" height="1.8" rx="0.4" fill="#39ff88"/></svg>`
)

var uiJobSeq atomic.Uint64

func loopbackEndpoint(port int) string {
	return fmt.Sprintf("%s://%s:%d", "http", "127.0.0.1", port)
}

type localJob struct {
	ID        uint64  `json:"id"`
	Kind      string  `json:"kind"`
	ModelID   string  `json:"modelId"`
	Slice     *string `json:"slice"`
	Status    string  `json:"status"`
	Message   string  `json:"message"`
	CreatedAt int64   `json:"createdAt"`
}

type runnerHandle struct {
	modelID string
	runtime string
	port    int
	cmd     *exec.Cmd
	done    chan struct{}
}

type seedSample struct {
	TS          int64 `json:"ts"`
	ActiveJobs  int   `json:"activeJobs"`
	LocalModels int   `json:"localModels"`
	UploadBps   int64 `json:"uploadBps"`
}

type persistedPublishedModel struct {
	ModelID     string `json:"modelId"`
	InfoHash    string `json:"infoHash"`
	TorrentPath string `json:"torrentPath"`
	StageDir    string `json:"stageDir"`
	TotalSize   int64  `json:"totalSize"`
}

type persistedUIState struct {
	CrossSeedActive bool                      `json:"crossSeedActive"`
	PublishedModels []persistedPublishedModel `json:"publishedModels"`
}

type uiStatsCacheMeta struct {
	ETag      string `json:"etag,omitempty"`
	FetchedAt int64  `json:"fetchedAt"`
}

type uiState struct {
	token      string
	endpoint   string
	proxy      *hfproxy.Server
	dataDir    string
	configPath string
	cacheBase  string
	startedAt  int64
	httpClient *http.Client
	statsURL   string

	mu              sync.Mutex
	jobs            []localJob
	runner          *runnerHandle
	seedHistory     []seedSample
	lastScan        map[string]any
	crossSeedCancel context.CancelFunc
	crossSeedEngine *bt.Engine
	crossSeedActive []*bt.SeedSession
	seedEngine      *bt.Engine
	publishedSeeds  []*bt.SeedSession

	hashMu    sync.Mutex
	hashCache map[string]string

	statsMu    sync.Mutex
	statsAt    time.Time
	statsItems []map[string]any

	liveSeedingSwarms atomic.Int64
	liveUploadedBytes atomic.Int64
}

func generateSessionToken() (string, error) {
	var b [16]byte
	if _, err := rand.Read(b[:]); err != nil {
		return "", fmt.Errorf("OS CSPRNG required for UI session token: %w", err)
	}
	return hex.EncodeToString(b[:]), nil
}

func newUIState(endpoint string, proxy *hfproxy.Server, configDirOverride string) (*uiState, error) {
	tok, err := generateSessionToken()
	if err != nil {
		return nil, err
	}
	cfgPath := pledgeConfigPath()
	dataDir := pledgeDefaultDir()
	cacheBase := filepath.Join(defaultCacheDir(), "nostrface")
	if configDirOverride != "" {
		cfgPath = filepath.Join(configDirOverride, "seeder.json")
		dataDir = filepath.Join(configDirOverride, "seeded")
		cacheBase = filepath.Join(configDirOverride, "cache")
	}
	return &uiState{
		token:      tok,
		endpoint:   endpoint,
		proxy:      proxy,
		dataDir:    dataDir,
		configPath: cfgPath,
		cacheBase:  cacheBase,
		startedAt:  time.Now().Unix(),
		httpClient: &http.Client{Timeout: 15 * time.Second},
		statsURL:   pledgeDefaultStatsURL,
		hashCache:  map[string]string{},
	}, nil
}

func (u *uiState) Close() {
	u.stopRunner()
	u.stopCrossSeed()
	u.mu.Lock()
	seeds := u.publishedSeeds
	u.publishedSeeds = nil
	eng := u.seedEngine
	u.seedEngine = nil
	u.mu.Unlock()
	for _, s := range seeds {
		s.Stop()
	}
	if eng != nil {
		eng.Close()
	}
}

func (u *uiState) currentRelays() []string {
	if u.proxy != nil {
		return u.proxy.Relays()
	}
	return append([]string(nil), cli.DefaultCLIRelays...)
}

func (u *uiState) setRelays(next []string) {
	if u.proxy != nil {
		u.proxy.SetRelays(next)
	}
	u.statsMu.Lock()
	u.statsAt = time.Time{}
	u.statsItems = nil
	u.statsMu.Unlock()
}

func normalizeRelayURL(raw string) (string, bool) {
	u := strings.TrimRight(strings.TrimSpace(raw), "/")
	lower := strings.ToLower(u)
	if strings.HasPrefix(lower, "wss://") && len(u) > 6 {
		return "wss://" + u[6:], true
	}
	if strings.HasPrefix(lower, "ws://") && len(u) > 5 {
		return "ws://" + u[5:], true
	}
	return "", false
}

func loadSavedRelaysFromPath(configPath string) []string {
	raw, err := os.ReadFile(configPath)
	if err != nil {
		return nil
	}
	var doc struct {
		Relays []string `json:"relays"`
	}
	if err := json.Unmarshal(raw, &doc); err != nil {
		return nil
	}
	var out []string
	seen := map[string]bool{}
	for _, s := range doc.Relays {
		if url, ok := normalizeRelayURL(s); ok {
			key := strings.ToLower(url)
			if !seen[key] {
				seen[key] = true
				out = append(out, url)
			}
		}
	}
	return out
}

// resolveUIRelays resolves relays for `nf ui` / `nf serve --ui`:
// explicit CLI `--relay`/`--relays` > `NF_RELAYS`/`OW_RELAYS` env > saved `seeder.json` > `cli.DefaultCLIRelays`.
func resolveUIRelays(a *cli.ParsedArgs) []string {
	explicit := cli.RelayList(a)
	if len(explicit) > 0 {
		return explicit
	}
	if _, ok := envWithFallbackOK("NF_RELAYS", "OW_RELAYS"); ok {
		return envRelays()
	}
	if saved := loadSavedRelaysFromPath(pledgeConfigPath()); len(saved) > 0 {
		return saved
	}
	return envRelays()
}

func (u *uiState) renderHTML() string {
	return strings.ReplaceAll(embeddedUIHTML, "__NF_SESSION_TOKEN__", u.token)
}

func (u *uiState) nkeyPath() string {
	return filepath.Join(filepath.Dir(u.configPath), "nkey")
}

func (u *uiState) uiStatePath() string {
	return filepath.Join(filepath.Dir(u.configPath), "ui_state.json")
}

func (u *uiState) loadPersistedUIState() persistedUIState {
	var st persistedUIState
	raw, err := os.ReadFile(u.uiStatePath())
	if err == nil {
		_ = json.Unmarshal(raw, &st)
	}
	if st.PublishedModels == nil {
		st.PublishedModels = []persistedPublishedModel{}
	}
	return st
}

func (u *uiState) savePersistedUIState(st persistedUIState) {
	p := u.uiStatePath()
	_ = os.MkdirAll(filepath.Dir(p), 0o755)
	if b, err := json.MarshalIndent(st, "", "  "); err == nil {
		_ = os.WriteFile(p, append(b, '\n'), 0o644)
	}
}

func (u *uiState) setCrossSeedPersisted(active bool) {
	u.mu.Lock()
	st := u.loadPersistedUIState()
	st.CrossSeedActive = active
	u.savePersistedUIState(st)
	u.mu.Unlock()
}

func (u *uiState) upsertPublishedPersisted(entry persistedPublishedModel) {
	u.mu.Lock()
	st := u.loadPersistedUIState()
	kept := st.PublishedModels[:0]
	for _, x := range st.PublishedModels {
		if x.InfoHash != entry.InfoHash && x.ModelID != entry.ModelID {
			kept = append(kept, x)
		}
	}
	st.PublishedModels = append(kept, entry)
	u.savePersistedUIState(st)
	u.mu.Unlock()
}

func (u *uiState) loadSecretKey() ([]byte, string) {
	if raw, err := os.ReadFile(u.nkeyPath()); err == nil {
		if sk, derr := nostr.DecodeSecretKey(string(raw)); derr == nil {
			return sk, "file"
		}
	}
	if envVal := envNsec(); envVal != "" {
		if sk, derr := nostr.DecodeSecretKey(envVal); derr == nil {
			return sk, "env"
		}
	}
	return nil, "none"
}

func (u *uiState) saveSecretKey(secret []byte) (string, error) {
	nsec, err := nostr.EncodeSecretKey(secret)
	if err != nil {
		return "", err
	}
	p := u.nkeyPath()
	if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
		return "", fmt.Errorf("Failed to create config dir: %w", err)
	}
	if err := os.WriteFile(p, []byte(nsec+"\n"), 0o600); err != nil {
		return "", fmt.Errorf("Failed to write nKey: %w", err)
	}
	_ = os.Chmod(p, 0o600)
	return nsec, nil
}

func (u *uiState) nkeyStatusJSON() map[string]any {
	p := u.nkeyPath()
	sk, source := u.loadSecretKey()
	if len(sk) == 32 {
		if pk, err := nostr.PublicKey(sk); err == nil {
			pubkeyHex := strings.ToLower(hex.EncodeToString(pk))
			npub, _ := nostr.EncodePublicKey(pk)
			return map[string]any{
				"configured": true,
				"npub":       npub,
				"pubkey":     pubkeyHex,
				"source":     source,
				"path":       p,
			}
		}
	}
	return map[string]any{
		"configured": false,
		"npub":       nil,
		"pubkey":     nil,
		"source":     "none",
		"path":       p,
	}
}

func (u *uiState) loadUIPledgeConfig() pledgeConfig {
	cfg := pledgeConfig{
		DiskBudgetBytes:  pledgeDefaultDiskBytes,
		UploadLimitBytes: pledgeDefaultUploadBytes,
		Dir:              u.dataDir,
		BtPort:           pledgeDefaultBtPort,
		MaxConns:         pledgeDefaultMaxConns,
		IncludeCrossSeed: true,
		AutoStart:        false,
		Relays:           u.currentRelays(),
	}
	if raw, err := os.ReadFile(u.configPath); err == nil {
		var rawMap map[string]json.RawMessage
		if json.Unmarshal(raw, &rawMap) == nil {
			var saved pledgeConfig
			if json.Unmarshal(raw, &saved) == nil {
				if saved.DiskBudgetBytes > 0 {
					cfg.DiskBudgetBytes = saved.DiskBudgetBytes
				}
				if saved.UploadLimitBytes > 0 {
					cfg.UploadLimitBytes = saved.UploadLimitBytes
				}
				cfg.DownloadLimitBytes = saved.DownloadLimitBytes
				if saved.Dir != "" {
					cfg.Dir = saved.Dir
				}
				if saved.BtPort > 0 {
					cfg.BtPort = saved.BtPort
				}
				if saved.MaxConns > 0 {
					cfg.MaxConns = saved.MaxConns
				}
				if _, hasCS := rawMap["includeCrossSeed"]; hasCS {
					cfg.IncludeCrossSeed = saved.IncludeCrossSeed
				}
				if _, hasAS := rawMap["autoStart"]; hasAS {
					cfg.AutoStart = saved.AutoStart
				}
				if len(saved.Relays) > 0 {
					cfg.Relays = saved.Relays
				}
			}
		}
	}
	return cfg
}

func pledgeConfigToJSONMap(cfg pledgeConfig) map[string]any {
	out := map[string]any{
		"diskBudgetBytes":  cfg.DiskBudgetBytes,
		"diskBudgetHuman":  fmtSize(cfg.DiskBudgetBytes),
		"uploadLimitBytes": cfg.UploadLimitBytes,
		"uploadLimitHuman": fmtSize(cfg.UploadLimitBytes) + "/s",
		"dir":              cfg.Dir,
		"btPort":           cfg.BtPort,
		"maxConns":         cfg.MaxConns,
		"includeCrossSeed": cfg.IncludeCrossSeed,
		"autoStart":        cfg.AutoStart,
		"relays":           cfg.Relays,
	}
	if cfg.DownloadLimitBytes != nil {
		out["downloadLimitBytes"] = *cfg.DownloadLimitBytes
	}
	return out
}

func (u *uiState) pushJob(kind, modelID string, slice *string, msg string) uint64 {
	id := uiJobSeq.Add(1)
	job := localJob{
		ID:        id,
		Kind:      kind,
		ModelID:   modelID,
		Slice:     slice,
		Status:    "running",
		Message:   msg,
		CreatedAt: time.Now().Unix(),
	}
	u.mu.Lock()
	u.jobs = append([]localJob{job}, u.jobs...)
	if len(u.jobs) > 40 {
		u.jobs = u.jobs[:40]
	}
	u.mu.Unlock()
	return id
}

func (u *uiState) updateJob(id uint64, status, msg string) {
	u.mu.Lock()
	for i := range u.jobs {
		if u.jobs[i].ID == id {
			u.jobs[i].Status = status
			u.jobs[i].Message = msg
			break
		}
	}
	u.mu.Unlock()
}

func (u *uiState) removeJob(id uint64) bool {
	u.mu.Lock()
	defer u.mu.Unlock()
	before := len(u.jobs)
	kept := u.jobs[:0]
	for _, j := range u.jobs {
		if j.ID != id {
			kept = append(kept, j)
		}
	}
	u.jobs = kept
	return len(u.jobs) != before
}

func (u *uiState) removeJobsByKind(kind string) {
	u.mu.Lock()
	kept := u.jobs[:0]
	for _, j := range u.jobs {
		if j.Kind != kind {
			kept = append(kept, j)
		}
	}
	u.jobs = kept
	u.mu.Unlock()
}

func (u *uiState) runnerStatusJSON() map[string]any {
	u.mu.Lock()
	defer u.mu.Unlock()
	if u.runner != nil {
		select {
		case <-u.runner.done:
			u.runner = nil
		default:
			pid := 0
			if u.runner.cmd != nil && u.runner.cmd.Process != nil {
				pid = u.runner.cmd.Process.Pid
			}
			return map[string]any{
				"running":  true,
				"modelId":  u.runner.modelID,
				"runtime":  u.runner.runtime,
				"port":     u.runner.port,
				"pid":      pid,
				"endpoint": loopbackEndpoint(u.runner.port),
			}
		}
	}
	return map[string]any{"running": false}
}

func (u *uiState) stopRunner() bool {
	u.mu.Lock()
	h := u.runner
	u.runner = nil
	u.mu.Unlock()
	if h == nil || h.cmd == nil || h.cmd.Process == nil {
		return false
	}
	if runtime.GOOS == "windows" && h.cmd.Process.Pid > 0 {
		_ = exec.Command("taskkill", "/T", "/F", "/PID", strconv.Itoa(h.cmd.Process.Pid)).Run()
	}
	_ = h.cmd.Process.Kill()
	select {
	case <-h.done:
	case <-time.After(2 * time.Second):
	}
	return true
}

func (u *uiState) sharedSeedEngine(cfg pledgeConfig) (*bt.Engine, error) {
	u.mu.Lock()
	defer u.mu.Unlock()
	if u.seedEngine != nil {
		return u.seedEngine, nil
	}
	var dl int64
	if cfg.DownloadLimitBytes != nil {
		dl = *cfg.DownloadLimitBytes
	}
	eng, err := bt.NewEngine(bt.EngineOptions{
		ListenPort:    cfg.BtPort,
		UploadLimit:   cfg.UploadLimitBytes,
		DownloadLimit: dl,
		MaxConns:      cfg.MaxConns,
	})
	if err != nil {
		return nil, err
	}
	u.seedEngine = eng
	return eng, nil
}

// ---------------------------------------------------------------------------
// Disk-cached stats.json with ETag / 304 Not Modified
// ---------------------------------------------------------------------------

func (u *uiState) statsCachePaths() (string, string) {
	return filepath.Join(u.cacheBase, "stats.json"), filepath.Join(u.cacheBase, "stats.meta.json")
}

func (u *uiState) loadStatsDiskCache() ([]map[string]any, uiStatsCacheMeta) {
	dataPath, metaPath := u.statsCachePaths()
	var meta uiStatsCacheMeta
	if rawMeta, err := os.ReadFile(metaPath); err == nil {
		_ = json.Unmarshal(rawMeta, &meta)
	}
	var items []map[string]any
	if rawData, err := os.ReadFile(dataPath); err == nil {
		if parsed, err := parseCatalogPayloadToArchiveMaps(rawData); err == nil {
			items = parsed
		}
	}
	return items, meta
}

func (u *uiState) saveStatsMeta(etag string, fetchedAt int64) {
	_, metaPath := u.statsCachePaths()
	_ = os.MkdirAll(filepath.Dir(metaPath), 0o755)
	if b, err := json.Marshal(uiStatsCacheMeta{ETag: etag, FetchedAt: fetchedAt}); err == nil {
		_ = os.WriteFile(metaPath, b, 0o644)
	}
}

func (u *uiState) saveStatsDiskCache(rawBody []byte, etag string, fetchedAt int64) {
	dataPath, _ := u.statsCachePaths()
	_ = os.MkdirAll(filepath.Dir(dataPath), 0o755)
	_ = os.WriteFile(dataPath, rawBody, 0o644)
	u.saveStatsMeta(etag, fetchedAt)
}

func (u *uiState) usesNostrFaceRelays() bool {
	for _, r := range u.currentRelays() {
		if strings.Contains(strings.ToLower(r), "nostrface.co") {
			return true
		}
	}
	return false
}

func (u *uiState) loadStatsArchivesLocalOnly() []map[string]any {
	if !u.usesNostrFaceRelays() {
		return nil
	}
	u.statsMu.Lock()
	if len(u.statsItems) > 0 {
		cp := append([]map[string]any(nil), u.statsItems...)
		u.statsMu.Unlock()
		return cp
	}
	u.statsMu.Unlock()

	diskItems, _ := u.loadStatsDiskCache()
	if len(diskItems) > 0 {
		u.statsMu.Lock()
		u.statsItems = diskItems
		u.statsAt = time.Now()
		u.statsMu.Unlock()
	}
	return diskItems
}

func (u *uiState) fetchStatsArchives(ctx context.Context, force bool) []map[string]any {
	if !u.usesNostrFaceRelays() {
		return nil
	}
	var memStale []map[string]any
	u.statsMu.Lock()
	if len(u.statsItems) > 0 {
		if !force && !u.statsAt.IsZero() && time.Since(u.statsAt) < uiStatsCacheTTL {
			cp := append([]map[string]any(nil), u.statsItems...)
			u.statsMu.Unlock()
			return cp
		}
		memStale = append([]map[string]any(nil), u.statsItems...)
	}
	u.statsMu.Unlock()

	diskItems, meta := u.loadStatsDiskCache()
	now := time.Now().Unix()
	if !force && len(diskItems) > 0 && now-meta.FetchedAt < int64(uiStatsCacheTTL.Seconds()) {
		u.statsMu.Lock()
		u.statsItems = diskItems
		u.statsAt = time.Now()
		u.statsMu.Unlock()
		return diskItems
	}

	fallback := memStale
	if len(fallback) == 0 {
		fallback = diskItems
	}
	etagHdr := ""
	if len(fallback) > 0 {
		etagHdr = meta.ETag
	}

	candidates := []string{u.statsURL}
	if u.statsURL == pledgeDefaultStatsURL {
		candidates = []string{pledgeDefaultCatalogIndexURL, pledgeDefaultStatsURL}
	}
	for _, targetURL := range candidates {
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, targetURL, nil)
		if err != nil {
			continue
		}
		req.Header.Set("User-Agent", "nostrface-nf-go/"+cli.Version)
		req.Header.Set("Accept", "application/json")
		if etagHdr != "" {
			req.Header.Set("If-None-Match", etagHdr)
		}
		resp, err := u.httpClient.Do(req)
		if err != nil {
			continue
		}
		respETag := resp.Header.Get("ETag")
		if resp.StatusCode == http.StatusNotModified {
			resp.Body.Close()
			if respETag == "" {
				respETag = meta.ETag
			}
			u.saveStatsMeta(respETag, now)
			u.statsMu.Lock()
			u.statsItems = fallback
			u.statsAt = time.Now()
			u.statsMu.Unlock()
			return fallback
		}
		if resp.StatusCode < 200 || resp.StatusCode >= 300 {
			resp.Body.Close()
			continue
		}
		rawBody, err := io.ReadAll(resp.Body)
		resp.Body.Close()
		if err != nil {
			continue
		}
		items, err := parseCatalogPayloadToArchiveMaps(rawBody)
		if err != nil || len(items) == 0 {
			continue
		}
		u.saveStatsDiskCache(rawBody, respETag, now)
		u.statsMu.Lock()
		u.statsItems = items
		u.statsAt = time.Now()
		u.statsMu.Unlock()
		return items
	}
	return fallback
}

func asInt64(v any) int64 {
	switch n := v.(type) {
	case float64:
		return int64(n)
	case int64:
		return n
	case int:
		return int64(n)
	case json.Number:
		i, _ := n.Int64()
		return i
	default:
		return 0
	}
}

func asString(v any) string {
	if s, ok := v.(string); ok {
		return s
	}
	return ""
}

func (u *uiState) mergedCatalogItems(ctx context.Context, events []*nostr.ParsedModelEvent, localOnly, forceStats bool) []map[string]any {
	var statsArchives []map[string]any
	if localOnly {
		statsArchives = u.loadStatsArchivesLocalOnly()
	} else {
		statsArchives = u.fetchStatsArchives(ctx, forceStats)
	}
	byID := make(map[string]map[string]any, len(statsArchives)+len(events))

	for _, a := range statsArchives {
		modelID := strings.TrimSpace(asString(a["modelId"]))
		if modelID == "" {
			continue
		}
		totalSize := asInt64(a["totalSize"])
		estSlices := int64(1)
		if totalSize > 0 {
			estSlices = (totalSize + uiSliceTargetB - 1) / uiSliceTargetB
			if estSlices < 1 {
				estSlices = 1
			}
		}
		title := asString(a["title"])
		if title == "" {
			title = modelID
		}
		typ := asString(a["type"])
		if typ == "" {
			typ = "model"
		}
		formats := a["formats"]
		if formats == nil {
			formats = []string{}
		}
		ipfsCids := a["ipfsCids"]
		if ipfsCids == nil {
			ipfsCids = []string{}
		}
		key := strings.ToLower(modelID)
		byID[key] = map[string]any{
			"modelId":    modelID,
			"title":      title,
			"type":       typ,
			"totalSize":  totalSize,
			"fileCount":  asInt64(a["filesCount"]),
			"sliceCount": estSlices,
			"formats":    formats,
			"seeders":    asInt64(a["seeders"]),
			"leechers":   asInt64(a["leechers"]),
			"webSeeds":   0,
			"infoHash":   asString(a["infoHashHex"]),
			"infoHashV2": a["infoHashV2"],
			"ipfsCids":   ipfsCids,
			"eventId":    asString(a["eventId"]),
			"createdAt":  asInt64(a["createdAt"]),
			"source":     "stats",
		}
	}

	dedup := make(map[string]*nostr.ParsedModelEvent, len(events))
	for _, ev := range events {
		if ev == nil || ev.Event == nil {
			continue
		}
		key := strings.ToLower(ev.ModelID)
		if prev, ok := dedup[key]; !ok || ev.Event.CreatedAt > prev.Event.CreatedAt {
			dedup[key] = ev
		}
	}

	for key, ev := range dedup {
		slices := nostr.PartitionModelSlices(ev.Files, 0)
		sliceCount := len(slices)
		if sliceCount < 1 {
			sliceCount = 1
		}
		var v2 any
		if ev.InfoHashV2 != "" {
			v2 = ev.InfoHashV2
		}
		formats := ev.Formats
		if formats == nil {
			formats = []string{}
		}
		ipfsCids := ev.IPFSCIDs
		if ipfsCids == nil {
			ipfsCids = []string{}
		}
		if existing, ok := byID[key]; ok {
			existing["fileCount"] = len(ev.Files)
			existing["sliceCount"] = sliceCount
			existing["webSeeds"] = len(ev.WebSeedEntries)
			if ev.Event.CreatedAt > asInt64(existing["createdAt"]) {
				existing["createdAt"] = ev.Event.CreatedAt
				existing["eventId"] = ev.Event.ID
				existing["infoHash"] = ev.InfoHashHex
				existing["infoHashV2"] = v2
				existing["totalSize"] = ev.TotalSize
				existing["formats"] = formats
				existing["ipfsCids"] = ipfsCids
				existing["title"] = ev.Title
			}
		} else {
			byID[key] = map[string]any{
				"modelId":    ev.ModelID,
				"title":      ev.Title,
				"type":       string(ev.Type),
				"totalSize":  ev.TotalSize,
				"fileCount":  len(ev.Files),
				"sliceCount": sliceCount,
				"formats":    formats,
				"seeders":    len(ev.WebSeedEntries),
				"leechers":   0,
				"webSeeds":   len(ev.WebSeedEntries),
				"infoHash":   ev.InfoHashHex,
				"infoHashV2": v2,
				"ipfsCids":   ipfsCids,
				"eventId":    ev.Event.ID,
				"createdAt":  ev.Event.CreatedAt,
				"source":     "relay",
			}
		}
	}

	items := make([]map[string]any, 0, len(byID))
	for _, v := range byID {
		items = append(items, v)
	}
	sort.Slice(items, func(i, j int) bool {
		ca := asInt64(items[i]["createdAt"])
		cb := asInt64(items[j]["createdAt"])
		if ca != cb {
			return ca > cb
		}
		return asString(items[i]["modelId"]) < asString(items[j]["modelId"])
	})
	return items
}

func (u *uiState) recordSeedSample(activeJobs, localModels int, uploadBps int64) []seedSample {
	u.mu.Lock()
	defer u.mu.Unlock()
	now := time.Now().Unix()
	shouldPush := true
	if n := len(u.seedHistory); n > 0 {
		last := u.seedHistory[n-1]
		shouldPush = (now-last.TS) >= 3 || last.ActiveJobs != activeJobs
	}
	if shouldPush {
		u.seedHistory = append(u.seedHistory, seedSample{
			TS:          now,
			ActiveJobs:  activeJobs,
			LocalModels: localModels,
			UploadBps:   uploadBps,
		})
		if len(u.seedHistory) > 24 {
			u.seedHistory = append([]seedSample(nil), u.seedHistory[len(u.seedHistory)-24:]...)
		}
	}
	return append([]seedSample(nil), u.seedHistory...)
}

func hasGGUFFile(dir string) bool {
	ents, err := os.ReadDir(dir)
	if err != nil {
		return false
	}
	for _, ent := range ents {
		if !ent.IsDir() && strings.EqualFold(filepath.Ext(ent.Name()), ".gguf") {
			return true
		}
	}
	return false
}

func listLocalModels(dir string) []map[string]any {
	ents, err := os.ReadDir(dir)
	if err != nil {
		return []map[string]any{}
	}
	out := []map[string]any{}
	for _, ent := range ents {
		if !ent.IsDir() || strings.HasPrefix(ent.Name(), ".") {
			continue
		}
		p := filepath.Join(dir, ent.Name())
		sz := pledgeDirUsageBytes(p)
		isGguf := hasGGUFFile(p) || strings.Contains(strings.ToLower(ent.Name()), "gguf")
		out = append(out, map[string]any{
			"modelId":   ent.Name(),
			"path":      p,
			"sizeBytes": sz,
			"isGguf":    isGguf,
		})
	}
	return out
}

func openBrowserURL(url string) {
	switch runtime.GOOS {
	case "darwin":
		_ = exec.Command("open", url).Start()
	case "linux":
		_ = exec.Command("xdg-open", url).Start()
	case "windows":
		_ = exec.Command("rundll32", "url.dll,FileProtocolHandler", url).Start()
	}
}

func fmtBytesShort(n int64) string {
	if n < 1024 {
		return fmt.Sprintf("%d B", n)
	}
	units := []string{"KB", "MB", "GB", "TB"}
	v := float64(n) / 1024.0
	idx := 0
	for v >= 1024.0 && idx+1 < len(units) {
		v /= 1024.0
		idx++
	}
	if v >= 10.0 {
		return fmt.Sprintf("%.0f %s", v, units[idx])
	}
	return fmt.Sprintf("%.1f %s", v, units[idx])
}

// ---------------------------------------------------------------------------
// Ollama Manifest Discovery & Zero-Copy Publish + Seed
// ---------------------------------------------------------------------------

func formatOllamaManifestName(rel string) (string, bool) {
	clean := filepath.ToSlash(rel)
	parts := strings.Split(clean, "/")
	filtered := parts[:0]
	for _, p := range parts {
		if p != "" {
			filtered = append(filtered, p)
		}
	}
	if len(filtered) < 2 {
		return "", false
	}
	tag := filtered[len(filtered)-1]
	head := filtered[:len(filtered)-1]
	var repo string
	if len(head) >= 3 && head[0] == "registry.ollama.ai" && head[1] == "library" {
		repo = strings.Join(head[2:], "/")
	} else if len(head) >= 2 && head[0] == "registry.ollama.ai" {
		repo = strings.Join(head[1:], "/")
	} else {
		repo = strings.Join(head, "/")
	}
	return repo + ":" + tag, true
}

func discoverOllamaModels(roots []scanRoot, matchedHashes map[string]bool) []map[string]any {
	out := []map[string]any{}
	seen := map[string]bool{}
	visitedDirs := map[string]bool{}

	for _, r := range roots {
		if r.Kind != storeOllama {
			continue
		}
		manifestsDir := filepath.Join(filepath.Dir(r.Dir), "manifests")
		if real, err := filepath.EvalSymlinks(manifestsDir); err == nil {
			manifestsDir = real
		}
		st, err := os.Stat(manifestsDir)
		if err != nil || !st.IsDir() || visitedDirs[manifestsDir] {
			continue
		}
		visitedDirs[manifestsDir] = true

		_ = filepath.WalkDir(manifestsDir, func(p string, d os.DirEntry, werr error) error {
			if werr != nil {
				return nil
			}
			if strings.HasPrefix(d.Name(), ".") && p != manifestsDir {
				if d.IsDir() {
					return filepath.SkipDir
				}
				return nil
			}
			if d.IsDir() {
				return nil
			}
			rel, err := filepath.Rel(manifestsDir, p)
			if err != nil {
				return nil
			}
			displayName, ok := formatOllamaManifestName(rel)
			if !ok {
				return nil
			}
			raw, err := os.ReadFile(p)
			if err != nil {
				return nil
			}
			var doc struct {
				Config struct {
					Size int64 `json:"size"`
				} `json:"config"`
				Layers []struct {
					MediaType string `json:"mediaType"`
					Digest    string `json:"digest"`
					Size      int64  `json:"size"`
				} `json:"layers"`
			}
			if err := json.Unmarshal(raw, &doc); err != nil || len(doc.Layers) == 0 {
				return nil
			}
			totalSize := doc.Config.Size
			var primarySHA string
			var fallbackSHA string
			var fallbackSize int64 = -1
			matchedOnRelays := false

			for _, layer := range doc.Layers {
				totalSize += layer.Size
				digest := strings.TrimPrefix(layer.Digest, "sha256:")
				digest = strings.TrimPrefix(digest, "sha256-")
				digest = strings.ToLower(strings.TrimSpace(digest))
				if len(digest) != 64 {
					continue
				}
				if matchedHashes[digest] {
					matchedOnRelays = true
				}
				if layer.MediaType == "application/vnd.ollama.image.model" {
					primarySHA = digest
				} else if layer.Size > fallbackSize {
					fallbackSize = layer.Size
					fallbackSHA = digest
				}
			}
			sha := primarySHA
			if sha == "" {
				sha = fallbackSHA
			}
			key := strings.ToLower(displayName)
			if seen[key] {
				return nil
			}
			seen[key] = true
			out = append(out, map[string]any{
				"name":            displayName,
				"totalSize":       totalSize,
				"sha256":          sha,
				"matchedOnRelays": matchedOnRelays,
			})
			return nil
		})
	}
	sort.Slice(out, func(i, j int) bool {
		return asString(out[i]["name"]) < asString(out[j]["name"])
	})
	return out
}

func findOllamaBlobBySHA(roots []scanRoot, sha string) string {
	cands := []string{"sha256-" + sha}
	if runtime.GOOS != "windows" {
		cands = append(cands, "sha256:"+sha)
	}
	for _, r := range roots {
		if r.Kind != storeOllama {
			continue
		}
		for _, cand := range cands {
			p := filepath.Join(r.Dir, cand)
			if st, err := os.Stat(p); err == nil && st.Mode().IsRegular() {
				return p
			}
		}
	}
	return ""
}

func createSymlinkOrHardlink(src, dst string) error {
	symErr := os.Symlink(src, dst)
	if symErr == nil {
		return nil
	}
	linkErr := os.Link(src, dst)
	if linkErr == nil {
		return nil
	}
	if runtime.GOOS == "windows" {
		return fmt.Errorf(
			"failed to stage %s -> %s (symlink: %v; hardlink: %v): pass --staging-dir on the same drive as your model store or enable Windows Developer Mode for cross-drive symlinks",
			dst, src, symErr, linkErr,
		)
	}
	return symErr
}

func isValidPublishModelID(id string) bool {
	if id == "" || strings.Contains(id, "..") || strings.HasPrefix(id, "/") {
		return false
	}
	for i := 0; i < len(id); i++ {
		b := id[i]
		ok := (b >= 'a' && b <= 'z') || (b >= 'A' && b <= 'Z') || (b >= '0' && b <= '9') ||
			b == '/' || b == '-' || b == '_' || b == '.'
		if !ok {
			return false
		}
	}
	return true
}

func (u *uiState) publishAndSeedOllamaBlob(cfg pledgeConfig, relays []string, secret []byte, modelID, blobPath string, jobID uint64) error {
	slug := safeModelFolder(modelID)
	stageDir := filepath.Join(cfg.Dir, ".publish", slug)
	if err := os.MkdirAll(stageDir, 0o755); err != nil {
		return fmt.Errorf("Failed to create staging dir: %w", err)
	}
	ggufName := slug + ".gguf"
	linkPath := filepath.Join(stageDir, ggufName)
	if _, err := os.Lstat(linkPath); err == nil {
		_ = os.Remove(linkPath)
	}
	if err := createSymlinkOrHardlink(blobPath, linkPath); err != nil {
		return fmt.Errorf("Failed to link Ollama blob: %w", err)
	}
	st, err := os.Stat(linkPath)
	if err != nil {
		return fmt.Errorf("Failed to stat blob: %w", err)
	}
	fileSize := st.Size()
	pieceLen := 4 * 1024 * 1024
	if fileSize <= 512*1024*1024 {
		pieceLen = 256 * 1024
	} else if fileSize <= 4*1024*1024*1024 {
		pieceLen = 1024 * 1024
	}
	trackers := append([]string(nil), defaultTrackers...)
	padLast := true
	tor, err := bt.CreateHybridTorrent(bt.Options{
		Name:        slug,
		Files:       []bt.FileSource{{Path: ggufName, FilePath: linkPath, Size: fileSize}},
		PieceLength: pieceLen,
		Trackers:    trackers,
		Comment:     fmt.Sprintf("Published from local Ollama model via nf ui (%s)", modelID),
		PadLastFile: &padLast,
		SHA256:      true,
	})
	if err != nil {
		return fmt.Errorf("Torrent build failed: %w", err)
	}
	torrentPath := filepath.Join(stageDir, slug+".torrent")
	if err := os.WriteFile(torrentPath, tor.TorrentBytes, 0o644); err != nil {
		return fmt.Errorf("Failed to write .torrent: %w", err)
	}

	u.updateJob(jobID, "running", fmt.Sprintf("Publishing kind:2003 event to %d relay(s)…", len(relays)))

	files := make([]nostr.ModelFile, 0, len(tor.Files))
	for _, f := range tor.Files {
		files = append(files, nostr.ModelFile{
			Name:       f.Path,
			Size:       f.Length,
			SHA256:     f.SHA256,
			PiecesRoot: f.PiecesRoot,
		})
	}
	seeders := int64(1)
	leechers := int64(0)
	ev, err := nostr.CreateModelEvent(nostr.ModelPublishInput{
		Title:         modelID,
		ModelID:       modelID,
		InfoHashHex:   tor.InfoHashV1,
		InfoHashV2Hex: tor.InfoHashV2,
		Type:          nostr.ModelTypeModel,
		Formats:       []string{"gguf"},
		TotalSize:     &fileSize,
		Trackers:      trackers,
		Files:         files,
		Categories:    []string{"ollama"},
		Description:   fmt.Sprintf("Community-published Ollama GGUF (%s)", modelID),
		Seeders:       &seeders,
		Leechers:      &leechers,
	}, secret)
	if err != nil {
		return fmt.Errorf("Event signing failed: %w", err)
	}

	pool := nostr.NewRelayPool(relays, 30000)
	if err := pool.Connect(); err != nil {
		return fmt.Errorf("Relay publish failed: %w", err)
	}
	pubRes, err := pool.Publish(ev)
	pool.Close()
	if err != nil {
		return fmt.Errorf("Relay publish failed: %w", err)
	}
	acceptedCount := len(pubRes.AcceptedBy)
	if !pubRes.Accepted || acceptedCount == 0 {
		return fmt.Errorf("No relay accepted event (%d rejected)", len(pubRes.RejectedBy))
	}

	u.upsertPublishedPersisted(persistedPublishedModel{
		ModelID:     modelID,
		InfoHash:    tor.InfoHashV1,
		TorrentPath: torrentPath,
		StageDir:    stageDir,
		TotalSize:   fileSize,
	})

	u.updateJob(jobID, "running", fmt.Sprintf("Published to %d/%d relays · starting BitTorrent seeder…", acceptedCount, len(relays)))

	eng, err := u.sharedSeedEngine(cfg)
	if err != nil {
		return fmt.Errorf("Published, but torrent engine failed to start: %w", err)
	}
	sess, err := eng.Seed(context.Background(), tor.TorrentBytes, stageDir, trackers, false)
	if err != nil {
		return fmt.Errorf("Published to relays, but seeding failed: %w", err)
	}
	if !sess.Complete() {
		sess.Stop()
		return fmt.Errorf("Published to relays, but local verification missed %d piece(s)", sess.Missing())
	}

	u.mu.Lock()
	u.publishedSeeds = append(u.publishedSeeds, sess)
	u.mu.Unlock()
	u.liveSeedingSwarms.Add(1)
	u.statsMu.Lock()
	u.statsAt = time.Time{}
	u.statsMu.Unlock()
	if u.proxy != nil {
		u.proxy.InvalidateCatalog()
	}

	shortIH := tor.InfoHashV1
	if len(shortIH) > 12 {
		shortIH = shortIH[:12]
	}
	u.updateJob(jobID, "seeding", fmt.Sprintf("Published to %d/%d relays · seeding %s (%s)", acceptedCount, len(relays), modelID, shortIH))
	return nil
}

// ---------------------------------------------------------------------------
// Background Cross-Seed & Persisted Service Resume
// ---------------------------------------------------------------------------

func (u *uiState) stopCrossSeed() bool {
	u.mu.Lock()
	cancel := u.crossSeedCancel
	u.crossSeedCancel = nil
	sessions := u.crossSeedActive
	u.crossSeedActive = nil
	eng := u.crossSeedEngine
	u.crossSeedEngine = nil
	pubCount := int64(len(u.publishedSeeds))
	u.mu.Unlock()

	stopped := cancel != nil
	if cancel != nil {
		cancel()
	}
	for _, s := range sessions {
		s.Stop()
	}
	if eng != nil {
		eng.Close()
	}
	u.liveSeedingSwarms.Store(pubCount)
	return stopped
}

func (u *uiState) startCrossSeedBG() uint64 {
	cfg := u.loadUIPledgeConfig()
	u.stopCrossSeed()
	u.removeJobsByKind("cross-seed")

	ctx, cancel := context.WithCancel(context.Background())
	u.mu.Lock()
	u.crossSeedCancel = cancel
	u.mu.Unlock()

	jobID := u.pushJob("cross-seed", "Local Model Caches", nil, "Scanning Ollama / LM Studio / HF caches…")
	u.updateJob(jobID, "scanning", "Scanning Ollama / LM Studio / HF caches…")

	go func() {
		stagingRoot := crossSeedDefaultStagingRoot()
		roots := discoverCrossSeedRoots(true, []string{cfg.Dir})
		if len(roots) == 0 {
			if ctx.Err() != nil {
				u.removeJob(jobID)
				return
			}
			u.updateJob(jobID, "completed", "Scan complete · 0 local caches found to seed")
			return
		}

		active := map[string]*bt.SeedSession{}
		var seededNames []string
		failedSwarms := map[string]string{}
		var eng *bt.Engine

		ensureEng := func() (*bt.Engine, error) {
			if eng != nil {
				return eng, nil
			}
			var dl int64
			if cfg.DownloadLimitBytes != nil {
				dl = *cfg.DownloadLimitBytes
			}
			e, err := bt.NewEngine(bt.EngineOptions{
				ListenPort:    cfg.BtPort,
				UploadLimit:   cfg.UploadLimitBytes,
				DownloadLimit: dl,
				MaxConns:      cfg.MaxConns,
			})
			if err != nil {
				return nil, err
			}
			u.mu.Lock()
			if ctx.Err() != nil {
				u.mu.Unlock()
				e.Close()
				return nil, context.Canceled
			}
			u.crossSeedEngine = e
			u.mu.Unlock()
			eng = e
			return e, nil
		}

		scanCycle := func() {
			relays := u.currentRelays()
			events := fetchCrossSeedEvents(relays)
			if ctx.Err() != nil {
				return
			}
			eligible := filterEligibleEvents(events, "", "", nil)
			kept := eligible[:0]
			for _, ev := range eligible {
				if _, ok := active[strings.ToLower(ev.InfoHashHex)]; !ok {
					kept = append(kept, ev)
				}
			}
			eligible = kept

			u.hashMu.Lock()
			byHash, _ := scanLocalStoresForHashes(roots, eligible, u.hashCache)
			u.hashMu.Unlock()
			matched := matchCompleteSwarms(eligible, byHash, 0)

			for _, m := range matched {
				if ctx.Err() != nil {
					return
				}
				ih := strings.ToLower(m.Event.InfoHashHex)
				var fpParts []string
				for _, f := range m.Event.Files {
					if local, ok := byHash[strings.ToLower(f.SHA256)]; ok {
						fpParts = append(fpParts, f.Name+":"+local.AbsPath+":"+strings.ToLower(f.SHA256))
					}
				}
				sort.Strings(fpParts)
				fp := strings.Join(fpParts, "|")
				if prev, bad := failedSwarms[ih]; bad && prev == fp {
					continue
				}
				swarmDir, serr := stageCrossSeedSymlinks(stagingRoot, m.Event, byHash)
				if serr != nil {
					continue
				}
				cachedPath := filepath.Join(swarmDir, ".nostrface.torrent")
				var torrentBytes []byte
				if raw, rerr := os.ReadFile(cachedPath); rerr == nil {
					if v1, verr := torrentV1InfoHash(raw); verr == nil && v1 == ih {
						torrentBytes = raw
					}
				}
				if len(torrentBytes) == 0 {
					match, _, merr := matchSeedTorrent(swarmDir, m.Event, "", "", 0)
					if merr != nil || match == nil {
						failedSwarms[ih] = fp
						continue
					}
					torrentBytes = match.Torrent
					_ = os.WriteFile(cachedPath, torrentBytes, 0o644)
				}
				e, eerr := ensureEng()
				if eerr != nil {
					continue
				}
				trackers := mergeTrackers(m.Event.Trackers, nil)
				sess, berr := e.Seed(ctx, torrentBytes, swarmDir, trackers, false)
				if berr != nil {
					failedSwarms[ih] = fp
					continue
				}
				if !sess.Complete() {
					sess.Stop()
					failedSwarms[ih] = fp
					continue
				}
				u.mu.Lock()
				if ctx.Err() != nil {
					u.mu.Unlock()
					sess.Stop()
					return
				}
				u.crossSeedActive = append(u.crossSeedActive, sess)
				u.mu.Unlock()
				active[ih] = sess
				seededNames = append(seededNames, m.Event.ModelID)
			}
		}

		updateTelemetry := func() {
			u.mu.Lock()
			pubSeeds := append([]*bt.SeedSession(nil), u.publishedSeeds...)
			u.mu.Unlock()

			var up int64
			for _, s := range active {
				up += s.Stats().Uploaded
			}
			for _, s := range pubSeeds {
				up += s.Stats().Uploaded
			}
			totalSwarms := len(active) + len(pubSeeds)
			u.liveSeedingSwarms.Store(int64(totalSwarms))
			u.liveUploadedBytes.Store(up)

			if len(active) > 0 {
				label := ""
				if len(seededNames) > 0 {
					label = " (" + strings.Join(seededNames, ", ") + ")"
				}
				plural := "s"
				if len(active) == 1 {
					plural = ""
				}
				u.updateJob(jobID, "seeding", fmt.Sprintf("Seeding %d swarm%s%s · %s uploaded", len(active), plural, label, fmtBytesShort(up)))
			} else {
				u.updateJob(jobID, "watching", "Scan complete · 0 complete relay matches yet (watching every 30m)")
			}
		}

		scanCycle()
		if ctx.Err() != nil {
			u.removeJob(jobID)
			return
		}
		updateTelemetry()

		statTicker := time.NewTicker(2 * time.Second)
		defer statTicker.Stop()
		rescanTicker := time.NewTicker(30 * time.Minute)
		defer rescanTicker.Stop()

		for {
			select {
			case <-ctx.Done():
				u.removeJob(jobID)
				return
			case <-statTicker.C:
				updateTelemetry()
			case <-rescanTicker.C:
				scanCycle()
				if ctx.Err() == nil {
					updateTelemetry()
				}
			}
		}
	}()

	return jobID
}

func (u *uiState) resumePersistedServices() {
	st := u.loadPersistedUIState()
	if st.CrossSeedActive {
		u.startCrossSeedBG()
	}
	if len(st.PublishedModels) == 0 {
		return
	}
	published := append([]persistedPublishedModel(nil), st.PublishedModels...)
	cfg := u.loadUIPledgeConfig()
	go func() {
		trackers := append([]string(nil), defaultTrackers...)
		for _, item := range published {
			if item.ModelID == "" || item.InfoHash == "" || item.TorrentPath == "" || item.StageDir == "" {
				continue
			}
			torrentBytes, err := os.ReadFile(item.TorrentPath)
			if err != nil {
				continue
			}
			if info, serr := os.Stat(item.StageDir); serr != nil || !info.IsDir() {
				continue
			}
			jobID := u.pushJob("publish", item.ModelID, nil, "Resuming BitTorrent seeder…")
			eng, err := u.sharedSeedEngine(cfg)
			if err != nil {
				u.updateJob(jobID, "error", fmt.Sprintf("Resume seeding failed: %v", err))
				continue
			}
			sess, err := eng.Seed(context.Background(), torrentBytes, item.StageDir, trackers, false)
			if err != nil {
				u.updateJob(jobID, "error", fmt.Sprintf("Resume seeding failed: %v", err))
				continue
			}
			if !sess.Complete() {
				sess.Stop()
				u.updateJob(jobID, "error", fmt.Sprintf("Resume seeding failed: %d missing piece(s)", sess.Missing()))
				continue
			}
			u.mu.Lock()
			u.publishedSeeds = append(u.publishedSeeds, sess)
			u.mu.Unlock()
			u.liveSeedingSwarms.Add(1)
			shortIH := item.InfoHash
			if len(shortIH) > 12 {
				shortIH = shortIH[:12]
			}
			u.updateJob(jobID, "seeding", fmt.Sprintf("Seeding %s (%s) · resumed", item.ModelID, shortIH))
		}
	}()
}

// ---------------------------------------------------------------------------
// HTTP Handler (/ui + /api/local/*)
// ---------------------------------------------------------------------------

func writeUIBytes(w http.ResponseWriter, r *http.Request, status int, contentType string, body []byte) {
	w.Header().Set("Content-Type", contentType)
	w.Header().Set("Content-Length", strconv.Itoa(len(body)))
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(status)
	if r.Method != http.MethodHead {
		_, _ = w.Write(body)
	}
}

func writeUIJSON(w http.ResponseWriter, r *http.Request, status int, payload any) {
	b, err := json.Marshal(payload)
	if err != nil {
		b = []byte(`{"ok":false,"error":"json marshal failed"}`)
		status = http.StatusInternalServerError
	}
	writeUIBytes(w, r, status, "application/json; charset=utf-8", b)
}

func readUIBodyJSON(r *http.Request) (map[string]any, error) {
	if r.Body == nil {
		return map[string]any{}, nil
	}
	defer r.Body.Close()
	lr := io.LimitReader(r.Body, uiMaxBodyBytes+1)
	raw, err := io.ReadAll(lr)
	if err != nil {
		return nil, err
	}
	if len(raw) > uiMaxBodyBytes {
		return nil, errors.New("Request body exceeds 256 KiB limit")
	}
	if len(bytes.TrimSpace(raw)) == 0 {
		return map[string]any{}, nil
	}
	var out map[string]any
	if err := json.Unmarshal(raw, &out); err != nil {
		return map[string]any{}, nil
	}
	return out, nil
}

func (u *uiState) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	pathname := r.URL.Path
	isGetOrHead := r.Method == http.MethodGet || r.Method == http.MethodHead

	if isGetOrHead && (pathname == "/" || pathname == "/ui" || pathname == "/ui/") {
		html := u.renderHTML()
		writeUIBytes(w, r, http.StatusOK, "text/html; charset=utf-8", []byte(html))
		return
	}
	if isGetOrHead && (pathname == "/favicon.ico" || pathname == "/favicon.svg") {
		writeUIBytes(w, r, http.StatusOK, "image/svg+xml", []byte(uiFaviconSVGData))
		return
	}
	if !strings.HasPrefix(pathname, "/api/local/") {
		writeUIJSON(w, r, http.StatusNotFound, map[string]any{"ok": false, "error": "Not found"})
		return
	}
	if !isGetOrHead && r.Method != http.MethodPost {
		writeUIJSON(w, r, http.StatusMethodNotAllowed, map[string]any{"ok": false, "error": "Method not allowed"})
		return
	}

	if r.Method == http.MethodPost {
		provided := strings.TrimSpace(r.Header.Get("X-NF-Token"))
		if subtle.ConstantTimeCompare([]byte(provided), []byte(u.token)) != 1 {
			writeUIJSON(w, r, http.StatusForbidden, map[string]any{"ok": false, "error": "Missing or invalid X-NF-Token"})
			return
		}
	}

	switch {
	case isGetOrHead && pathname == "/api/local/status":
		u.handleStatus(w, r)
	case isGetOrHead && pathname == "/api/local/catalog":
		u.handleCatalog(w, r)
	case isGetOrHead && pathname == "/api/local/hf-search":
		u.handleHFSearch(w, r)
	case isGetOrHead && pathname == "/api/local/slices":
		u.handleSlices(w, r)
	case isGetOrHead && pathname == "/api/local/scan":
		u.handleScan(w, r)
	case r.Method == http.MethodPost && pathname == "/api/local/pull":
		u.handlePull(w, r)
	case r.Method == http.MethodPost && pathname == "/api/local/cross-seed":
		u.setCrossSeedPersisted(true)
		jobID := u.startCrossSeedBG()
		writeUIJSON(w, r, http.StatusOK, map[string]any{"ok": true, "jobId": jobID})
	case r.Method == http.MethodPost && pathname == "/api/local/cross-seed/stop":
		u.setCrossSeedPersisted(false)
		stopped := u.stopCrossSeed()
		u.removeJobsByKind("cross-seed")
		writeUIJSON(w, r, http.StatusOK, map[string]any{"ok": true, "stopped": stopped})
	case r.Method == http.MethodPost && pathname == "/api/local/jobs/dismiss":
		req, err := readUIBodyJSON(r)
		if err != nil {
			writeUIJSON(w, r, http.StatusBadRequest, map[string]any{"ok": false, "error": err.Error()})
			return
		}
		id := uint64(asInt64(req["id"]))
		removed := false
		if id > 0 {
			removed = u.removeJob(id)
		}
		writeUIJSON(w, r, http.StatusOK, map[string]any{"ok": true, "removed": removed})
	case r.Method == http.MethodPost && pathname == "/api/local/run":
		u.handleRun(w, r)
	case r.Method == http.MethodPost && pathname == "/api/local/run/stop":
		stopped := u.stopRunner()
		writeUIJSON(w, r, http.StatusOK, map[string]any{"ok": true, "stopped": stopped})
	case r.Method == http.MethodPost && pathname == "/api/local/pledge":
		u.handlePledge(w, r)
	case r.Method == http.MethodPost && pathname == "/api/local/relays":
		u.handleRelays(w, r)
	case r.Method == http.MethodPost && pathname == "/api/local/nkey/generate":
		u.handleNKeyGenerate(w, r)
	case r.Method == http.MethodPost && pathname == "/api/local/nkey/import":
		u.handleNKeyImport(w, r)
	case r.Method == http.MethodPost && pathname == "/api/local/nkey/export":
		u.handleNKeyExport(w, r)
	case r.Method == http.MethodPost && pathname == "/api/local/nkey/clear":
		u.handleNKeyClear(w, r)
	case r.Method == http.MethodPost && pathname == "/api/local/publish-ollama":
		u.handlePublishOllama(w, r)
	default:
		writeUIJSON(w, r, http.StatusNotFound, map[string]any{
			"ok":    false,
			"error": "Unknown local endpoint: " + pathname,
		})
	}
}

func (u *uiState) handleStatus(w http.ResponseWriter, r *http.Request) {
	cfg := u.loadUIPledgeConfig()
	used := pledgeDirUsageBytes(cfg.Dir)
	free := pledgeFreeDiskBytes(cfg.Dir)
	localModels := listLocalModels(cfg.Dir)

	u.mu.Lock()
	jobsRaw := append([]localJob(nil), u.jobs...)
	lastScan := u.lastScan
	pubSeeds := append([]*bt.SeedSession(nil), u.publishedSeeds...)
	csSeeds := append([]*bt.SeedSession(nil), u.crossSeedActive...)
	u.mu.Unlock()

	if jobsRaw == nil {
		jobsRaw = []localJob{}
	}
	activeJobs := 0
	jobSeeding := 0
	for _, j := range jobsRaw {
		switch j.Status {
		case "running", "downloading", "scanning", "seeding":
			activeJobs++
		}
		if (j.Kind == "cross-seed" || j.Kind == "seed" || j.Kind == "publish") && j.Status == "seeding" {
			jobSeeding++
		}
	}

	var uploaded int64
	for _, s := range pubSeeds {
		uploaded += s.Stats().Uploaded
	}
	for _, s := range csSeeds {
		uploaded += s.Stats().Uploaded
	}
	if prev := u.liveUploadedBytes.Load(); prev > uploaded {
		uploaded = prev
	} else {
		u.liveUploadedBytes.Store(uploaded)
	}

	activeSeedJobs := int(u.liveSeedingSwarms.Load())
	if len(pubSeeds)+len(csSeeds) > activeSeedJobs {
		activeSeedJobs = len(pubSeeds) + len(csSeeds)
	}
	if jobSeeding > activeSeedJobs {
		activeSeedJobs = jobSeeding
	}

	var cachedEvents []*nostr.ParsedModelEvent
	if u.proxy != nil {
		cachedEvents = u.proxy.GetCachedEventsOnly()
	}
	catalogItems := u.mergedCatalogItems(r.Context(), cachedEvents, true, false)

	immortal, vulnerable, endangered, withIPFS := 0, 0, 0, 0
	var catalogBytes int64
	for _, item := range catalogItems {
		catalogBytes += asInt64(item["totalSize"])
		switch cids := item["ipfsCids"].(type) {
		case []string:
			if len(cids) > 0 {
				withIPFS++
			}
		case []any:
			if len(cids) > 0 {
				withIPFS++
			}
		}
		seeds := asInt64(item["seeders"])
		switch {
		case seeds >= 10:
			immortal++
		case seeds >= 3:
			vulnerable++
		default:
			endangered++
		}
	}

	var localBytes int64
	for _, m := range localModels {
		localBytes += asInt64(m["sizeBytes"])
	}
	history := u.recordSeedSample(activeJobs, len(localModels), uploaded)
	uptimeSecs := time.Now().Unix() - u.startedAt
	if uptimeSecs < 0 {
		uptimeSecs = 0
	}

	writeUIJSON(w, r, http.StatusOK, map[string]any{
		"ok":            true,
		"endpoint":      u.endpoint,
		"relays":        u.currentRelays(),
		"defaultRelays": cli.DefaultCLIRelays,
		"nkey":          u.nkeyStatusJSON(),
		"indexedEvents": len(catalogItems),
		"configPath":    u.configPath,
		"config":        pledgeConfigToJSONMap(cfg),
		"diskUsedBytes": used,
		"diskFreeBytes": free,
		"localModels":   localModels,
		"jobs":          jobsRaw,
		"lastScan":      lastScan,
		"runner":        u.runnerStatusJSON(),
		"seedStats": map[string]any{
			"uptimeSecs":       uptimeSecs,
			"activeJobs":       activeJobs,
			"activeSeedJobs":   activeSeedJobs,
			"uploadedBytes":    uploaded,
			"localModelsCount": len(localModels),
			"localBytes":       localBytes,
			"btPort":           cfg.BtPort,
			"maxConns":         cfg.MaxConns,
			"uploadLimitBytes": cfg.UploadLimitBytes,
			"diskBudgetBytes":  cfg.DiskBudgetBytes,
			"swarmHealth": map[string]any{
				"totalModels":  len(catalogItems),
				"immortal":     immortal,
				"vulnerable":   vulnerable,
				"endangered":   endangered,
				"withIpfs":     withIPFS,
				"catalogBytes": catalogBytes,
			},
			"history": history,
		},
	})
}

func (u *uiState) handleCatalog(w http.ResponseWriter, r *http.Request) {
	force := r.URL.Query().Get("refresh") == "1"
	var events []*nostr.ParsedModelEvent
	var warning string
	if u.proxy != nil {
		evs, err := u.proxy.GetEvents(r.Context(), force)
		if err != nil {
			warning = err.Error()
		} else {
			events = evs
		}
	}
	items := u.mergedCatalogItems(r.Context(), events, false, force)
	payload := map[string]any{
		"ok":    true,
		"count": len(items),
		"items": items,
	}
	if warning != "" {
		payload["warning"] = warning
	}
	writeUIJSON(w, r, http.StatusOK, payload)
}

func hfImportToUICatalogItem(imp *hfgo.Import) map[string]any {
	estSlices := int64(1)
	if imp.TotalSize > 0 {
		estSlices = (imp.TotalSize + uiSliceTargetB - 1) / uiSliceTargetB
		if estSlices < 1 {
			estSlices = 1
		}
	}
	formats := imp.Formats
	if formats == nil {
		formats = []string{}
	}
	webSeeds := 0
	if imp.WebSeed != "" {
		webSeeds = 1
	}
	return map[string]any{
		"modelId":    imp.ModelID,
		"title":      imp.Title,
		"type":       string(imp.Type),
		"totalSize":  imp.TotalSize,
		"fileCount":  len(imp.Files),
		"sliceCount": estSlices,
		"formats":    formats,
		"seeders":    0,
		"leechers":   0,
		"webSeeds":   webSeeds,
		"infoHash":   "",
		"infoHashV2": nil,
		"ipfsCids":   []string{},
		"eventId":    "",
		"revision":   imp.Revision,
		"upstream":   imp.Upstream,
		"createdAt":  0,
		"archived":   false,
		"source":     "hf",
	}
}

func (u *uiState) handleHFSearch(w http.ResponseWriter, r *http.Request) {
	rawQ := strings.TrimSpace(r.URL.Query().Get("q"))
	if rawQ == "" {
		writeUIJSON(w, r, http.StatusOK, map[string]any{"ok": true, "count": 0, "items": []map[string]any{}})
		return
	}
	var parsedArgs *cli.ParsedArgs
	if r.URL.Query().Get("dataset") == "1" {
		parsedArgs = &cli.ParsedArgs{Flags: map[string][]string{"dataset": {"true"}}}
	}
	cleanID, repoType, _ := normalizeHFTarget(rawQ, parsedArgs)
	q := rawQ
	if strings.HasPrefix(rawQ, "http://") || strings.HasPrefix(rawQ, "https://") ||
		strings.HasPrefix(rawQ, "datasets/") || strings.HasPrefix(rawQ, "models/") {
		q = cleanID
	}

	var cachedEvents []*nostr.ParsedModelEvent
	if u.proxy != nil {
		cachedEvents = u.proxy.GetCachedEventsOnly()
	}
	localCatalog := u.mergedCatalogItems(r.Context(), cachedEvents, true, false)
	seen := make(map[string]bool, len(localCatalog))
	for _, item := range localCatalog {
		if id := strings.ToLower(asString(item["modelId"])); id != "" {
			seen[id] = true
		}
	}

	items := []map[string]any{}
	if strings.Contains(cleanID, "/") && hfgo.IsRepoID(cleanID) && !seen[strings.ToLower(cleanID)] {
		if imp, err := fetchHFUpstreamRepo(rawQ, "", true, parsedArgs); err == nil && imp != nil {
			seen[strings.ToLower(imp.ModelID)] = true
			items = append(items, hfImportToUICatalogItem(imp))
		}
	}
	hits, err := hfgo.SearchRepos(q, hfgo.SearchOptions{
		Type:       repoType,
		Limit:      15,
		Endpoint:   resolveUpstreamEndpoint(nil),
		HTTPClient: testHFHTTPClient,
	})
	for _, imp := range hits {
		key := strings.ToLower(imp.ModelID)
		if seen[key] {
			continue
		}
		seen[key] = true
		items = append(items, hfImportToUICatalogItem(imp))
	}
	payload := map[string]any{
		"ok":    true,
		"count": len(items),
		"items": items,
	}
	if err != nil && len(items) == 0 {
		payload["warning"] = err.Error()
	}
	writeUIJSON(w, r, http.StatusOK, payload)
}

func (u *uiState) handleSlices(w http.ResponseWriter, r *http.Request) {
	rawID := strings.TrimSpace(r.URL.Query().Get("id"))
	if rawID == "" {
		writeUIJSON(w, r, http.StatusBadRequest, map[string]any{"ok": false, "error": "Missing ?id=<org/repo>"})
		return
	}
	cleanID, _, _ := normalizeHFTarget(rawID, nil)
	modelID := rawID
	if cleanID != "" {
		modelID = cleanID
	}
	want := strings.ToLower(modelID)
	var found *nostr.ParsedModelEvent
	fromHF := false
	if u.proxy != nil {
		evs, _ := u.proxy.GetEvents(r.Context(), false)
		for _, ev := range evs {
			if strings.ToLower(ev.ModelID) == want {
				if found == nil || ev.Event.CreatedAt > found.Event.CreatedAt {
					found = ev
				}
			}
		}
	}
	relays := u.currentRelays()
	if found == nil && len(relays) > 0 {
		if direct, err := queryModelEvents(relays, map[string]any{
			"kinds": []int{nostr.ModelEventKind},
			"#d":    []string{modelID},
			"limit": 10,
		}); err == nil {
			for _, ev := range direct {
				if strings.ToLower(ev.ModelID) == want {
					if found == nil || ev.Event.CreatedAt > found.Event.CreatedAt {
						found = ev
					}
				}
			}
		}
	}
	if found == nil && !isUpstreamDisabled(nil) {
		if imp, hfErr := fetchHFUpstreamRepo(rawID, "", false, nil); hfErr == nil && imp != nil {
			found, _ = hfImportToSyntheticEvent(imp)
			fromHF = true
		}
	}
	if found == nil {
		writeUIJSON(w, r, http.StatusNotFound, map[string]any{"ok": false, "error": fmt.Sprintf("Model %s not found on relays or Hugging Face", modelID)})
		return
	}
	rawSlices := nostr.PartitionModelSlices(found.Files, 0)
	slices := make([]map[string]any, 0, len(rawSlices))
	for _, s := range rawSlices {
		slices = append(slices, map[string]any{
			"id":        s.ID,
			"index":     s.Index,
			"totalSize": s.TotalSize,
			"fileCount": len(s.Files),
		})
	}
	src := "relay"
	if fromHF {
		src = "hf"
	}
	writeUIJSON(w, r, http.StatusOK, map[string]any{
		"ok":       true,
		"modelId":  found.ModelID,
		"archived": !fromHF,
		"source":   src,
		"slices":   slices,
	})
}

func (u *uiState) handleScan(w http.ResponseWriter, r *http.Request) {
	roots := discoverCrossSeedRoots(true, nil)
	var events []*nostr.ParsedModelEvent
	if u.proxy != nil {
		events, _ = u.proxy.GetEvents(r.Context(), false)
	}
	u.hashMu.Lock()
	byHash, summary := scanLocalStoresForHashes(roots, events, u.hashCache)
	u.hashMu.Unlock()

	matched := []map[string]any{}
	seenHashes := map[string]bool{}
	matchedFileHashes := map[string]bool{}
	for _, ev := range events {
		if ev == nil || len(ev.Files) == 0 {
			continue
		}
		ih := strings.ToLower(ev.InfoHashHex)
		if seenHashes[ih] {
			continue
		}
		seenHashes[ih] = true

		sourceSet := map[string]bool{}
		complete := true
		for _, f := range ev.Files {
			m, ok := byHash[strings.ToLower(f.SHA256)]
			if !ok || m.Size != f.Size {
				complete = false
				break
			}
			sourceSet[string(m.Source)] = true
		}
		if complete {
			for _, f := range ev.Files {
				if f.SHA256 != "" {
					matchedFileHashes[strings.ToLower(f.SHA256)] = true
				}
			}
			sources := make([]string, 0, len(sourceSet))
			for s := range sourceSet {
				sources = append(sources, s)
			}
			sort.Strings(sources)
			matched = append(matched, map[string]any{
				"modelId":   ev.ModelID,
				"infoHash":  ev.InfoHashHex,
				"totalSize": ev.TotalSize,
				"sources":   sources,
			})
		}
	}

	ollamaModels := discoverOllamaModels(roots, matchedFileHashes)
	rootsOut := make([]map[string]any, 0, len(roots))
	for _, rt := range roots {
		rootsOut = append(rootsOut, map[string]any{"kind": string(rt.Kind), "dir": rt.Dir})
	}
	payload := map[string]any{
		"ok":           true,
		"rootsScanned": rootsOut,
		"filesVisited": summary.FilesVisited,
		"matched":      matched,
		"ollamaModels": ollamaModels,
	}
	u.mu.Lock()
	u.lastScan = payload
	u.mu.Unlock()
	writeUIJSON(w, r, http.StatusOK, payload)
}

func (u *uiState) handlePull(w http.ResponseWriter, r *http.Request) {
	req, err := readUIBodyJSON(r)
	if err != nil {
		writeUIJSON(w, r, http.StatusBadRequest, map[string]any{"ok": false, "error": err.Error()})
		return
	}
	rawModelID := strings.TrimSpace(asString(req["modelId"]))
	if rawModelID == "" {
		writeUIJSON(w, r, http.StatusBadRequest, map[string]any{"ok": false, "error": "modelId is required"})
		return
	}
	var pullArgs *cli.ParsedArgs
	if ds, ok := req["dataset"].(bool); ok && ds {
		pullArgs = &cli.ParsedArgs{Flags: map[string][]string{"dataset": {"true"}}}
	}
	cleanID, _, _ := normalizeHFTarget(rawModelID, pullArgs)
	modelID := rawModelID
	if cleanID != "" {
		modelID = cleanID
	}
	sliceStr := strings.TrimSpace(asString(req["slice"]))
	var slicePtr *string
	if sliceStr != "" {
		slicePtr = &sliceStr
	}

	// Auto-archive unindexed HF pulls when no slice is selected and an nKey is configured
	// (unless caller explicitly set publish: false).
	wantPublish := true
	if pubFlag, ok := req["publish"].(bool); ok {
		wantPublish = pubFlag
	}
	sk, _ := u.loadSecretKey()
	encodedNsec := ""
	if wantPublish && sliceStr == "" && len(sk) == 32 {
		encodedNsec, _ = nostr.EncodeSecretKey(sk)
	}
	autoPublish := encodedNsec != ""

	cfg := u.loadUIPledgeConfig()
	dest := filepath.Join(cfg.Dir, safeModelFolder(modelID))
	jobID := u.pushJob("pull", modelID, slicePtr, "Pulling into "+dest)
	relays := u.currentRelays()

	go func() {
		var dl int64
		if cfg.DownloadLimitBytes != nil {
			dl = *cfg.DownloadLimitBytes
		}
		var archivedSeeded bool
		code, derr := runDownloadCoreWithOpts(rawModelID, dest, relays, "", nil, true, nil, false, downloadRunOpts{
			EngineOpts: bt.EngineOptions{
				ListenPort:    cfg.BtPort,
				UploadLimit:   cfg.UploadLimitBytes,
				DownloadLimit: dl,
				MaxConns:      cfg.MaxConns,
			},
			MetadataTimeout: 15 * time.Second,
			StallTimeout:    60 * time.Second,
			Slice:           sliceStr,
			Args:            pullArgs,
			Publish:         autoPublish,
			Nsec:            encodedNsec,
			OnPublished: func(tor *bt.Torrent, torrentPath, stageDir string, totalSize int64) {
				u.upsertPublishedPersisted(persistedPublishedModel{
					ModelID:     modelID,
					InfoHash:    tor.InfoHashV1,
					TorrentPath: torrentPath,
					StageDir:    stageDir,
					TotalSize:   totalSize,
				})
				if u.proxy != nil {
					u.proxy.InvalidateCatalog()
				}
				u.statsMu.Lock()
				u.statsAt = time.Time{}
				u.statsMu.Unlock()
				eng, eerr := u.sharedSeedEngine(cfg)
				if eerr != nil {
					return
				}
				trackers := append([]string(nil), defaultTrackers...)
				sess, serr := eng.Seed(context.Background(), tor.TorrentBytes, stageDir, trackers, false)
				if serr != nil || !sess.Complete() {
					if sess != nil {
						sess.Stop()
					}
					return
				}
				u.mu.Lock()
				u.publishedSeeds = append(u.publishedSeeds, sess)
				u.mu.Unlock()
				u.liveSeedingSwarms.Add(1)
				archivedSeeded = true
				shortIH := tor.InfoHashV1
				if len(shortIH) > 12 {
					shortIH = shortIH[:12]
				}
				u.updateJob(jobID, "seeding", fmt.Sprintf("Archived from HF & seeding %s (%s)", modelID, shortIH))
			},
		}, io.Discard)
		if derr != nil {
			u.updateJob(jobID, "error", derr.Error())
		} else if code != 0 {
			u.updateJob(jobID, "error", fmt.Sprintf("Exited with status %d", code))
		} else if !archivedSeeded {
			u.updateJob(jobID, "completed", "SHA-256 verified at "+dest)
		}
	}()

	writeUIJSON(w, r, http.StatusOK, map[string]any{
		"ok":          true,
		"jobId":       jobID,
		"modelId":     modelID,
		"autoArchive": autoPublish,
	})
}

func (u *uiState) handleRun(w http.ResponseWriter, r *http.Request) {
	req, err := readUIBodyJSON(r)
	if err != nil {
		writeUIJSON(w, r, http.StatusBadRequest, map[string]any{"ok": false, "error": err.Error()})
		return
	}
	modelID := strings.TrimSpace(asString(req["modelId"]))
	if modelID == "" {
		writeUIJSON(w, r, http.StatusBadRequest, map[string]any{"ok": false, "error": "modelId is required"})
		return
	}
	rt := strings.TrimSpace(asString(req["runtime"]))
	if rt == "" {
		rt = "auto"
	}
	switch rt {
	case "auto", "llama-server", "llama-cli", "mlx-lm", "vllm", "ollama":
	default:
		writeUIJSON(w, r, http.StatusBadRequest, map[string]any{"ok": false, "error": "Invalid runtime: " + rt})
		return
	}
	port := int(asInt64(req["port"]))
	if port == 0 {
		port = 8080
	}
	if port < 1024 {
		port = 1024
	}
	if port > 65535 {
		port = 65535
	}

	u.stopRunner()
	exe := resolveNfBinary()
	cfg := u.loadUIPledgeConfig()
	args := []string{"run", modelID, "--runtime", rt, "--port", strconv.Itoa(port), "--dir", cfg.Dir}
	for _, rl := range u.currentRelays() {
		args = append(args, "--relay", rl)
	}
	cmd := exec.Command(exe, args...)
	cmd.Stdout = io.Discard
	cmd.Stderr = io.Discard
	if err := cmd.Start(); err != nil {
		writeUIJSON(w, r, http.StatusInternalServerError, map[string]any{"ok": false, "error": fmt.Sprintf("Failed to spawn nf run: %v", err)})
		return
	}
	done := make(chan struct{})
	go func() {
		_ = cmd.Wait()
		close(done)
	}()
	pid := cmd.Process.Pid
	u.mu.Lock()
	u.runner = &runnerHandle{
		modelID: modelID,
		runtime: rt,
		port:    port,
		cmd:     cmd,
		done:    done,
	}
	u.mu.Unlock()

	writeUIJSON(w, r, http.StatusOK, map[string]any{
		"ok":       true,
		"modelId":  modelID,
		"runtime":  rt,
		"port":     port,
		"pid":      pid,
		"endpoint": loopbackEndpoint(port),
	})
}

func (u *uiState) handlePledge(w http.ResponseWriter, r *http.Request) {
	req, err := readUIBodyJSON(r)
	if err != nil {
		writeUIJSON(w, r, http.StatusBadRequest, map[string]any{"ok": false, "error": err.Error()})
		return
	}
	cfg := u.loadUIPledgeConfig()
	if d := asInt64(req["diskBudgetBytes"]); d > 0 {
		if d < 1024*1024*1024 {
			d = 1024 * 1024 * 1024
		}
		cfg.DiskBudgetBytes = d
	}
	if up := asInt64(req["uploadLimitBytes"]); up > 0 {
		if up < 64*1024 {
			up = 64 * 1024
		}
		cfg.UploadLimitBytes = up
	}
	if cs, ok := req["includeCrossSeed"].(bool); ok {
		cfg.IncludeCrossSeed = cs
	}
	prevAuto := cfg.AutoStart
	if as, ok := req["autoStart"].(bool); ok {
		cfg.AutoStart = as
	}
	if err := os.MkdirAll(filepath.Dir(u.configPath), 0o755); err != nil {
		writeUIJSON(w, r, http.StatusInternalServerError, map[string]any{"ok": false, "error": fmt.Sprintf("Failed to save config: %v", err)})
		return
	}
	b, _ := json.MarshalIndent(cfg, "", "  ")
	if err := os.WriteFile(u.configPath, append(b, '\n'), 0o644); err != nil {
		writeUIJSON(w, r, http.StatusInternalServerError, map[string]any{"ok": false, "error": fmt.Sprintf("Failed to save config: %v", err)})
		return
	}
	var startupInfo any
	if cfg.AutoStart && !prevAuto {
		if info, ierr := installAutostart(cfg, nil); ierr == nil {
			startupInfo = info
		}
	} else if !cfg.AutoStart && prevAuto {
		removed := uninstallAutostart(u.configPath)
		_ = os.WriteFile(u.configPath, append(b, '\n'), 0o644)
		startupInfo = map[string]any{"uninstalled": true, "removed": removed}
	}
	writeUIJSON(w, r, http.StatusOK, map[string]any{
		"ok":      true,
		"config":  pledgeConfigToJSONMap(cfg),
		"startup": startupInfo,
	})
}

func (u *uiState) handleRelays(w http.ResponseWriter, r *http.Request) {
	req, err := readUIBodyJSON(r)
	if err != nil {
		writeUIJSON(w, r, http.StatusBadRequest, map[string]any{"ok": false, "error": err.Error()})
		return
	}
	reset, _ := req["reset"].(bool)
	var cleaned []string
	if reset {
		cleaned = append([]string(nil), cli.DefaultCLIRelays...)
	} else {
		arr, ok := req["relays"].([]any)
		if !ok {
			writeUIJSON(w, r, http.StatusBadRequest, map[string]any{"ok": false, "error": "relays array is required"})
			return
		}
		seen := map[string]bool{}
		for _, item := range arr {
			raw, ok := item.(string)
			if !ok {
				writeUIJSON(w, r, http.StatusBadRequest, map[string]any{"ok": false, "error": "Each relay must be a string URL"})
				return
			}
			url, ok := normalizeRelayURL(raw)
			if !ok {
				writeUIJSON(w, r, http.StatusBadRequest, map[string]any{"ok": false, "error": "Invalid relay URL (must start with wss:// or ws://): " + raw})
				return
			}
			key := strings.ToLower(url)
			if !seen[key] {
				seen[key] = true
				cleaned = append(cleaned, url)
			}
		}
		if len(cleaned) == 0 {
			writeUIJSON(w, r, http.StatusBadRequest, map[string]any{"ok": false, "error": "At least one relay is required"})
			return
		}
	}

	u.setRelays(cleaned)
	cfg := u.loadUIPledgeConfig()
	cfg.Relays = cleaned
	_ = os.MkdirAll(filepath.Dir(u.configPath), 0o755)
	b, _ := json.MarshalIndent(cfg, "", "  ")
	if err := os.WriteFile(u.configPath, append(b, '\n'), 0o644); err != nil {
		writeUIJSON(w, r, http.StatusInternalServerError, map[string]any{"ok": false, "error": fmt.Sprintf("Failed to save relays to config: %v", err)})
		return
	}
	writeUIJSON(w, r, http.StatusOK, map[string]any{
		"ok":            true,
		"relays":        cleaned,
		"defaultRelays": cli.DefaultCLIRelays,
	})
}

func (u *uiState) handleNKeyGenerate(w http.ResponseWriter, r *http.Request) {
	sk, err := nostr.GenerateSecretKey()
	if err != nil {
		writeUIJSON(w, r, http.StatusInternalServerError, map[string]any{"ok": false, "error": err.Error()})
		return
	}
	pk, err := nostr.PublicKey(sk)
	if err != nil {
		writeUIJSON(w, r, http.StatusInternalServerError, map[string]any{"ok": false, "error": err.Error()})
		return
	}
	pubkeyHex := strings.ToLower(hex.EncodeToString(pk))
	npub, _ := nostr.EncodePublicKey(pk)
	nsec, err := u.saveSecretKey(sk)
	if err != nil {
		writeUIJSON(w, r, http.StatusInternalServerError, map[string]any{"ok": false, "error": err.Error()})
		return
	}
	writeUIJSON(w, r, http.StatusOK, map[string]any{
		"ok":         true,
		"configured": true,
		"npub":       npub,
		"pubkey":     pubkeyHex,
		"nsec":       nsec,
		"source":     "file",
		"path":       u.nkeyPath(),
	})
}

func (u *uiState) handleNKeyImport(w http.ResponseWriter, r *http.Request) {
	req, err := readUIBodyJSON(r)
	if err != nil {
		writeUIJSON(w, r, http.StatusBadRequest, map[string]any{"ok": false, "error": err.Error()})
		return
	}
	raw := strings.TrimSpace(asString(req["nsec"]))
	if raw == "" {
		writeUIJSON(w, r, http.StatusBadRequest, map[string]any{"ok": false, "error": "nsec is required"})
		return
	}
	sk, err := nostr.DecodeSecretKey(raw)
	if err != nil {
		writeUIJSON(w, r, http.StatusBadRequest, map[string]any{"ok": false, "error": err.Error()})
		return
	}
	pk, err := nostr.PublicKey(sk)
	if err != nil {
		writeUIJSON(w, r, http.StatusBadRequest, map[string]any{"ok": false, "error": err.Error()})
		return
	}
	pubkeyHex := strings.ToLower(hex.EncodeToString(pk))
	npub, _ := nostr.EncodePublicKey(pk)
	if _, err := u.saveSecretKey(sk); err != nil {
		writeUIJSON(w, r, http.StatusInternalServerError, map[string]any{"ok": false, "error": err.Error()})
		return
	}
	writeUIJSON(w, r, http.StatusOK, map[string]any{
		"ok":         true,
		"configured": true,
		"npub":       npub,
		"pubkey":     pubkeyHex,
		"source":     "file",
		"path":       u.nkeyPath(),
	})
}

func (u *uiState) handleNKeyExport(w http.ResponseWriter, r *http.Request) {
	sk, source := u.loadSecretKey()
	if len(sk) != 32 {
		writeUIJSON(w, r, http.StatusNotFound, map[string]any{"ok": false, "error": "No Nostr key configured"})
		return
	}
	pk, err := nostr.PublicKey(sk)
	if err != nil {
		writeUIJSON(w, r, http.StatusInternalServerError, map[string]any{"ok": false, "error": err.Error()})
		return
	}
	pubkeyHex := strings.ToLower(hex.EncodeToString(pk))
	npub, _ := nostr.EncodePublicKey(pk)
	nsec, _ := nostr.EncodeSecretKey(sk)
	writeUIJSON(w, r, http.StatusOK, map[string]any{
		"ok":     true,
		"nsec":   nsec,
		"npub":   npub,
		"pubkey": pubkeyHex,
		"source": source,
	})
}

func (u *uiState) handleNKeyClear(w http.ResponseWriter, r *http.Request) {
	p := u.nkeyPath()
	if _, err := os.Stat(p); err == nil {
		if rerr := os.Remove(p); rerr != nil {
			writeUIJSON(w, r, http.StatusInternalServerError, map[string]any{"ok": false, "error": fmt.Sprintf("Failed to remove nKey: %v", rerr)})
			return
		}
	}
	writeUIJSON(w, r, http.StatusOK, map[string]any{"ok": true, "nkey": u.nkeyStatusJSON()})
}

func (u *uiState) handlePublishOllama(w http.ResponseWriter, r *http.Request) {
	req, err := readUIBodyJSON(r)
	if err != nil {
		writeUIJSON(w, r, http.StatusBadRequest, map[string]any{"ok": false, "error": err.Error()})
		return
	}
	modelID := strings.TrimSpace(asString(req["modelId"]))
	if modelID == "" {
		writeUIJSON(w, r, http.StatusBadRequest, map[string]any{"ok": false, "error": "modelId is required"})
		return
	}
	if !isValidPublishModelID(modelID) {
		writeUIJSON(w, r, http.StatusBadRequest, map[string]any{"ok": false, "error": "Invalid modelId (use letters, numbers, '/', '-', '_', '.')"})
		return
	}
	sha := strings.ToLower(strings.TrimSpace(asString(req["sha256"])))
	if !sha256Re.MatchString(sha) {
		writeUIJSON(w, r, http.StatusBadRequest, map[string]any{"ok": false, "error": "Valid 64-hex sha256 is required"})
		return
	}
	sk, _ := u.loadSecretKey()
	if len(sk) != 32 {
		writeUIJSON(w, r, http.StatusBadRequest, map[string]any{"ok": false, "error": "Configure or generate a Nostr key (nKey) first"})
		return
	}
	relays := u.currentRelays()
	if len(relays) == 0 {
		writeUIJSON(w, r, http.StatusBadRequest, map[string]any{"ok": false, "error": "At least one relay is required to publish"})
		return
	}
	roots := discoverCrossSeedRoots(true, nil)
	blobPath := findOllamaBlobBySHA(roots, sha)
	if blobPath == "" {
		writeUIJSON(w, r, http.StatusNotFound, map[string]any{"ok": false, "error": "Ollama blob not found on disk"})
		return
	}
	cfg := u.loadUIPledgeConfig()
	jobID := u.pushJob("publish", modelID, nil, "Hashing GGUF & building BEP-47/52 torrent…")

	go func() {
		if perr := u.publishAndSeedOllamaBlob(cfg, relays, sk, modelID, blobPath, jobID); perr != nil {
			u.updateJob(jobID, "error", perr.Error())
		}
	}()

	writeUIJSON(w, r, http.StatusOK, map[string]any{
		"ok":      true,
		"jobId":   jobID,
		"modelId": modelID,
	})
}
