package cmd

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"io"
	"os"
	"os/signal"
	"path/filepath"
	"regexp"
	"runtime"
	"sort"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/nostrface/nf-go/internal/bt"
	"github.com/nostrface/nf-go/internal/cli"
	"github.com/nostrface/nf-go/internal/download"
	"github.com/nostrface/nf-go/internal/nostr"
)

// cross-seed mirrors apps/cli/src/cross-seed.ts:
//
//	nf cross-seed [--auto] [--dir <path>]... [--staging-dir <path>] [--dry-run]
//	             [--watch <dur> | --daemon] [--filter substr] [--type model|dataset]
//	             [--limit N] [--author npub]... [--tracker url]... [--relay ws://...]
//	             [--upload-limit 10M] [--download-limit 50M] [--bt-port 51413] [--max-conns 55]
//
// Uses the native Go anacrolix/torrent engine with virtual BEP-47 .pad/* storage,
// a persistent (dev:ino:size:mtime) file hash cache, and failed-swarm fingerprint
// memoization so watch/daemon rescans perform zero redundant disk I/O.

func init() { cli.Hooks["cross-seed"] = runCrossSeed }

// signalChan delivers SIGINT/SIGTERM to the daemon loop. It is a variable so
// offline tests can inject a fake signal.
var signalChan = func() <-chan os.Signal {
	c := make(chan os.Signal, 1)
	signal.Notify(c, syscall.SIGINT, syscall.SIGTERM)
	return c
}

// scanRootKind identifies one local model store.
type scanRootKind string

const (
	storeHuggingFace scanRootKind = "huggingface"
	storeOllama      scanRootKind = "ollama"
	storeLMStudio    scanRootKind = "lmstudio"
	storeModelScope  scanRootKind = "modelscope"
	storeOpenAgents  scanRootKind = "openagents"
	storeCustom      scanRootKind = "custom"
)

type scanRoot struct {
	Kind scanRootKind `json:"kind"`
	Dir  string       `json:"dir"`
}

type scanSummaryOut struct {
	RootsScanned      []scanRoot `json:"rootsScanned"`
	FilesVisited      int        `json:"filesVisited"`
	FilesSizeMatched  int        `json:"filesSizeMatched"`
	FilesHashed       int        `json:"filesHashed"`
	OllamaFastMatches int        `json:"ollamaFastMatches"`
	UniqueHashesFound int        `json:"uniqueHashesFound"`
}

type localMatchedFile struct {
	AbsPath  string
	Size     int64
	SHA256   string
	Source   scanRootKind
	FastHash bool
}

type crossSeedResultOut struct {
	ModelID    string          `json:"modelId"`
	Type       nostr.ModelType `json:"type"`
	InfoHash   string          `json:"infoHash"`
	InfoHashV2 string          `json:"infoHashV2,omitempty"`
	EventID    string          `json:"eventId"`
	TotalSize  int64           `json:"totalSize"`
	FileCount  int             `json:"fileCount"`
	Sources    []string        `json:"sources"`
	StagingDir string          `json:"stagingDir,omitempty"`
	Status     string          `json:"status"`
	Reason     string          `json:"reason,omitempty"`
}

var crossSeedSkipDirs = map[string]bool{".git": true, ".locks": true, "node_modules": true, "__pycache__": true, ".Trash": true}

var crossSeedSkipSuffixes = []string{".incomplete", ".part", ".lock", ".tmp", ".downloading"}

var ollamaBlobRe = regexp.MustCompile(`^sha256[-:]([0-9a-fA-F]{64})$`)

var sha256Re = regexp.MustCompile(`^[0-9a-fA-F]{64}$`)

func crossSeedDefaultStagingRoot() string {
	return filepath.Join(defaultDataDir(), "nostrface", "cross-seed")
}

func defaultDataDir() string {
	if x := strings.TrimSpace(os.Getenv("XDG_DATA_HOME")); x != "" {
		return x
	}
	if home := userHomeDir(); home != "" {
		return filepath.Join(home, ".local", "share")
	}
	return filepath.Join(os.TempDir(), "nostrface-data")
}

func defaultCacheDir() string {
	if x := strings.TrimSpace(os.Getenv("XDG_CACHE_HOME")); x != "" {
		return x
	}
	if home := userHomeDir(); home != "" {
		return filepath.Join(home, ".cache")
	}
	if dir, err := os.UserCacheDir(); err == nil && strings.TrimSpace(dir) != "" {
		return dir
	}
	return filepath.Join(os.TempDir(), "nostrface-cache")
}

// discoverCrossSeedRoots mirrors discoverDefaultModelDirs + buildScanRoots.
func discoverCrossSeedRoots(auto bool, dirs []string) []scanRoot {
	var candidates []scanRoot
	home := userHomeDir()
	xdgCache := defaultCacheDir()

	hfDir := os.Getenv("HF_HUB_CACHE")
	if hfDir == "" {
		if hfHome := os.Getenv("HF_HOME"); hfHome != "" {
			hfDir = filepath.Join(hfHome, "hub")
		} else {
			hfDir = filepath.Join(xdgCache, "huggingface", "hub")
		}
	}
	candidates = append(candidates, scanRoot{storeHuggingFace, hfDir})

	if ollamaModels := os.Getenv("OLLAMA_MODELS"); ollamaModels != "" {
		candidates = append(candidates, scanRoot{storeOllama, filepath.Join(ollamaModels, "blobs")})
	}
	if home != "" {
		candidates = append(candidates, scanRoot{storeOllama, filepath.Join(home, ".ollama", "models", "blobs")})
	}
	if runtime.GOOS != "windows" {
		candidates = append(candidates, scanRoot{storeOllama, "/usr/share/ollama/.ollama/models/blobs"})
	}
	if home != "" {
		candidates = append(candidates, scanRoot{storeLMStudio, filepath.Join(home, ".lmstudio", "models")})
	}
	candidates = append(candidates, scanRoot{storeLMStudio, filepath.Join(xdgCache, "lm-studio", "models")})
	msBase := os.Getenv("MODELSCOPE_CACHE")
	if msBase == "" {
		msBase = filepath.Join(xdgCache, "modelscope")
	}
	candidates = append(candidates, scanRoot{storeModelScope, filepath.Join(msBase, "hub")})
	// OpenAgents store (cross-seed.ts:151).
	if home != "" {
		candidates = append(candidates, scanRoot{storeOpenAgents, filepath.Join(home, ".openagents", "models")})
	}

	wanted := auto || len(dirs) == 0
	roots := []scanRoot{}
	seen := map[string]bool{}
	add := func(r scanRoot) {
		resolved, err := filepath.Abs(r.Dir)
		if err != nil {
			return
		}
		if seen[resolved] {
			return
		}
		if _, err := os.Stat(resolved); err != nil {
			return
		}
		seen[resolved] = true
		roots = append(roots, scanRoot{r.Kind, resolved})
	}
	if wanted {
		for _, r := range candidates {
			add(r)
		}
	}
	for _, d := range dirs {
		add(scanRoot{storeCustom, d})
	}
	return roots
}

// filterEligibleEvents mirrors filterEligibleEvents (cross-seed.ts).
func filterEligibleEvents(events []*nostr.ParsedModelEvent, typ, filter string, authors []string) []*nostr.ParsedModelEvent {
	authorSet := map[string]bool{}
	for _, a := range authors {
		h, err := normalizePubkey(a)
		if err == nil {
			authorSet[h] = true
		}
	}
	filterLower := strings.ToLower(strings.TrimSpace(filter))
	byHash := map[string]*nostr.ParsedModelEvent{}
	for _, ev := range events {
		if len(authorSet) > 0 && !authorSet[strings.ToLower(eventPubkey(ev))] {
			continue
		}
		if typ != "" && string(ev.Type) != typ {
			continue
		}
		if filterLower != "" &&
			!strings.Contains(strings.ToLower(ev.ModelID), filterLower) &&
			!strings.Contains(strings.ToLower(ev.Title), filterLower) &&
			!strings.Contains(strings.ToLower(ev.InfoHashHex), filterLower) &&
			!strings.Contains(strings.ToLower(ev.OAPContentID), filterLower) {
			continue
		}
		if len(ev.Files) == 0 {
			continue
		}
		ok := true
		var inlineFilesTotal int64
		for _, f := range ev.Files {
			if f.Size <= 0 || !sha256Re.MatchString(f.SHA256) {
				ok = false
				break
			}
			inlineFilesTotal += f.Size
		}
		if !ok {
			continue
		}
		// Skip compacted >440 KiB archiver events whose inline file list was truncated.
		if ev.TotalSize > 0 && inlineFilesTotal < ev.TotalSize {
			continue
		}
		key := strings.ToLower(ev.InfoHashHex)
		if prev, dup := byHash[key]; !dup || ev.Event.CreatedAt > prev.Event.CreatedAt {
			byHash[key] = ev
		}
	}
	out := make([]*nostr.ParsedModelEvent, 0, len(byHash))
	for _, ev := range byHash {
		out = append(out, ev)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].ModelID < out[j].ModelID })
	return out
}

func eventPubkey(ev *nostr.ParsedModelEvent) string {
	if ev == nil || ev.Event == nil {
		return ""
	}
	return ev.Event.Pubkey
}

// scanLocalStoresForHashes mirrors scanLocalStoresForHashes (cross-seed.ts):
// walk roots, pre-filter by exact byte size against the needed sha256 set,
// dedupe by inode, fast-match Ollama sha256-<hex> blobs, else hash the file
// (memoized by dev:ino:size:mtime in hashCache across watch cycles).
func scanLocalStoresForHashes(roots []scanRoot, events []*nostr.ParsedModelEvent, hashCache map[string]string) (map[string]*localMatchedFile, scanSummaryOut) {
	needed := map[int64]map[string]bool{}
	for _, ev := range events {
		for _, f := range ev.Files {
			set, ok := needed[f.Size]
			if !ok {
				set = map[string]bool{}
				needed[f.Size] = set
			}
			set[strings.ToLower(f.SHA256)] = true
		}
	}
	byHash := map[string]*localMatchedFile{}
	// cross-seed.ts:243-253 builds the summary with rootsScanned = all
	// discovered roots BEFORE the early return, so the empty-catalog case
	// still lists every root (finding #7939).
	summary := scanSummaryOut{RootsScanned: roots}
	if summary.RootsScanned == nil {
		summary.RootsScanned = []scanRoot{}
	}
	if len(needed) == 0 || len(roots) == 0 {
		return byHash, summary
	}
	visitedDirs := map[string]bool{}
	visitedInodes := map[string]bool{}

	var walk func(dir string, kind scanRootKind)
	walk = func(dir string, kind scanRootKind) {
		realDir, err := filepath.EvalSymlinks(dir)
		if err != nil {
			return
		}
		if visitedDirs[realDir] {
			return
		}
		visitedDirs[realDir] = true
		ents, err := os.ReadDir(dir)
		if err != nil {
			return
		}
		for _, ent := range ents {
			if crossSeedSkipDirs[ent.Name()] {
				continue
			}
			abs := filepath.Join(dir, ent.Name())
			if ent.IsDir() {
				walk(abs, kind)
				continue
			}
			skip := false
			for _, suf := range crossSeedSkipSuffixes {
				if strings.HasSuffix(ent.Name(), suf) {
					skip = true
					break
				}
			}
			if skip {
				continue
			}
			st, err := os.Stat(abs) // follows symlinks, like TS stat()
			if err != nil {
				continue
			}
			if !st.Mode().IsRegular() {
				continue
			}
			summary.FilesVisited++
			wantSet, ok := needed[st.Size()]
			if !ok {
				continue
			}
			targetPath := abs
			if rp, err := filepath.EvalSymlinks(abs); err == nil {
				targetPath = rp
			}
			inodeKey := fileDevInoKey(targetPath, st)
			if visitedInodes[inodeKey] {
				continue
			}
			visitedInodes[inodeKey] = true
			summary.FilesSizeMatched++

			if m := ollamaBlobRe.FindStringSubmatch(ent.Name()); m != nil {
				candidate := strings.ToLower(m[1])
				if wantSet[candidate] {
					if _, dup := byHash[candidate]; !dup {
						byHash[candidate] = &localMatchedFile{AbsPath: targetPath, Size: st.Size(), SHA256: candidate, Source: kind, FastHash: true}
						summary.OllamaFastMatches++
					}
				}
				continue
			}

			allSatisfied := true
			for h := range wantSet {
				if _, dup := byHash[h]; !dup {
					allSatisfied = false
					break
				}
			}
			if allSatisfied {
				continue
			}
			cacheKey := fmt.Sprintf("%s:%d:%d", inodeKey, st.Size(), st.ModTime().UnixNano())
			var digest string
			if hashCache != nil {
				if cached, hit := hashCache[cacheKey]; hit {
					digest = cached
				}
			}
			if digest == "" {
				var herr error
				digest, herr = sha256File(targetPath)
				if herr != nil {
					continue
				}
				summary.FilesHashed++
				if hashCache != nil {
					hashCache[cacheKey] = digest
				}
			}
			lower := strings.ToLower(digest)
			if wantSet[lower] {
				if _, dup := byHash[lower]; !dup {
					byHash[lower] = &localMatchedFile{AbsPath: targetPath, Size: st.Size(), SHA256: lower, Source: kind}
				}
			}
		}
	}
	for _, root := range roots {
		walk(root.Dir, root.Kind)
	}
	summary.UniqueHashesFound = len(byHash)
	return byHash, summary
}

func sha256File(path string) (string, error) {
	f, err := os.Open(path)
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

// matchCompleteSwarms mirrors matchCompleteSwarms (cross-seed.ts).
type swarmMatch struct {
	Event   *nostr.ParsedModelEvent
	Sources []string
}

func matchCompleteSwarms(events []*nostr.ParsedModelEvent, byHash map[string]*localMatchedFile, limit int64) []swarmMatch {
	matched := []swarmMatch{}
	for _, ev := range events {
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
			sources := make([]string, 0, len(sourceSet))
			for s := range sourceSet {
				sources = append(sources, s)
			}
			sort.Strings(sources)
			matched = append(matched, swarmMatch{ev, sources})
			if limit > 0 && int64(len(matched)) >= limit {
				break
			}
		}
	}
	return matched
}

// stageCrossSeedSymlinks mirrors stageCrossSeedSymlinks (cross-seed.ts):
// a 0-byte symlink (or same-volume hardlink fallback on Windows without
// Developer Mode) tree under the staging root pointing at the original bytes.
func stageCrossSeedSymlinks(stagingRoot string, ev *nostr.ParsedModelEvent, byHash map[string]*localMatchedFile) (string, error) {
	swarmDir := filepath.Join(stagingRoot, strings.ToLower(ev.InfoHashHex))
	if err := os.MkdirAll(swarmDir, 0o755); err != nil {
		return "", err
	}
	for _, f := range ev.Files {
		local, ok := byHash[strings.ToLower(f.SHA256)]
		if !ok {
			return "", fmt.Errorf("cross-seed: missing matched file for %s", f.Name)
		}
		linkPath, ok := download.SafeJoin(swarmDir, f.Name)
		if !ok {
			return "", fmt.Errorf("cross-seed: unsafe file path in event: %s", f.Name)
		}
		if err := os.MkdirAll(filepath.Dir(linkPath), 0o755); err != nil {
			return "", err
		}
		localStat, err := os.Stat(local.AbsPath)
		if err != nil {
			return "", err
		}
		if lst, err := os.Lstat(linkPath); err == nil {
			if lst.Mode()&os.ModeSymlink != 0 {
				_ = os.Remove(linkPath)
			} else if lst.Mode().IsRegular() && os.SameFile(lst, localStat) {
				continue
			} else {
				return "", fmt.Errorf("cross-seed: refusing to overwrite non-symlink at %s", linkPath)
			}
		}
		if err := createSymlinkOrHardlink(local.AbsPath, linkPath); err != nil {
			return "", err
		}
	}
	return swarmDir, nil
}

func runCrossSeed(a *cli.ParsedArgs) (int, error) {
	auto := cli.HasFlag(a, "auto")
	daemon := cli.HasFlag(a, "daemon")
	dryRun := cli.HasFlag(a, "dry-run")

	dirs := append([]string{}, a.Positional...)
	dirs = append(dirs, cli.FlagAll(a, "dir")...)

	stagingDir := cli.Flag(a, "staging-dir")
	if stagingDir == "" {
		stagingDir = crossSeedDefaultStagingRoot()
	}
	stagingRoot, err := filepath.Abs(stagingDir)
	if err != nil {
		return 0, err
	}

	watchMS := int64(0)
	if v := cli.Flag(a, "watch"); v != "" && v != "true" {
		ms, perr := cli.ParseDuration(v)
		if perr != nil {
			return 0, perr
		}
		watchMS = ms
	}
	if watchMS == 0 && daemon {
		watchMS = 30 * 60 * 1000 // 30m default for --daemon (cross-seed.ts)
	}

	engOpts, err := engineOptionsFromArgs(a)
	if err != nil {
		return 0, err
	}
	uploadLimit := engOpts.UploadLimit
	downloadLimit := engOpts.DownloadLimit
	seedRatio, seedTime, err := seedStopParams(a)
	if err != nil {
		return 0, err
	}

	limit := int64(0)
	if v := cli.Flag(a, "limit"); v != "" {
		n, _ := cli.ValidLimitForCmd(v)
		limit = n
	}
	typ := cli.ModelTypeForCmd(a)
	relays := resolveRelays(a)
	extraTrackers := cli.FlagAll(a, "tracker")

	// Install the SIGINT/SIGTERM handler BEFORE the blocking initial relay
	// fetch (finding #7916): signals arriving during the initial fetch stop
	// the daemon cleanly instead of being swallowed.
	sig := signalChan()

	roots := discoverCrossSeedRoots(auto, dirs)
	if len(roots) == 0 {
		return emitJSON(map[string]any{
			"ok":           true,
			"rootsScanned": []scanRoot{},
			"matchedCount": 0,
			"seedingCount": 0,
			"results":      []crossSeedResultOut{},
			"message":      "no local model stores found; pass --dir <path> to scan custom folders",
		}), nil
	}

	fmt.Fprintf(os.Stderr, "cross-seed: scanning %d store(s): %s\n", len(roots), rootsString(roots))

	var mu sync.Mutex
	var eng *bt.Engine
	active := map[string]*bt.SeedSession{}
	fileHashCache := map[string]string{}
	failedSwarms := map[string]string{} // infoHash -> file fingerprint
	closed := false

	ensureEngine := func() (*bt.Engine, error) {
		mu.Lock()
		defer mu.Unlock()
		if closed {
			return nil, errStr("engine closed")
		}
		if eng != nil {
			return eng, nil
		}
		e, eerr := bt.NewEngine(engOpts)
		if eerr != nil {
			return nil, eerr
		}
		eng = e
		return eng, nil
	}
	stopAll := func() int64 {
		mu.Lock()
		defer mu.Unlock()
		closed = true
		list := make([]*bt.SeedSession, 0, len(active))
		for _, s := range active {
			list = append(list, s)
		}
		up := totalUploaded(list)
		for k, s := range active {
			s.Stop()
			delete(active, k)
		}
		if eng != nil {
			eng.Close()
			eng = nil
		}
		return up
	}
	defer func() { _ = stopAll() }()

	swarmFingerprint := func(ev *nostr.ParsedModelEvent, byHash map[string]*localMatchedFile) string {
		parts := make([]string, 0, len(ev.Files))
		for _, f := range ev.Files {
			if local, ok := byHash[strings.ToLower(f.SHA256)]; ok {
				parts = append(parts, f.Name+":"+local.AbsPath+":"+strings.ToLower(f.SHA256))
			}
		}
		sort.Strings(parts)
		return strings.Join(parts, "|")
	}

	scanOnce := func() (scanSummaryOut, []crossSeedResultOut, int) {
		events := fetchCrossSeedEvents(relays)
		eligible := filterEligibleEvents(events, typ, cli.Flag(a, "filter"), trustedAuthors(a))
		if len(active) > 0 {
			kept := eligible[:0]
			for _, ev := range eligible {
				if _, running := active[strings.ToLower(ev.InfoHashHex)]; !running {
					kept = append(kept, ev)
				}
			}
			eligible = kept
		}
		byHash, summary := scanLocalStoresForHashes(roots, eligible, fileHashCache)
		matched := matchCompleteSwarms(eligible, byHash, limit)

		results := []crossSeedResultOut{}
		newlySeeding := 0
		for _, m := range matched {
			ih := strings.ToLower(m.Event.InfoHashHex)
			if dryRun {
				results = append(results, crossSeedResultOut{
					ModelID: m.Event.ModelID, Type: m.Event.Type, InfoHash: m.Event.InfoHashHex,
					InfoHashV2: m.Event.InfoHashV2, EventID: m.Event.Event.ID,
					TotalSize: m.Event.TotalSize, FileCount: len(m.Event.Files),
					Sources: m.Sources, Status: "would-seed",
				})
				continue
			}
			fp := swarmFingerprint(m.Event, byHash)
			if prevFP, failed := failedSwarms[ih]; failed && prevFP == fp {
				results = append(results, crossSeedResultOut{
					ModelID: m.Event.ModelID, Type: m.Event.Type, InfoHash: m.Event.InfoHashHex,
					InfoHashV2: m.Event.InfoHashV2, EventID: m.Event.Event.ID,
					TotalSize: m.Event.TotalSize, FileCount: len(m.Event.Files),
					Sources: m.Sources, Status: "mismatch",
					Reason: "previously failed verification (unchanged files, skipped)",
				})
				continue
			}
			swarmDir, serr := stageCrossSeedSymlinks(stagingRoot, m.Event, byHash)
			if serr != nil {
				results = append(results, crossSeedResultOut{
					ModelID: m.Event.ModelID, Type: m.Event.Type, InfoHash: m.Event.InfoHashHex,
					InfoHashV2: m.Event.InfoHashV2, EventID: m.Event.Event.ID,
					TotalSize: m.Event.TotalSize, FileCount: len(m.Event.Files),
					Sources: m.Sources, Status: "error", Reason: serr.Error(),
				})
				continue
			}

			// Fast path: reuse cached .nostrface.torrent if its v1 infohash still matches.
			cachedPath := filepath.Join(swarmDir, ".nostrface.torrent")
			var torrentBytes []byte
			if raw, rerr := os.ReadFile(cachedPath); rerr == nil {
				if v1, verr := torrentV1InfoHash(raw); verr == nil && v1 == ih {
					torrentBytes = raw
				}
			}
			if len(torrentBytes) == 0 {
				match, _, merr := matchSeedTorrent(swarmDir, m.Event, "", "", 0)
				if merr != nil {
					failedSwarms[ih] = fp
					results = append(results, crossSeedResultOut{
						ModelID: m.Event.ModelID, Type: m.Event.Type, InfoHash: m.Event.InfoHashHex,
						InfoHashV2: m.Event.InfoHashV2, EventID: m.Event.Event.ID,
						TotalSize: m.Event.TotalSize, FileCount: len(m.Event.Files),
						Sources: m.Sources, StagingDir: swarmDir, Status: "error", Reason: merr.Error(),
					})
					continue
				}
				if match == nil {
					failedSwarms[ih] = fp
					results = append(results, crossSeedResultOut{
						ModelID: m.Event.ModelID, Type: m.Event.Type, InfoHash: m.Event.InfoHashHex,
						InfoHashV2: m.Event.InfoHashV2, EventID: m.Event.Event.ID,
						TotalSize: m.Event.TotalSize, FileCount: len(m.Event.Files),
						Sources: m.Sources, StagingDir: swarmDir, Status: "mismatch",
						Reason: "rebuilt torrent infohash did not match event",
					})
					continue
				}
				torrentBytes = match.Torrent
				_ = os.WriteFile(cachedPath, torrentBytes, 0o644)
			}

			e, eerr := ensureEngine()
			if eerr != nil {
				results = append(results, crossSeedResultOut{
					ModelID: m.Event.ModelID, Type: m.Event.Type, InfoHash: m.Event.InfoHashHex,
					InfoHashV2: m.Event.InfoHashV2, EventID: m.Event.Event.ID,
					TotalSize: m.Event.TotalSize, FileCount: len(m.Event.Files),
					Sources: m.Sources, StagingDir: swarmDir, Status: "error", Reason: eerr.Error(),
				})
				continue
			}
			trackers := mergeTrackers(m.Event.Trackers, extraTrackers)
			sess, berr := e.Seed(context.Background(), torrentBytes, swarmDir, trackers, false)
			if berr != nil {
				failedSwarms[ih] = fp
				results = append(results, crossSeedResultOut{
					ModelID: m.Event.ModelID, Type: m.Event.Type, InfoHash: m.Event.InfoHashHex,
					InfoHashV2: m.Event.InfoHashV2, EventID: m.Event.Event.ID,
					TotalSize: m.Event.TotalSize, FileCount: len(m.Event.Files),
					Sources: m.Sources, StagingDir: swarmDir, Status: "error", Reason: berr.Error(),
				})
				continue
			}
			if !sess.Complete() {
				sess.Stop()
				failedSwarms[ih] = fp
				results = append(results, crossSeedResultOut{
					ModelID: m.Event.ModelID, Type: m.Event.Type, InfoHash: m.Event.InfoHashHex,
					InfoHashV2: m.Event.InfoHashV2, EventID: m.Event.Event.ID,
					TotalSize: m.Event.TotalSize, FileCount: len(m.Event.Files),
					Sources: m.Sources, StagingDir: swarmDir, Status: "mismatch",
					Reason: fmt.Sprintf("verification failed (%d missing pieces)", sess.Missing()),
				})
				continue
			}
			mu.Lock()
			if closed {
				mu.Unlock()
				sess.Stop()
				continue
			}
			active[ih] = sess
			mu.Unlock()
			newlySeeding++
			results = append(results, crossSeedResultOut{
				ModelID: m.Event.ModelID, Type: m.Event.Type, InfoHash: m.Event.InfoHashHex,
				InfoHashV2: m.Event.InfoHashV2, EventID: m.Event.Event.ID,
				TotalSize: m.Event.TotalSize, FileCount: len(m.Event.Files),
				Sources: m.Sources, StagingDir: swarmDir, Status: "seeding",
			})
		}
		return summary, results, newlySeeding
	}

	// Run the initial blocking scan (relay fetch + local hashing) in a
	// goroutine so a SIGINT/SIGTERM during the fetch interrupts it
	// immediately instead of waiting out the relay query timeout.
	type scanOutcome struct {
		summary scanSummaryOut
		results []crossSeedResultOut
		ready   int
	}
	scanStart := time.Now()
	scanDone := make(chan scanOutcome, 1)
	go func() {
		s, r, n := scanOnce()
		scanDone <- scanOutcome{s, r, n}
	}()
	var summary scanSummaryOut
	var results []crossSeedResultOut
	var ready int
	select {
	case outcome := <-scanDone:
		summary, results, ready = outcome.summary, outcome.results, outcome.ready
	case <-sig:
		// Signal during the initial fetch: clean stop, exit 0.
		return emitJSON(map[string]any{
			"ok":      true,
			"daemon":  daemon,
			"stopped": true,
			"cycles":  0,
			"ms":      time.Since(scanStart).Milliseconds(),
		}), nil
	}

	if dryRun || (ready == 0 && !daemon && watchMS == 0) {
		return emitJSON(map[string]any{
			"ok":           true,
			"dryRun":       dryRun,
			"stagingRoot":  stagingRoot,
			"scan":         summary,
			"matchedCount": len(results),
			"seedingCount": len(active),
			"results":      results,
		}), nil
	}

	engineName := "anacrolix/torrent"
	var transports []string
	listenPort := 0
	if eng != nil {
		engineName = eng.Name()
		transports = eng.Transports()
		listenPort = eng.ListenPort()
	}

	if daemon || watchMS > 0 {
		fmt.Fprintf(os.Stderr, "cross-seed: daemon starting (watch %dms, upload-limit %d, download-limit %d, seeding=%d)\n",
			watchMS, uploadLimit, downloadLimit, len(active))
		_ = writeJSONErr(os.Stdout, map[string]any{
			"ok":              true,
			"daemon":          daemon,
			"stagingRoot":     stagingRoot,
			"watchIntervalMs": watchMS,
			"uploadLimit":     uploadLimit,
			"downloadLimit":   downloadLimit,
			"scan":            summary,
			"matchedCount":    len(results),
			"seedingCount":    len(active),
			"engine":          engineName,
			"transports":      transports,
			"port":            listenPort,
			"results":         results,
		})
		cycles := 0
		started := time.Now()
		ticker := time.NewTicker(time.Duration(watchMS) * time.Millisecond)
		defer ticker.Stop()
		stopped := func(doneCycles int) int {
			up := stopAll()
			return emitJSON(map[string]any{
				"ok":       true,
				"daemon":   daemon,
				"stopped":  true,
				"cycles":   doneCycles,
				"uploaded": up,
				"ms":       time.Since(started).Milliseconds(),
			})
		}
		for {
			select {
			case <-sig:
				return stopped(cycles), nil
			case <-ticker.C:
				cycles++
				cycleDone := make(chan scanOutcome, 1)
				go func() {
					s, r, n := scanOnce()
					cycleDone <- scanOutcome{s, r, n}
				}()
				select {
				case outcome := <-cycleDone:
					fmt.Fprintf(os.Stderr, "cross-seed: watch rescan cycle %d: visited=%d hashed=%d newlySeeding=%d totalSeeding=%d\n",
						cycles, outcome.summary.FilesVisited, outcome.summary.FilesHashed, outcome.ready, len(active))
				case <-sig:
					return stopped(cycles), nil
				}
			}
		}
	}

	// Non-daemon mode with active swarms: announce and seed until SIGINT/SIGTERM,
	// --seed-ratio, or --seed-time.
	started := time.Now()
	_ = writeJSON(os.Stdout, map[string]any{
		"ok":            true,
		"seeding":       true,
		"stagingRoot":   stagingRoot,
		"uploadLimit":   uploadLimit,
		"downloadLimit": downloadLimit,
		"engine":        engineName,
		"transports":    transports,
		"port":          listenPort,
		"scan":          summary,
		"matchedCount":  len(results),
		"seedingCount":  len(active),
		"results":       results,
	})
	sessList := make([]*bt.SeedSession, 0, len(active))
	for _, s := range active {
		sessList = append(sessList, s)
	}
	uploaded, reason := waitForSeedSessions(sessList, seedRatio, seedTime, sig)
	_ = stopAll()
	return emitJSON(map[string]any{
		"ok":       true,
		"seeded":   true,
		"stopped":  true,
		"reason":   reason,
		"uploaded": uploaded,
		"ms":       time.Since(started).Milliseconds(),
	}), nil
}

func rootsString(roots []scanRoot) string {
	parts := make([]string, 0, len(roots))
	for _, r := range roots {
		parts = append(parts, string(r.Kind)+":"+r.Dir)
	}
	return strings.Join(parts, ", ")
}

// fetchCrossSeedEvents mirrors fetchRelayEvents: partial relay failures are
// tolerated; a pool with no connected relays yields zero events.
func fetchCrossSeedEvents(relays []string) []*nostr.ParsedModelEvent {
	if len(relays) == 0 {
		return nil
	}
	pool := nostr.NewRelayPool(relays, 10000)
	if err := pool.Connect(); err != nil {
		return nil
	}
	defer pool.Close()
	events, err := pool.Query(map[string]any{"kinds": []int{nostr.ModelEventKind}, "limit": 2000})
	if err != nil {
		return nil
	}
	out := make([]*nostr.ParsedModelEvent, 0, len(events))
	for _, ev := range events {
		parsed, perr := nostr.ParseModelEvent(ev)
		if perr != nil {
			continue
		}
		out = append(out, parsed)
	}
	return out
}

// writeJSONErr prints one pretty JSON object and returns nil.
func writeJSONErr(w io.Writer, v any) error { return writeJSON(w, v) }

// emitJSON prints one pretty JSON object to stdout and returns exit code 0.
func emitJSON(v any) int {
	_ = writeJSON(os.Stdout, v)
	return 0
}
