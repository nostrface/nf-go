package cmd

import (
	"context"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"github.com/nostrface/nf-go/internal/bt"
	"github.com/nostrface/nf-go/internal/cli"
	"github.com/nostrface/nf-go/internal/hf"
	"github.com/nostrface/nf-go/internal/nostr"
)

// runSeedHfCache mirrors apps/cli/src/seed-hf-cache.ts runSeedHfCache:
//
//	nf seed-hf-cache [cacheDir] [--publish --nsec nsec1...] [--dry-run]
//	                [--filter substr] [--type model|dataset] [--limit N]
//	                [--author npub]... [--tracker url]... [--relay ws://...]
//
// Scans a local Hugging Face Hub cache and turns complete snapshots into
// seeds matched against kind-2003 events using the native Go BitTorrent engine.

func init() { cli.Hooks["seed-hf-cache"] = runSeedHfCache }

// hfCachedSnapshot is one complete snapshot in an HF hub cache.
type hfCachedSnapshot struct {
	Type        nostr.ModelType
	ModelID     string
	Revision    string
	SnapshotDir string
	Files       []dirEntry
	TotalSize   int64
}

// snapshotActionResult mirrors seed-hf-cache.ts SnapshotActionResult.
type snapshotActionResult struct {
	ModelID     string `json:"modelId"`
	Type        string `json:"type"`
	Revision    string `json:"revision"`
	SnapshotDir string `json:"snapshotDir"`
	TotalSize   int64  `json:"totalSize"`
	FileCount   int    `json:"fileCount"`
	Status      string `json:"status"`
	InfoHash    string `json:"infoHash,omitempty"`
	InfoHashV2  string `json:"infoHashV2,omitempty"`
	EventID     string `json:"eventId,omitempty"`
	Reason      string `json:"reason,omitempty"`
}

// resolveHfCacheDir mirrors seed-hf-cache.ts resolveHfCacheDir:
// explicit → HF_HUB_CACHE → HF_HOME/hub → XDG_CACHE_HOME|~/.cache + /huggingface/hub.
func resolveHfCacheDir(explicit string) string {
	if explicit != "" {
		abs, err := filepath.Abs(explicit)
		if err != nil {
			return explicit
		}
		return abs
	}
	if v := os.Getenv("HF_HUB_CACHE"); v != "" {
		abs, err := filepath.Abs(v)
		if err == nil {
			return abs
		}
		return v
	}
	if v := os.Getenv("HF_HOME"); v != "" {
		abs, err := filepath.Abs(v)
		if err != nil {
			abs = v
		}
		return filepath.Join(abs, "hub")
	}
	xdg := os.Getenv("XDG_CACHE_HOME")
	if xdg == "" {
		home, err := os.UserHomeDir()
		if err != nil {
			home = "."
		}
		xdg = filepath.Join(home, ".cache")
	}
	return filepath.Join(xdg, "huggingface", "hub")
}

// parseHfCacheFolder mirrors seed-hf-cache.ts parseHfCacheFolder:
// models--X--Y / datasets--X--Y → {type, modelId: X/Y}.
func parseHfCacheFolder(name string) (nostr.ModelType, string, bool) {
	var typ nostr.ModelType
	var rest string
	switch {
	case strings.HasPrefix(name, "models--"):
		typ = nostr.ModelTypeModel
		rest = name[len("models--"):]
	case strings.HasPrefix(name, "datasets--"):
		typ = nostr.ModelTypeDataset
		rest = name[len("datasets--"):]
	default:
		return "", "", false
	}
	parts := []string{}
	for _, p := range strings.Split(rest, "--") {
		if p != "" {
			parts = append(parts, p)
		}
	}
	if len(parts) == 0 {
		return "", "", false
	}
	modelID := parts[0]
	if len(parts) >= 2 {
		modelID = parts[0] + "/" + strings.Join(parts[1:], "--")
	}
	return typ, modelID, true
}

// scanHfCache mirrors seed-hf-cache.ts scanHfCache: walk models--*/
// datasets--* → snapshots/<rev> (refs/main preferred, newest mtime
// otherwise), skipping incomplete downloads.
func scanHfCache(cacheDir string, typ nostr.ModelType, filter string, limit int) []hfCachedSnapshot {
	ents, err := os.ReadDir(cacheDir)
	if err != nil {
		return nil
	}
	filterLower := strings.ToLower(strings.TrimSpace(filter))
	results := []hfCachedSnapshot{}

	for _, ent := range ents {
		if !ent.IsDir() {
			continue
		}
		parsedType, modelID, ok := parseHfCacheFolder(ent.Name())
		if !ok {
			continue
		}
		if typ != "" && parsedType != typ {
			continue
		}
		if filterLower != "" && !strings.Contains(strings.ToLower(modelID), filterLower) {
			continue
		}

		repoRoot := filepath.Join(cacheDir, ent.Name())
		snapshotsRoot := filepath.Join(repoRoot, "snapshots")

		// refs/main points at the preferred revision when present
		preferredRev := ""
		if b, err := os.ReadFile(filepath.Join(repoRoot, "refs", "main")); err == nil {
			preferredRev = strings.TrimSpace(string(b))
		}

		snapEnts, err := os.ReadDir(snapshotsRoot)
		if err != nil {
			continue
		}
		type revDir struct {
			rev   string
			mtime int64
		}
		revDirs := []revDir{}
		for _, d := range snapEnts {
			if !d.IsDir() {
				continue
			}
			st, err := os.Stat(filepath.Join(snapshotsRoot, d.Name()))
			var mtime int64
			if err == nil {
				mtime = st.ModTime().UnixNano()
			}
			revDirs = append(revDirs, revDir{rev: d.Name(), mtime: mtime})
		}
		if len(revDirs) == 0 {
			continue
		}
		sort.SliceStable(revDirs, func(i, j int) bool {
			a, b := revDirs[i], revDirs[j]
			if preferredRev != "" && a.rev == preferredRev {
				return true
			}
			if preferredRev != "" && b.rev == preferredRev {
				return false
			}
			return a.mtime > b.mtime
		})

		for _, cand := range revDirs {
			dir := filepath.Join(snapshotsRoot, cand.rev)
			files, err := walkFiles(dir)
			if err != nil || len(files) == 0 {
				continue
			}
			incomplete := false
			var total int64
			for _, f := range files {
				if strings.HasSuffix(f.rel, ".incomplete") || strings.HasSuffix(f.rel, ".lock") {
					incomplete = true
					break
				}
				total += f.size
			}
			if incomplete || total == 0 {
				continue
			}
			results = append(results, hfCachedSnapshot{
				Type:        parsedType,
				ModelID:     modelID,
				Revision:    cand.rev,
				SnapshotDir: dir,
				Files:       files,
				TotalSize:   total,
			})
			break // one active snapshot per repo
		}

		if limit > 0 && len(results) >= limit {
			break
		}
	}

	sort.Slice(results, func(i, j int) bool { return results[i].ModelID < results[j].ModelID })
	return results
}

// hfUpstreamUrls mirrors seed-hf-cache.ts hfUpstreamUrls.
func hfUpstreamUrls(typ nostr.ModelType, modelID, revision string) (string, string) {
	prefix := modelID
	if typ == nostr.ModelTypeDataset {
		prefix = "datasets/" + modelID
	}
	return "https://huggingface.co/" + prefix,
		"https://huggingface.co/" + prefix + "/resolve/" + revision + "/"
}

// pickMatchingEvent mirrors seed-hf-cache.ts pickMatchingEvent: exact
// revision preferred, otherwise the newest event for that repo.
func pickMatchingEvent(snap hfCachedSnapshot, events []*nostr.ParsedModelEvent) *nostr.ParsedModelEvent {
	wantID := strings.ToLower(snap.ModelID)
	var candidates []*nostr.ParsedModelEvent
	for _, e := range events {
		if strings.ToLower(e.ModelID) == wantID && e.Type == snap.Type {
			candidates = append(candidates, e)
		}
	}
	if len(candidates) == 0 {
		return nil
	}
	wantRev := strings.ToLower(snap.Revision)
	for _, e := range candidates {
		if e.Revision != "" && strings.ToLower(e.Revision) == wantRev {
			return e
		}
	}
	var best *nostr.ParsedModelEvent
	for _, e := range candidates {
		if best == nil || e.Event.CreatedAt > best.Event.CreatedAt {
			best = e
		}
	}
	return best
}

// fetchHFCacheEvents queries relays once for kind-2003 events (partial
// connections tolerated), honouring the trusted-author set.
func fetchHFCacheEvents(relays []string, authorSet map[string]bool) ([]*nostr.ParsedModelEvent, int) {
	if len(relays) == 0 {
		return nil, 0
	}
	pool := nostr.NewRelayPool(relays, 10000)
	if err := pool.Connect(); err != nil {
		return nil, 0
	}
	defer pool.Close()
	connected := len(pool.ConnectedRelays())
	if connected == 0 {
		return nil, 0
	}
	raw, err := pool.Query(map[string]any{"kinds": []int{nostr.ModelEventKind}, "limit": 1000})
	if err != nil {
		return nil, connected
	}
	out := make([]*nostr.ParsedModelEvent, 0, len(raw))
	for _, ev := range raw {
		parsed, perr := nostr.ParseModelEvent(ev)
		if perr != nil {
			continue
		}
		if len(authorSet) > 0 && !authorSet[strings.ToLower(parsed.Event.Pubkey)] {
			continue
		}
		out = append(out, parsed)
	}
	return out, connected
}

func runSeedHfCache(a *cli.ParsedArgs) (int, error) {
	cacheDir := resolveHfCacheDir(cli.Flag(a, "cache-dir"))
	if len(a.Positional) > 0 {
		cacheDir = resolveHfCacheDir(a.Positional[0])
	}
	publish := cli.HasFlag(a, "publish")
	dryRun := cli.HasFlag(a, "dry-run")
	nsec := cli.Flag(a, "nsec")
	if nsec == "" {
		nsec = envNsec()
	}
	typeFlag := cli.Flag(a, "type")
	if typeFlag == "" && cli.HasFlag(a, "dataset") {
		typeFlag = "dataset"
	}
	filter := cli.Flag(a, "filter")
	limit := 0
	if v := cli.Flag(a, "limit"); v != "" {
		limit = int(tsIntSafe(v))
	}
	relays := resolveRelays(a)

	if publish && !dryRun && nsec == "" {
		return 0, errStr("seed-hf-cache: --publish requires --nsec nsec1... or NF_NSEC env")
	}

	snapshots := scanHfCache(cacheDir, nostr.ModelType(typeFlag), filter, limit)

	if len(snapshots) == 0 {
		out := map[string]any{
			"ok":       true,
			"cacheDir": cacheDir,
			"scanned":  0,
			"results":  []any{},
			"message":  "no complete Hugging Face snapshots found in cache",
		}
		_ = writeJSON(os.Stdout, out)
		return 0, nil
	}

	// Resolve trusted authors once (shared normalizePubkey semantics).
	authorSet := map[string]bool{}
	for _, au := range trustedAuthors(a) {
		h, err := normalizePubkey(au)
		if err != nil {
			return 0, err
		}
		authorSet[h] = true
	}

	relayEvents, connectedRelays := fetchHFCacheEvents(relays, authorSet)

	results := []snapshotActionResult{}
	type seedItem struct {
		snap     hfCachedSnapshot
		torrent  []byte
		infoHash string
	}
	toSeed := []seedItem{}

	trackersForPublish := resolveTrackers(cli.FlagAll(a, "tracker"), cli.HasFlag(a, "no-default-trackers"))

	for _, snap := range snapshots {
		matched := pickMatchingEvent(snap, relayEvents)

		if matched != nil {
			if dryRun {
				results = append(results, snapshotActionResult{
					ModelID: snap.ModelID, Type: string(snap.Type), Revision: snap.Revision,
					SnapshotDir: snap.SnapshotDir, TotalSize: snap.TotalSize,
					FileCount: len(snap.Files), Status: "would-seed",
					InfoHash: matched.InfoHashHex, InfoHashV2: matched.InfoHashV2,
					EventID: matched.Event.ID,
				})
				continue
			}
			match, _, err := matchSeedTorrent(snap.SnapshotDir, matched, "", "", 0)
			if err != nil {
				results = append(results, snapshotActionResult{
					ModelID: snap.ModelID, Type: string(snap.Type), Revision: snap.Revision,
					SnapshotDir: snap.SnapshotDir, TotalSize: snap.TotalSize,
					FileCount: len(snap.Files), Status: "error", Reason: err.Error(),
				})
				continue
			}
			if match != nil {
				toSeed = append(toSeed, seedItem{snap: snap, torrent: match.Torrent, infoHash: matched.InfoHashHex})
				results = append(results, snapshotActionResult{
					ModelID: snap.ModelID, Type: string(snap.Type), Revision: snap.Revision,
					SnapshotDir: snap.SnapshotDir, TotalSize: snap.TotalSize,
					FileCount: len(snap.Files), Status: "seeding",
					InfoHash: matched.InfoHashHex, InfoHashV2: matched.InfoHashV2,
					EventID: matched.Event.ID,
				})
				continue
			}
			// Existing event had different revision/files — fall through to
			// --publish if requested.
			if !publish {
				results = append(results, snapshotActionResult{
					ModelID: snap.ModelID, Type: string(snap.Type), Revision: snap.Revision,
					SnapshotDir: snap.SnapshotDir, TotalSize: snap.TotalSize,
					FileCount: len(snap.Files), Status: "mismatch",
					InfoHash: matched.InfoHashHex,
					Reason:   "local snapshot infohash differs from indexed event (different revision/files); pass --publish to publish this revision",
				})
				continue
			}
		}

		// Unindexed (or mismatched revision with --publish)
		if !publish {
			results = append(results, snapshotActionResult{
				ModelID: snap.ModelID, Type: string(snap.Type), Revision: snap.Revision,
				SnapshotDir: snap.SnapshotDir, TotalSize: snap.TotalSize,
				FileCount: len(snap.Files), Status: "unindexed",
				Reason: "not indexed on configured relays; pass --publish --nsec $NF_NSEC to index & seed",
			})
			continue
		}
		if dryRun {
			results = append(results, snapshotActionResult{
				ModelID: snap.ModelID, Type: string(snap.Type), Revision: snap.Revision,
				SnapshotDir: snap.SnapshotDir, TotalSize: snap.TotalSize,
				FileCount: len(snap.Files), Status: "would-publish",
			})
			continue
		}

		// Publish the snapshot as a kind-2003 event with exact revision pin +
		// flat WebSeed, then seed it too (engine-unavailable at the tail).
		tail := snap.ModelID
		if i := strings.LastIndex(tail, "/"); i >= 0 {
			tail = tail[i+1:]
		}
		pieceLength := bt.SuggestPieceLength(snap.TotalSize)
		var sources []bt.FileSource
		var relNames []string
		for _, f := range snap.Files {
			sources = append(sources, bt.FileSource{Path: f.rel, FilePath: filepath.Join(snap.SnapshotDir, f.rel), Size: f.size})
			relNames = append(relNames, f.rel)
		}
		built, err := bt.CreateHybridTorrent(bt.Options{
			Name:        tail,
			Files:       sources,
			PieceLength: pieceLength,
			Trackers:    trackersForPublish,
			Comment:     "NostrFace HF cache publish: " + snap.ModelID + "@" + snap.Revision,
			SHA256:      true,
		})
		if err != nil {
			results = append(results, snapshotActionResult{
				ModelID: snap.ModelID, Type: string(snap.Type), Revision: snap.Revision,
				SnapshotDir: snap.SnapshotDir, TotalSize: snap.TotalSize,
				FileCount: len(snap.Files), Status: "error", Reason: err.Error(),
			})
			continue
		}
		formats := hf.DetectFormats(relNames, hf.RepoType(snap.Type))
		upstream, flatWebSeed := hfUpstreamUrls(snap.Type, snap.ModelID, snap.Revision)
		sk, err := nostr.DecodeSecretKey(nsec)
		if err != nil {
			results = append(results, snapshotActionResult{
				ModelID: snap.ModelID, Type: string(snap.Type), Revision: snap.Revision,
				SnapshotDir: snap.SnapshotDir, TotalSize: snap.TotalSize,
				FileCount: len(snap.Files), Status: "error", Reason: err.Error(),
			})
			continue
		}
		files := make([]nostr.ModelFile, 0, len(built.Files))
		for _, bf := range built.Files {
			files = append(files, nostr.ModelFile{Name: bf.Path, Size: bf.Length, SHA256: bf.SHA256})
		}
		totalSize := snap.TotalSize
		event, err := nostr.CreateModelEvent(nostr.ModelPublishInput{
			Title:         tail,
			ModelID:       snap.ModelID,
			Type:          snap.Type,
			InfoHashHex:   built.InfoHashV1,
			InfoHashV2Hex: built.InfoHashV2,
			TotalSize:     &totalSize,
			Formats:       formats,
			Trackers:      trackersForPublish,
			Revision:      snap.Revision,
			Upstream:      upstream,
			FlatWebSeeds:  []string{flatWebSeed},
			Files:         files,
		}, sk)
		if err != nil {
			results = append(results, snapshotActionResult{
				ModelID: snap.ModelID, Type: string(snap.Type), Revision: snap.Revision,
				SnapshotDir: snap.SnapshotDir, TotalSize: snap.TotalSize,
				FileCount: len(snap.Files), Status: "error", Reason: err.Error(),
			})
			continue
		}
		if connectedRelays > 0 {
			// publish failures do not block seeding in TS; log-and-continue
			_, _ = publishSocialEvent(event, relays)
		}
		toSeed = append(toSeed, seedItem{snap: snap, torrent: built.TorrentBytes, infoHash: built.InfoHashV1})
		results = append(results, snapshotActionResult{
			ModelID: snap.ModelID, Type: string(snap.Type), Revision: snap.Revision,
			SnapshotDir: snap.SnapshotDir, TotalSize: snap.TotalSize,
			FileCount: len(snap.Files), Status: "published-and-seeding",
			InfoHash: built.InfoHashV1, InfoHashV2: built.InfoHashV2,
			EventID: event.ID,
		})
	}

	if dryRun || len(toSeed) == 0 {
		out := map[string]any{
			"ok":           true,
			"cacheDir":     cacheDir,
			"dryRun":       dryRun,
			"scanned":      len(snapshots),
			"seedingCount": 0,
			"results":      results,
		}
		_ = writeJSON(os.Stdout, out)
		return 0, nil
	}

	engOpts, err := engineOptionsFromArgs(a)
	if err != nil {
		return 0, err
	}
	seedRatio, seedTime, err := seedStopParams(a)
	if err != nil {
		return 0, err
	}
	sig := signalChan()

	eng, err := bt.NewEngine(engOpts)
	if err != nil {
		_ = writeJSONCompact(os.Stdout, map[string]any{
			"ok":       false,
			"cacheDir": cacheDir,
			"error":    "torrent engine unavailable: " + err.Error(),
			"results":  results,
		})
		return 1, nil
	}
	defer eng.Close()

	sessions := make([]*bt.SeedSession, 0, len(toSeed))
	defer func() {
		for _, s := range sessions {
			s.Stop()
		}
	}()
	for _, item := range toSeed {
		sess, serr := eng.Seed(context.Background(), item.torrent, item.snap.SnapshotDir, trackersForPublish, false)
		if serr != nil || !sess.Complete() {
			if sess != nil {
				sess.Stop()
			}
			continue
		}
		sessions = append(sessions, sess)
	}
	started := time.Now()
	_ = writeJSON(os.Stdout, map[string]any{
		"ok":           true,
		"seeding":      true,
		"cacheDir":     cacheDir,
		"scanned":      len(snapshots),
		"seedingCount": len(sessions),
		"engine":       eng.Name(),
		"transports":   eng.Transports(),
		"port":         eng.ListenPort(),
		"results":      results,
	})
	if len(sessions) == 0 {
		return 0, nil
	}
	uploaded, reason := waitForSeedSessions(sessions, seedRatio, seedTime, sig)
	_ = writeJSON(os.Stdout, map[string]any{
		"ok":       true,
		"seeded":   true,
		"stopped":  true,
		"reason":   reason,
		"uploaded": uploaded,
		"ms":       time.Since(started).Milliseconds(),
	})
	return 0, nil
}
