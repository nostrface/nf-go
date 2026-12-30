package cmd

import (
	"context"
	"fmt"
	"io"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/nostrface/nf-go/internal/bt"
	"github.com/nostrface/nf-go/internal/cli"
	"github.com/nostrface/nf-go/internal/download"
	hfgo "github.com/nostrface/nf-go/internal/hf"
	"github.com/nostrface/nf-go/internal/nostr"
)

func init() {
	cli.Hooks["pull"] = runPull
	cli.Hooks["download"] = runPull
}

// engineReport is the p2p section of the download output.
type engineReport struct {
	Used       bool     `json:"used"`
	Engine     string   `json:"engine,omitempty"`
	Transports []string `json:"transports,omitempty"`
	Complete   bool     `json:"complete,omitempty"`
	Downloaded int64    `json:"downloaded,omitempty"`
	Uploaded   int64    `json:"uploaded,omitempty"`
	Peers      int      `json:"peers,omitempty"`
	Reason     string   `json:"reason,omitempty"`
	Error      string   `json:"error,omitempty"`
}

type downloadCommon struct {
	Archived     *bool           `json:"archived,omitempty"`
	Source       string          `json:"source,omitempty"`
	Upstream     string          `json:"upstream,omitempty"`
	ModelID      string          `json:"modelId"`
	Type         nostr.ModelType `json:"type"`
	Revision     string          `json:"revision,omitempty"`
	InfoHash     string          `json:"infoHash"`
	InfoHashV2   string          `json:"infoHashV2,omitempty"`
	OAPContentID string          `json:"oapContentId,omitempty"`
	Magnet       string          `json:"magnet"`
	Slice        string          `json:"slice,omitempty"`
	TotalSlices  int             `json:"totalSlices,omitempty"`
	SliceFiles   int             `json:"sliceFiles,omitempty"`
	SliceSize    int64           `json:"sliceSize,omitempty"`
}

type downloadOutput struct {
	OK bool `json:"ok"`
	downloadCommon
	Dir         string            `json:"dir,omitempty"`
	TorrentPath string            `json:"torrentPath,omitempty"`
	Seeding     bool              `json:"seeding,omitempty"`
	P2P         engineReport      `json:"p2p"`
	Warnings    []string          `json:"warnings,omitempty"`
	Results     []download.Result `json:"results"`
	Event       *nostr.Event      `json:"event,omitempty"`
	Publish     any               `json:"publish,omitempty"`
}

type needsTorrentOutput struct {
	OK                 bool `json:"ok"`
	NeedsTorrentClient bool `json:"needs_torrent_client"`
	downloadCommon
	Files    []nostr.ParsedModelFile `json:"files"`
	Warnings []string                `json:"warnings,omitempty"`
	Reason   string                  `json:"reason"`
}

type downloadRunOpts struct {
	EngineOpts        bt.EngineOptions
	MetadataTimeout   time.Duration
	StallTimeout      time.Duration
	SeedRatio         float64
	SeedTime          time.Duration
	InitialPeers      []string
	Slice             string
	SliceTargetBytes  int64
	IPFSGateways      []string
	HFMirrors         []string
	Args              *cli.ParsedArgs
	NoUpstream        bool
	Publish           bool
	Nsec              string
	NoDefaultTrackers bool
	OnPublished       func(tor *bt.Torrent, torrentPath, stageDir string, totalSize int64)
}

func resolveHFMirrors(a *cli.ParsedArgs) []string {
	var raw []string
	if a != nil {
		raw = append(raw, cli.FlagAll(a, "hf-mirrors")...)
		raw = append(raw, cli.FlagAll(a, "hf-mirror")...)
	}
	if env := strings.TrimSpace(os.Getenv("NF_HF_MIRRORS")); env != "" {
		raw = append(raw, env)
	}
	seen := map[string]bool{}
	out := make([]string, 0, len(raw))
	for _, item := range raw {
		for _, part := range strings.Split(item, ",") {
			m := strings.TrimRight(strings.TrimSpace(part), "/")
			if m == "" {
				continue
			}
			u, err := url.Parse(m)
			if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" {
				continue
			}
			if !seen[m] {
				seen[m] = true
				out = append(out, m)
			}
		}
	}
	return out
}

// expandHFMirrorSeeds prepends Hugging Face mirror equivalents for any
// huggingface.co WebSeed while preserving original seeds as fallback.
// Every downloaded file is still SHA-256 verified against the signed event.
func expandHFMirrorSeeds(seeds []nostr.WebSeed, mirrors []string) []nostr.WebSeed {
	if len(mirrors) == 0 || len(seeds) == 0 {
		return seeds
	}
	seen := map[string]bool{}
	out := make([]nostr.WebSeed, 0, len(seeds)*(len(mirrors)+1))
	for _, s := range seeds {
		u, err := url.Parse(s.URL)
		if err != nil || !strings.EqualFold(u.Hostname(), "huggingface.co") {
			continue
		}
		for _, m := range mirrors {
			mu, merr := url.Parse(m)
			if merr != nil || mu.Host == "" {
				continue
			}
			copyU := *u
			copyU.Scheme = mu.Scheme
			copyU.Host = mu.Host
			if mu.Path != "" && mu.Path != "/" {
				copyU.Path = strings.TrimRight(mu.Path, "/") + copyU.Path
			}
			rewritten := copyU.String()
			if !seen[rewritten] {
				seen[rewritten] = true
				out = append(out, nostr.WebSeed{URL: rewritten, Flat: s.Flat})
			}
		}
	}
	for _, s := range seeds {
		if !seen[s.URL] {
			seen[s.URL] = true
			out = append(out, s)
		}
	}
	return out
}

func runPull(a *cli.ParsedArgs) (int, error) {
	rawTarget := a.Positional[0]
	modelID := rawTarget
	if !nostr.IsValidOAPContentID(strings.ToLower(strings.TrimSpace(rawTarget))) {
		if cleanID, _, _ := normalizeHFTarget(rawTarget, a); cleanID != "" {
			modelID = cleanID
		}
	}
	dir := cli.Flag(a, "dir")
	if dir == "" {
		dir = defaultPullDir(modelID)
	}
	engOpts, err := engineOptionsFromArgs(a)
	if err != nil {
		return 0, err
	}
	seedRatio, seedTime, err := seedStopParams(a)
	if err != nil {
		return 0, err
	}
	var metaTimeout, stallTimeout time.Duration
	if v := cli.Flag(a, "peer-timeout"); v != "" {
		if ms, perr := cli.ParseDuration(v); perr == nil && ms > 0 {
			metaTimeout = time.Duration(ms) * time.Millisecond
		}
	}
	if v := cli.Flag(a, "stall-timeout"); v != "" {
		if ms, perr := cli.ParseDuration(v); perr == nil && ms > 0 {
			stallTimeout = time.Duration(ms) * time.Millisecond
		}
	}
	rev := cli.Flag(a, "revision")
	if rev == "" {
		rev = cli.Flag(a, "rev")
	}
	seed := cli.HasFlag(a, "seed") || cli.Flag(a, "seed-ratio") != "" || cli.Flag(a, "seed-time") != ""
	return runDownloadCoreWithOpts(rawTarget, dir, resolveRelays(a),
		rev, trustedAuthors(a),
		!cli.HasFlag(a, "no-p2p"), cli.FlagAll(a, "tracker"),
		seed, downloadRunOpts{
			EngineOpts:        engOpts,
			MetadataTimeout:   metaTimeout,
			StallTimeout:      stallTimeout,
			SeedRatio:         seedRatio,
			SeedTime:          seedTime,
			Slice:             cli.Flag(a, "slice"),
			HFMirrors:         resolveHFMirrors(a),
			Args:              a,
			NoUpstream:        isUpstreamDisabled(a),
			Publish:           cli.HasFlag(a, "publish"),
			Nsec:              cli.Flag(a, "nsec"),
			NoDefaultTrackers: cli.HasFlag(a, "no-default-trackers"),
		}, os.Stdout)
}

// runDownloadCore is kept for callers like pledge that pass simple arguments.
func runDownloadCore(modelID, dir string, relays []string, revision string, authors []string, p2p bool, trackers []string, seed bool, w io.Writer) (int, error) {
	return runDownloadCoreWithOpts(modelID, dir, relays, revision, authors, p2p, trackers, seed, downloadRunOpts{}, w)
}

func runDownloadCoreWithOpts(rawTarget, dir string, relays []string, revision string, authors []string, p2p bool, trackers []string, seed bool, opts downloadRunOpts, w io.Writer) (int, error) {
	targetLower := strings.ToLower(strings.TrimSpace(rawTarget))
	byOAP := nostr.IsValidOAPContentID(targetLower)
	modelID := rawTarget
	if !byOAP {
		if cleanID, _, _ := normalizeHFTarget(rawTarget, opts.Args); cleanID != "" {
			modelID = cleanID
		}
	}

	if opts.Publish {
		if opts.Slice != "" {
			return 0, fmt.Errorf("pull: --publish cannot be combined with --slice (full repository required to publish kind:2003 torrent)")
		}
		var rk *ResolvedKey
		var kerr error
		if opts.Args != nil {
			rk, kerr = RequireSigningKey(opts.Args, "pull --publish", true)
		} else {
			rk, kerr = RequireSigningKey(cli.ParseArgs([]string{"--nsec", opts.Nsec}), "pull --publish", false)
		}
		if kerr != nil {
			return 0, kerr
		}
		opts.Nsec = rk.Nsec
	}

	selected, revisions, relayErr := resolveModelEvent(relays, modelID, revision, authors)
	var (
		fromUpstreamHF bool
		hfImp          *hfgo.Import
		hfGitOids      map[string]string
	)
	if selected == nil {
		canFallbackHF := !byOAP && !opts.NoUpstream && !isUpstreamDisabled(opts.Args) && len(authors) == 0
		if canFallbackHF {
			if imp, hfErr := fetchHFUpstreamRepo(rawTarget, revision, false, opts.Args); hfErr == nil && imp != nil {
				hfImp = imp
				selected, hfGitOids = hfImportToSyntheticEvent(imp)
				modelID = imp.ModelID
				fromUpstreamHF = true
			}
		}
	}
	if selected == nil {
		if relayErr != nil {
			return 0, relayErr
		}
		why := "no kind-2003 event found for " + modelID
		if revision != "" {
			why = fmt.Sprintf("no kind-2003 event for %s at revision %s", modelID, revision)
		}
		writeJSONCompact(w, struct {
			OK                 bool     `json:"ok"`
			Error              string   `json:"error"`
			AvailableRevisions []string `json:"availableRevisions"`
		}{false, why, revisions})
		return 1, nil
	}

	allSlices := nostr.PartitionModelSlices(selected.Files, opts.SliceTargetBytes)
	var chosenSlice *nostr.ModelSlice
	if opts.Slice != "" {
		chosenSlice = nostr.FindSlice(allSlices, opts.Slice)
		if chosenSlice == nil {
			type sliceBrief struct {
				ID    string `json:"id"`
				Files int    `json:"files"`
				Size  int64  `json:"size"`
			}
			avail := make([]sliceBrief, 0, len(allSlices))
			for _, sl := range allSlices {
				avail = append(avail, sliceBrief{ID: sl.ID, Files: len(sl.Files), Size: sl.TotalSize})
			}
			writeJSONCompact(w, struct {
				OK              bool         `json:"ok"`
				Error           string       `json:"error"`
				AvailableSlices []sliceBrief `json:"availableSlices"`
			}{
				OK:              false,
				Error:           fmt.Sprintf("unknown slice %q for %s (%d slice(s) available)", opts.Slice, modelID, len(allSlices)),
				AvailableSlices: avail,
			})
			return 1, nil
		}
	}
	targetFiles := selected.Files
	if chosenSlice != nil {
		targetFiles = chosenSlice.Files
	}

	resolvedModelID := modelID
	if byOAP {
		resolvedModelID = selected.ModelID
	}
	common := downloadCommon{
		ModelID:      resolvedModelID,
		Type:         selected.Type,
		Revision:     selected.Revision,
		InfoHash:     selected.InfoHashHex,
		InfoHashV2:   selected.InfoHashV2,
		OAPContentID: selected.OAPContentID,
		Magnet:       magnetForEvent(selected),
	}
	if fromUpstreamHF {
		archived := false
		common.Archived = &archived
		common.Source = "huggingface.co"
		common.Upstream = selected.Upstream
	}
	if chosenSlice != nil {
		common.Slice = chosenSlice.ID
		common.TotalSlices = len(allSlices)
		common.SliceFiles = len(chosenSlice.Files)
		common.SliceSize = chosenSlice.TotalSize
	}

	dirAbs, err := filepath.Abs(dir)
	if err != nil {
		return 0, err
	}
	if err := os.MkdirAll(dirAbs, 0o755); err != nil {
		return 0, err
	}

	var warnings []string
	v1 := v1InfoHash(selected.InfoHashHex)
	httpSeeds := make([]nostr.WebSeed, 0, len(selected.WebSeedEntries)*(len(opts.HFMirrors)+1)+len(selected.IPFSCIDs)*len(nostr.DefaultIPFSGateways))
	httpSeeds = append(httpSeeds, expandHFMirrorSeeds(selected.WebSeedEntries, opts.HFMirrors)...)
	for _, cid := range selected.IPFSCIDs {
		for _, u := range nostr.IPFSGatewayURLs(cid, "", opts.IPFSGateways) {
			httpSeeds = append(httpSeeds, nostr.WebSeed{URL: u, Flat: true})
		}
	}
	allTrackers := mergeTrackers(selected.Trackers, trackers)

	var eng *bt.Engine
	var activeSeed *bt.SeedSession
	var fetchedTorrentBytes []byte
	var builtTorrentPath string
	var publishedEvent *nostr.Event
	var publishReport any
	defer func() {
		if activeSeed != nil {
			activeSeed.Stop()
		}
		if eng != nil {
			eng.Close()
		}
	}()

	results := make([]download.Result, 0, len(targetFiles))
	for _, f := range targetFiles {
		results = append(results, download.Result{Name: f.Name, Status: download.StatusMissing, Expected: f.SHA256})
	}

	var selectFiles []string
	if chosenSlice != nil {
		selectFiles = make([]string, 0, len(chosenSlice.Files))
		for _, f := range chosenSlice.Files {
			selectFiles = append(selectFiles, f.Name)
		}
	}

	checkedExisting := false
	engine := engineReport{Used: false}
	if p2p && v1 != "" {
		e, eerr := bt.NewEngine(opts.EngineOpts)
		if eerr != nil {
			engine = engineReport{Used: false, Error: eerr.Error()}
			warnings = append(warnings, fmt.Sprintf("torrent engine unavailable (%s); falling back to web seeds", eerr.Error()))
		} else {
			eng = e
			metaTimeout := opts.MetadataTimeout
			if metaTimeout <= 0 {
				if len(httpSeeds) > 0 {
					metaTimeout = 15 * time.Second
				} else {
					metaTimeout = 30 * time.Second
				}
			}
			stallTimeout := opts.StallTimeout
			if stallTimeout <= 0 {
				stallTimeout = 45 * time.Second
			}
			fres, ferr := eng.Fetch(context.Background(), bt.FetchOptions{
				Magnet:          common.Magnet,
				Dir:             dirAbs,
				Trackers:        allTrackers,
				SelectFiles:     selectFiles,
				Seed:            seed,
				MetadataTimeout: metaTimeout,
				StallTimeout:    stallTimeout,
				InitialPeers:    opts.InitialPeers,
			})
			if ferr != nil {
				engine = engineReport{Used: true, Engine: eng.Name(), Transports: eng.Transports(), Error: ferr.Error()}
				warnings = append(warnings, fmt.Sprintf("p2p fetch failed (%s); falling back to web seeds", ferr.Error()))
			} else {
				engine = engineReport{
					Used:       true,
					Engine:     eng.Name(),
					Transports: eng.Transports(),
					Complete:   fres.Complete,
					Downloaded: fres.Stats.Downloaded,
					Uploaded:   fres.Stats.Uploaded,
					Peers:      fres.Stats.Peers,
					Reason:     fres.Reason,
					Error:      fres.Error,
				}
				if len(fres.TorrentBytes) > 0 {
					fetchedTorrentBytes = fres.TorrentBytes
				}
				if fres.Session != nil {
					activeSeed = fres.Session
				}
				verified := download.VerifyAgainstEvent(toDownloadFiles(targetFiles), dirAbs)
				checkedExisting = true
				for i, vr := range verified {
					if vr.Status == download.StatusVerified {
						vr.Source = "p2p"
					}
					results[i] = vr
				}
				if !fres.Complete && len(httpSeeds) > 0 {
					warnings = append(warnings, fmt.Sprintf("p2p incomplete (%s); falling back to web seeds for remaining files", fres.Reason))
				}
			}
		}
	} else if p2p && v1 == "" && !fromUpstreamHF {
		warnings = append(warnings, "event has no v1 infohash; BitTorrent engine skipped")
	}

	// Always skip files already present and SHA-256 verified on disk (even under --no-p2p or P2P failure).
	if !checkedExisting {
		verified := download.VerifyAgainstEvent(toDownloadFiles(targetFiles), dirAbs)
		for i, vr := range verified {
			if vr.Status == download.StatusVerified {
				vr.Source = "cache"
				results[i] = vr
				if vr.Size >= 1<<20 && os.Getenv("NF_NO_PROGRESS") == "" {
					fmt.Fprintf(os.Stderr, "[nf] cached %s (%d bytes · sha256 ok)\n", vr.Name, vr.Size)
				}
			} else if fromUpstreamHF && vr.Status == download.StatusNoHashPublished {
				// Non-LFS Git-tracked file in upstream HF repo: verify against Git blob SHA-1 + size.
				results[i] = download.Result{Name: targetFiles[i].Name, Status: download.StatusMissing}
			}
		}
	}

	// Collect any LFS files (with SHA-256) still missing or tampered for HTTP WebSeed/IPFS fallback.
	var remainingLFS []download.File
	var remainingNonLFSIdx []int
	for i, r := range results {
		if r.Status == download.StatusMissing || r.Status == download.StatusTampered {
			f := targetFiles[i]
			if f.SHA256 != "" {
				remainingLFS = append(remainingLFS, download.File{Name: f.Name, Size: f.Size, Sha256: f.SHA256})
			} else if fromUpstreamHF {
				remainingNonLFSIdx = append(remainingNonLFSIdx, i)
			}
		}
	}

	ws := make([]download.WebSeed, 0, len(httpSeeds))
	for _, s := range httpSeeds {
		ws = append(ws, download.WebSeed{URL: s.URL, Flat: s.Flat})
	}

	if len(remainingLFS) > 0 {
		if len(httpSeeds) == 0 {
			if !engine.Used {
				out := needsTorrentOutput{
					OK:                 true,
					NeedsTorrentClient: true,
					downloadCommon:     common,
					Files:              targetFiles,
					Warnings:           warnings,
					Reason:             "no web seeds published and P2P did not complete; use a torrent client with the magnet",
				}
				return 0, writeJSON(w, out)
			}
		} else {
			httpResults := download.DownloadModelFiles(context.Background(), remainingLFS, ws, dirAbs, download.Options{
				Client: testHFHTTPClient,
			})
			byName := map[string]download.Result{}
			for _, r := range httpResults {
				byName[r.Name] = r
			}
			for i, r := range results {
				if r.Status != download.StatusMissing && r.Status != download.StatusTampered {
					continue
				}
				hr, ok := byName[r.Name]
				if !ok {
					continue
				}
				if hr.Status == download.StatusVerified {
					hr.Source = "http"
				}
				results[i] = hr
			}
		}
	}

	// Download & verify non-LFS Git-tracked files (config.json, tokenizer.json, README.md, etc.)
	// when pulling an unarchived repository directly from Hugging Face.
	if fromUpstreamHF && len(remainingNonLFSIdx) > 0 && len(ws) > 0 {
		for _, idx := range remainingNonLFSIdx {
			f := targetFiles[idx]
			results[idx] = downloadAndVerifyHFNonLFSFile(
				context.Background(),
				f.Name,
				f.Size,
				hfGitOids[f.Name],
				ws,
				dirAbs,
				testHFHTTPClient,
			)
		}
	}

	allVerified := download.AllVerified(results)
	if !allVerified && activeSeed != nil {
		// Never seed unverified bytes.
		activeSeed.Stop()
		activeSeed = nil
	}

	// When pulling an unarchived Hugging Face repo with --publish and/or --seed,
	// pack the deterministic BEP-47/52 hybrid torrent (and publish kind:2003 if requested).
	if fromUpstreamHF && allVerified && chosenSlice == nil && (opts.Publish || seed) && hfImp != nil {
		tor, ev, pubRep, perr := packAndOptionallyPublishHFDir(
			dirAbs,
			hfImp,
			relays,
			trackers,
			opts.NoDefaultTrackers,
			opts.Publish,
			opts.Nsec,
		)
		if perr != nil {
			warnings = append(warnings, "auto-archive failed: "+perr.Error())
		} else if tor != nil {
			v1 = tor.InfoHashV1
			selected.InfoHashHex = tor.InfoHashV1
			selected.InfoHashV2 = tor.InfoHashV2
			common.InfoHash = tor.InfoHashV1
			common.InfoHashV2 = tor.InfoHashV2
			common.Magnet = tor.Magnet
			fetchedTorrentBytes = tor.TorrentBytes
			builtTorrentPath = filepath.Join(dirAbs, tor.Name+".torrent")
			if opts.Publish && ev != nil {
				archived := true
				common.Archived = &archived
				publishedEvent = ev
				publishReport = pubRep
				if opts.OnPublished != nil {
					opts.OnPublished(tor, builtTorrentPath, dirAbs, hfImp.TotalSize)
				}
			} else if !opts.Publish && seed {
				warnings = append(warnings, "seeding unindexed torrent; pass --publish to index this swarm on NostrFace relays")
			}
		}
	}

	seeding := false
	var sig <-chan os.Signal
	if seed && allVerified && v1 != "" {
		sig = signalChan()
		if activeSeed == nil {
			if eng == nil {
				if e, eerr := bt.NewEngine(opts.EngineOpts); eerr == nil {
					eng = e
				} else {
					warnings = append(warnings, "cannot seed: "+eerr.Error())
				}
			}
			if eng != nil {
				torrentBytes := fetchedTorrentBytes
				if len(torrentBytes) == 0 && chosenSlice == nil {
					match, _, merr := matchSeedTorrent(dirAbs, selected, "", "", 0)
					if merr != nil {
						warnings = append(warnings, "cannot seed: "+merr.Error())
					} else if match == nil {
						warnings = append(warnings, "cannot seed: could not match event infohash for seeding")
					} else {
						torrentBytes = match.Torrent
					}
				}
				if len(torrentBytes) > 0 {
					if sess, serr := eng.Seed(context.Background(), torrentBytes, dirAbs, allTrackers, chosenSlice != nil); serr != nil {
						warnings = append(warnings, "cannot seed: "+serr.Error())
					} else if !sess.Complete() {
						sess.Stop()
						warnings = append(warnings, fmt.Sprintf("cannot seed: %d piece(s) failed verification", sess.Missing()))
					} else {
						activeSeed = sess
					}
				} else if chosenSlice != nil {
					warnings = append(warnings, fmt.Sprintf("slice %s verified on disk; connect to peers with full torrent metadata to seed partial pieces", chosenSlice.ID))
				}
			}
		}
		if activeSeed != nil {
			seeding = true
		}
	}

	out := downloadOutput{
		OK:             allVerified,
		downloadCommon: common,
		Dir:            dirAbs,
		TorrentPath:    builtTorrentPath,
		Seeding:        seeding,
		P2P:            engine,
		Warnings:       warnings,
		Results:        results,
		Event:          publishedEvent,
		Publish:        publishReport,
	}
	if err := writeJSON(w, out); err != nil {
		return 0, err
	}
	if !allVerified {
		return 1, nil
	}
	if seeding && activeSeed != nil {
		started := time.Now()
		uploaded, reason := waitForSeedSessions([]*bt.SeedSession{activeSeed}, opts.SeedRatio, opts.SeedTime, sig)
		_ = writeJSON(w, map[string]any{
			"ok":       true,
			"seeded":   true,
			"stopped":  true,
			"reason":   reason,
			"modelId":  modelID,
			"infoHash": selected.InfoHashHex,
			"uploaded": uploaded,
			"ms":       time.Since(started).Milliseconds(),
		})
	}
	return 0, nil
}
