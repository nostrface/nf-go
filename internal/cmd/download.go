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
	ModelID     string          `json:"modelId"`
	Type        nostr.ModelType `json:"type"`
	Revision    string          `json:"revision,omitempty"`
	InfoHash     string          `json:"infoHash"`
	InfoHashV2   string          `json:"infoHashV2,omitempty"`
	OAPContentID string          `json:"oapContentId,omitempty"`
	Magnet       string          `json:"magnet"`
	Slice       string          `json:"slice,omitempty"`
	TotalSlices int             `json:"totalSlices,omitempty"`
	SliceFiles  int             `json:"sliceFiles,omitempty"`
	SliceSize   int64           `json:"sliceSize,omitempty"`
}

type downloadOutput struct {
	OK bool `json:"ok"`
	downloadCommon
	Dir      string            `json:"dir,omitempty"`
	Seeding  bool              `json:"seeding,omitempty"`
	P2P      engineReport      `json:"p2p"`
	Warnings []string          `json:"warnings,omitempty"`
	Results  []download.Result `json:"results"`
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
	EngineOpts       bt.EngineOptions
	MetadataTimeout  time.Duration
	StallTimeout     time.Duration
	SeedRatio        float64
	SeedTime         time.Duration
	InitialPeers     []string
	Slice            string
	SliceTargetBytes int64
	IPFSGateways     []string
	HFMirrors        []string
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
	modelID := a.Positional[0]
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
	return runDownloadCoreWithOpts(modelID, dir, resolveRelays(a),
		rev, trustedAuthors(a),
		!cli.HasFlag(a, "no-p2p"), cli.FlagAll(a, "tracker"),
		seed, downloadRunOpts{
			EngineOpts:      engOpts,
			MetadataTimeout: metaTimeout,
			StallTimeout:    stallTimeout,
			SeedRatio:       seedRatio,
			SeedTime:        seedTime,
			Slice:           cli.Flag(a, "slice"),
			HFMirrors:       resolveHFMirrors(a),
		}, os.Stdout)
}

// runDownloadCore is kept for callers like pledge that pass simple arguments.
func runDownloadCore(modelID, dir string, relays []string, revision string, authors []string, p2p bool, trackers []string, seed bool, w io.Writer) (int, error) {
	return runDownloadCoreWithOpts(modelID, dir, relays, revision, authors, p2p, trackers, seed, downloadRunOpts{}, w)
}

func runDownloadCoreWithOpts(modelID, dir string, relays []string, revision string, authors []string, p2p bool, trackers []string, seed bool, opts downloadRunOpts, w io.Writer) (int, error) {
	selected, revisions, err := resolveModelEvent(relays, modelID, revision, authors)
	if err != nil {
		return 0, err
	}
	if selected == nil {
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
	if nostr.IsValidOAPContentID(strings.ToLower(strings.TrimSpace(modelID))) {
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
	} else if p2p && v1 == "" {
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
			}
		}
	}

	// Collect any files still missing or tampered for HTTP WebSeed/IPFS fallback.
	var remaining []download.File
	for _, r := range results {
		if r.Status == download.StatusMissing || r.Status == download.StatusTampered {
			for _, f := range targetFiles {
				if f.Name == r.Name {
					remaining = append(remaining, download.File{Name: f.Name, Size: f.Size, Sha256: f.SHA256})
					break
				}
			}
		}
	}

	if len(remaining) > 0 {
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
			ws := make([]download.WebSeed, 0, len(httpSeeds))
			for _, s := range httpSeeds {
				ws = append(ws, download.WebSeed{URL: s.URL, Flat: s.Flat})
			}
			httpResults := download.DownloadModelFiles(context.Background(), remaining, ws, dirAbs, download.Options{})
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

	allVerified := download.AllVerified(results)
	if !allVerified && activeSeed != nil {
		// Never seed unverified bytes.
		activeSeed.Stop()
		activeSeed = nil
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
		Seeding:        seeding,
		P2P:            engine,
		Warnings:       warnings,
		Results:        results,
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
