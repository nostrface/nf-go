package cmd

import (
	"context"
	"fmt"
	"io"
	"os"
	"path/filepath"

	"github.com/nostrface/nf-go/internal/cli"
	"github.com/nostrface/nf-go/internal/download"
	"github.com/nostrface/nf-go/internal/nostr"
)

func init() {
	cli.Hooks["pull"] = runPull
	cli.Hooks["download"] = runPull
}

// engineReport is the p2p section of the download output. No Go BitTorrent
// engine exists yet, so the engine always reports unavailable.
type engineReport struct {
	Used  bool   `json:"used"`
	Error string `json:"error,omitempty"`
}

type downloadCommon struct {
	ModelID    string          `json:"modelId"`
	Type       nostr.ModelType `json:"type"`
	Revision   string          `json:"revision,omitempty"`
	InfoHash   string          `json:"infoHash"`
	InfoHashV2 string          `json:"infoHashV2,omitempty"`
	Magnet     string          `json:"magnet"`
}

type downloadOutput struct {
	OK bool `json:"ok"`
	downloadCommon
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

func runPull(a *cli.ParsedArgs) (int, error) {
	modelID := a.Positional[0]
	dir := cli.Flag(a, "dir")
	if dir == "" {
		dir = "."
	}
	seed := cli.HasFlag(a, "seed") || cli.Flag(a, "seed-ratio") != "" || cli.Flag(a, "seed-time") != ""
	return runDownloadCore(modelID, dir, resolveRelays(a),
		cli.Flag(a, "revision"), trustedAuthors(a),
		!cli.HasFlag(a, "no-p2p"), cli.FlagAll(a, "tracker"),
		seed, os.Stdout)
}

// runDownloadCore implements download.ts runDownload without a BitTorrent
// engine: web-seed fallback with streamed SHA-256 verification.
func runDownloadCore(modelID, dir string, relays []string, revision string, authors []string, p2p bool, trackers []string, seed bool, w io.Writer) (int, error) {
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

	common := downloadCommon{
		ModelID:    modelID,
		Type:       selected.Type,
		Revision:   selected.Revision,
		InfoHash:   selected.InfoHashHex,
		InfoHashV2: selected.InfoHashV2,
		Magnet:     magnetForEvent(selected),
	}

	var warnings []string
	v1 := v1InfoHash(selected.InfoHashHex)
	engine := engineReport{Used: false, Error: "engine-unavailable"}
	if p2p && v1 != "" {
		warnings = append(warnings, "torrent engine unavailable (engine-unavailable); falling back to web seeds")
	} else if p2p && v1 == "" {
		engine = engineReport{Used: false}
		warnings = append(warnings, "event has no v1 infohash; BitTorrent engine skipped")
	}

	httpSeeds := selected.WebSeedEntries
	if len(httpSeeds) == 0 {
		out := needsTorrentOutput{
			OK:                 true,
			NeedsTorrentClient: true,
			downloadCommon:     common,
			Files:              selected.Files,
			Warnings:           warnings,
			Reason:             "no web seeds published and no BitTorrent engine; use a torrent client with the magnet",
		}
		return 0, writeJSON(w, out)
	}

	dirAbs, err := filepath.Abs(dir)
	if err != nil {
		return 0, err
	}
	if err := os.MkdirAll(dirAbs, 0o755); err != nil {
		return 0, err
	}

	// Every file starts as missing; the engine never delivers, so the HTTP
	// web-seed pass resolves everything.
	results := make([]download.Result, 0, len(selected.Files))
	for _, f := range selected.Files {
		results = append(results, download.Result{Name: f.Name, Status: download.StatusMissing, Expected: f.SHA256})
	}
	ws := make([]download.WebSeed, 0, len(httpSeeds))
	for _, s := range httpSeeds {
		ws = append(ws, download.WebSeed{URL: s.URL, Flat: s.Flat})
	}
	httpResults := download.DownloadModelFiles(context.Background(), toDownloadFiles(selected.Files), ws, dirAbs, download.Options{})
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

	allVerified := download.AllVerified(results)
	if seed && allVerified {
		warnings = append(warnings, "cannot seed: BitTorrent engine unavailable")
	}
	out := downloadOutput{
		OK:             allVerified,
		downloadCommon: common,
		P2P:            engine,
		Warnings:       warnings,
		Results:        results,
	}
	code := 0
	if !allVerified {
		code = 1
	}
	return code, writeJSON(w, out)
}
