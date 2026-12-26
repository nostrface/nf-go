package cmd

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"

	"github.com/nostrface/nf-go/internal/bt"
	"github.com/nostrface/nf-go/internal/cli"
	hfgo "github.com/nostrface/nf-go/internal/hf"
	"github.com/nostrface/nf-go/internal/nostr"
)

func init() { cli.Hooks["publish"] = runPublish }

type publishFileOut struct {
	Name       string `json:"name"`
	Size       int64  `json:"size"`
	SHA256     string `json:"sha256"`
	PiecesRoot string `json:"piecesRoot,omitempty"`
}

type publishSkipped struct {
	Skipped bool `json:"skipped"`
}

type publishOutput struct {
	OK          bool             `json:"ok"`
	ModelID     string           `json:"modelId"`
	Type        nostr.ModelType  `json:"type"`
	Name        string           `json:"name"`
	InfoHash    string           `json:"infoHash"`
	InfoHashV2  string           `json:"infoHashV2"`
	Magnet      string           `json:"magnet"`
	TorrentPath string           `json:"torrentPath"`
	PieceLength int64            `json:"pieceLength"`
	Trackers    []string         `json:"trackers"`
	Revision    string           `json:"revision,omitempty"`
	Upstream    string           `json:"upstream,omitempty"`
	Formats     []string         `json:"formats"`
	TotalSize   int64            `json:"totalSize"`
	Files       []publishFileOut `json:"files"`
	Warnings    []string         `json:"warnings"`
	Event       *nostr.Event     `json:"event"`
	Publish     any              `json:"publish"`
}

func runPublish(a *cli.ParsedArgs) (int, error) {
	dir := ""
	if len(a.Positional) > 0 {
		dir = a.Positional[0]
	}
	fromHf := cli.Flag(a, "from-hf")
	modelID := cli.Flag(a, "id")
	if modelID == "" {
		modelID = fromHf
	}
	typeFlag := cli.Flag(a, "type")
	if typeFlag == "" && cli.HasFlag(a, "dataset") {
		typeFlag = "dataset"
	}

	// --from-hf: metadata prefill / upstream pinning.
	var hf *hfgo.Import
	var upstreamFiles map[string]hfgo.File
	if fromHf != "" {
		t := hfgo.ModelRepo
		if typeFlag == "dataset" {
			t = hfgo.DatasetRepo
		}
		var err error
		hf, err = hfgo.FetchHfRepo(fromHf, hfgo.FetchOptions{Type: t, Revision: cli.Flag(a, "revision")})
		if err != nil {
			return 0, err
		}
		if dir == "" {
			// no local dir yet: emit the prefill as machine-readable output
			return 0, writeHFPrefill(a, fromHf, hf)
		}
		upstreamFiles = map[string]hfgo.File{}
		for _, f := range hf.Files {
			upstreamFiles[f.Name] = f
		}
	}

	nsec := cli.Flag(a, "nsec")
	if nsec == "" {
		nsec = envNsec()
	}

	root, err := filepath.Abs(dir)
	if err != nil {
		return 0, err
	}
	st, err := os.Stat(root)
	if err != nil {
		return 0, err
	}
	if !st.IsDir() {
		return 0, fmt.Errorf("publish: not a directory: %s", dir)
	}
	entries, err := walkFiles(root)
	if err != nil {
		return 0, err
	}
	if len(entries) == 0 {
		return 0, fmt.Errorf("publish: no files in %s", dir)
	}

	var totalSize int64
	for _, e := range entries {
		totalSize += e.size
	}
	pieceLength := bt.SuggestPieceLength(totalSize)
	if pl := cli.Flag(a, "piece-length"); pl != "" {
		pieceLength, err = strconv.Atoi(pl)
		if err != nil {
			return 0, fmt.Errorf("publish: --piece-length must be a power of two >= 16384 (BEP-52)")
		}
	}

	// Cheap upstream checks first: membership + sizes.
	var warnings []string
	if upstreamFiles != nil {
		for _, e := range entries {
			u, ok := upstreamFiles[e.rel]
			if !ok {
				warnings = append(warnings, e.rel+": not in upstream revision (flat web seed cannot serve it)")
				continue
			}
			if u.Size != nil && *u.Size != e.size {
				return 0, fmt.Errorf("publish: %s is %d bytes but upstream revision has %d — local files don't match the pinned revision", e.rel, e.size, *u.Size)
			}
		}
		local := map[string]bool{}
		for _, e := range entries {
			local[e.rel] = true
		}
		var missingUpstream []string
		for name := range upstreamFiles {
			if !local[name] {
				missingUpstream = append(missingUpstream, name)
			}
		}
		sort.Strings(missingUpstream)
		warnings = append(warnings, missingUpstream...)
	}

	name := filepath.Base(root)
	if name == "" || name == "." || name == ".." || name == string(filepath.Separator) || strings.ContainsAny(name, "/\\:\x00") {
		name = safeModelFolder(modelID)
	}
	trackers := resolveTrackers(cli.FlagAll(a, "tracker"), cli.HasFlag(a, "no-default-trackers"))
	webSeeds := cli.FlagAll(a, "webseed")
	flatWebSeeds := cli.FlagAll(a, "flat-webseed")
	if hf != nil && hf.WebSeed != "" && !cli.HasFlag(a, "no-hf-webseed") {
		flatWebSeeds = append(flatWebSeeds, hf.WebSeed)
	}

	sources := make([]bt.FileSource, 0, len(entries))
	for _, e := range entries {
		sources = append(sources, bt.FileSource{Path: e.rel, FilePath: filepath.Join(root, e.rel), Size: e.size})
	}
	torrent, err := bt.CreateHybridTorrent(bt.Options{
		Name:        name,
		Files:       sources,
		PieceLength: pieceLength,
		Trackers:    trackers,
		URLList:     webSeeds,
		Comment:     "NostrFace publish " + modelID,
		CreatedBy:   "nf-cli/0.2.0",
		SHA256:      true,
	})
	if err != nil {
		return 0, err
	}

	files := make([]publishFileOut, 0, len(torrent.Files))
	for _, f := range torrent.Files {
		files = append(files, publishFileOut{Name: f.Path, Size: f.Length, SHA256: f.SHA256, PiecesRoot: f.PiecesRoot})
	}

	// Upstream pinning: local bytes must match the pinned revision.
	if upstreamFiles != nil {
		var mismatched []string
		for _, f := range torrent.Files {
			u, ok := upstreamFiles[f.Path]
			if !ok {
				continue
			}
			if u.SHA256 != "" {
				if !strings.EqualFold(u.SHA256, f.SHA256) {
					mismatched = append(mismatched, f.Path)
				}
			} else if u.GitOid != "" {
				oid, err := gitBlobOid(filepath.Join(root, f.Path), f.Length)
				if err != nil {
					return 0, err
				}
				if !strings.EqualFold(oid, u.GitOid) {
					mismatched = append(mismatched, f.Path)
				}
			}
		}
		if len(mismatched) > 0 {
			rev := ""
			if revision := cli.Flag(a, "revision"); revision != "" {
				rev = " " + revision
			}
			return 0, fmt.Errorf("publish: local bytes differ from upstream revision%s for: %s", rev, strings.Join(mismatched, ", "))
		}
	}

	outDir := root
	if od := cli.Flag(a, "out"); od != "" {
		outDir, err = filepath.Abs(od)
		if err != nil {
			return 0, err
		}
	}
	torrentPath := filepath.Join(outDir, name+".torrent")
	if err := os.WriteFile(torrentPath, torrent.TorrentBytes, 0o644); err != nil {
		return 0, err
	}

	modelType := nostr.ModelTypeModel
	if typeFlag == "dataset" {
		modelType = nostr.ModelTypeDataset
	}
	formats := hfgo.DetectFormats(fileNamesOf(files), hfgo.RepoType(modelType))
	if hf != nil && len(hf.Formats) > 0 {
		formats = hf.Formats
	}

	title := cli.Flag(a, "title")
	if title == "" && hf != nil {
		title = hf.Title
	}
	if title == "" {
		title = name
	}
	license := cli.Flag(a, "license")
	if license == "" && hf != nil {
		license = hf.License
	}
	arch := cli.Flag(a, "arch")
	if arch == "" && hf != nil {
		arch = hf.Architecture
	}
	params := cli.Flag(a, "params")
	if params == "" && hf != nil {
		params = hf.Params
	}
	revision := cli.Flag(a, "revision")
	if revision == "" && hf != nil {
		revision = hf.Revision
	}
	upstream := cli.Flag(a, "upstream")
	if upstream == "" && hf != nil {
		upstream = hf.Upstream
	}

	secret, err := nostr.DecodeSecretKey(nsec)
	if err != nil {
		return 0, err
	}
	pubFiles := make([]nostr.ModelFile, 0, len(files))
	for _, f := range files {
		pubFiles = append(pubFiles, nostr.ModelFile{Name: f.Name, Size: f.Size, SHA256: f.SHA256, PiecesRoot: f.PiecesRoot})
	}
	var seedersPtr, leechersPtr *int64
	if s := cli.Flag(a, "seeders"); s != "" {
		v, err := strconv.ParseInt(s, 10, 64)
		if err != nil {
			return 0, fmt.Errorf("publish: --seeders must be a non-negative integer")
		}
		seedersPtr = &v
	}
	if l := cli.Flag(a, "leechers"); l != "" {
		v, err := strconv.ParseInt(l, 10, 64)
		if err != nil {
			return 0, fmt.Errorf("publish: --leechers must be a non-negative integer")
		}
		leechersPtr = &v
	}

	input := nostr.ModelPublishInput{
		Title:         title,
		ModelID:       modelID,
		InfoHashHex:   torrent.InfoHashV1,
		InfoHashV2Hex: torrent.InfoHashV2,
		Type:          modelType,
		Revision:      revision,
		Upstream:      upstream,
		Formats:       formats,
		TotalSize:     &totalSize,
		Trackers:      trackers,
		License:       license,
		Architecture:  arch,
		Quantization:  cli.Flag(a, "quant"),
		Params:        params,
		Description:   cli.Flag(a, "description"),
		Files:         pubFiles,
		WebSeeds:      webSeeds,
		FlatWebSeeds:  flatWebSeeds,
		IPFSCIDs:      cli.FlagAll(a, "ipfs"),
		Seeders:       seedersPtr,
		Leechers:      leechersPtr,
	}
	event, err := nostr.CreateModelEvent(input, secret)
	if err != nil {
		return 0, err
	}

	var publish any = publishSkipped{Skipped: true}
	relays := resolveRelays(a)
	if len(relays) > 0 {
		pool := nostr.NewRelayPool(relays, nostr.DefaultTimeoutMs)
		if err := pool.Connect(); err != nil {
			return 0, err
		}
		res, perr := pool.Publish(event)
		pool.Close()
		if perr != nil {
			return 0, perr
		}
		publish = res
	}

	out := publishOutput{
		OK:          true,
		ModelID:     modelID,
		Type:        modelType,
		Name:        name,
		InfoHash:    torrent.InfoHashV1,
		InfoHashV2:  torrent.InfoHashV2,
		Magnet:      torrent.Magnet,
		TorrentPath: torrentPath,
		PieceLength: int64(pieceLength),
		Trackers:    trackers,
		Revision:    revision,
		Upstream:    upstream,
		Formats:     formats,
		TotalSize:   totalSize,
		Files:       files,
		Warnings:    warnings,
		Event:       event,
		Publish:     publish,
	}
	if out.Warnings == nil {
		out.Warnings = []string{}
	}
	return 0, writeJSON(os.Stdout, out)
}

func fileNamesOf(files []publishFileOut) []string {
	out := make([]string, 0, len(files))
	for _, f := range files {
		out = append(out, f.Name)
	}
	return out
}

// writeHFPrefill emits the publish --from-hf prefill document (cli.ts
// publish case): no local dir yet → machine-readable prefill.
type hfPrefill struct {
	ModelID      string        `json:"modelId"`
	Title        string        `json:"title"`
	Type         hfgo.RepoType `json:"type"`
	Revision     string        `json:"revision,omitempty"`
	Upstream     string        `json:"upstream,omitempty"`
	WebSeed      string        `json:"webSeed,omitempty"`
	License      string        `json:"license,omitempty"`
	Architecture string        `json:"architecture,omitempty"`
	Params       string        `json:"params,omitempty"`
	Formats      []string      `json:"formats"`
}

type hfPrefillFile struct {
	Name   string `json:"name"`
	Size   *int64 `json:"size"`
	SHA256 string `json:"sha256,omitempty"`
	GitOid string `json:"gitOid,omitempty"`
}

type hfPrefillOutput struct {
	OK        bool            `json:"ok"`
	Mode      string          `json:"mode"`
	Prefill   hfPrefill       `json:"prefill"`
	Files     []hfPrefillFile `json:"files"`
	TotalSize int64           `json:"totalSize"`
	Next      string          `json:"next"`
}

func writeHFPrefill(a *cli.ParsedArgs, fromHf string, imp *hfgo.Import) error {
	files := make([]hfPrefillFile, 0, len(imp.Files))
	for _, f := range imp.Files {
		files = append(files, hfPrefillFile{Name: f.Name, Size: f.Size, SHA256: f.SHA256, GitOid: f.GitOid})
	}
	rev := imp.Revision
	if rev == "" {
		rev = "main"
	}
	dsFlag := ""
	if imp.Type == hfgo.DatasetRepo {
		dsFlag = " --dataset"
	}
	out := hfPrefillOutput{
		OK:   true,
		Mode: "hf-prefill",
		Prefill: hfPrefill{
			ModelID:      fromHf,
			Title:        imp.Title,
			Type:         imp.Type,
			Revision:     imp.Revision,
			Upstream:     imp.Upstream,
			WebSeed:      imp.WebSeed,
			License:      imp.License,
			Architecture: imp.Architecture,
			Params:       imp.Params,
			Formats:      imp.Formats,
		},
		Files:     files,
		TotalSize: imp.TotalSize,
		Next: "download the repo files (at revision " + rev + ") into a directory, then re-run: " +
			"ow publish <dir> --id " + fromHf + " --from-hf " + fromHf + dsFlag + " [meta flags] --nsec ...",
	}
	if od := cli.Flag(a, "out"); od != "" {
		abs, err := filepath.Abs(od)
		if err != nil {
			return err
		}
		b, err := json.MarshalIndent(out, "", "  ")
		if err != nil {
			return err
		}
		if err := os.WriteFile(filepath.Join(abs, "hf-prefill.json"), b, 0o644); err != nil {
			return err
		}
	}
	return writeJSON(os.Stdout, out)
}
