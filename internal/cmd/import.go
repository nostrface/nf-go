package cmd

import (
	"fmt"
	"os"
	"strconv"
	"strings"
	"time"

	"github.com/nostrface/nf-go/internal/catalog"
	"github.com/nostrface/nf-go/internal/cli"
	"github.com/nostrface/nf-go/internal/nostr"
	"github.com/nostrface/nf-go/internal/scrape"
)

func init() { cli.Hooks["import"] = runImport }

// importDryRunItem is one dry-run catalog item (import.ts dryRun branch).
type importDryRunItem struct {
	ModelID         string   `json:"modelId"`
	Type            string   `json:"type"`
	InfoHashV1      string   `json:"infoHashV1"`
	InfoHashV2      *string  `json:"infoHashV2"`
	TotalSize       int64    `json:"totalSize"`
	Formats         []string `json:"formats"`
	Trackers        int      `json:"trackers"`
	WebSeeds        int      `json:"webSeeds"`
	FlatWebSeeds    int      `json:"flatWebSeeds"`
	UpstreamSeeders *int     `json:"upstreamSeeders"`
}

type importDryRunOutput struct {
	OK       bool               `json:"ok"`
	DryRun   bool               `json:"dryRun"`
	Source   string             `json:"source"`
	Matched  int                `json:"matched"`
	Selected int                `json:"selected"`
	Items    []importDryRunItem `json:"items"`
}

type importErrorOut struct {
	ModelID string `json:"modelId"`
	Error   string `json:"error"`
}

// importItem is one published/skipped/rejected catalog item (import.ts items).
type importItem struct {
	ModelID        string `json:"modelId"`
	Type           string `json:"type"`
	InfoHashV1     string `json:"infoHashV1"`
	EventID        string `json:"eventId,omitempty"`
	Status         string `json:"status"`
	ScrapedSeeders *int64 `json:"scrapedSeeders,omitempty"`
}

type importOutput struct {
	OK               bool             `json:"ok"`
	Source           string           `json:"source"`
	Matched          int              `json:"matched"`
	Selected         int              `json:"selected"`
	Published        int              `json:"published"`
	SkippedExisting  int              `json:"skippedExisting"`
	ScrapedPublished int              `json:"scrapedPublished"`
	Errors           []importErrorOut `json:"errors"`
	Items            []importItem     `json:"items"`
}

// modelPublishInputFromCandidate maps a catalog candidate into the kind-2003
// publish input (import.ts buildModelEventFromCandidate → createModelEvent).
func modelPublishInputFromCandidate(c catalog.ImportCandidate) nostr.ModelPublishInput {
	input := nostr.ModelPublishInput{
		Title:         c.Title,
		ModelID:       c.ModelID,
		InfoHashHex:   strings.ToLower(c.InfoHashV1),
		InfoHashV2Hex: strings.ToLower(c.InfoHashV2),
		Type:          nostr.ModelTypeModel,
		Revision:      c.Revision,
		Upstream:      c.Upstream,
		Formats:       c.Formats,
		TotalSize:     nil,
		Trackers:      c.Trackers,
		License:       c.License,
		Architecture:  c.Architecture,
		Quantization:  c.Quantization,
		Params:        c.Params,
		Files:         make([]nostr.ModelFile, 0, len(c.Files)),
		WebSeeds:      c.WebSeeds,
		FlatWebSeeds:  c.FlatWebSeeds,
		Categories:    c.Categories,
		Description:   c.Description,
	}
	if c.Type == catalog.TypeDataset {
		input.Type = nostr.ModelTypeDataset
	}
	if c.TotalSize > 0 {
		ts := c.TotalSize
		input.TotalSize = &ts
	}
	for _, f := range c.Files {
		input.Files = append(input.Files, nostr.ModelFile{
			Name:       f.Name,
			Size:       f.Size,
			SHA256:     f.SHA256,
			PiecesRoot: f.PiecesRoot,
		})
	}
	return input
}

func itemTypeString(t catalog.Type) string {
	if t == "" {
		return "model"
	}
	return string(t)
}

// runImport implements `ow import <openface|pirateface>` (import.ts runImport):
// fetch catalog, filter, publish kind-2003 events, optionally scrape + publish
// kind-2005 swarm-health reports.
func runImport(a *cli.ParsedArgs) (int, error) {
	source := ""
	if len(a.Positional) > 0 {
		source = a.Positional[0]
	}
	var repos []string
	if len(a.Positional) > 1 {
		repos = a.Positional[1:]
	}
	limit := 0
	if v := cli.Flag(a, "limit"); v != "" {
		if n, err := strconv.Atoi(v); err == nil {
			limit = n
		}
	} else if v := cli.Flag(a, "top"); v != "" {
		if n, err := strconv.Atoi(v); err == nil {
			limit = n
		}
	}
	if limit <= 0 {
		if source == "openface" {
			limit = 50
		} else {
			limit = 25
		}
	}
	typeFlag := catalog.NormalizeType(catalog.Type(strings.ToLower(cli.Flag(a, "type"))), cli.HasFlag(a, "dataset"))
	var minSeeders *int
	if v := cli.Flag(a, "min-seeders"); v != "" {
		if n, err := strconv.Atoi(v); err == nil && n >= 0 {
			minSeeders = &n
		}
	}
	timeoutMS := timeoutFlagMS(a, 0)
	timeout := time.Duration(timeoutMS) * time.Millisecond
	if timeout <= 0 {
		timeout = catalog.DefaultTimeout
	}
	url := cli.Flag(a, "url")
	file := cli.Flag(a, "file")

	var cands []catalog.ImportCandidate
	var err error
	if source == "openface" {
		cands, err = catalog.FetchOpenFace(catalog.OpenFaceOptions{BaseURL: url, File: file, Timeout: timeout})
	} else {
		cands, err = catalog.FetchPirateFace(catalog.PirateFaceOptions{BaseURL: url, Repos: repos, Limit: limit, File: file, Timeout: timeout})
	}
	if err != nil {
		return 0, err
	}

	opts := catalog.FilterOptions{Repos: repos, Type: typeFlag}
	if minSeeders != nil && *minSeeders > 0 {
		opts.MinSeeders = minSeeders
	}
	filtered := catalog.Select(cands, opts, 0) // filters + sort, no slice
	matched := len(filtered)
	selected := catalog.Select(filtered, opts, limit)

	if cli.HasFlag(a, "dry-run") {
		out := importDryRunOutput{
			OK: true, DryRun: true, Source: source,
			Matched: matched, Selected: len(selected),
			Items: make([]importDryRunItem, 0, len(selected)),
		}
		for _, c := range selected {
			item := importDryRunItem{
				ModelID:         c.ModelID,
				Type:            itemTypeString(c.Type),
				InfoHashV1:      strings.ToLower(c.InfoHashV1),
				TotalSize:       c.TotalSize,
				Formats:         c.Formats,
				Trackers:        len(c.Trackers),
				WebSeeds:        len(c.WebSeeds),
				FlatWebSeeds:    len(c.FlatWebSeeds),
				UpstreamSeeders: c.UpstreamSeeders,
			}
			if item.Formats == nil {
				item.Formats = []string{}
			}
			if v2 := strings.ToLower(c.InfoHashV2); v2 != "" {
				item.InfoHashV2 = &v2
			}
			out.Items = append(out.Items, item)
		}
		return 0, writeJSON(os.Stdout, out)
	}

	nsec := cli.Flag(a, "nsec")
	if nsec == "" {
		nsec = envNsec()
	}
	if nsec == "" {
		return 0, fmt.Errorf("import: --nsec nsec1... or OW_NSEC env is required (or pass --dry-run)")
	}
	relays := resolveRelays(a)
	if len(relays) == 0 {
		return 0, fmt.Errorf("import: --relays ws://... or OW_RELAYS env is required (or pass --dry-run)")
	}
	secret, err := nostr.DecodeSecretKey(nsec)
	if err != nil {
		return 0, err
	}

	pool := nostr.NewRelayPool(relays, nostr.DefaultTimeoutMs)
	if err := pool.Connect(); err != nil {
		return 0, err
	}
	defer pool.Close()

	// Deduplicate against infohashes already stored on the relay (unless --force).
	existing := map[string]bool{}
	if !cli.HasFlag(a, "force") {
		events, qerr := pool.Query(map[string]any{"kinds": []int{nostr.ModelEventKind}, "limit": 5000})
		if qerr != nil {
			return 0, qerr
		}
		for _, ev := range events {
			if p, perr := nostr.ParseModelEvent(ev); perr == nil {
				existing[strings.ToLower(p.InfoHashHex)] = true
			}
		}
	}

	out := importOutput{
		OK: true, Source: source, Matched: matched, Selected: len(selected),
		Errors: []importErrorOut{}, Items: []importItem{},
	}
	type publishedRecord struct {
		hash      string
		input     nostr.ModelPublishInput
		itemIndex int
	}
	var publishedRecords []publishedRecord

	for _, c := range selected {
		hash := strings.ToLower(c.InfoHashV1)
		typ := itemTypeString(c.Type)
		if !cli.HasFlag(a, "force") && existing[hash] {
			out.SkippedExisting++
			out.Items = append(out.Items, importItem{
				ModelID: c.ModelID, Type: typ, InfoHashV1: hash, Status: "skipped-existing",
			})
			continue
		}
		input := modelPublishInputFromCandidate(c)
		if cli.HasFlag(a, "with-health") && c.UpstreamSeeders != nil {
			s := int64(*c.UpstreamSeeders)
			input.Seeders = &s
			l := int64(0)
			if c.UpstreamLeechers != nil {
				l = int64(*c.UpstreamLeechers)
			}
			input.Leechers = &l
		}
		event, err := nostr.CreateModelEvent(input, secret)
		if err != nil {
			out.Errors = append(out.Errors, importErrorOut{ModelID: c.ModelID, Error: err.Error()})
			continue
		}
		res, perr := pool.Publish(event)
		if perr != nil {
			out.Errors = append(out.Errors, importErrorOut{ModelID: c.ModelID, Error: perr.Error()})
			continue
		}
		if res.Accepted {
			out.Published++
			existing[hash] = true
			idx := len(out.Items)
			out.Items = append(out.Items, importItem{
				ModelID: c.ModelID, Type: typ, InfoHashV1: hash,
				EventID: event.ID, Status: "published",
			})
			if cli.HasFlag(a, "scrape") && len(input.Trackers) > 0 {
				publishedRecords = append(publishedRecords, publishedRecord{hash, input, idx})
			}
		} else {
			out.Items = append(out.Items, importItem{
				ModelID: c.ModelID, Type: typ, InfoHashV1: hash, Status: "rejected",
			})
		}
	}

	// Best-effort scrape of published swarms + kind-2005 reports (import.ts).
	if cli.HasFlag(a, "scrape") && len(publishedRecords) > 0 {
		targets := make([]scrape.SwarmTarget, 0, len(publishedRecords))
		for _, r := range publishedRecords {
			targets = append(targets, scrape.SwarmTarget{InfoHash: r.hash, Trackers: r.input.Trackers})
		}
		scrapeTimeout := timeoutMS
		if scrapeTimeout == 0 {
			scrapeTimeout = 6000
		}
		results := scrape.ScrapeSwarms(targets, scrape.Options{TimeoutMS: scrapeTimeout})
		for i, r := range results {
			if len(r.RespondedTrackers) == 0 {
				continue
			}
			rec := publishedRecords[i]
			ev, err := buildSwarmHealthEvent(rec.hash, rec.input.InfoHashV2Hex, rec.input.ModelID, r.Seeders, r.Leechers, r.Completed, r.RespondedTrackers, secret)
			if err != nil {
				continue
			}
			hres, err := pool.Publish(ev)
			if err == nil && hres.Accepted {
				out.ScrapedPublished++
				s := r.Seeders
				out.Items[rec.itemIndex].ScrapedSeeders = &s
			}
		}
	}

	out.OK = len(out.Errors) == 0
	code := 0
	if !out.OK {
		code = 1
	}
	return code, writeJSON(os.Stdout, out)
}
