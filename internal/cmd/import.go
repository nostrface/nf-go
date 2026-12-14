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

// runImport implements `nf import <openface|pirateface|6529>` (import.ts runImport):
// fetch catalog, filter, publish kind-2003 events, optionally scrape + publish
// kind-2005 swarm-health reports; or enrich existing events with 6529 IPFS CIDs.
func runImport(a *cli.ParsedArgs) (int, error) {
	source := ""
	if len(a.Positional) > 0 {
		source = a.Positional[0]
	}
	if source == "6529" {
		return runImport6529(a)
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

type import6529DryRunItem struct {
	ModelID       string `json:"modelId"`
	InfoHashV1    string `json:"infoHashV1"`
	IPFSCID       string `json:"ipfsCid"`
	PinName       string `json:"pinName"`
	MatchedBy     string `json:"matchedBy"`
	AlreadyTagged bool   `json:"alreadyTagged"`
}

type import6529DryRunOutput struct {
	OK          bool                   `json:"ok"`
	DryRun      bool                   `json:"dryRun"`
	Source      string                 `json:"source"`
	PinsScanned int                    `json:"pinsScanned"`
	Matched     int                    `json:"matched"`
	Items       []import6529DryRunItem `json:"items"`
}

type import6529Item struct {
	ModelID    string `json:"modelId"`
	InfoHashV1 string `json:"infoHashV1"`
	IPFSCID    string `json:"ipfsCid"`
	MatchedBy  string `json:"matchedBy,omitempty"`
	EventID    string `json:"eventId,omitempty"`
	Status     string `json:"status"`
}

type import6529Output struct {
	OK              bool             `json:"ok"`
	Source          string           `json:"source"`
	PinsScanned     int              `json:"pinsScanned"`
	Matched         int              `json:"matched"`
	Published       int              `json:"published"`
	SkippedExisting int              `json:"skippedExisting"`
	Errors          []importErrorOut `json:"errors"`
	Items           []import6529Item `json:"items"`
}

func runImport6529(a *cli.ParsedArgs) (int, error) {
	relays := resolveRelays(a)
	if len(relays) == 0 {
		return 0, fmt.Errorf("import 6529: --relays ws://... or NF_RELAYS env is required")
	}
	dryRun := cli.HasFlag(a, "dry-run")
	nsec := cli.Flag(a, "nsec")
	if nsec == "" {
		nsec = envNsec()
	}
	if !dryRun && nsec == "" {
		return 0, fmt.Errorf("import 6529: --nsec nsec1... or NF_NSEC env is required (or pass --dry-run)")
	}

	limit := 300
	if v := cli.Flag(a, "limit"); v != "" {
		if n, err := strconv.Atoi(v); err == nil && n > 0 {
			limit = n
		}
	} else if v := cli.Flag(a, "top"); v != "" {
		if n, err := strconv.Atoi(v); err == nil && n > 0 {
			limit = n
		}
	}
	timeoutMS := timeoutFlagMS(a, 0)
	timeout := time.Duration(timeoutMS) * time.Millisecond
	if timeout <= 0 {
		timeout = catalog.DefaultTimeout
	}

	pins, err := catalog.Fetch6529Pins(catalog.SixtyFive29Options{
		BaseURL: cli.Flag(a, "url"),
		File:    cli.Flag(a, "file"),
		Limit:   limit,
		Timeout: timeout,
	})
	if err != nil {
		return 0, err
	}

	pool := nostr.NewRelayPool(relays, 25000)
	if err := pool.Connect(); err != nil {
		return 0, err
	}
	defer pool.Close()

	rawEvents, err := pool.Query(map[string]any{"kinds": []int{nostr.ModelEventKind}, "limit": 5000})
	if err != nil {
		return 0, err
	}
	parsed := make([]*nostr.ParsedModelEvent, 0, len(rawEvents))
	for _, raw := range rawEvents {
		if p, perr := nostr.ParseModelEvent(raw); perr == nil {
			parsed = append(parsed, p)
		}
	}

	matches := catalog.Match6529Pins(pins, parsed)

	if dryRun {
		items := make([]import6529DryRunItem, 0, len(matches))
		for _, m := range matches {
			items = append(items, import6529DryRunItem{
				ModelID:       m.Event.ModelID,
				InfoHashV1:    m.Event.InfoHashHex,
				IPFSCID:       m.Pin.FilesCID,
				PinName:       m.Pin.Name,
				MatchedBy:     m.MatchedBy,
				AlreadyTagged: containsStr(m.Event.IPFSCIDs, m.Pin.FilesCID),
			})
		}
		return 0, writeJSON(os.Stdout, import6529DryRunOutput{
			OK:          true,
			DryRun:      true,
			Source:      "6529",
			PinsScanned: len(pins),
			Matched:     len(matches),
			Items:       items,
		})
	}

	secret, err := nostr.DecodeSecretKey(nsec)
	if err != nil {
		return 0, err
	}
	force := cli.HasFlag(a, "force")
	out := import6529Output{
		OK:          true,
		Source:      "6529",
		PinsScanned: len(pins),
		Matched:     len(matches),
		Errors:      []importErrorOut{},
		Items:       []import6529Item{},
	}

	for _, m := range matches {
		ev := m.Event
		pin := m.Pin
		if !force && containsStr(ev.IPFSCIDs, pin.FilesCID) {
			out.SkippedExisting++
			out.Items = append(out.Items, import6529Item{
				ModelID: ev.ModelID, InfoHashV1: ev.InfoHashHex, IPFSCID: pin.FilesCID, Status: "skipped-existing",
			})
			continue
		}
		var webSeeds, flatWebSeeds []string
		for _, w := range ev.WebSeedEntries {
			if w.Flat {
				flatWebSeeds = append(flatWebSeeds, w.URL)
			} else {
				webSeeds = append(webSeeds, w.URL)
			}
		}
		files := make([]nostr.ModelFile, 0, len(ev.Files))
		for _, f := range ev.Files {
			files = append(files, nostr.ModelFile{
				Name: f.Name, Size: f.Size, SHA256: f.SHA256, PiecesRoot: f.PiecesRoot,
			})
		}
		totalSize := ev.TotalSize
		createdAt := time.Now().Unix()
		if ev.Event.CreatedAt+1 > createdAt {
			createdAt = ev.Event.CreatedAt + 1
		}
		ipfsCIDs := dedupeStrings(append(append([]string(nil), ev.IPFSCIDs...), pin.FilesCID))
		categories := dedupeStrings(append(append([]string(nil), ev.Categories...), "ipfs-6529"))

		updated, err := nostr.CreateModelEvent(nostr.ModelPublishInput{
			Title:         ev.Title,
			ModelID:       ev.ModelID,
			InfoHashHex:   ev.InfoHashHex,
			InfoHashV2Hex: ev.InfoHashV2,
			Type:          ev.Type,
			Revision:      ev.Revision,
			Upstream:      ev.Upstream,
			Formats:       ev.Formats,
			TotalSize:     &totalSize,
			Trackers:      ev.Trackers,
			License:       ev.License,
			Architecture:  ev.Architecture,
			Quantization:  ev.Quantization,
			Params:        ev.Params,
			Files:         files,
			WebSeeds:      webSeeds,
			FlatWebSeeds:  flatWebSeeds,
			IPFSCIDs:      ipfsCIDs,
			Categories:    categories,
			Description:   ev.Description,
			CreatedAt:     &createdAt,
		}, secret)
		if err != nil {
			out.Errors = append(out.Errors, importErrorOut{ModelID: ev.ModelID, Error: err.Error()})
			continue
		}
		res, perr := pool.Publish(updated)
		if perr != nil {
			out.Errors = append(out.Errors, importErrorOut{ModelID: ev.ModelID, Error: perr.Error()})
			continue
		}
		if res.Accepted {
			out.Published++
			out.Items = append(out.Items, import6529Item{
				ModelID: ev.ModelID, InfoHashV1: ev.InfoHashHex, IPFSCID: pin.FilesCID,
				MatchedBy: m.MatchedBy, EventID: updated.ID, Status: "enriched",
			})
		} else {
			out.Items = append(out.Items, import6529Item{
				ModelID: ev.ModelID, InfoHashV1: ev.InfoHashHex, IPFSCID: pin.FilesCID, Status: "rejected",
			})
		}
	}

	out.OK = len(out.Errors) == 0
	code := 0
	if !out.OK {
		code = 1
	}
	return code, writeJSON(os.Stdout, out)
}

func containsStr(slice []string, target string) bool {
	for _, s := range slice {
		if s == target {
			return true
		}
	}
	return false
}

func dedupeStrings(in []string) []string {
	seen := make(map[string]bool, len(in))
	out := make([]string, 0, len(in))
	for _, s := range in {
		if s == "" || seen[s] {
			continue
		}
		seen[s] = true
		out = append(out, s)
	}
	return out
}
