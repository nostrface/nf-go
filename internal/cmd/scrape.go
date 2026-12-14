package cmd

import (
	"encoding/hex"
	"fmt"
	"os"
	"strconv"
	"strings"
	"time"

	"github.com/nostrface/nf-go/internal/cli"
	"github.com/nostrface/nf-go/internal/nostr"
	"github.com/nostrface/nf-go/internal/scrape"
)

func init() { cli.Hooks["scrape"] = runScrape }

// kind-2005 tracker-scrape (packages/core/src/health.ts).
const (
	swarmHealthKind     = 2005
	trackerScrapeSource = "tracker-scrape"
)

// scrapeCountsOut is one tracker's reported counts (TS ScrapeCounts).
type scrapeCountsOut struct {
	Seeders   int64 `json:"seeders"`
	Leechers  int64 `json:"leechers"`
	Completed int64 `json:"completed"`
}

// scrapeTrackerOut is one per-tracker entry (TS SwarmScrapeResult.perTracker).
type scrapeTrackerOut struct {
	Tracker string           `json:"tracker"`
	OK      bool             `json:"ok"`
	Error   string           `json:"error,omitempty"`
	Counts  *scrapeCountsOut `json:"counts,omitempty"`
}

// scrapeResultOut is one scraped model's entry (TS scrape.ts results[]).
type scrapeResultOut struct {
	ModelID    string             `json:"modelId"`
	InfoHash   string             `json:"infoHash"`
	InfoHashV2 string             `json:"infoHashV2,omitempty"`
	Seeders    int64              `json:"seeders"`
	Leechers   int64              `json:"leechers"`
	Completed  int64              `json:"completed"`
	Health     string             `json:"health"`
	Known      bool               `json:"known"`
	Trackers   []scrapeTrackerOut `json:"trackers"`
}

type scrapePublishOut struct {
	Events   int      `json:"events"`
	Accepted int      `json:"accepted"`
	Rejected []string `json:"rejected,omitempty"`
	Skipped  int      `json:"skipped"`
	IDs      []string `json:"ids"`
}

type scrapeOutput struct {
	OK      bool              `json:"ok"`
	Count   int               `json:"count"`
	Results []scrapeResultOut `json:"results"`
	Publish any               `json:"publish,omitempty"`
}

// timeoutFlagMS parses --timeout (TS durationFlag) with a default.
func timeoutFlagMS(a *cli.ParsedArgs, def int) int {
	v := cli.Flag(a, "timeout")
	if v == "" || v == "true" {
		return def
	}
	ms, err := cli.ParseDuration(v)
	if err != nil {
		return def
	}
	return int(ms)
}

// latestPerModel keeps the newest v1-hash event per modelId (relay scrape.ts).
func latestPerModel(parsed []*nostr.ParsedModelEvent) []*nostr.ParsedModelEvent {
	best := map[string]*nostr.ParsedModelEvent{}
	var order []string
	for _, p := range parsed {
		if v1InfoHash(p.InfoHashHex) == "" {
			continue
		}
		cur, ok := best[p.ModelID]
		if !ok {
			best[p.ModelID] = p
			order = append(order, p.ModelID)
			continue
		}
		if p.Event.CreatedAt > cur.Event.CreatedAt {
			best[p.ModelID] = p
		}
	}
	out := make([]*nostr.ParsedModelEvent, 0, len(order))
	for _, id := range order {
		out = append(out, best[id])
	}
	return out
}

// buildSwarmHealthEvent builds a signed kind-2005 tracker-scrape event
// (packages/core/src/health.ts buildSwarmHealthTags + createSwarmHealthEvent).
func buildSwarmHealthEvent(infoHashHex, infoHashV2Hex, modelID string, seeders, leechers, completed int64, trackers []string, secret []byte) (*nostr.Event, error) {
	v1 := strings.ToLower(infoHashHex)
	if v1InfoHash(v1) == "" {
		return nil, fmt.Errorf("buildSwarmHealthEvent: invalid infohash %q", infoHashHex)
	}
	tags := [][]string{{"x", v1}}
	if v2 := strings.ToLower(infoHashV2Hex); v2HexRe.MatchString(v2) {
		tags = append(tags, []string{"i", "btmh:1220" + v2})
	}
	if modelID != "" {
		tags = append(tags, []string{"t", modelID})
	}
	tags = append(tags,
		[]string{"source", trackerScrapeSource},
		[]string{"seeders", strconv.FormatInt(seeders, 10)},
		[]string{"leechers", strconv.FormatInt(leechers, 10)},
		[]string{"completed", strconv.FormatInt(completed, 10)},
	)
	for _, t := range trackers {
		if t != "" {
			tags = append(tags, []string{"tracker", t})
		}
	}
	pub, err := nostr.PublicKey(secret)
	if err != nil {
		return nil, err
	}
	pubHex := strings.ToLower(hex.EncodeToString(pub))
	return nostr.SignEvent(nostr.EventTemplate{
		Kind:      swarmHealthKind,
		CreatedAt: time.Now().Unix(),
		Tags:      tags,
		Content:   "",
	}, pubHex, secret)
}

// runScrape implements `ow scrape <org/model> | --all` (apps/cli/src/scrape.ts):
// resolve kind-2003 events, BEP-15/BEP-48 tracker scrape, classify health,
// optionally publish kind-2005 tracker-scrape events.
func runScrape(a *cli.ParsedArgs) (int, error) {
	all := cli.HasFlag(a, "all")
	modelID := ""
	if len(a.Positional) > 0 {
		modelID = a.Positional[0]
	}
	if !all && modelID == "" {
		return 0, fmt.Errorf("scrape: <org/model> or --all is required")
	}
	relays := resolveRelays(a)
	if len(relays) == 0 {
		return 0, fmt.Errorf("scrape: no relays configured (use --relay or --relays)")
	}

	var secret []byte
	if cli.HasFlag(a, "publish") {
		nsec := cli.Flag(a, "nsec")
		if nsec == "" {
			nsec = envNsec()
		}
		var err error
		secret, err = nostr.DecodeSecretKey(nsec)
		if err != nil {
			return 0, err
		}
	}

	var models []*nostr.ParsedModelEvent
	if all {
		events, err := queryModelEvents(relays, map[string]any{"kinds": []int{nostr.ModelEventKind}})
		if err != nil {
			return 0, err
		}
		allow := map[string]bool{}
		hasAllow := false
		if authors := trustedAuthors(a); len(authors) > 0 {
			hasAllow = true
			for _, x := range authors {
				h, err := normalizePubkey(x)
				if err != nil {
					return 0, err
				}
				allow[h] = true
			}
		}
		for _, p := range events {
			if hasAllow && !allow[strings.ToLower(p.Event.Pubkey)] {
				continue
			}
			models = append(models, p)
		}
		models = latestPerModel(models)
	} else {
		selected, _, err := resolveModelEvent(relays, modelID, cli.Flag(a, "revision"), trustedAuthors(a))
		if err != nil {
			return 0, err
		}
		if selected != nil {
			models = append(models, selected)
		}
	}
	if len(models) == 0 {
		msg := "no kind-2003 events found"
		if modelID != "" {
			msg += " for " + modelID
		}
		return 1, writeJSONCompact(os.Stdout, jsonError{OK: false, Error: msg})
	}
	// v1-hash events only (TS scrape.ts filters before scraping).
	var valid []*nostr.ParsedModelEvent
	for _, m := range models {
		if v1InfoHash(m.InfoHashHex) != "" {
			valid = append(valid, m)
		}
	}
	models = valid

	// Trackers: event trackers + extras, deduped; fallback defaults when empty
	// (relay scrape.ts scrapeModels).
	extra := cli.FlagAll(a, "tracker")
	var fallback []string
	if !cli.HasFlag(a, "no-default-trackers") {
		fallback = defaultTrackers
	}
	targets := make([]scrape.SwarmTarget, 0, len(models))
	for _, m := range models {
		seen := map[string]bool{}
		var trackers []string
		for _, t := range append(append([]string{}, m.Trackers...), extra...) {
			s := strings.TrimSpace(t)
			if s == "" || seen[s] {
				continue
			}
			seen[s] = true
			trackers = append(trackers, s)
		}
		if len(trackers) == 0 {
			trackers = fallback
		}
		targets = append(targets, scrape.SwarmTarget{
			InfoHash: strings.ToLower(m.InfoHashHex),
			Trackers: trackers,
		})
	}

	results := scrape.ScrapeSwarms(targets, scrape.Options{TimeoutMS: timeoutFlagMS(a, 8000)})

	out := scrapeOutput{OK: true, Count: len(results)}
	out.Results = make([]scrapeResultOut, 0, len(results))
	for i, r := range results {
		m := models[i]
		item := scrapeResultOut{
			ModelID:   m.ModelID,
			InfoHash:  r.InfoHash,
			Seeders:   r.Seeders,
			Leechers:  r.Leechers,
			Completed: r.Completed,
			Health:    r.Health,
			Known:     len(r.RespondedTrackers) > 0,
			Trackers:  make([]scrapeTrackerOut, 0, len(r.PerTracker)),
		}
		if v2 := strings.ToLower(m.InfoHashV2); v2HexRe.MatchString(v2) {
			item.InfoHashV2 = v2
		}
		for _, pt := range r.PerTracker {
			t := scrapeTrackerOut{Tracker: pt.Tracker, OK: pt.OK}
			if pt.OK {
				if pt.Counts != nil {
					t.Counts = &scrapeCountsOut{Seeders: pt.Counts.Seeders, Leechers: pt.Counts.Leechers, Completed: pt.Counts.Completed}
				}
			} else {
				t.Error = pt.Error
			}
			item.Trackers = append(item.Trackers, t)
		}
		out.Results = append(out.Results, item)
	}

	if secret != nil {
		var events []*nostr.Event
		for i, r := range results {
			// all-trackers-down ⇒ unknown, not published (health.ts)
			if len(r.RespondedTrackers) == 0 {
				continue
			}
			m := models[i]
			ev, err := buildSwarmHealthEvent(m.InfoHashHex, m.InfoHashV2, m.ModelID, r.Seeders, r.Leechers, r.Completed, r.RespondedTrackers, secret)
			if err != nil {
				return 0, err
			}
			events = append(events, ev)
		}
		pool := nostr.NewRelayPool(relays, nostr.DefaultTimeoutMs)
		if err := pool.Connect(); err != nil {
			return 0, err
		}
		pub := scrapePublishOut{Events: len(events), Skipped: len(results) - len(events), IDs: []string{}}
		for _, ev := range events {
			res, err := pool.Publish(ev)
			if err == nil && res.Accepted {
				pub.Accepted++
			} else {
				pub.Rejected = append(pub.Rejected, ev.ID)
			}
			pub.IDs = append(pub.IDs, ev.ID)
		}
		pool.Close()
		out.Publish = pub
	}

	return 0, writeJSON(os.Stdout, out)
}
