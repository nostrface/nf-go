// Package scrape implements the tracker scrape client used by `ow scrape`
// and the relay's --scrape-interval loop (Go port of server/relay/src/scrape.ts,
// spec §4.6): dependency-free BEP-15 (UDP) + BEP-48 (HTTP) scrape,
// max-aggregated across trackers.
package scrape

import (
	"fmt"
	"net"
	"regexp"
	"strconv"
	"strings"
)

// Counts is the swarm statistics one tracker reported for one infohash.
type Counts struct {
	Seeders   int64
	Leechers  int64
	Completed int64
}

// TrackerScrape is the result of scraping one tracker; never an error.
type TrackerScrape struct {
	Tracker string
	OK      bool
	Error   string
	// Counts maps v1 infohash hex (lowercase) → counts, only hashes the
	// tracker reported.
	Counts map[string]Counts
}

// Options controls scrape behavior.
type Options struct {
	// TimeoutMS is the per-tracker timeout (default 8000 ms).
	TimeoutMS int
	// ScrapeFn overrides the per-tracker scrape (tests).
	ScrapeFn func(tracker string, infoHashes []string) (*TrackerScrape, error)
	// Dial overrides the UDP dialer (tests); default net.DialTimeout.
	Dial func(network, address string) (net.Conn, error)
}

const defaultTimeoutMS = 8000

var hex40RE = regexp.MustCompile(`^[0-9a-f]{40}$`)

// BEP-15 caps a scrape at ~74 hashes per packet.
const udpScrapeBatch = 70

// HTTP (BEP-48) scrape batches.
const httpScrapeBatch = 50

func normHashes(infoHashes []string) ([]string, error) {
	seen := map[string]bool{}
	out := []string{}
	for _, h := range infoHashes {
		l := strings.ToLower(h)
		if !seen[l] {
			seen[l] = true
			out = append(out, l)
		}
	}
	for _, h := range out {
		if !hex40RE.MatchString(h) {
			return nil, fmt.Errorf("scrape: invalid v1 infohash %q", h)
		}
	}
	return out, nil
}

func chunkStrings(arr []string, n int) [][]string {
	var out [][]string
	for i := 0; i < len(arr); i += n {
		end := i + n
		if end > len(arr) {
			end = len(arr)
		}
		out = append(out, arr[i:end])
	}
	return out
}

// HTTPScrapeURL converts an announce URL to its scrape URL (BEP-48
// convention), or "" if the announce path is not recognized.
func HTTPScrapeURL(announce string) string {
	u, err := parseURL(announce)
	if err != nil {
		return ""
	}
	i := strings.LastIndex(u.Path, "/")
	last := u.Path[i+1:]
	if !strings.HasPrefix(last, "announce") {
		return ""
	}
	u.Path = u.Path[:i+1] + "scrape" + last[len("announce"):]
	return u.String()
}

// ScrapeTracker scrapes one tracker for many v1 infohashes. Never returns
// an error: failures land in TrackerScrape.Error.
func ScrapeTracker(tracker string, infoHashes []string, opts Options) *TrackerScrape {
	hashes, err := normHashes(infoHashes)
	if err != nil {
		return &TrackerScrape{Tracker: tracker, OK: false, Error: err.Error(), Counts: map[string]Counts{}}
	}
	if len(hashes) == 0 {
		return &TrackerScrape{Tracker: tracker, OK: true, Counts: map[string]Counts{}}
	}
	proto := schemeOf(tracker)
	if opts.ScrapeFn != nil && proto != "" {
		res, err := opts.ScrapeFn(tracker, hashes)
		if err != nil {
			return &TrackerScrape{Tracker: tracker, OK: false, Error: err.Error(), Counts: map[string]Counts{}}
		}
		return res
	}
	switch proto {
	case "udp":
		return scrapeUDP(tracker, hashes, opts)
	case "http", "https":
		return scrapeHTTP(tracker, hashes, opts)
	default:
		return &TrackerScrape{Tracker: tracker, OK: false,
			Error:  fmt.Sprintf("unsupported tracker protocol %s:// (only udp/http scrape)", proto),
			Counts: map[string]Counts{}}
	}
}

// SwarmTarget is one infohash plus the trackers announcing it.
type SwarmTarget struct {
	InfoHash string
	Trackers []string
}

// PerTracker is the outcome of one tracker against one infohash.
type PerTracker struct {
	Tracker string
	OK      bool
	Error   string
	Counts  *Counts
}

// SwarmResult aggregates the per-tracker scrape of one infohash.
type SwarmResult struct {
	InfoHash string
	Counts
	Health string
	// RespondedTrackers are the trackers that answered for this infohash.
	RespondedTrackers []string
	PerTracker        []PerTracker
}

// ScrapeSwarms scrapes every target against its trackers (each tracker
// contacted once with all of its hashes) and aggregates per infohash as the
// MAX across trackers (swarms overlap, so summing double-counts).
func ScrapeSwarms(targets []SwarmTarget, opts Options) []SwarmResult {
	// group hashes per tracker
	byTracker := map[string][]string{}
	for _, t := range targets {
		h := strings.ToLower(t.InfoHash)
		for _, tr := range t.Trackers {
			byTracker[tr] = append(byTracker[tr], h)
		}
	}
	// dedupe hashes per tracker
	for tr, hashes := range byTracker {
		seen := map[string]bool{}
		out := []string{}
		for _, h := range hashes {
			if !seen[h] {
				seen[h] = true
				out = append(out, h)
			}
		}
		byTracker[tr] = out
	}

	scrapes := map[string]*TrackerScrape{}
	for tr, hashes := range byTracker {
		res := ScrapeTracker(tr, hashes, opts)
		scrapes[tr] = res
	}

	results := make([]SwarmResult, 0, len(targets))
	for _, t := range targets {
		h := strings.ToLower(t.InfoHash)
		agg := Counts{}
		var perTracker []PerTracker
		responded := []string{}
		seenTracker := map[string]bool{}
		for _, tr := range t.Trackers {
			if seenTracker[tr] {
				continue
			}
			seenTracker[tr] = true
			s, ok := scrapes[tr]
			if !ok {
				continue
			}
			if s.OK {
				if c, found := s.Counts[h]; found {
					responded = append(responded, tr)
					if c.Seeders > agg.Seeders {
						agg.Seeders = c.Seeders
					}
					if c.Leechers > agg.Leechers {
						agg.Leechers = c.Leechers
					}
					if c.Completed > agg.Completed {
						agg.Completed = c.Completed
					}
					cc := c
					perTracker = append(perTracker, PerTracker{Tracker: tr, OK: true, Counts: &cc})
					continue
				}
				perTracker = append(perTracker, PerTracker{
					Tracker: tr, OK: false, Error: "infohash not reported by tracker",
				})
			} else {
				perTracker = append(perTracker, PerTracker{Tracker: tr, OK: false, Error: s.Error})
			}
		}
		results = append(results, SwarmResult{
			InfoHash:          h,
			Counts:            agg,
			Health:            ClassifyHealth(agg.Seeders),
			RespondedTrackers: responded,
			PerTracker:        perTracker,
		})
	}
	return results
}

// ParseDuration converts "90s" | "15m" | "1h30m" | "2d" | "5000ms" | plain
// seconds to milliseconds.
func ParseDuration(s string) (int64, error) {
	str := strings.ToLower(strings.TrimSpace(s))
	if plainNumRE.MatchString(str) {
		f, _ := strconv.ParseFloat(str, 64)
		return int64(round(f * 1000)), nil
	}
	unit := map[string]int64{
		"ms": 1, "s": 1000, "m": 60_000, "h": 3_600_000, "d": 86_400_000,
	}
	var total float64
	var consumed int
	for _, m := range durRE.FindAllStringSubmatch(str, -1) {
		f, err := strconv.ParseFloat(m[1], 64)
		if err != nil {
			return 0, fmt.Errorf("invalid duration %q (examples: 90s, 15m, 1h30m)", s)
		}
		total += f * float64(unit[m[2]])
		consumed += len(m[0])
	}
	if consumed != len(str) || consumed == 0 {
		return 0, fmt.Errorf("invalid duration %q (examples: 90s, 15m, 1h30m)", s)
	}
	return int64(round(total)), nil
}

func round(f float64) float64 {
	if f < 0 {
		return float64(int64(f - 0.5))
	}
	return float64(int64(f + 0.5))
}

var plainNumRE = regexp.MustCompile(`^\d+(\.\d+)?$`)

var durRE = regexp.MustCompile(`(\d+(?:\.\d+)?)(ms|s|m|h|d)`)
