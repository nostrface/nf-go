package scrape

import (
	"encoding/hex"
	"fmt"
	"io"
	"net/http"
	"strings"
	"time"
)

// percentEncodeBinary percent-encodes raw bytes for a query string
// (info_hash=…): unreserved [A-Za-z0-9.\-_~] pass through.
func percentEncodeBinary(b []byte) string {
	var sb strings.Builder
	for _, c := range b {
		if (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') ||
			c == '.' || c == '-' || c == '_' || c == '~' {
			sb.WriteByte(c)
		} else {
			fmt.Fprintf(&sb, "%%%02X", c)
		}
	}
	return sb.String()
}

func failTracker(tracker, msg string) *TrackerScrape {
	return &TrackerScrape{Tracker: tracker, OK: false, Error: msg, Counts: map[string]Counts{}}
}

// scrapeHTTP scrapes an HTTP(S) announce URL via BEP-48 in batches of 50.
func scrapeHTTP(announce string, hashes []string, opts Options) *TrackerScrape {
	base := HTTPScrapeURL(announce)
	if base == "" {
		return failTracker(announce, "tracker does not support scrape (announce path)")
	}
	client := &http.Client{Timeout: time.Duration(timeoutOr(opts)) * time.Millisecond}
	out := map[string]Counts{}
	for _, batch := range chunkStrings(hashes, httpScrapeBatch) {
		q := make([]string, 0, len(batch))
		for _, h := range batch {
			raw, err := hex.DecodeString(h)
			if err != nil {
				return failTracker(announce, "scrape: invalid v1 infohash "+h)
			}
			q = append(q, "info_hash="+percentEncodeBinary(raw))
		}
		sep := "?"
		if strings.Contains(base, "?") {
			sep = "&"
		}
		req, err := http.NewRequest(http.MethodGet, base+sep+strings.Join(q, "&"), nil)
		if err != nil {
			return failTracker(announce, "scrape: "+err.Error())
		}
		res, err := client.Do(req)
		if err != nil {
			return failTracker(announce, "scrape: "+err.Error())
		}
		if res.StatusCode < 200 || res.StatusCode > 299 {
			res.Body.Close()
			return failTracker(announce, fmt.Sprintf("HTTP %d", res.StatusCode))
		}
		body, err := io.ReadAll(res.Body)
		res.Body.Close()
		if err != nil {
			return failTracker(announce, "scrape: "+err.Error())
		}
		val, err := Bdecode(body)
		if err != nil {
			return failTracker(announce, "scrape: "+err.Error())
		}
		dict, ok := val.(map[string]BValue)
		if !ok {
			return failTracker(announce, "scrape: response is not a dict")
		}
		if failure, ok := dict["failure reason"]; ok {
			if s, ok := failure.([]byte); ok {
				return failTracker(announce, "tracker: "+string(s))
			}
		}
		files, ok := dict["files"].(map[string]BValue)
		if !ok {
			return failTracker(announce, "scrape: missing files dict")
		}
		wanted := map[string]bool{}
		for _, h := range batch {
			wanted[h] = true
		}
		for k, v := range files {
			vdict, ok := v.(map[string]BValue)
			if !ok {
				continue
			}
			hexk := hex.EncodeToString([]byte(k))
			if !wanted[hexk] {
				// some trackers (incl. the bittorrent-tracker server) UTF-8-encode
				// the binary 20-byte keys; undo that
				if undone := utf8Undone(k); wanted[undone] {
					hexk = undone
				} else if len(batch) == 1 && len(files) == 1 {
					hexk = batch[0]
				} else {
					continue
				}
			}
			out[hexk] = Counts{
				Seeders:   bnum(vdict["complete"]),
				Leechers:  bnum(vdict["incomplete"]),
				Completed: bnum(vdict["downloaded"]),
			}
		}
	}
	return &TrackerScrape{Tracker: announce, OK: true, Counts: out}
}

// utf8Undone reverses a tracker that UTF-8-encoded the binary 20-byte key:
// interpret the raw bytes as UTF-8 code points, keep the low byte of each.
func utf8Undone(k string) string {
	r := make([]byte, 0, len(k))
	for _, c := range k {
		r = append(r, byte(uint32(c)&0xFF))
	}
	return hex.EncodeToString(r)
}

func timeoutOr(opts Options) int {
	if opts.TimeoutMS > 0 {
		return opts.TimeoutMS
	}
	return defaultTimeoutMS
}
