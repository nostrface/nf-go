package catalog

import (
	"encoding/json"
	"fmt"
	"net/http"
	"net/url"
	"os"
	"regexp"
	"strings"
	"sync"
	"time"

	"github.com/nostrface/nf-go/internal/cli"
	"github.com/nostrface/nf-go/internal/nostr"
)

// Pin6529Record represents one verified 6529-Collections/6529-ai IPFS pin
// manifest (apps/cli/src/import.ts Pin6529Record).
type Pin6529Record struct {
	Name        string   `json:"name"`
	FilesCID    string   `json:"filesCid"`
	HFRepo      string   `json:"hfRepo,omitempty"`
	HFRevision  string   `json:"hfRevision,omitempty"`
	FileSHA256s []string `json:"fileSha256s"`
	TotalBytes  int64    `json:"totalBytes"`
}

// Pin6529Match pairs a Nostr kind-2003 event with a verified 6529 IPFS pin.
type Pin6529Match struct {
	Event     *nostr.ParsedModelEvent
	Pin       Pin6529Record
	MatchedBy string // "repo+revision" | "sha256"
}

// SixtyFive29Options configures Fetch6529Pins.
type SixtyFive29Options struct {
	BaseURL string
	File    string
	Limit   int
	Timeout time.Duration
	Client  *http.Client
}

// WeightFileRE matches model weight shard filenames (excluding small config/tokenizer JSONs).
var WeightFileRE = regexp.MustCompile(`(?i)\.(safetensors|gguf|bin|pt|pth|onnx|msgpack|h5|parquet)$`)

// Parse6529Manifest extracts repo/revision and weight-shard SHA-256s from a
// 6529-ai pin manifest JSON object (apps/cli/src/import.ts parse6529Manifest).
func Parse6529Manifest(name, filesCID string, raw map[string]any, totalBytes int64) *Pin6529Record {
	cleanCID := strings.TrimSpace(filesCID)
	if !nostr.IsValidIPFSCID(cleanCID) {
		return nil
	}
	rawFiles, _ := raw["files"].([]any)
	var hfRepo, hfRevision string
	shaSeen := map[string]bool{}
	var shas []string
	var bytesSum int64

	for _, item := range rawFiles {
		f, ok := item.(map[string]any)
		if !ok {
			continue
		}
		if b, ok := asInt64(f["bytes"]); ok && b > 0 {
			bytesSum += b
		}
		fpath, _ := f["path"].(string)
		role, _ := f["role"].(string)
		isWeight := role == "weights" || WeightFileRE.MatchString(fpath)
		if isWeight {
			if sha, ok := f["sha256"].(string); ok && isHex64(sha) {
				lower := strings.ToLower(sha)
				if !shaSeen[lower] {
					shaSeen[lower] = true
					shas = append(shas, lower)
				}
			}
		}
		if src, ok := f["source"].(map[string]any); ok {
			if repo, ok := src["repo"].(string); ok && strings.Contains(repo, "/") {
				// Prefer weights file's source repo over README model-card source.
				if role == "weights" || hfRepo == "" {
					hfRepo = repo
					if rev, ok := src["revision"].(string); ok && strings.TrimSpace(rev) != "" {
						hfRevision = strings.TrimSpace(rev)
					}
				}
			}
		}
	}

	tot := totalBytes
	if tot <= 0 {
		tot = bytesSum
	}
	return &Pin6529Record{
		Name:        name,
		FilesCID:    cleanCID,
		HFRepo:      hfRepo,
		HFRevision:  hfRevision,
		FileSHA256s: shas,
		TotalBytes:  tot,
	}
}

func asInt64(v any) (int64, bool) {
	switch n := v.(type) {
	case float64:
		return int64(n), true
	case int64:
		return n, true
	case int:
		return int64(n), true
	case json.Number:
		i, err := n.Int64()
		return i, err == nil
	default:
		return 0, false
	}
}

type index6529Entry struct {
	Name       string `json:"name"`
	FilesCID   string `json:"filesCid"`
	TotalBytes int64  `json:"totalBytes"`
}

type index6529Doc struct {
	Models    []index6529Entry          `json:"models"`
	Manifests map[string]map[string]any `json:"manifests,omitempty"`
}

// Fetch6529Pins loads the 6529-ai pin index and per-model manifests (or a local
// fixture file when opts.File is set).
func Fetch6529Pins(opts SixtyFive29Options) ([]Pin6529Record, error) {
	limit := opts.Limit
	if limit <= 0 {
		limit = 300
	}

	if opts.File != "" {
		raw, err := os.ReadFile(opts.File)
		if err != nil {
			return nil, err
		}
		var doc index6529Doc
		if err := json.Unmarshal(raw, &doc); err != nil {
			return nil, err
		}
		var out []Pin6529Record
		for _, m := range doc.Models {
			if len(out) >= limit {
				break
			}
			if m.Name == "" || !nostr.IsValidIPFSCID(m.FilesCID) {
				continue
			}
			manifest := doc.Manifests[m.Name]
			if manifest == nil {
				manifest = map[string]any{}
			}
			if rec := Parse6529Manifest(m.Name, m.FilesCID, manifest, m.TotalBytes); rec != nil {
				out = append(out, *rec)
			}
		}
		return out, nil
	}

	base := strings.TrimRight(opts.BaseURL, "/")
	if base == "" {
		base = SixtyFive29RegistryBase
	}
	timeout := opts.Timeout
	if timeout <= 0 {
		timeout = DefaultTimeout
	}
	client := opts.Client
	if client == nil {
		client = &http.Client{Timeout: timeout}
	}

	idxBody, err := fetch6529JSON(client, base+"/index.json")
	if err != nil {
		return nil, err
	}
	var doc index6529Doc
	if err := json.Unmarshal(idxBody, &doc); err != nil {
		return nil, fmt.Errorf("6529 index parse: %w", err)
	}

	entries := make([]index6529Entry, 0, len(doc.Models))
	for _, m := range doc.Models {
		if m.Name != "" && nostr.IsValidIPFSCID(m.FilesCID) {
			entries = append(entries, m)
			if len(entries) >= limit {
				break
			}
		}
	}
	if len(entries) == 0 {
		return nil, nil
	}

	// Fetch manifests with bounded concurrency (8), preserving deterministic order.
	results := make([]*Pin6529Record, len(entries))
	const concurrency = 8
	sem := make(chan struct{}, concurrency)
	var wg sync.WaitGroup
	for i, e := range entries {
		wg.Add(1)
		go func(idx int, ent index6529Entry) {
			defer wg.Done()
			sem <- struct{}{}
			defer func() { <-sem }()
			u := base + "/manifests/" + url.PathEscape(ent.Name) + ".json"
			b, err := fetch6529JSON(client, u)
			if err != nil {
				return
			}
			var raw map[string]any
			if err := json.Unmarshal(b, &raw); err != nil {
				return
			}
			results[idx] = Parse6529Manifest(ent.Name, ent.FilesCID, raw, ent.TotalBytes)
		}(i, e)
	}
	wg.Wait()

	out := make([]Pin6529Record, 0, len(results))
	for _, r := range results {
		if r != nil {
			out = append(out, *r)
		}
	}
	return out, nil
}

func fetch6529JSON(client *http.Client, targetURL string) ([]byte, error) {
	req, err := http.NewRequest(http.MethodGet, targetURL, nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("Accept", "application/json")
	req.Header.Set("User-Agent", cli.UserAgent())
	resp, err := client.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return nil, fmt.Errorf("6529 HTTP %d for %s", resp.StatusCode, targetURL)
	}
	var buf strings.Builder
	tmp := make([]byte, 32*1024)
	for {
		n, rerr := resp.Body.Read(tmp)
		if n > 0 {
			buf.Write(tmp[:n])
		}
		if rerr != nil {
			if rerr.Error() == "EOF" {
				break
			}
			return nil, rerr
		}
	}
	return []byte(buf.String()), nil
}

// Match6529Pins strictly matches 6529 IPFS pins against signed kind-2003 events
// using either:
//  1. exact (repoId + revision) equality, OR
//  2. full weight-shard SHA-256 coverage (every >=1 MiB weight shard in the
//     kind-2003 event must be present in the 6529 pin's weight SHA-256 set),
//
// preventing false positives from shared tokenizer.json or a single shared shard.
func Match6529Pins(pins []Pin6529Record, events []*nostr.ParsedModelEvent) []Pin6529Match {
	latestByHash := map[string]*nostr.ParsedModelEvent{}
	hashOrder := make([]string, 0, len(events))
	for _, ev := range events {
		if ev == nil || ev.Event == nil {
			continue
		}
		k := strings.ToLower(ev.InfoHashHex)
		prev, ok := latestByHash[k]
		if !ok {
			hashOrder = append(hashOrder, k)
			latestByHash[k] = ev
		} else if ev.Event.CreatedAt > prev.Event.CreatedAt {
			latestByHash[k] = ev
		}
	}

	byRepoRev := map[string][]*nostr.ParsedModelEvent{}
	weightShasByEvent := map[string][]string{}
	byFirstWeightSha := map[string][]*nostr.ParsedModelEvent{}

	for _, k := range hashOrder {
		ev := latestByHash[k]
		if ev.Revision != "" {
			key := strings.ToLower(ev.ModelID) + "@" + strings.ToLower(ev.Revision)
			byRepoRev[key] = append(byRepoRev[key], ev)
		}
		var wShas []string
		for _, f := range ev.Files {
			if f.SHA256 != "" && f.Size >= 1024*1024 && WeightFileRE.MatchString(f.Name) {
				wShas = append(wShas, strings.ToLower(f.SHA256))
			}
		}
		if len(wShas) > 0 {
			weightShasByEvent[ev.InfoHashHex] = wShas
			byFirstWeightSha[wShas[0]] = append(byFirstWeightSha[wShas[0]], ev)
		}
	}

	var matches []Pin6529Match
	seenPair := map[string]bool{}
	for _, pin := range pins {
		if pin.HFRepo != "" && pin.HFRevision != "" {
			key := strings.ToLower(pin.HFRepo) + "@" + strings.ToLower(pin.HFRevision)
			for _, ev := range byRepoRev[key] {
				pk := ev.InfoHashHex + ":" + pin.FilesCID
				if !seenPair[pk] {
					seenPair[pk] = true
					matches = append(matches, Pin6529Match{
						Event:     ev,
						Pin:       pin,
						MatchedBy: "repo+revision",
					})
				}
			}
		}
		pinShaSet := make(map[string]bool, len(pin.FileSHA256s))
		for _, sha := range pin.FileSHA256s {
			pinShaSet[strings.ToLower(sha)] = true
		}
		for _, sha := range pin.FileSHA256s {
			for _, ev := range byFirstWeightSha[strings.ToLower(sha)] {
				wShas := weightShasByEvent[ev.InfoHashHex]
				if len(wShas) == 0 {
					continue
				}
				allPresent := true
				for _, ws := range wShas {
					if !pinShaSet[ws] {
						allPresent = false
						break
					}
				}
				if !allPresent {
					continue
				}
				pk := ev.InfoHashHex + ":" + pin.FilesCID
				if !seenPair[pk] {
					seenPair[pk] = true
					matches = append(matches, Pin6529Match{
						Event:     ev,
						Pin:       pin,
						MatchedBy: "sha256",
					})
				}
			}
		}
	}
	return matches
}
