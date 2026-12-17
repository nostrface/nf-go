package cmd

import (
	"os"
	"sort"
	"strings"

	"github.com/nostrface/nf-go/internal/cli"
	"github.com/nostrface/nf-go/internal/nostr"
)

func init() { cli.Hooks["search"] = runSearch }

// searchFileOut is one file entry of a search hit (search.ts SearchHit.files).
type searchFileOut struct {
	Name       string `json:"name"`
	Size       int64  `json:"size"`
	SHA256     string `json:"sha256,omitempty"`
	PiecesRoot string `json:"piecesRoot,omitempty"`
}

// searchHit mirrors search.ts SearchHit.
type searchHit struct {
	Title        string          `json:"title"`
	ModelID      string          `json:"modelId"`
	License      string          `json:"license,omitempty"`
	Architecture string          `json:"architecture,omitempty"`
	Quantization string          `json:"quantization,omitempty"`
	Params       string          `json:"params,omitempty"`
	Type         nostr.ModelType `json:"type"`
	Revision     string          `json:"revision,omitempty"`
	Formats      []string        `json:"formats"`
	TotalSize    int64           `json:"totalSize"`
	InfoHash     string          `json:"infoHash"`
	InfoHashV2   string          `json:"infoHashV2,omitempty"`
	OAPContentID string          `json:"oapContentId,omitempty"`
	Files        []searchFileOut `json:"files"`
	WebSeeds     []string        `json:"webSeeds"`
	IPFSCIDs     []string        `json:"ipfsCids,omitempty"`
	Pubkey       string          `json:"pubkey"`
	CreatedAt    int64           `json:"created_at"`
}

type searchOutput struct {
	OK      bool        `json:"ok"`
	Query   string      `json:"query"`
	Count   int         `json:"count"`
	Results []searchHit `json:"results"`
}

// runSearch queries the relay pool for kind-2003 events and filters by
// name/org (every whitespace-separated token must match title or modelId).
func runSearch(a *cli.ParsedArgs) (int, error) {
	query := a.Positional[0]
	relays := resolveRelays(a)
	events, err := queryModelEvents(relays, map[string]any{
		"kinds": []int{nostr.ModelEventKind},
	})
	if err != nil {
		return 0, err
	}
	tokens := strings.Fields(strings.ToLower(query))
	out := searchOutput{OK: true, Query: query, Results: []searchHit{}}
	for _, p := range events {
		haystack := strings.ToLower(p.Title + " " + p.ModelID + " " + p.OAPContentID)
		match := true
		for _, t := range tokens {
			if !strings.Contains(haystack, t) {
				match = false
				break
			}
		}
		if !match {
			continue
		}
		hit := searchHit{
			Title:        p.Title,
			ModelID:      p.ModelID,
			License:      p.License,
			Architecture: p.Architecture,
			Quantization: p.Quantization,
			Params:       p.Params,
			Type:         p.Type,
			Revision:     p.Revision,
			Formats:      p.Formats,
			TotalSize:    p.TotalSize,
			InfoHash:     p.InfoHashHex,
			InfoHashV2:   p.InfoHashV2,
			OAPContentID: p.OAPContentID,
			WebSeeds:     p.WebSeeds,
			IPFSCIDs:     p.IPFSCIDs,
			Pubkey:       p.Event.Pubkey,
			CreatedAt:    p.Event.CreatedAt,
		}
		for _, f := range p.Files {
			hit.Files = append(hit.Files, searchFileOut{Name: f.Name, Size: f.Size, SHA256: f.SHA256, PiecesRoot: f.PiecesRoot})
		}
		out.Results = append(out.Results, hit)
	}
	sort.SliceStable(out.Results, func(i, j int) bool {
		return out.Results[i].CreatedAt > out.Results[j].CreatedAt
	})
	out.Count = len(out.Results)
	return 0, writeJSON(os.Stdout, out)
}
