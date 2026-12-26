package cmd

import (
	"os"
	"sort"
	"strconv"
	"strings"

	"github.com/nostrface/nf-go/internal/cli"
	hfgo "github.com/nostrface/nf-go/internal/hf"
	"github.com/nostrface/nf-go/internal/nostr"
)

func init() { cli.Hooks["search"] = runSearch }

// searchFileOut is one file entry of a search hit (search.ts SearchHit.files).
type searchFileOut struct {
	Name       string `json:"name"`
	Size       int64  `json:"size"`
	SHA256     string `json:"sha256,omitempty"`
	GitOid     string `json:"gitOid,omitempty"`
	PiecesRoot string `json:"piecesRoot,omitempty"`
}

// searchHit mirrors search.ts SearchHit, with optional archived/source/upstream
// annotations when merged from Hugging Face Hub fallback.
type searchHit struct {
	Archived     *bool           `json:"archived,omitempty"`
	Source       string          `json:"source,omitempty"`
	Upstream     string          `json:"upstream,omitempty"`
	Title        string          `json:"title"`
	ModelID      string          `json:"modelId"`
	License      string          `json:"license,omitempty"`
	Architecture string          `json:"architecture,omitempty"`
	Quantization string          `json:"quantization,omitempty"`
	Params       string          `json:"params,omitempty"`
	BaseModel    string          `json:"baseModel,omitempty"`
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
// name/org, falling back to (or merging with --hf) Hugging Face Hub when
// unarchived models match.
func runSearch(a *cli.ParsedArgs) (int, error) {
	rawQuery := a.Positional[0]
	cleanID, repoType, _ := normalizeHFTarget(rawQuery, a)
	query := rawQuery
	if strings.HasPrefix(rawQuery, "http://") || strings.HasPrefix(rawQuery, "https://") ||
		strings.HasPrefix(rawQuery, "datasets/") || strings.HasPrefix(rawQuery, "models/") {
		query = cleanID
	}

	limit := 20
	if l := strings.TrimSpace(cli.Flag(a, "limit")); l != "" {
		if parsed, err := strconv.Atoi(l); err == nil && parsed > 0 {
			limit = parsed
		}
	}

	relays := resolveRelays(a)
	events, relayErr := queryModelEvents(relays, map[string]any{
		"kinds": []int{nostr.ModelEventKind},
	})
	if relayErr != nil && isUpstreamDisabled(a) {
		return 0, relayErr
	}

	tokens := strings.Fields(strings.ToLower(query))
	out := searchOutput{OK: true, Query: rawQuery, Results: []searchHit{}}
	seenID := map[string]bool{}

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
		seenID[strings.ToLower(p.ModelID)] = true
		hit := searchHit{
			Title:        p.Title,
			ModelID:      p.ModelID,
			License:      p.License,
			Architecture: p.Architecture,
			Quantization: p.Quantization,
			Params:       p.Params,
			BaseModel:    p.BaseModel,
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
			Files:        []searchFileOut{},
		}
		for _, f := range p.Files {
			hit.Files = append(hit.Files, searchFileOut{Name: f.Name, Size: f.Size, SHA256: f.SHA256, PiecesRoot: f.PiecesRoot})
		}
		out.Results = append(out.Results, hit)
	}
	sort.SliceStable(out.Results, func(i, j int) bool {
		return out.Results[i].CreatedAt > out.Results[j].CreatedAt
	})

	isExactRepoQuery := strings.Contains(cleanID, "/") && hfgo.IsRepoID(cleanID)
	wantHFSearch := !isUpstreamDisabled(a) && (len(out.Results) == 0 || cli.HasFlag(a, "hf") || (isExactRepoQuery && !seenID[strings.ToLower(cleanID)]))

	if wantHFSearch {
		endpoint := resolveUpstreamEndpoint(a)
		var hfAdded int
		// 1. Exact org/name probe if not already in relay results.
		if isExactRepoQuery && !seenID[strings.ToLower(cleanID)] {
			if imp, err := fetchHFUpstreamRepo(rawQuery, "", true, a); err == nil && imp != nil {
				seenID[strings.ToLower(imp.ModelID)] = true
				out.Results = append(out.Results, hfImportToSearchHit(imp))
				hfAdded++
			}
		}
		// 2. Keyword search on Hugging Face Hub when relays returned 0 hits or --hf was requested.
		if len(out.Results)-hfAdded == 0 || cli.HasFlag(a, "hf") {
			hits, serr := hfgo.SearchRepos(query, hfgo.SearchOptions{
				Type:       repoType,
				Limit:      limit,
				Endpoint:   endpoint,
				HTTPClient: testHFHTTPClient,
			})
			if serr != nil && relayErr != nil && len(out.Results) == 0 {
				return 0, relayErr
			}
			for _, imp := range hits {
				key := strings.ToLower(imp.ModelID)
				if seenID[key] {
					continue
				}
				seenID[key] = true
				out.Results = append(out.Results, hfImportToSearchHit(imp))
			}
		} else if relayErr != nil && len(out.Results) == 0 {
			return 0, relayErr
		}
	} else if relayErr != nil {
		return 0, relayErr
	}

	if cli.Flag(a, "limit") != "" && len(out.Results) > limit {
		out.Results = out.Results[:limit]
	}
	out.Count = len(out.Results)
	return 0, writeJSON(os.Stdout, out)
}

func hfImportToSearchHit(imp *hfgo.Import) searchHit {
	archived := false
	modelType := nostr.ModelTypeModel
	if imp.Type == hfgo.DatasetRepo {
		modelType = nostr.ModelTypeDataset
	}
	files := make([]searchFileOut, 0, len(imp.Files))
	for _, f := range imp.Files {
		var sz int64
		if f.Size != nil {
			sz = *f.Size
		}
		files = append(files, searchFileOut{
			Name:   f.Name,
			Size:   sz,
			SHA256: f.SHA256,
			GitOid: f.GitOid,
		})
	}
	webSeeds := []string{}
	if imp.WebSeed != "" {
		webSeeds = []string{imp.WebSeed}
	}
	formats := imp.Formats
	if formats == nil {
		formats = []string{}
	}
	return searchHit{
		Archived:     &archived,
		Source:       imp.Source,
		Upstream:     imp.Upstream,
		Title:        imp.Title,
		ModelID:      imp.ModelID,
		License:      imp.License,
		Architecture: imp.Architecture,
		Params:       imp.Params,
		Type:         modelType,
		Revision:     imp.Revision,
		Formats:      formats,
		TotalSize:    imp.TotalSize,
		InfoHash:     "",
		Files:        files,
		WebSeeds:     webSeeds,
		Pubkey:       "",
		CreatedAt:    0,
	}
}
