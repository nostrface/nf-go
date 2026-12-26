package cmd

import (
	"os"
	"strings"

	"github.com/nostrface/nf-go/internal/cli"
	hfgo "github.com/nostrface/nf-go/internal/hf"
	"github.com/nostrface/nf-go/internal/nostr"
)

func init() { cli.Hooks["info"] = runInfo }

type infoFileOut struct {
	Name       string `json:"name"`
	Size       int64  `json:"size"`
	SHA256     string `json:"sha256,omitempty"`
	GitOid     string `json:"gitOid,omitempty"`
	PiecesRoot string `json:"piecesRoot,omitempty"`
}

type infoWebSeedOut struct {
	URL  string `json:"url"`
	Flat bool   `json:"flat,omitempty"`
}

type infoOutput struct {
	OK             bool             `json:"ok"`
	Archived       *bool            `json:"archived,omitempty"`
	Source         string           `json:"source,omitempty"`
	ModelID        string           `json:"modelId"`
	Title          string           `json:"title"`
	License        string           `json:"license,omitempty"`
	Architecture   string           `json:"architecture,omitempty"`
	Quantization   string           `json:"quantization,omitempty"`
	Params         string           `json:"params,omitempty"`
	BaseModel      string           `json:"baseModel,omitempty"`
	Type           nostr.ModelType  `json:"type"`
	Revision       string           `json:"revision,omitempty"`
	Upstream       string           `json:"upstream,omitempty"`
	Formats        []string         `json:"formats"`
	TotalSize      int64            `json:"totalSize"`
	InfoHash       string           `json:"infoHash"`
	InfoHashV2     string           `json:"infoHashV2,omitempty"`
	OAPContentID   string           `json:"oapContentId,omitempty"`
	Trackers       []string         `json:"trackers,omitempty"`
	Files          []infoFileOut    `json:"files"`
	WebSeeds       []string         `json:"webSeeds"`
	WebSeedEntries []infoWebSeedOut `json:"webSeedEntries"`
	IPFSCIDs       []string         `json:"ipfsCids,omitempty"`
	Categories     []string         `json:"categories,omitempty"`
	Description    string           `json:"description"`
	Pubkey         string           `json:"pubkey"`
	CreatedAt      int64            `json:"created_at"`
	Magnet         string           `json:"magnet"`
	Event          *nostr.Event     `json:"event"`
}

// runInfo resolves the latest kind-2003 event for a model id from the relay
// pool (falling back to Hugging Face Hub when unarchived unless --no-upstream)
// and prints the parsed manifest + magnet (info.ts).
func runInfo(a *cli.ParsedArgs) (int, error) {
	rawTarget := a.Positional[0]
	cleanID, _, _ := normalizeHFTarget(rawTarget, a)
	modelID := rawTarget
	if cleanID != "" && !nostr.IsValidOAPContentID(strings.ToLower(strings.TrimSpace(rawTarget))) {
		modelID = cleanID
	}
	relays := resolveRelays(a)
	rev := cli.Flag(a, "revision")
	if rev == "" {
		rev = cli.Flag(a, "rev")
	}
	targetLower := strings.ToLower(strings.TrimSpace(modelID))
	byOAP := nostr.IsValidOAPContentID(targetLower)
	var (
		events   []*nostr.ParsedModelEvent
		relayErr error
	)
	if byOAP {
		events, relayErr = queryOAPEvents(relays, targetLower)
	} else {
		events, relayErr = queryModelEvents(relays, map[string]any{
			"kinds": []int{nostr.ModelEventKind},
			"#d":    []string{modelID},
		})
	}
	var latest *nostr.ParsedModelEvent
	for _, p := range events {
		if byOAP {
			if !strings.EqualFold(p.OAPContentID, targetLower) {
				continue
			}
		} else if p.ModelID != modelID {
			continue
		}
		if rev != "" && !revisionMatches(p.Revision, rev) {
			continue
		}
		if latest == nil || p.Event.CreatedAt > latest.Event.CreatedAt {
			latest = p
		}
	}
	if latest == nil {
		if !byOAP && !isUpstreamDisabled(a) {
			if imp, hfErr := fetchHFUpstreamRepo(rawTarget, rev, false, a); hfErr == nil && imp != nil {
				return 0, writeJSON(os.Stdout, buildHFInfoOutput(imp))
			}
		}
		if relayErr != nil {
			return 0, relayErr
		}
		writeJSONCompact(os.Stdout, jsonError{
			OK:    false,
			Error: "no kind-2003 event found for " + modelID,
		})
		return 1, nil
	}
	out := infoOutput{
		OK:           true,
		ModelID:      latest.ModelID,
		Title:        latest.Title,
		License:      latest.License,
		Architecture: latest.Architecture,
		Quantization: latest.Quantization,
		Params:       latest.Params,
		BaseModel:    latest.BaseModel,
		Type:         latest.Type,
		Revision:     latest.Revision,
		Upstream:     latest.Upstream,
		Formats:      latest.Formats,
		TotalSize:    latest.TotalSize,
		InfoHash:     latest.InfoHashHex,
		InfoHashV2:   latest.InfoHashV2,
		OAPContentID: latest.OAPContentID,
		Trackers:     latest.Trackers,
		WebSeeds:     latest.WebSeeds,
		IPFSCIDs:     latest.IPFSCIDs,
		Description:  latest.Description,
		Pubkey:       latest.Event.Pubkey,
		CreatedAt:    latest.Event.CreatedAt,
		Magnet:       magnetForEvent(latest),
		Event:        latest.Event,
	}
	for _, f := range latest.Files {
		out.Files = append(out.Files, infoFileOut{Name: f.Name, Size: f.Size, SHA256: f.SHA256, PiecesRoot: f.PiecesRoot})
	}
	for _, w := range latest.WebSeedEntries {
		out.WebSeedEntries = append(out.WebSeedEntries, infoWebSeedOut{URL: w.URL, Flat: w.Flat})
	}
	out.Categories = latest.Categories
	return 0, writeJSON(os.Stdout, out)
}

func buildHFInfoOutput(imp *hfgo.Import) infoOutput {
	archived := false
	modelType := nostr.ModelTypeModel
	if imp.Type == hfgo.DatasetRepo {
		modelType = nostr.ModelTypeDataset
	}
	files := make([]infoFileOut, 0, len(imp.Files))
	for _, f := range imp.Files {
		var sz int64
		if f.Size != nil {
			sz = *f.Size
		}
		files = append(files, infoFileOut{
			Name:   f.Name,
			Size:   sz,
			SHA256: f.SHA256,
			GitOid: f.GitOid,
		})
	}
	webSeeds := []string{}
	webSeedEntries := []infoWebSeedOut{}
	if imp.WebSeed != "" {
		webSeeds = []string{imp.WebSeed}
		webSeedEntries = []infoWebSeedOut{{URL: imp.WebSeed, Flat: true}}
	}
	formats := imp.Formats
	if formats == nil {
		formats = []string{}
	}
	return infoOutput{
		OK:             true,
		Archived:       &archived,
		Source:         imp.Source,
		ModelID:        imp.ModelID,
		Title:          imp.Title,
		License:        imp.License,
		Architecture:   imp.Architecture,
		Params:         imp.Params,
		Type:           modelType,
		Revision:       imp.Revision,
		Upstream:       imp.Upstream,
		Formats:        formats,
		TotalSize:      imp.TotalSize,
		InfoHash:       "",
		Files:          files,
		WebSeeds:       webSeeds,
		WebSeedEntries: webSeedEntries,
		Categories:     imp.Tags,
		Description:    "",
		Pubkey:         "",
		CreatedAt:      0,
		Magnet:         "",
		Event:          nil,
	}
}
