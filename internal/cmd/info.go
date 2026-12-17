package cmd

import (
	"os"
	"strings"

	"github.com/nostrface/nf-go/internal/cli"
	"github.com/nostrface/nf-go/internal/nostr"
)

func init() { cli.Hooks["info"] = runInfo }

type infoFileOut struct {
	Name       string `json:"name"`
	Size       int64  `json:"size"`
	SHA256     string `json:"sha256,omitempty"`
	PiecesRoot string `json:"piecesRoot,omitempty"`
}

type infoWebSeedOut struct {
	URL  string `json:"url"`
	Flat bool   `json:"flat,omitempty"`
}

type infoOutput struct {
	OK             bool             `json:"ok"`
	ModelID        string           `json:"modelId"`
	Title          string           `json:"title"`
	License        string           `json:"license,omitempty"`
	Architecture   string           `json:"architecture,omitempty"`
	Quantization   string           `json:"quantization,omitempty"`
	Params         string           `json:"params,omitempty"`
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
// pool and prints the parsed event + magnet (info.ts).
func runInfo(a *cli.ParsedArgs) (int, error) {
	modelID := a.Positional[0]
	relays := resolveRelays(a)
	targetLower := strings.ToLower(strings.TrimSpace(modelID))
	byOAP := nostr.IsValidOAPContentID(targetLower)
	var (
		events []*nostr.ParsedModelEvent
		err    error
	)
	if byOAP {
		events, err = queryModelEvents(relays, map[string]any{
			"kinds": []int{nostr.ModelEventKind},
			"#i":    []string{targetLower},
		})
		if err != nil {
			return 0, err
		}
		if len(events) == 0 {
			events, err = queryModelEvents(relays, map[string]any{
				"kinds": []int{nostr.ModelEventKind},
				"limit": 1000,
			})
			if err != nil {
				return 0, err
			}
		}
	} else {
		events, err = queryModelEvents(relays, map[string]any{
			"kinds": []int{nostr.ModelEventKind},
			"#d":    []string{modelID},
		})
		if err != nil {
			return 0, err
		}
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
		if latest == nil || p.Event.CreatedAt > latest.Event.CreatedAt {
			latest = p
		}
	}
	if latest == nil {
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
