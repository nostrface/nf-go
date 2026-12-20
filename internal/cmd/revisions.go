package cmd

import (
	"fmt"
	"os"
	"sort"
	"strings"

	"github.com/nostrface/nf-go/internal/cli"
	hfgo "github.com/nostrface/nf-go/internal/hf"
	"github.com/nostrface/nf-go/internal/nostr"
)

func init() {
	cli.Hooks["revisions"] = runRevisions
}

type revisionItem struct {
	Key        string `json:"key"`
	Short      string `json:"short"`
	Revision   string `json:"revision,omitempty"`
	Title      string `json:"title,omitempty"`
	InfoHash   string `json:"infoHash"`
	InfoHashV2 string `json:"infoHashV2,omitempty"`
	TotalSize  int64  `json:"totalSize"`
	Files      int    `json:"files"`
	FirstSeen  int64  `json:"firstSeen"`
	CreatedAt  int64  `json:"createdAt"`
	Pubkey     string `json:"pubkey"`
	EventID    string `json:"eventId"`
	IsLatest   bool   `json:"isLatest"`
	IsGenesis  bool   `json:"isGenesis"`
}

func revisionKeyOf(m *nostr.ParsedModelEvent) string {
	rev := strings.ToLower(strings.TrimSpace(m.Revision))
	if rev != "" && rev != "main" && rev != "master" {
		return rev
	}
	return strings.ToLower(strings.TrimSpace(m.InfoHashHex))
}

func buildRevisionList(events []*nostr.ParsedModelEvent) []revisionItem {
	type agg struct {
		model     *nostr.ParsedModelEvent
		firstSeen int64
	}
	byKey := map[string]*agg{}
	for _, ev := range events {
		if ev == nil || ev.InfoHashHex == "" {
			continue
		}
		key := revisionKeyOf(ev)
		cur, ok := byKey[key]
		if !ok {
			byKey[key] = &agg{model: ev, firstSeen: ev.Event.CreatedAt}
			continue
		}
		if ev.Event.CreatedAt < cur.firstSeen {
			cur.firstSeen = ev.Event.CreatedAt
		}
		if ev.Event.CreatedAt > cur.model.Event.CreatedAt {
			cur.model = ev
		}
	}

	keys := make([]string, 0, len(byKey))
	for k := range byKey {
		keys = append(keys, k)
	}
	sort.Slice(keys, func(i, j int) bool {
		a, b := byKey[keys[i]], byKey[keys[j]]
		if a.model.Event.CreatedAt != b.model.Event.CreatedAt {
			return a.model.Event.CreatedAt > b.model.Event.CreatedAt
		}
		return a.firstSeen > b.firstSeen
	})

	out := make([]revisionItem, 0, len(keys))
	for idx, k := range keys {
		entry := byKey[k]
		m := entry.model
		short := k
		if len(short) > 10 {
			short = short[:10]
		}
		out = append(out, revisionItem{
			Key:        k,
			Short:      short,
			Revision:   m.Revision,
			InfoHash:   m.InfoHashHex,
			InfoHashV2: m.InfoHashV2,
			TotalSize:  m.TotalSize,
			Files:      len(m.Files),
			FirstSeen:  entry.firstSeen,
			CreatedAt:  m.Event.CreatedAt,
			Pubkey:     m.Event.Pubkey,
			EventID:    m.Event.ID,
			IsLatest:   idx == 0,
			IsGenesis:  idx == len(keys)-1,
		})
	}
	return out
}

func runRevisions(a *cli.ParsedArgs) (int, error) {
	rawTarget := a.Positional[0]
	cleanID, _, _ := normalizeHFTarget(rawTarget, a)
	modelID := rawTarget
	if cleanID != "" {
		modelID = cleanID
	}
	relays := resolveRelays(a)
	authors := trustedAuthors(a)

	var authorSet map[string]bool
	if len(authors) > 0 {
		authorSet = map[string]bool{}
		for _, raw := range authors {
			pk, perr := normalizePubkey(raw)
			if perr != nil {
				return 0, perr
			}
			authorSet[pk] = true
		}
	}

	events, relayErr := queryModelEvents(relays, map[string]any{
		"kinds": []int{nostr.ModelEventKind},
		"#d":    []string{modelID},
	})
	if relayErr != nil && (isUpstreamDisabled(a) || len(authors) > 0) {
		return 0, relayErr
	}

	filtered := make([]*nostr.ParsedModelEvent, 0, len(events))
	for _, ev := range events {
		if ev == nil {
			continue
		}
		if !strings.EqualFold(ev.ModelID, modelID) {
			continue
		}
		if authorSet != nil && !authorSet[strings.ToLower(ev.Event.Pubkey)] {
			continue
		}
		filtered = append(filtered, ev)
	}

	revs := buildRevisionList(filtered)
	if len(revs) == 0 {
		if !isUpstreamDisabled(a) && len(authors) == 0 {
			if hfRevs, resolvedID, ok := fetchHFUpstreamRevisions(rawTarget, a); ok && len(hfRevs) > 0 {
				archived := false
				return 0, writeJSON(os.Stdout, struct {
					OK        bool           `json:"ok"`
					Archived  *bool          `json:"archived,omitempty"`
					Source    string         `json:"source,omitempty"`
					ModelID   string         `json:"modelId"`
					Total     int            `json:"total"`
					Revisions []revisionItem `json:"revisions"`
				}{
					OK:        true,
					Archived:  &archived,
					Source:    "huggingface.co",
					ModelID:   resolvedID,
					Total:     len(hfRevs),
					Revisions: hfRevs,
				})
			}
		}
		if relayErr != nil {
			return 0, relayErr
		}
		writeJSONCompact(os.Stdout, struct {
			OK      bool   `json:"ok"`
			ModelID string `json:"modelId"`
			Error   string `json:"error"`
		}{
			OK:      false,
			ModelID: modelID,
			Error:   fmt.Sprintf("no kind-2003 revisions found for %s", modelID),
		})
		return 1, nil
	}

	return 0, writeJSON(os.Stdout, struct {
		OK        bool           `json:"ok"`
		ModelID   string         `json:"modelId"`
		Total     int            `json:"total"`
		Revisions []revisionItem `json:"revisions"`
	}{
		OK:        true,
		ModelID:   modelID,
		Total:     len(revs),
		Revisions: revs,
	})
}

func fetchHFUpstreamRevisions(rawTarget string, a *cli.ParsedArgs) ([]revisionItem, string, bool) {
	imp, err := fetchHFUpstreamRepo(rawTarget, "", true, a)
	if err != nil || imp == nil {
		return nil, "", false
	}
	endpoint := resolveUpstreamEndpoint(a)
	commits, _ := hfgo.FetchCommits(imp.ModelID, hfgo.FetchOptions{
		Type:       imp.Type,
		Endpoint:   endpoint,
		HTTPClient: testHFHTTPClient,
	})
	if len(commits) == 0 && imp.Revision != "" {
		commits = []hfgo.CommitInfo{{ID: imp.Revision}}
	}
	if len(commits) == 0 {
		return nil, imp.ModelID, false
	}
	out := make([]revisionItem, 0, len(commits))
	for idx, c := range commits {
		short := c.ID
		if len(short) > 10 {
			short = short[:10]
		}
		totalSize := int64(0)
		fileCount := 0
		if idx == 0 || c.ID == imp.Revision {
			totalSize = imp.TotalSize
			fileCount = len(imp.Files)
		}
		out = append(out, revisionItem{
			Key:       c.ID,
			Short:     short,
			Revision:  c.ID,
			Title:     c.Title,
			InfoHash:  "",
			TotalSize: totalSize,
			Files:     fileCount,
			FirstSeen: c.CreatedAt,
			CreatedAt: c.CreatedAt,
			IsLatest:  idx == 0,
			IsGenesis: idx == len(commits)-1,
		})
	}
	return out, imp.ModelID, true
}
