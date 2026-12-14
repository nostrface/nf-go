package catalog

import (
	"encoding/json"
	"fmt"
	"net/url"
	"os"
	"strings"
	"time"
)

// PirateFaceOptions controls FetchPirateFace. BaseURL/File/Timeout are
// injectable for tests and --url/--file/--timeout.
type PirateFaceOptions struct {
	BaseURL string        // override base URL (import.ts --url)
	Repos   []string      // explicit repo IDs
	Limit   int           // default 25
	File    string        // local JSON fixture path (skips network fetch)
	Timeout time.Duration // default 20s
}

// PirateFaceDefaultLimit is the default selection cap (import.ts:547).
const PirateFaceDefaultLimit = 25

// FetchPirateFace lists torrents from the PirateFace API and maps them into
// ImportCandidates. Port of fetchPirateFaceRecords (import.ts:468-537).
func FetchPirateFace(opts PirateFaceOptions) ([]ImportCandidate, error) {
	if opts.File != "" {
		raw, err := os.ReadFile(opts.File)
		if err != nil {
			return nil, err
		}
		var fixture struct {
			Torrents map[string]json.RawMessage `json:"torrents"`
			Details  map[string]json.RawMessage `json:"details"`
		}
		if err := json.Unmarshal(raw, &fixture); err != nil {
			return nil, fmt.Errorf("pirateface fixture: %w", err)
		}
		out := []ImportCandidate{}
		for id, t := range fixture.Torrents {
			var detail json.RawMessage
			if fixture.Details != nil {
				detail = fixture.Details[id]
			}
			if rec, ok := ParsePirateFaceEntry(id, t, detail); ok {
				out = append(out, rec)
			}
		}
		return out, nil
	}

	base := opts.BaseURL
	if base == "" {
		base = PirateFaceBaseURL
	}
	base = trimSlashes(base)
	f := newFetcher(opts.Timeout)

	repoIDs := make([]string, 0, len(opts.Repos))
	for _, r := range opts.Repos {
		if r = strings.TrimSpace(r); r != "" {
			repoIDs = append(repoIDs, r)
		}
	}
	if len(repoIDs) == 0 {
		body, err := f.get(base + "/api/home")
		if err != nil {
			return nil, err
		}
		defer body.Close()
		var home map[string]any
		if err := json.NewDecoder(body).Decode(&home); err != nil {
			return nil, fmt.Errorf("pirateface /api/home: %w", err)
		}
		repoIDs = ExtractPirateFaceHomeRepos(home)
	}

	capN := opts.Limit
	if capN <= 0 {
		capN = PirateFaceDefaultLimit
	}
	if maxN := capN * 2; len(repoIDs) > maxN {
		repoIDs = repoIDs[:maxN]
	}
	if len(repoIDs) == 0 {
		return []ImportCandidate{}, nil
	}

	// Fetch torrents in batches of 15 (import.ts:504-517)
	torrentsByRepo := map[string]json.RawMessage{}
	for i := 0; i < len(repoIDs); i += 15 {
		end := i + 15
		if end > len(repoIDs) {
			end = len(repoIDs)
		}
		batch := repoIDs[i:end]
		enc := make([]string, 0, len(batch))
		for _, r := range batch {
			enc = append(enc, url.QueryEscape(r))
		}
		u := base + "/api/torrents?repos=" + strings.Join(enc, ",")
		b, err := f.get(u)
		if err != nil {
			continue // skip failing batch (import.ts:515)
		}
		var parsed struct {
			Torrents map[string]json.RawMessage `json:"torrents"`
		}
		if err := json.NewDecoder(b).Decode(&parsed); err == nil {
			for k, v := range parsed.Torrents {
				torrentsByRepo[k] = v
			}
		}
		b.Close()
	}

	records := []ImportCandidate{}
	for _, id := range repoIDs {
		if len(records) >= capN {
			break
		}
		t, ok := torrentsByRepo[id]
		if !ok {
			continue
		}
		var detail json.RawMessage
		encParts := strings.Split(id, "/")
		for i, p := range encParts {
			encParts[i] = url.PathEscape(p)
		}
		du := base + "/api/models/" + strings.Join(encParts, "/") + "/detail"
		if b, err := f.get(du); err == nil {
			if err := json.NewDecoder(b).Decode(&detail); err != nil {
				detail = nil
			}
			b.Close()
		}
		if rec, ok := ParsePirateFaceEntry(id, t, detail); ok {
			records = append(records, rec)
		}
	}
	return records, nil
}

// ExtractPirateFaceHomeRepos pulls unique repo IDs from a PirateFace
// /api/home payload (import.ts:306-326).
func ExtractPirateFaceHomeRepos(home map[string]any) []string {
	if home == nil {
		return nil
	}
	ids := map[string]struct{}{}
	addList := func(arr any, key string) {
		items, ok := arr.([]any)
		if !ok {
			return
		}
		for _, item := range items {
			obj, ok := item.(map[string]any)
			if !ok {
				continue
			}
			v, ok := obj[key].(string)
			if !ok || !strings.Contains(v, "/") {
				continue
			}
			ids[strings.TrimSpace(v)] = struct{}{}
		}
	}
	addList(home["spotlights"], "repoId")
	addList(home["makers"], "id")
	if creator, ok := home["creator"].(map[string]any); ok {
		addList(creator["models"], "id")
	}
	addList(home["needsSeeders"], "repoId")
	out := make([]string, 0, len(ids))
	for id := range ids {
		out = append(out, id)
	}
	return out
}

// magnetParse is a minimal magnet:?xt= extractor (import.ts uses
// parseMagnet from @nostrface/core; here only infohash extraction is needed
// and internal/bt is owned by a parallel intent).
func magnetParse(magnet string) (v1, v2 string, trackers []string) {
	if !strings.HasPrefix(magnet, "magnet:?") {
		return "", "", nil
	}
	var xt []string
	q := strings.TrimPrefix(magnet, "magnet:?")
	for _, pair := range strings.Split(q, "&") {
		kv := strings.SplitN(pair, "=", 2)
		if len(kv) != 2 {
			continue
		}
		k, err := url.QueryUnescape(kv[0])
		if err != nil {
			k = kv[0]
		}
		v, err := url.QueryUnescape(kv[1])
		if err != nil {
			v = kv[1]
		}
		switch strings.ToLower(k) {
		case "xt":
			xt = append(xt, v)
		case "tr":
			if v != "" {
				trackers = append(trackers, v)
			}
		}
	}
	for _, x := range xt {
		rest, ok := strings.CutPrefix(x, "urn:btih:")
		if ok && isHex40(rest) {
			v1 = strings.ToLower(rest)
		}
		if rest2, ok := strings.CutPrefix(x, "urn:btmh:1220"); ok && len(rest2) == 64 && isHex64(rest2) {
			v2 = strings.ToLower(rest2)
		}
	}
	return v1, v2, trackers
}

// ParsePirateFaceEntry combines a PirateFace /api/torrents entry with the
// optional /api/models/<id>/detail response (import.ts:329-466).
func ParsePirateFaceEntry(repoID string, torrentBody json.RawMessage, detailBody json.RawMessage) (ImportCandidate, bool) {
	if len(torrentBody) == 0 {
		return ImportCandidate{}, false
	}
	var t map[string]any
	if err := json.Unmarshal(torrentBody, &t); err != nil {
		return ImportCandidate{}, false
	}
	var detail map[string]any
	if len(detailBody) > 0 {
		var wrapped map[string]any
		if err := json.Unmarshal(detailBody, &wrapped); err == nil {
			if m, ok := wrapped["model"].(map[string]any); ok {
				detail = m
			} else {
				detail = wrapped
			}
		}
	}
	getStr := func(m map[string]any, key string) string {
		if m == nil {
			return ""
		}
		s, _ := m[key].(string)
		return s
	}

	infoHashV1 := ""
	if s, _ := t["infohash"].(string); isHex40(s) {
		infoHashV1 = strings.ToLower(s)
	}
	var infoHashV2 string
	var trackers []string
	if magnet, _ := t["magnet"].(string); strings.HasPrefix(magnet, "magnet:?") {
		v1, v2, trs := magnetParse(magnet)
		if infoHashV1 == "" {
			infoHashV1 = v1
		}
		infoHashV2 = v2
		trackers = trs
	}
	if infoHashV1 == "" {
		return ImportCandidate{}, false
	}

	revision := strings.TrimSpace(getStr(t, "revision"))
	if revision == "" {
		revision = strings.TrimSpace(getStr(detail, "revision"))
	}

	// Build file list merging detail sizes + torrent SHA-256s (import.ts:366-393)
	fileMap := map[string]*File{}
	order := []string{}
	mergeFiles := func(arr any, nameKey, sizeKey, shaKey string) {
		items, ok := arr.([]any)
		if !ok {
			return
		}
		for _, it := range items {
			fo, ok := it.(map[string]any)
			if !ok {
				continue
			}
			name, _ := fo[nameKey].(string)
			if name == "" {
				continue
			}
			cur, exists := fileMap[name]
			if !exists {
				cur = &File{Name: name}
				fileMap[name] = cur
				order = append(order, name)
			}
			if sb, ok := fo[sizeKey].(float64); ok {
				cur.Size = int64(sb)
			}
			if sha, ok := fo[shaKey].(string); ok && isHex64(sha) {
				cur.SHA256 = strings.ToLower(sha)
			}
		}
	}
	if detail != nil {
		mergeFiles(detail["files"], "path", "size", "sha256")
	}
	mergeFiles(t["files"], "path", "size", "sha256")
	files := make([]File, 0, len(order))
	for _, n := range order {
		files = append(files, *fileMap[n])
	}

	fileNames := make([]string, 0, len(files))
	totalSize := int64(0)
	for _, f := range files {
		fileNames = append(fileNames, f.Name)
		totalSize += f.Size
	}
	if totalSize == 0 && detail != nil {
		if sb, ok := detail["sizeBytes"].(float64); ok {
			totalSize = int64(sb)
		}
	}

	hfBacked := false
	if b, ok := t["hf"].(bool); ok && b {
		hfBacked = true
	}
	if detail != nil {
		if b, ok := detail["hfBacked"].(bool); ok && b {
			hfBacked = true
		}
	}
	var upstream string
	var flatWebSeeds []string
	if hfBacked {
		upstream = "https://huggingface.co/" + repoID
		if revision != "" {
			flatWebSeeds = []string{
				fmt.Sprintf("https://huggingface.co/%s/resolve/%s/", repoID, revision),
			}
		}
	}

	license := strings.TrimSpace(getStr(detail, "license"))
	task := getStr(detail, "task")

	// formats: detectFormats + optional detail.format hint (import.ts:411-412)
	formats := detectFormats(fileNames, TypeModel)
	if formatHint, _ := detail["format"].(string); formatHint != "" {
		h := strings.ToLower(formatHint)
		found := false
		for _, f := range formats {
			if f == h {
				found = true
				break
			}
		}
		if !found {
			formats = append(formats, h)
		}
	}

	// categories: ["pirateface"] + task + multimodal (import.ts:414-416)
	categories := []string{"pirateface"}
	if task != "" && task != "pirateface" {
		categories = append(categories, task)
	}
	if multimodalRE.MatchString(task + " " + repoID) {
		categories = append(categories, "multimodal")
	}

	var seeders, leechers *int
	if sc, ok := t["seeders"].(float64); ok && sc == float64(int64(sc)) && sc >= 0 {
		v := int(sc)
		seeders = &v
	}
	if lc, ok := t["leechers"].(float64); ok && lc == float64(int64(lc)) && lc >= 0 {
		v := int(lc)
		leechers = &v
	}

	// params: detail.params (number) or detail.paramLabel (import.ts:441-445)
	var paramCount float64
	if detail != nil {
		if n, ok := detail["params"].(float64); ok {
			paramCount = n
		}
	}
	archHints := append(append([]string{}, categories...), "pirateface")
	params := inferParams(repoID, paramCount, getStr(detail, "paramLabel"))

	title := strings.TrimSpace(getStr(detail, "name"))
	if title == "" {
		title = titleFromRepoID(repoID)
	}

	desc := joinNonEmpty(
		"Imported from PirateFace torrent index.",
		revUpstreamSuffix(revision),
	)

	return ImportCandidate{
		Source:           SourcePirateFace,
		ModelID:          repoID,
		Org:              orgFromRepoID(repoID),
		Title:            title,
		Type:             TypeModel,
		InfoHashV1:       infoHashV1,
		InfoHashV2:       infoHashV2,
		Revision:         revision,
		Upstream:         upstream,
		License:          license,
		Architecture:     inferArch(repoID, archHints),
		Quantization:     inferQuant(repoID, fileNames, nil),
		Params:           params,
		Formats:          formats,
		TotalSize:        totalSize,
		Files:            files,
		Trackers:         trackers,
		FlatWebSeeds:     flatWebSeeds,
		Categories:       categories,
		Description:      desc,
		UpstreamSeeders:  seeders,
		UpstreamLeechers: leechers,
	}, true
}
