package catalog

import (
	"bufio"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"regexp"
	"strings"
	"time"

	"github.com/nostrface/nf-go/internal/hf"
)

// detectFormats adapts internal/hf's extension->format table to this
// package's neutral Type (packages/core/src/nip35.ts detectFormats).
func detectFormats(fileNames []string, t Type) []string {
	rt := hf.ModelRepo
	if t == TypeDataset {
		rt = hf.DatasetRepo
	}
	return hf.DetectFormats(fileNames, rt)
}

// OpenFaceOptions controls FetchOpenFace. BaseURL/File/Timeout are injectable
// for tests and --url/--file/--timeout.
type OpenFaceOptions struct {
	BaseURL string        // override catalog URL (import.ts --url)
	File    string        // local JSONL fixture path (skips network fetch)
	Timeout time.Duration // default 20s
}

// FetchOpenFace downloads the OpenFace catalog JSONL (streaming decode,
// malformed lines skipped) and maps each entry into an ImportCandidate.
// Port of fetchOpenFaceRecords + parseOpenFaceEntry (import.ts:157-299).
func FetchOpenFace(opts OpenFaceOptions) ([]ImportCandidate, error) {
	var body io.ReadCloser
	if opts.File != "" {
		f, err := os.Open(opts.File)
		if err != nil {
			return nil, err
		}
		body = f
	} else {
		url := opts.BaseURL
		if url == "" {
			url = OpenFaceCatalogURL
		}
		rc, err := newFetcher(opts.Timeout).get(url)
		if err != nil {
			return nil, err
		}
		body = rc
	}
	defer body.Close()
	return ParseOpenFaceJSONL(body)
}

// ParseOpenFaceJSONL streams JSONL lines, skipping blank and malformed lines
// (import.ts:288-298) and dropping entries that fail validation.
func ParseOpenFaceJSONL(r io.Reader) ([]ImportCandidate, error) {
	out := []ImportCandidate{}
	sc := bufio.NewScanner(r)
	sc.Buffer(make([]byte, 0, 64*1024), 16*1024*1024)
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if line == "" {
			continue
		}
		var raw map[string]any
		if err := json.Unmarshal([]byte(line), &raw); err != nil {
			continue // skip malformed JSONL line
		}
		if rec, ok := ParseOpenFaceEntry(raw); ok {
			out = append(out, rec)
		}
	}
	if err := sc.Err(); err != nil {
		return nil, fmt.Errorf("openface catalog decode: %w", err)
	}
	return out, nil
}

// ParseOpenFaceEntry validates one catalog line and maps it into an
// ImportCandidate; ok=false when the entry is incomplete (missing repo_id or
// a non-hex40 infohash_v1), mirroring import.ts:157-272.
func ParseOpenFaceEntry(entry map[string]any) (ImportCandidate, bool) {
	if entry == nil {
		return ImportCandidate{}, false
	}
	m := entry
	if mm, ok := entry["manifest"].(map[string]any); ok {
		m = mm
	}
	repoID, _ := m["repo_id"].(string)
	repoID = strings.TrimSpace(repoID)
	infoHash, _ := m["infohash_v1"].(string)
	if repoID == "" || !isHex40(infoHash) {
		return ImportCandidate{}, false
	}

	itemType := TypeModel
	if s, _ := m["repo_type"].(string); s == "dataset" {
		itemType = TypeDataset
	}

	files := []File{}
	if rawFiles, ok := m["files"].([]any); ok {
		for _, rf := range rawFiles {
			fo, ok := rf.(map[string]any)
			if !ok {
				continue
			}
			name, _ := fo["path"].(string)
			if name == "" {
				continue
			}
			f := File{Name: name}
			if sb, ok := fo["size_bytes"].(float64); ok {
				f.Size = int64(sb)
			}
			if sha, ok := fo["sha256"].(string); ok && isHex64(sha) {
				f.SHA256 = strings.ToLower(sha)
			}
			if pr, ok := fo["pieces_root"].(string); ok && isHex64(pr) {
				f.PiecesRoot = strings.ToLower(pr)
			}
			files = append(files, f)
		}
	}

	var webSeeds, flatWebSeeds []string
	if rawSeeds, ok := m["webseeds"].([]any); ok {
		for _, rs := range rawSeeds {
			u, ok := rs.(string)
			if !ok || !httpRE.MatchString(u) {
				continue
			}
			if flatHFSeedRE.MatchString(u) {
				flatWebSeeds = append(flatWebSeeds, u)
			} else {
				webSeeds = append(webSeeds, u)
			}
		}
	}

	var trackers []string
	if rawTrackers, ok := m["trackers"].([]any); ok {
		for _, rt := range rawTrackers {
			if s, ok := rt.(string); ok && strings.TrimSpace(s) != "" {
				trackers = append(trackers, s)
			}
		}
	}

	var rawTags []string
	if raw, ok := m["tags"].([]any); ok {
		for _, rt := range raw {
			if s, ok := rt.(string); ok {
				rawTags = append(rawTags, s)
			}
		}
	}

	// categories (import.ts:202-209), preserving insertion order
	categories := []string{"openface"}
	hasCat := func(c string) bool {
		for _, x := range categories {
			if x == c {
				return true
			}
		}
		return false
	}
	addCat := func(c string) {
		if !hasCat(c) {
			categories = append(categories, c)
		}
	}
	for _, t := range rawTags {
		if multimodalRE.MatchString(t) {
			addCat("multimodal")
		}
	}
	for _, t := range rawTags {
		if len(categories) >= 8 {
			break
		}
		if prefixedRE.MatchString(t) {
			continue
		}
		cleaned := strings.TrimSpace(prefixStripRE.ReplaceAllString(t, ""))
		if cleaned != "" && len(cleaned) <= 32 {
			addCat(cleaned)
		}
	}

	fileNames := make([]string, 0, len(files))
	for _, f := range files {
		fileNames = append(fileNames, f.Name)
	}
	formats := detectFormats(fileNames, itemType)

	totalSize := int64(0)
	if ts, ok := m["total_size_bytes"].(float64); ok && ts > 0 {
		totalSize = int64(ts)
	} else {
		for _, f := range files {
			totalSize += f.Size
		}
	}

	var seeders, leechers *int
	if sc, ok := entry["seeder_count"].(float64); ok && sc == float64(int64(sc)) && sc >= 0 {
		v := int(sc)
		seeders = &v
	}
	if lc, ok := entry["tracker_leechers"].(float64); ok && lc == float64(int64(lc)) && lc >= 0 {
		v := int(lc)
		leechers = &v
	}

	var tier string
	if tv, ok := m["tier"].(float64); ok {
		tier = fmt.Sprintf("tier %d", int64(tv))
	}
	var witnesses string
	if wv, ok := entry["verified_witnesses"].(float64); ok {
		witnesses = fmt.Sprintf("%d witness(es)", int64(wv))
	}
	rev, _ := m["revision"].(string)
	rev = strings.TrimSpace(rev)
	var upstream string
	if u, ok := m["upstream_url"].(string); ok && httpRE.MatchString(u) {
		upstream = u
	}
	license, _ := m["license"].(string)
	license = strings.TrimSpace(license)

	infoHashV2, _ := m["infohash_v2"].(string)

	var architecture, quantization, params string
	if itemType == TypeModel {
		architecture = inferArch(repoID, rawTags)
		quantization = inferQuant(repoID, fileNames, rawTags)
		params = inferParams(repoID, 0, "")
	}

	desc := joinNonEmpty(
		fmt.Sprintf("Imported from OpenFace permanent archive (%s).",
			joinNonEmpty2(tier, witnesses)),
		revUpstreamSuffix(rev),
	)

	return ImportCandidate{
		Source:           SourceOpenFace,
		ModelID:          repoID,
		Org:              orgFromRepoID(repoID),
		Title:            titleFromRepoID(repoID),
		Type:             itemType,
		InfoHashV1:       strings.ToLower(infoHash),
		InfoHashV2:       hexOrEmpty(infoHashV2),
		Revision:         rev,
		Upstream:         upstream,
		License:          license,
		Architecture:     architecture,
		Quantization:     quantization,
		Params:           params,
		Formats:          formats,
		TotalSize:        totalSize,
		Files:            files,
		Trackers:         trackers,
		WebSeeds:         webSeeds,
		FlatWebSeeds:     flatWebSeeds,
		Categories:       categories,
		Description:      desc,
		UpstreamSeeders:  seeders,
		UpstreamLeechers: leechers,
	}, true
}

var prefixedRE = regexp.MustCompile(`(?i)^(license|region|base_model|size_categories|arxiv|endpoints|autotrain):`)
var prefixStripRE = regexp.MustCompile(`(?i)^(task_categories|modality|library):`)

func hexOrEmpty(s string) string {
	if isHex64(s) {
		return strings.ToLower(s)
	}
	return ""
}

func revUpstreamSuffix(rev string) string {
	if rev != "" {
		return "Upstream revision: " + rev + "."
	}
	return ""
}

func joinNonEmpty2(parts ...string) string {
	kept := make([]string, 0, len(parts))
	for _, p := range parts {
		if p != "" {
			kept = append(kept, p)
		}
	}
	return strings.Join(kept, ", ")
}
