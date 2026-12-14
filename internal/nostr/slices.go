package nostr

import (
	"bytes"
	"fmt"
	"math"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"
)

// DefaultSliceTargetBytes is the target byte size per BEP-47/52 slice (8 GiB),
// mirroring packages/core/src/slices.ts.
const DefaultSliceTargetBytes int64 = 8 * 1024 * 1024 * 1024

// SeedingStatusKind is the Nostr event kind for voluntary seeding status announcements.
const SeedingStatusKind = 2005

// ModelSlice is one deterministic piece-aligned slice of a model's file tree.
type ModelSlice struct {
	ID        string            `json:"id"`
	Index     int               `json:"index"`
	Files     []ParsedModelFile `json:"files"`
	TotalSize int64             `json:"totalSize"`
}

// ParsedSeedingStatus is a verified kind-2005 seeding announcement.
type ParsedSeedingStatus struct {
	Event       *Event   `json:"event"`
	InfoHashHex string   `json:"infoHashHex"`
	ModelID     string   `json:"modelId"`
	Note        string   `json:"note"`
	Slices      []string `json:"slices"`
}

// SliceReplicationRow summarizes full + partial seeders for one slice.
type SliceReplicationRow struct {
	Slice          ModelSlice `json:"slice"`
	FullSeeders    int        `json:"fullSeeders"`
	PartialSeeders int        `json:"partialSeeders"`
	TotalSeeders   int        `json:"totalSeeders"`
}

// SliceCoverageSummary summarizes decentralized slice replication across a model.
type SliceCoverageSummary struct {
	Slices         []SliceReplicationRow `json:"slices"`
	TotalSlices    int                   `json:"totalSlices"`
	CoveredSlices  int                   `json:"coveredSlices"`
	CoveragePct    int                   `json:"coveragePct"`
	FullNodes      int                   `json:"fullNodes"`
	PartialNodes   int                   `json:"partialNodes"`
	MinReplication int                   `json:"minReplication"`
}

// CompareFileTreePaths performs BEP-52 component-wise bytewise UTF-8 path
// comparison (matching packages/core/src/slices.ts and hybrid.go).
func CompareFileTreePaths(a, b string) int {
	ca := strings.Split(a, "/")
	cb := strings.Split(b, "/")
	n := len(ca)
	if len(cb) < n {
		n = len(cb)
	}
	for i := 0; i < n; i++ {
		if d := bytes.Compare([]byte(ca[i]), []byte(cb[i])); d != 0 {
			return d
		}
	}
	if len(ca) < len(cb) {
		return -1
	}
	if len(ca) > len(cb) {
		return 1
	}
	return 0
}

// FormatSliceID formats a zero-based slice index as "s00", "s01", "s12", ...
func FormatSliceID(index int) string {
	return fmt.Sprintf("s%02d", index)
}

var sliceIDRe = regexp.MustCompile(`(?i)^s?(\d+)$`)

// NormalizeSliceID normalizes user input ("s03", "S3", "3") to canonical "s03".
// Returns ("", false) for invalid inputs or indices outside 0..9999.
func NormalizeSliceID(raw string) (string, bool) {
	m := sliceIDRe.FindStringSubmatch(strings.TrimSpace(raw))
	if m == nil {
		return "", false
	}
	idx, err := strconv.Atoi(m[1])
	if err != nil || idx < 0 || idx > 9999 {
		return "", false
	}
	return FormatSliceID(idx), true
}

// PartitionModelSlices deterministically partitions a model's file list into
// piece-aligned ~targetBytes slices (default 8 GiB) purely from kind-2003 file tags.
func PartitionModelSlices(files []ParsedModelFile, targetBytes int64) []ModelSlice {
	if len(files) == 0 {
		return nil
	}
	capBytes := targetBytes
	if capBytes <= 0 {
		capBytes = DefaultSliceTargetBytes
	}
	sorted := append([]ParsedModelFile(nil), files...)
	sort.SliceStable(sorted, func(i, j int) bool {
		return CompareFileTreePaths(sorted[i].Name, sorted[j].Name) < 0
	})

	var slices []ModelSlice
	var curFiles []ParsedModelFile
	var curSize int64

	flush := func() {
		if len(curFiles) == 0 {
			return
		}
		idx := len(slices)
		slices = append(slices, ModelSlice{
			ID:        FormatSliceID(idx),
			Index:     idx,
			Files:     curFiles,
			TotalSize: curSize,
		})
		curFiles = nil
		curSize = 0
	}

	for _, f := range sorted {
		sz := f.Size
		if sz < 0 {
			sz = 0
		}
		if len(curFiles) > 0 && curSize+sz > capBytes {
			flush()
		}
		curFiles = append(curFiles, f)
		curSize += sz
	}
	flush()
	return slices
}

// FindSlice finds a slice by id ("s03", "s3", or "3"). Returns nil if not found.
func FindSlice(slices []ModelSlice, rawID string) *ModelSlice {
	norm, ok := NormalizeSliceID(rawID)
	if !ok {
		return nil
	}
	for i := range slices {
		if slices[i].ID == norm {
			return &slices[i]
		}
	}
	return nil
}

// ParseSeedingStatusEvent verifies signature and parses a kind-2005 seeding status event,
// including optional `["slice", "<id>"]` tags.
func ParseSeedingStatusEvent(ev *Event) (*ParsedSeedingStatus, error) {
	if ev == nil || ev.Kind != SeedingStatusKind {
		return nil, ErrInvalidModelEvent
	}
	if !VerifyEvent(ev) {
		return nil, ErrInvalidModelEvent
	}
	var infoHash, modelID string
	var slices []string
	seenSlices := map[string]bool{}
	for _, t := range ev.Tags {
		if len(t) < 2 {
			continue
		}
		switch t[0] {
		case "x":
			if infoHash == "" {
				infoHash = t[1]
			}
		case "t":
			if modelID == "" {
				modelID = t[1]
			}
		case "slice":
			if norm, ok := NormalizeSliceID(t[1]); ok && !seenSlices[norm] {
				seenSlices[norm] = true
				slices = append(slices, norm)
			}
		}
	}
	if infoHash == "" || modelID == "" {
		return nil, ErrInvalidModelEvent
	}
	return &ParsedSeedingStatus{
		Event:       ev,
		InfoHashHex: strings.ToLower(infoHash),
		ModelID:     modelID,
		Note:        ev.Content,
		Slices:      slices,
	}, nil
}

// ComputeSliceCoverage computes decentralized slice replication coverage by
// combining tracker-scraped full seeders with signed kind-2005 announcements.
func ComputeSliceCoverage(
	slices []ModelSlice,
	trackerSeeders int,
	statuses []ParsedSeedingStatus,
	maxAgeSeconds int64,
	nowSeconds int64,
) SliceCoverageSummary {
	if nowSeconds <= 0 {
		nowSeconds = time.Now().Unix()
	}
	var cutoff int64
	if maxAgeSeconds > 0 {
		cutoff = nowSeconds - maxAgeSeconds
	}
	latestByPubkey := map[string]ParsedSeedingStatus{}
	for _, st := range statuses {
		if st.Event == nil {
			continue
		}
		if cutoff > 0 && st.Event.CreatedAt < cutoff {
			continue
		}
		pk := strings.ToLower(st.Event.Pubkey)
		prev, ok := latestByPubkey[pk]
		if !ok || st.Event.CreatedAt > prev.Event.CreatedAt {
			latestByPubkey[pk] = st
		}
	}

	validSliceIDs := make(map[string]bool, len(slices))
	for _, s := range slices {
		validSliceIDs[s.ID] = true
	}

	fullPubkeys := map[string]bool{}
	partialPubkeys := map[string]bool{}
	partialBySlice := map[string]map[string]bool{}

	for pk, st := range latestByPubkey {
		var claimed []string
		for _, raw := range st.Slices {
			if norm, ok := NormalizeSliceID(raw); ok && validSliceIDs[norm] {
				claimed = append(claimed, norm)
			}
		}
		if len(claimed) == 0 {
			fullPubkeys[pk] = true
		} else {
			partialPubkeys[pk] = true
			for _, sid := range claimed {
				set := partialBySlice[sid]
				if set == nil {
					set = map[string]bool{}
					partialBySlice[sid] = set
				}
				set[pk] = true
			}
		}
	}

	fullNodes := trackerSeeders
	if fullNodes < 0 {
		fullNodes = 0
	}
	if len(fullPubkeys) > fullNodes {
		fullNodes = len(fullPubkeys)
	}

	rows := make([]SliceReplicationRow, 0, len(slices))
	coveredSlices := 0
	minRep := 0
	for i, sl := range slices {
		partial := len(partialBySlice[sl.ID])
		total := fullNodes + partial
		if total > 0 {
			coveredSlices++
		}
		if i == 0 || total < minRep {
			minRep = total
		}
		rows = append(rows, SliceReplicationRow{
			Slice:          sl,
			FullSeeders:    fullNodes,
			PartialSeeders: partial,
			TotalSeeders:   total,
		})
	}

	totalSlices := len(rows)
	coveragePct := 0
	if totalSlices > 0 {
		coveragePct = int(math.Round(float64(coveredSlices) / float64(totalSlices) * 100.0))
	} else {
		minRep = 0
	}

	return SliceCoverageSummary{
		Slices:         rows,
		TotalSlices:    totalSlices,
		CoveredSlices:  coveredSlices,
		CoveragePct:    coveragePct,
		FullNodes:      fullNodes,
		PartialNodes:   len(partialPubkeys),
		MinReplication: minRep,
	}
}
