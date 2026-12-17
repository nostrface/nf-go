package cmd

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/nostrface/nf-go/internal/bt"
	"github.com/nostrface/nf-go/internal/nostr"
)

// writeSeedFixture writes a file of the given content and returns its size,
// sha256 and absolute path.
func writeSeedFixture(t *testing.T, dir, name string, content []byte) (int64, string, string) {
	t.Helper()
	abs := filepath.Join(dir, name)
	if err := os.WriteFile(abs, content, 0o644); err != nil {
		t.Fatal(err)
	}
	digest, err := sha256File(abs)
	if err != nil {
		t.Fatal(err)
	}
	return int64(len(content)), digest, abs
}

// seedEventFor builds and parses a kind-2003 event for the given files.
func seedEventFor(t *testing.T, modelID, infoHash string, files []nostr.ModelFile, trackers, categories []string) *nostr.ParsedModelEvent {
	t.Helper()
	_, sk := testNsec(t)
	var total int64
	for _, f := range files {
		total += f.Size
	}
	ev, err := nostr.CreateModelEvent(nostr.ModelPublishInput{
		Title:       "Test " + modelID,
		ModelID:     modelID,
		InfoHashHex: infoHash,
		Type:        nostr.ModelTypeModel,
		TotalSize:   &total,
		Trackers:    trackers,
		Categories:  categories,
		Files:       files,
	}, sk)
	if err != nil {
		t.Fatal(err)
	}
	p, err := nostr.ParseModelEvent(ev)
	if err != nil {
		t.Fatal(err)
	}
	return p
}

// TestOpenFacePieceLengthSchedule covers the OpenFace deterministic BEP-52
// schedule (seed.ts:67-74): 256KiB / 1MiB / 4MiB / 8MiB / 16MiB.
func TestOpenFacePieceLengthSchedule(t *testing.T) {
	const mib = 1024 * 1024
	const gib = 1024 * mib
	cases := []struct {
		total int64
		want  int
	}{
		{30 * mib, 256 * 1024},
		{100 * mib, 1 * mib},
		{2 * gib, 4 * mib},
		{5 * gib, 8 * mib},
		{100 * gib, 16 * mib},
	}
	for _, c := range cases {
		if got := openFacePieceLength(c.total); got != c.want {
			t.Errorf("openFacePieceLength(%d) = %d, want %d", c.total, got, c.want)
		}
	}
}

// TestSeedPirateFacePieceLengthLadder rebuild-matches a 30MiB PirateFace
// event published at the ladder's 256KiB piece length
// (pirateFacePieceLength(30MiB) = 262144), which the old single
// SuggestPieceLength attempt could never reach.
func TestSeedPirateFacePieceLengthLadder(t *testing.T) {
	dir := t.TempDir()
	size, digest, abs := writeSeedFixture(t, dir, "model.gguf", make([]byte, 30*1024*1024))
	built, err := bt.CreateHybridTorrent(bt.Options{
		Name:        "acme-pf",
		Files:       []bt.FileSource{{Path: "model.gguf", FilePath: abs, Size: size}},
		PieceLength: bt.PirateFacePieceLength(size),
	})
	if err != nil {
		t.Fatal(err)
	}
	if got := bt.PirateFacePieceLength(size); got != 262144 {
		t.Fatalf("PirateFacePieceLength(30MiB) = %d, want 262144", got)
	}
	p := seedEventFor(t, "acme/pf", built.InfoHashV1,
		[]nostr.ModelFile{{Name: "model.gguf", Size: size, SHA256: digest}},
		[]string{"https://pirateface.example/announce"}, nil)

	match, tried, err := matchSeedTorrent(dir, p, "", "acme-pf", 0)
	if err != nil {
		t.Fatal(err)
	}
	if match == nil {
		t.Fatalf("expected a rebuild match at 262144, tried=%v", tried)
	}
	if match.PieceLength != 262144 {
		t.Fatalf("matched pieceLength=%d, want 262144", match.PieceLength)
	}
}

// TestSeedIndexedPadRebuild rebuild-matches a PACKING_SPEC v1 indexed-pad
// torrent ([\".pad\",\"<n>-<len>\"]) and logs padLast=/padStyle= labels.
func TestSeedIndexedPadRebuild(t *testing.T) {
	dir := t.TempDir()
	s1, d1, abs1 := writeSeedFixture(t, dir, "a.bin", []byte(strings.Repeat("a", 1000)))
	s2, d2, abs2 := writeSeedFixture(t, dir, "b.bin", []byte(strings.Repeat("b", 2000)))
	built, err := bt.CreateHybridTorrent(bt.Options{
		Name:        "acme-pf",
		Files:       []bt.FileSource{{Path: "a.bin", FilePath: abs1, Size: s1}, {Path: "b.bin", FilePath: abs2, Size: s2}},
		PieceLength: 16384,
		PadStyle:    bt.PadStyleIndexed,
	})
	if err != nil {
		t.Fatal(err)
	}
	p := seedEventFor(t, "acme/pf", built.InfoHashV1,
		[]nostr.ModelFile{
			{Name: "a.bin", Size: s1, SHA256: d1},
			{Name: "b.bin", Size: s2, SHA256: d2},
		},
		[]string{"https://pirateface.org/announce"}, nil)

	match, tried, err := matchSeedTorrent(dir, p, "", "acme-pf", 0)
	if err != nil {
		t.Fatal(err)
	}
	if match == nil {
		t.Fatalf("expected an indexed-pad rebuild match, tried=%v", tried)
	}
	if match.PieceLength != 16384 {
		t.Fatalf("matched pieceLength=%d, want 16384", match.PieceLength)
	}
	sawIndexed := false
	for _, e := range tried {
		if strings.Contains(e, `padStyle=indexed`) && strings.Contains(e, `padLast=true`) {
			sawIndexed = true
		}
	}
	if !sawIndexed {
		t.Fatalf("tried log lacks padStyle=indexed/padLast=true entries: %v", tried)
	}
}

// TestSeedForceMultiFileRebuild rebuild-matches a PirateFace PACKING_SPEC v1
// single-file multi-file torrent (info.files, no pad) via the forceMultiFile
// "rebuild multi-1file" variant.
func TestSeedForceMultiFileRebuild(t *testing.T) {
	dir := t.TempDir()
	size, digest, abs := writeSeedFixture(t, dir, "model.gguf", []byte(strings.Repeat("z", 1000)))
	built, err := bt.CreateHybridTorrent(bt.Options{
		Name:           "acme-m1",
		Files:          []bt.FileSource{{Path: "model.gguf", FilePath: abs, Size: size}},
		PieceLength:    16384,
		ForceMultiFile: true,
	})
	if err != nil {
		t.Fatal(err)
	}
	p := seedEventFor(t, "acme/m1", built.InfoHashV1,
		[]nostr.ModelFile{{Name: "model.gguf", Size: size, SHA256: digest}}, nil, nil)

	match, tried, err := matchSeedTorrent(dir, p, "", "acme-m1", 0)
	if err != nil {
		t.Fatal(err)
	}
	if match == nil {
		t.Fatalf("expected a forceMultiFile rebuild match, tried=%v", tried)
	}
	sawMulti1File := false
	for _, e := range tried {
		if strings.Contains(e, `rebuild multi-1file "acme-m1"`) {
			sawMulti1File = true
		}
	}
	if !sawMulti1File {
		t.Fatalf("tried log lacks the multi-1file variant: %v", tried)
	}
}

// TestSeedCanonicalV11NameAndOAPPieceBoundaries verifies Canonical Packing v1.1
// <org>--<repo>@<rev12> name candidates in seed rebuilds, OAP v0.6 §6 exact
// integer piece-length boundaries, and selectModelEvent OAP Content ID matching.
func TestSeedCanonicalV11NameAndOAPPieceBoundaries(t *testing.T) {
	if got := bt.PirateFacePieceLength(524_288_000); got != 262_144 {
		t.Fatalf("PirateFacePieceLength(524_288_000) = %d, want 262_144", got)
	}
	if got := bt.PirateFacePieceLength(524_288_001); got != 524_288 {
		t.Fatalf("PirateFacePieceLength(524_288_001) = %d, want 524_288", got)
	}
	if got := bt.PirateFacePieceLength(57000 * 64 * 1024 * 1024); got != 64*1024*1024 {
		t.Fatalf("PirateFacePieceLength(57000*64MiB) = %d, want 64MiB", got)
	}
	if got := bt.PirateFacePieceLength(57000*64*1024*1024 + 1); got != 128*1024*1024 {
		t.Fatalf("PirateFacePieceLength(57000*64MiB+1) = %d, want 128MiB", got)
	}

	dir := t.TempDir()
	if err := os.MkdirAll(filepath.Join(dir, "a"), 0o755); err != nil {
		t.Fatal(err)
	}
	s1, d1, abs1 := writeSeedFixture(t, dir, "a.txt", []byte("hello"))
	s2, d2, abs2 := writeSeedFixture(t, dir, filepath.Join("a", "b"), []byte(strings.Repeat("x", 16385)))

	const rev = "3ef64303abd0e81681d257437fc35d1ab0d49519"
	padLast := true
	built, err := bt.CreateHybridTorrent(bt.Options{
		Name:           "unsloth--Qwen4-35B-A3B-GGUF@3ef64303abd0",
		Files:          []bt.FileSource{{Path: "a.txt", FilePath: abs1, Size: s1}, {Path: "a/b", FilePath: abs2, Size: s2}},
		PieceLength:    bt.PirateFacePieceLength(s1 + s2),
		PadLastFile:    &padLast,
		PadStyle:       bt.PadStyleIndexed,
		ForceMultiFile: true,
	})
	if err != nil {
		t.Fatal(err)
	}
	if built.InfoHashV1 != "74315edc8eadb7c1473b4d10134190175f932a36" {
		t.Fatalf("v1 = %s, want golden Packing v1.1 btih", built.InfoHashV1)
	}

	_, sk := testNsec(t)
	total := s1 + s2
	ev, err := nostr.CreateModelEvent(nostr.ModelPublishInput{
		Title:         "unsloth/Qwen4-35B-A3B-GGUF",
		ModelID:       "unsloth/Qwen4-35B-A3B-GGUF",
		InfoHashHex:   built.InfoHashV1,
		InfoHashV2Hex: built.InfoHashV2,
		Revision:      rev,
		TotalSize:     &total,
		Categories:    []string{"pirateface"},
		Files: []nostr.ModelFile{
			{Name: "a.txt", Size: s1, SHA256: d1},
			{Name: "a/b", Size: s2, SHA256: d2},
		},
	}, sk)
	if err != nil {
		t.Fatal(err)
	}
	p, err := nostr.ParseModelEvent(ev)
	if err != nil {
		t.Fatal(err)
	}

	// Default nameCandidates (explicit == "") must find unsloth--Qwen4-35B-A3B-GGUF@3ef64303abd0
	match, tried, err := matchSeedTorrent(dir, p, "", "", 0)
	if err != nil {
		t.Fatal(err)
	}
	if match == nil || match.Name != "unsloth--Qwen4-35B-A3B-GGUF@3ef64303abd0" {
		t.Fatalf("expected Canonical Packing v1.1 rebuild match without explicit --name, match=%+v tried=%v", match, tried)
	}

	// selectModelEvent resolves directly by OAP Content ID
	const goldenOAP = "oap:tree:sha256:af27def061b9446adbaf37af63fd72649c1fa5d07f0281c66899efd315445f6b"
	sel, _, err := selectModelEvent([]*nostr.ParsedModelEvent{p}, goldenOAP, "", nil)
	if err != nil || sel == nil || sel.ModelID != "unsloth/Qwen4-35B-A3B-GGUF" {
		t.Fatalf("expected selectModelEvent to match by OAP Content ID %s, got %+v (err=%v)", goldenOAP, sel, err)
	}

	// filterEligibleEvents matches --filter by OAP Content ID and skips truncated compacted events
	compactedTotal := int64(5_000_000_000)
	compactedEvRaw, err := nostr.CreateModelEvent(nostr.ModelPublishInput{
		Title:        "HuggingFaceFW/fineweb-huge",
		ModelID:      "HuggingFaceFW/fineweb-huge",
		InfoHashHex:  "1111111111111111111111111111111111111111",
		TotalSize:    &compactedTotal,
		OAPContentID: "oap:tree:sha256:" + strings.Repeat("a", 64),
		Files:        []nostr.ModelFile{{Name: "a.txt", Size: s1, SHA256: d1}},
	}, sk)
	if err != nil {
		t.Fatal(err)
	}
	compactedParsed, err := nostr.ParseModelEvent(compactedEvRaw)
	if err != nil {
		t.Fatal(err)
	}
	eligibleAll := filterEligibleEvents([]*nostr.ParsedModelEvent{p, compactedParsed}, "", "", nil)
	if len(eligibleAll) != 1 || eligibleAll[0].ModelID != "unsloth/Qwen4-35B-A3B-GGUF" {
		t.Fatalf("expected filterEligibleEvents to skip compacted event, got %+v", eligibleAll)
	}
	eligibleOAP := filterEligibleEvents([]*nostr.ParsedModelEvent{p, compactedParsed}, "", goldenOAP, nil)
	if len(eligibleOAP) != 1 || eligibleOAP[0].OAPContentID != goldenOAP {
		t.Fatalf("expected filterEligibleEvents to match OAP Content ID %s, got %+v", goldenOAP, eligibleOAP)
	}
}