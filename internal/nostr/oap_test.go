package nostr

import (
	"encoding/hex"
	"strings"
	"testing"
)

const (
	golden2LeafOAPID = "oap:tree:sha256:af27def061b9446adbaf37af63fd72649c1fa5d07f0281c66899efd315445f6b"
	golden3LeafOAPID = "oap:tree:sha256:730937e768d2918b7cd3f372cffecf1573597c2878599704b34711d280f7febf"
)

func golden2LeafFiles() []ModelFile {
	return []ModelFile{
		{
			Name:   "a.txt",
			Size:   5,
			SHA256: "2cf24dba5fb0a30e26e83b2ac5b9e29e1b161e5c1fa7425e73043362938b9824",
		},
		{
			Name:   "a/b",
			Size:   16385,
			SHA256: "39061532d423f2d385027b9d40fc07e2bedf7bf3151e8f8bdd5ff005cd5136d1",
		},
	}
}

func golden3LeafFiles() []ModelFile {
	return []ModelFile{
		{
			Name:   "a.txt",
			Size:   9,
			SHA256: "b3c3d22f7378b7f5de4f0be46a4f3b0e9c6f268c717937f89250dbe8b477033c",
		},
		{
			Name:   ".gitattributes",
			Size:   50,
			SHA256: "ee05350c7fda0af4da116020dd7b976d731de3beed4f5e717d5bcc95ead24550",
		},
		{
			Name:   "a/b",
			Size:   22,
			SHA256: "54594381c6a76ff45d5aeb03792fe3c7b0507d6495797e739aaa68f6665fd902",
		},
	}
}

func TestOAPTreeSHA256GoldenConformanceVectors(t *testing.T) {
	if CompareOAPPathsComponentWise("a/b", "a.txt") >= 0 {
		t.Fatal("expected component-wise ordering 'a/b' < 'a.txt'")
	}
	if got := ComputeOAPTreeSHA256(golden2LeafFiles()); got != golden2LeafOAPID {
		t.Fatalf("2-leaf OAP ID = %s, want %s", got, golden2LeafOAPID)
	}
	if got := ComputeOAPTreeSHA256(golden3LeafFiles()); got != golden3LeafOAPID {
		t.Fatalf("3-leaf OAP ID = %s, want %s", got, golden3LeafOAPID)
	}

	// Excluded v1.1 junk paths are ignored without requiring SHA256
	withJunk := append(golden2LeafFiles(),
		ModelFile{Name: ".pad/1-245759", Size: 245759},
		ModelFile{Name: ".DS_Store", Size: 6148},
	)
	if got := ComputeOAPTreeSHA256(withJunk); got != golden2LeafOAPID {
		t.Fatalf("withJunk OAP ID = %s, want %s", got, golden2LeafOAPID)
	}

	// Missing SHA256 on eligible file returns empty
	incomplete := append(golden2LeafFiles(), ModelFile{Name: "README.md", Size: 100})
	if got := ComputeOAPTreeSHA256(incomplete); got != "" {
		t.Fatalf("expected empty OAP ID for incomplete file hashes, got %s", got)
	}
}

func TestOAPDualEmissionAndKind2003Synthesis(t *testing.T) {
	sk := fixedSecretKey()
	pk, err := PublicKey(sk)
	if err != nil {
		t.Fatal(err)
	}
	pubkeyHex := strings.ToLower(hex.EncodeToString(pk))

	createdAt := int64(1735689600)
	ev, err := CreateModelEvent(ModelPublishInput{
		Title:         "unsloth/Qwen4-35B-A3B-GGUF",
		ModelID:       "unsloth/Qwen4-35B-A3B-GGUF",
		InfoHashHex:   "74315edc8eadb7c1473b4d10134190175f932a36",
		InfoHashV2Hex: "d0ec013e7d72f63c5e181f81e1d0defffdb2a0343fb1d72621c678af412d0815",
		Files:         golden2LeafFiles(),
		CreatedAt:     &createdAt,
	}, sk)
	if err != nil {
		t.Fatalf("CreateModelEvent: %v", err)
	}
	parsed, err := ParseModelEvent(ev)
	if err != nil {
		t.Fatalf("ParseModelEvent: %v", err)
	}
	if parsed.OAPContentID != golden2LeafOAPID {
		t.Fatalf("parsed.OAPContentID = %s, want %s", parsed.OAPContentID, golden2LeafOAPID)
	}

	// Legacy kind:2003 without explicit ["i", "oap:..."] tag derives OAPContentID automatically
	legacyTags := [][]string{
		{"title", "Legacy Archive"},
		{"d", "org/legacy"},
		{"x", "74315edc8eadb7c1473b4d10134190175f932a36"},
		{"file", "a.txt", "5"},
		{"sha256", "a.txt", golden2LeafFiles()[0].SHA256},
		{"file", "a/b", "16385"},
		{"sha256", "a/b", golden2LeafFiles()[1].SHA256},
	}
	legacyEv, err := SignEvent(EventTemplate{
		Kind:      ModelEventKind,
		CreatedAt: createdAt,
		Tags:      legacyTags,
	}, pubkeyHex, sk)
	if err != nil {
		t.Fatal(err)
	}
	legacyParsed, err := ParseModelEvent(legacyEv)
	if err != nil {
		t.Fatal(err)
	}
	if legacyParsed.OAPContentID != golden2LeafOAPID {
		t.Fatalf("legacyParsed.OAPContentID = %s, want %s", legacyParsed.OAPContentID, golden2LeafOAPID)
	}

	// Compacted >440 KiB event with explicit OAPContentID override preserves full-tree OAP ID
	fullSize := int64(16390)
	compactedEv, err := CreateModelEvent(ModelPublishInput{
		Title:         "org/compacted-dataset",
		ModelID:       "org/compacted-dataset",
		InfoHashHex:   "74315edc8eadb7c1473b4d10134190175f932a36",
		InfoHashV2Hex: "d0ec013e7d72f63c5e181f81e1d0defffdb2a0343fb1d72621c678af412d0815",
		TotalSize:     &fullSize,
		OAPContentID:  golden2LeafOAPID,
		Files:         golden2LeafFiles()[:1],
		CreatedAt:     &createdAt,
	}, sk)
	if err != nil {
		t.Fatalf("CreateModelEvent compacted: %v", err)
	}
	compactedParsed, err := ParseModelEvent(compactedEv)
	if err != nil {
		t.Fatal(err)
	}
	if compactedParsed.OAPContentID != golden2LeafOAPID {
		t.Fatalf("compactedParsed.OAPContentID = %s, want %s", compactedParsed.OAPContentID, golden2LeafOAPID)
	}

	// Legacy truncated kind:2003 event (declared size > sum of inline files, no explicit oap tag)
	// leaves OAPContentID unresolved per oap.nostrface@0.1 §2.
	truncEv, err := SignEvent(EventTemplate{
		Kind:      ModelEventKind,
		CreatedAt: createdAt,
		Tags: [][]string{
			{"title", "Truncated Dataset"},
			{"d", "org/truncated"},
			{"x", "74315edc8eadb7c1473b4d10134190175f932a36"},
			{"size", "16390"},
			{"file", "a.txt", "5"},
			{"sha256", "a.txt", golden2LeafFiles()[0].SHA256},
		},
	}, pubkeyHex, sk)
	if err != nil {
		t.Fatal(err)
	}
	truncParsed, err := ParseModelEvent(truncEv)
	if err != nil {
		t.Fatal(err)
	}
	if truncParsed.OAPContentID != "" {
		t.Fatalf("expected empty OAPContentID on truncated legacy event, got %s", truncParsed.OAPContentID)
	}

	// Kind 3420 manifest + Kind 33420 location events
	if OAPManifestEventKind != 3420 || OAPLegacyManifestEventKind != 13420 {
		t.Fatalf("unexpected OAP manifest kinds: %d / %d", OAPManifestEventKind, OAPLegacyManifestEventKind)
	}
	pubID := "oap-pub:blake3:" + strings.Repeat("11", 32)
	manifestEv, err := CreateOAPManifestEvent(OAPManifestEventInput{
		ContentID:     golden2LeafOAPID,
		LogicalItemID: "oap-item:ai:unsloth/Qwen4-35B-A3B-GGUF",
		PublisherID:   pubID,
		PayloadJSON:   `{"content_id":"` + golden2LeafOAPID + `","oap_version":"0.5","type":"manifest"}`,
		Slices:        []string{"s00", "s01"},
		CreatedAt:     &createdAt,
	}, sk)
	if err != nil {
		t.Fatalf("CreateOAPManifestEvent: %v", err)
	}
	if manifestEv.Kind != 3420 || !VerifyEvent(manifestEv) {
		t.Fatalf("invalid Kind 3420 event: kind=%d", manifestEv.Kind)
	}

	expiresAt := createdAt + 7*86400
	locEv, err := CreateOAPLocationEvent(OAPLocationEventInput{
		ContentID:   golden2LeafOAPID,
		AnnouncerID: pubID,
		Endpoints: []OAPLocationEndpoint{
			{
				Protocol: "bittorrent",
				URI:      "magnet:?xt=urn:btih:74315edc8eadb7c1473b4d10134190175f932a36",
				Priority: 10,
			},
		},
		Slices:      []string{"s00"},
		AnnouncedAt: &createdAt,
		ExpiresAt:   &expiresAt,
	}, sk)
	if err != nil {
		t.Fatalf("CreateOAPLocationEvent: %v", err)
	}
	if locEv.Kind != OAPLocationEventKind || !VerifyEvent(locEv) {
		t.Fatalf("invalid Kind 33420 event: kind=%d", locEv.Kind)
	}
}
