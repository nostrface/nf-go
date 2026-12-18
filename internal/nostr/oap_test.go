package nostr

import (
	"bytes"
	"encoding/hex"
	"encoding/json"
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
	if compactedParsed.OAPContentID != "" || compactedParsed.ClaimedOAPContentID != golden2LeafOAPID {
		t.Fatalf("compactedParsed.OAPContentID = %s, want %s", compactedParsed.OAPContentID, golden2LeafOAPID)
	}

	falseID := "oap:tree:sha256:" + strings.Repeat("1", 64)
	conflict, err := SignEvent(EventTemplate{Kind: ModelEventKind, CreatedAt: createdAt,
		Tags: append(legacyTags, []string{"i", falseID})}, pubkeyHex, sk)
	if err != nil {
		t.Fatal(err)
	}
	got, err := ParseModelEvent(conflict)
	if err != nil || got.OAPContentID != golden2LeafOAPID || got.ClaimedOAPContentID != falseID {
		t.Fatal("conflicting claim replaced computed tree", err)
	}
	in := sampleInput()
	in.OAPContentID = falseID
	if _, err := BuildModelTags(in); err == nil {
		t.Fatal("accepted conflicting OAP ID")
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
}

// Cross-language fixture from the NostrFace TypeScript builder and oap-go.
func TestOAPArchiveRecords(t *testing.T) {
	for _, tc := range []struct{ base, manifest, location string }{
		{"", "d21e9ea6a69cdabdfda2942b8533c3a93dd9fd0876f9a978622e116eabacd5e1", "3477b01c02c0ae961bb29473ba53dde958f461eb6bc6cbec3fe81098e136bc80"},
		{"https://example.org/trees", "03eaa8a57704721a254b011e23b1019c9a5167373483b2f067d7f1eec4bd6f73", "415f2cc49b403743d0a0cd57aa049e305acd70d2c2f6064429473f624af0c427"},
	} {
		records, err := CreateOAPArchiveEvents(OAPArchive{
			Files: golden2LeafFiles()[:1], CreatedAt: 1735689600, Title: "Test", LogicalItemID: "oap-item:ai:test/foo",
			TreeBaseURL: tc.base, Magnet: "magnet:?xt=urn:btih:" + strings.Repeat("a", 40)}, bytes.Repeat([]byte{1}, 32))
		if err != nil {
			t.Fatal(err)
		}
		for _, ev := range []*Event{records.Keyset, records.Manifest, records.Location} {
			var body record
			if !VerifyEvent(ev) || json.Unmarshal([]byte(ev.Content), &body) != nil || body["signatures"] == nil {
				t.Fatal("invalid record")
			}
		}
		if !strings.Contains(records.Manifest.Content, "oap-manifest:blake3:"+tc.manifest) ||
			!strings.Contains(records.Location.Content, "oap-loc:blake3:"+tc.location) {
			t.Fatal("unexpected native ID")
		}
		if tc.base != "" && (!strings.Contains(records.Manifest.Content, records.TreeURL) || !strings.Contains(records.TreeJSON, "oap-treeobj:blake3:66c776142eca1e50a40dbac9e05a484b59dbc7d5929a4128222bfab88e1c41a2")) {
			t.Fatal("missing detached tree")
		}
	}
}
