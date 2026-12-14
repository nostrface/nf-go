package nostr

import (
	"strings"
	"testing"
)

const (
	testCIDv0 = "QmYwAPJzv5CZsnA625s3Xf2nemtYgPpHdWEz79ojWnPbdG"
	testCIDv1 = "bafybeigdyrzt5sfp7udm7hu76uh7y26nf3efuylqabf3oclgtqy55fbzdi"
)

func TestIPFSCIDValidationAndGatewayURLs(t *testing.T) {
	if !IsValidIPFSCID(testCIDv0) {
		t.Fatalf("expected valid CIDv0 %q", testCIDv0)
	}
	if !IsValidIPFSCID(testCIDv1) {
		t.Fatalf("expected valid CIDv1 %q", testCIDv1)
	}
	for _, bad := range []string{"", "not-a-cid", "QmShort", "bafyshort", "https://ipfs.io/ipfs/" + testCIDv1} {
		if IsValidIPFSCID(bad) {
			t.Fatalf("expected invalid CID %q to be rejected", bad)
		}
	}

	urls := IPFSGatewayURLs(testCIDv1, "sub/my model.gguf", nil)
	if len(urls) != len(DefaultIPFSGateways) {
		t.Fatalf("got %d gateway urls, want %d", len(urls), len(DefaultIPFSGateways))
	}
	if urls[0] != "https://ipfs.orbitor.dev/ipfs/"+testCIDv1+"/sub/my%20model.gguf" {
		t.Fatalf("unexpected url[0]: %q", urls[0])
	}
	baseOnly := IPFSGatewayURLs(testCIDv1, "", []string{"https://gw.example/ipfs"})
	if len(baseOnly) != 1 || baseOnly[0] != "https://gw.example/ipfs/"+testCIDv1+"/" {
		t.Fatalf("unexpected base-only gateway url: %v", baseOnly)
	}
	if got := IPFSGatewayURLs("bad", "a.bin", nil); got != nil {
		t.Fatalf("expected nil for invalid CID, got %v", got)
	}
}

func TestModelEventIPFSTagsRoundTripAndOrder(t *testing.T) {
	sk := fixedSecretKey()
	in := sampleInput()
	in.IPFSCIDs = []string{testCIDv1, testCIDv0, testCIDv1} // duplicate should dedupe
	tags, err := BuildModelTags(in)
	if err != nil {
		t.Fatalf("BuildModelTags: %v", err)
	}
	// Verify ipfs tags appear after webseed and before category
	lastWebseed, firstIPFS, lastIPFS, firstCategory := -1, -1, -1, -1
	for i, tag := range tags {
		switch tag[0] {
		case "webseed":
			lastWebseed = i
		case "ipfs":
			if firstIPFS == -1 {
				firstIPFS = i
			}
			lastIPFS = i
		case "category":
			if firstCategory == -1 {
				firstCategory = i
			}
		}
	}
	if !(lastWebseed < firstIPFS && lastIPFS < firstCategory) {
		t.Fatalf("unexpected ipfs tag placement: webseed=%d ipfs=%d..%d category=%d", lastWebseed, firstIPFS, lastIPFS, firstCategory)
	}
	if lastIPFS-firstIPFS+1 != 2 {
		t.Fatalf("expected 2 deduplicated ipfs tags, got %d", lastIPFS-firstIPFS+1)
	}

	ev, err := CreateModelEvent(in, sk)
	if err != nil {
		t.Fatalf("CreateModelEvent: %v", err)
	}
	parsed, err := ParseModelEvent(ev)
	if err != nil {
		t.Fatalf("ParseModelEvent: %v", err)
	}
	if len(parsed.IPFSCIDs) != 2 || parsed.IPFSCIDs[0] != testCIDv1 || parsed.IPFSCIDs[1] != testCIDv0 {
		t.Fatalf("parsed IPFSCIDs = %v, want [%s %s]", parsed.IPFSCIDs, testCIDv1, testCIDv0)
	}

	// Invalid CID must fail BuildModelTags
	bad := sampleInput()
	bad.IPFSCIDs = []string{"not-a-valid-cid"}
	if _, err := BuildModelTags(bad); err == nil {
		t.Fatal("expected error for invalid IPFS CID")
	}
}

func TestNormalizeAndPartitionSlices(t *testing.T) {
	cases := []struct {
		in   string
		want string
		ok   bool
	}{
		{"s00", "s00", true},
		{"S3", "s03", true},
		{"12", "s12", true},
		{" 0 ", "s00", true},
		{"", "", false},
		{"-1", "", false},
		{"abc", "", false},
		{"10000", "", false},
	}
	for _, tc := range cases {
		got, ok := NormalizeSliceID(tc.in)
		if ok != tc.ok || got != tc.want {
			t.Fatalf("NormalizeSliceID(%q) = (%q, %v), want (%q, %v)", tc.in, got, ok, tc.want, tc.ok)
		}
	}

	files := []ParsedModelFile{
		{Name: "model-00002.safetensors", Size: 600},
		{Name: "sub/a.json", Size: 100},
		{Name: "config.json", Size: 50},
		{Name: "model-00001.safetensors", Size: 700},
		{Name: "model-00003.safetensors", Size: 1200}, // larger than cap -> gets own slice
	}
	slices := PartitionModelSlices(files, 1000)
	// BEP-52 path sort order: config.json (50), model-00001 (700), model-00002 (600), model-00003 (1200), sub/a.json (100)
	// s00: config.json + model-00001 = 750
	// s01: model-00002 = 600 (600+1200 > 1000)
	// s02: model-00003 = 1200 (1200+100 > 1000)
	// s03: sub/a.json = 100
	if len(slices) != 4 {
		t.Fatalf("got %d slices, want 4: %+v", len(slices), slices)
	}
	if slices[0].ID != "s00" || len(slices[0].Files) != 2 || slices[0].TotalSize != 750 {
		t.Fatalf("unexpected s00: %+v", slices[0])
	}
	if slices[0].Files[0].Name != "config.json" || slices[0].Files[1].Name != "model-00001.safetensors" {
		t.Fatalf("unexpected s00 file order: %+v", slices[0].Files)
	}
	if slices[2].ID != "s02" || slices[2].TotalSize != 1200 {
		t.Fatalf("unexpected s02: %+v", slices[2])
	}
	if sl := FindSlice(slices, "S1"); sl == nil || sl.ID != "s01" {
		t.Fatalf("FindSlice(S1) = %+v", sl)
	}
	if sl := FindSlice(slices, "99"); sl != nil {
		t.Fatalf("FindSlice(99) expected nil, got %+v", sl)
	}
}

func TestParseSeedingStatusAndSliceCoverage(t *testing.T) {
	sk1, _ := GenerateSecretKey()
	sk2, _ := GenerateSecretKey()
	pk1, _ := PublicKey(sk1)
	pk2, _ := PublicKey(sk2)

	now := int64(1750000000)
	evPartialOld, err := SignEvent(EventTemplate{
		Kind:      SeedingStatusKind,
		CreatedAt: now - 200,
		Tags: [][]string{
			{"x", strings.Repeat("a", 40)},
			{"t", "org/model"},
			{"slice", "s00"},
		},
		Content: "seeding slices s00",
	}, encodeHex(pk1), sk1)
	if err != nil {
		t.Fatal(err)
	}
	evPartialNew, err := SignEvent(EventTemplate{
		Kind:      SeedingStatusKind,
		CreatedAt: now - 10,
		Tags: [][]string{
			{"x", strings.Repeat("a", 40)},
			{"t", "org/model"},
			{"slice", "S1"},
			{"slice", "s01"}, // dup
		},
		Content: "seeding slices s01",
	}, encodeHex(pk1), sk1)
	if err != nil {
		t.Fatal(err)
	}
	evFull, err := SignEvent(EventTemplate{
		Kind:      SeedingStatusKind,
		CreatedAt: now - 5,
		Tags: [][]string{
			{"x", strings.Repeat("a", 40)},
			{"t", "org/model"},
		},
		Content: "seeding",
	}, encodeHex(pk2), sk2)
	if err != nil {
		t.Fatal(err)
	}

	pOld, err := ParseSeedingStatusEvent(evPartialOld)
	if err != nil || len(pOld.Slices) != 1 || pOld.Slices[0] != "s00" {
		t.Fatalf("ParseSeedingStatusEvent old: %+v err=%v", pOld, err)
	}
	pNew, err := ParseSeedingStatusEvent(evPartialNew)
	if err != nil || len(pNew.Slices) != 1 || pNew.Slices[0] != "s01" {
		t.Fatalf("ParseSeedingStatusEvent new: %+v err=%v", pNew, err)
	}
	pFull, err := ParseSeedingStatusEvent(evFull)
	if err != nil || len(pFull.Slices) != 0 {
		t.Fatalf("ParseSeedingStatusEvent full: %+v err=%v", pFull, err)
	}

	slices := PartitionModelSlices([]ParsedModelFile{
		{Name: "a.safetensors", Size: 1000},
		{Name: "b.safetensors", Size: 1000},
	}, 1000)

	cov := ComputeSliceCoverage(slices, 0, []ParsedSeedingStatus{*pOld, *pNew, *pFull}, 7*86400, now)
	if cov.FullNodes != 1 || cov.PartialNodes != 1 || cov.TotalSlices != 2 || cov.CoveredSlices != 2 || cov.CoveragePct != 100 {
		t.Fatalf("unexpected coverage summary: %+v", cov)
	}
	// pk1's newer event replaced s00 with s01, so s00 has 0 partial seeders and s01 has 1.
	if cov.Slices[0].PartialSeeders != 0 || cov.Slices[1].PartialSeeders != 1 {
		t.Fatalf("expected newest event per pubkey to win: %+v", cov.Slices)
	}
	if cov.MinReplication != 1 {
		t.Fatalf("MinReplication = %d, want 1", cov.MinReplication)
	}
}
