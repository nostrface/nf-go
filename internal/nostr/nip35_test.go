package nostr

import (
	"errors"
	"strings"
	"testing"
)

func fixedSecretKey() []byte {
	// deterministic 32-byte key for tests
	k := make([]byte, 32)
	for i := range k {
		k[i] = byte(i + 1)
	}
	return k
}

func sampleInput() ModelPublishInput {
	size := int64(1234567890)
	seeders := int64(7)
	leeplers := int64(3)
	createdAt := int64(1734177600)
	return ModelPublishInput{
		Title:       "Llama 3 70B Instruct",
		ModelID:     "meta-llama/Llama-3-70B",
		InfoHashHex: "0102030405060708090a0b0c0d0e0f1011121314",
		InfoHashV2Hex: strings.Repeat("ab", 32),
		Type:        ModelTypeModel,
		Revision:    "abc123revision",
		Upstream:    "https://huggingface.co/meta-llama/Llama-3-70B",
		Formats:     []string{"gguf", "safetensors"},
		TotalSize:   &size,
		Trackers:    []string{"udp://tracker.example.com:1337/announce"},
		License:    "mit",
		Architecture: "llama",
		Quantization: "Q4_K_M",
		Params:       "70B",
		Files: []ModelFile{
			{Name: "llama-3-70b.Q4_K_M.gguf", Size: 1234567890, SHA256: strings.Repeat("DE", 32), PiecesRoot: strings.Repeat("cd", 32)},
		},
		WebSeeds:     []string{"http://seed.example.com/file"},
		FlatWebSeeds: []string{"https://huggingface.co/meta-llama/Llama-3-70B/resolve/main"},
		Categories:   []string{"llm"},
		Description:  "Meta Llama 3 70B instruct, 8-bit quantized.",
		Seeders:      &seeders,
		Leechers:     &leeplers,
		CreatedAt:    &createdAt,
	}
}

func TestCreateModelEventTagOrder(t *testing.T) {
	in := sampleInput()
	tags, err := BuildModelTags(in)
	if err != nil {
		t.Fatalf("BuildModelTags: %v", err)
	}
	// exact order per spec §4.2 / nip35.ts buildModelTags
	wantOrder := []string{
		"title", "t", "d", "x", "i", "i", "type", "revision", "upstream",
		"format", "format", "size", "tracker", "license", "architecture",
		"quantization", "params", "file", "sha256", "webseed", "webseed",
		"category", "seeders", "leechers",
	}
	if len(tags) != len(wantOrder) {
		t.Fatalf("tag count = %d, want %d (tags=%v)", len(tags), len(wantOrder), tags)
	}
	for i, want := range wantOrder {
		if tags[i][0] != want {
			t.Errorf("tag[%d] = %q, want %q", i, tags[i][0], want)
		}
	}
	// specific values
	if tags[3][1] != in.InfoHashHex {
		t.Errorf("x tag = %q", tags[3][1])
	}
	if tags[4][1] != "btmh:1220"+strings.Repeat("ab", 32) {
		t.Errorf("i tag = %q", tags[4][1])
	}
	if !strings.HasPrefix(tags[5][1], "oap:tree:sha256:") {
		t.Errorf("oap i tag = %q", tags[5][1])
	}
	if tags[20][2] != "flat" {
		t.Errorf("flat webseed tag missing 'flat' marker: %v", tags[20])
	}
	if len(tags[19]) != 2 {
		t.Errorf("plain webseed tag should have 2 elements: %v", tags[19])
	}
	if tags[17][3] != strings.Repeat("cd", 32) {
		t.Errorf("file pieces root missing: %v", tags[17])
	}
	if tags[18][2] != strings.Repeat("de", 32) {
		t.Errorf("sha256 tag not lowercased: %v", tags[18])
	}
}

func TestModelEventBuildParseRoundTrip(t *testing.T) {
	sk := fixedSecretKey()
	in := sampleInput()
	ev, err := CreateModelEvent(in, sk)
	if err != nil {
		t.Fatalf("CreateModelEvent: %v", err)
	}
	if ev.Kind != ModelEventKind {
		t.Fatalf("kind = %d, want %d", ev.Kind, ModelEventKind)
	}
	if ev.CreatedAt != 1734177600 {
		t.Errorf("created_at = %d, want fixed 1734177600", ev.CreatedAt)
	}
	if !VerifyEvent(ev) {
		t.Fatal("VerifyEvent rejected the event we just signed")
	}
	parsed, err := ParseModelEvent(ev)
	if err != nil {
		t.Fatalf("ParseModelEvent: %v", err)
	}
	if parsed.Title != in.Title {
		t.Errorf("title = %q", parsed.Title)
	}
	if parsed.ModelID != in.ModelID {
		t.Errorf("modelId = %q", parsed.ModelID)
	}
	if parsed.InfoHashHex != in.InfoHashHex {
		t.Errorf("infohash = %q", parsed.InfoHashHex)
	}
	if parsed.InfoHashV2 != strings.Repeat("ab", 32) {
		t.Errorf("v2 infohash = %q", parsed.InfoHashV2)
	}
	if parsed.Type != ModelTypeModel {
		t.Errorf("type = %q", parsed.Type)
	}
	if parsed.Revision != in.Revision || parsed.Upstream != in.Upstream {
		t.Errorf("revision/upstream = %q/%q", parsed.Revision, parsed.Upstream)
	}
	if len(parsed.Formats) != 2 || parsed.Formats[0] != "gguf" {
		t.Errorf("formats = %v", parsed.Formats)
	}
	if parsed.TotalSize != 1234567890 {
		t.Errorf("totalSize = %d", parsed.TotalSize)
	}
	if len(parsed.Trackers) != 1 {
		t.Errorf("trackers = %v", parsed.Trackers)
	}
	if parsed.License != "mit" || parsed.Architecture != "llama" || parsed.Quantization != "Q4_K_M" || parsed.Params != "70B" {
		t.Errorf("meta fields = %q/%q/%q/%q", parsed.License, parsed.Architecture, parsed.Quantization, parsed.Params)
	}
	if len(parsed.Files) != 1 || parsed.Files[0].Name != "llama-3-70b.Q4_K_M.gguf" || parsed.Files[0].Size != 1234567890 {
		t.Fatalf("files = %+v", parsed.Files)
	}
	if parsed.Files[0].SHA256 != strings.Repeat("de", 32) {
		t.Errorf("file sha256 = %q", parsed.Files[0].SHA256)
	}
	if parsed.Files[0].PiecesRoot != strings.Repeat("cd", 32) {
		t.Errorf("file piecesRoot = %q", parsed.Files[0].PiecesRoot)
	}
	if len(parsed.WebSeedEntries) != 2 || parsed.WebSeedEntries[0].Flat || !parsed.WebSeedEntries[1].Flat {
		t.Errorf("webseed entries = %+v", parsed.WebSeedEntries)
	}
	if len(parsed.Categories) != 1 || parsed.Categories[0] != "llm" {
		t.Errorf("categories = %v", parsed.Categories)
	}
	if parsed.Description != in.Description {
		t.Errorf("description = %q", parsed.Description)
	}
}

func TestParseModelEventRejectsTamperedEvent(t *testing.T) {
	sk := fixedSecretKey()
	ev, err := CreateModelEvent(sampleInput(), sk)
	if err != nil {
		t.Fatalf("CreateModelEvent: %v", err)
	}
	// tamper: change content without re-signing
	tampered := *ev
	tampered.Content = "evil content"
	if _, err := ParseModelEvent(&tampered); !errors.Is(err, ErrInvalidModelEvent) {
		t.Errorf("tampered content: err = %v, want ErrInvalidModelEvent", err)
	}
	// tamper: change the x tag (infohash) without re-signing
	tampered2 := *ev
	tampered2.Tags = cloneTags(ev.Tags)
	tampered2.Tags[3][1] = strings.Repeat("ee", 20)
	if _, err := ParseModelEvent(&tampered2); !errors.Is(err, ErrInvalidModelEvent) {
		t.Errorf("tampered x tag: err = %v, want ErrInvalidModelEvent", err)
	}
	// missing required x tag
	noX := *ev
	noX.Tags = nil
	for _, tag := range ev.Tags {
		if tag[0] != "x" {
			noX.Tags = append(noX.Tags, tag)
		}
	}
	if _, err := ParseModelEvent(&noX); !errors.Is(err, ErrInvalidModelEvent) {
		t.Errorf("missing x tag: err = %v, want ErrInvalidModelEvent", err)
	}
	// wrong kind
	wrongKind := *ev
	wrongKind.Kind = 1
	if _, err := ParseModelEvent(&wrongKind); !errors.Is(err, ErrInvalidModelEvent) {
		t.Errorf("wrong kind: err = %v, want ErrInvalidModelEvent", err)
	}
}

func TestParseModelEventLegacyTitleFallback(t *testing.T) {
	// An event whose title lives only in the legacy `t` tag still parses.
	sk := fixedSecretKey()
	pk, err := PublicKey(sk)
	if err != nil {
		t.Fatalf("PublicKey: %v", err)
	}
	in := sampleInput()
	tags := [][]string{
		{"t", "Legacy Title"},
		{"d", in.ModelID},
		{"x", in.InfoHashHex},
	}
	ev, err := SignEvent(EventTemplate{
		Kind:      ModelEventKind,
		CreatedAt: 1734177600,
		Tags:      tags,
		Content:   in.Description,
	}, encodeHex(pk), sk)
	if err != nil {
		t.Fatalf("SignEvent: %v", err)
	}
	parsed, err := ParseModelEvent(ev)
	if err != nil {
		t.Fatalf("legacy-title parse failed: %v", err)
	}
	if parsed.Title != "Legacy Title" {
		t.Errorf("title = %q, want %q (legacy t fallback)", parsed.Title, "Legacy Title")
	}
}

func TestBuildModelTagsValidation(t *testing.T) {
	base := sampleInput()
	cases := []struct {
		name   string
		mutate func(*ModelPublishInput)
	}{
		{"bad infohash", func(in *ModelPublishInput) { in.InfoHashHex = "zz" }},
		{"short infohash", func(in *ModelPublishInput) { in.InfoHashHex = strings.Repeat("ab", 19) }},
		{"bad type", func(in *ModelPublishInput) { in.Type = "widget" }},
		{"bad v2 infohash", func(in *ModelPublishInput) { in.InfoHashV2Hex = "abcd" }},
		{"negative size", func(in *ModelPublishInput) { n := int64(-1); in.TotalSize = &n }},
		{"bad pieces root", func(in *ModelPublishInput) { in.Files[0].PiecesRoot = "xyz" }},
	}
	for _, tc := range cases {
		in := base
		// Deep-copy the mutable slices so a case that mutates them
		// (e.g. Files[0].PiecesRoot) cannot leak into later cases.
		in.Files = append([]ModelFile(nil), base.Files...)
		in.Formats = append([]string(nil), base.Formats...)
		in.Trackers = append([]string(nil), base.Trackers...)
		in.WebSeeds = append([]string(nil), base.WebSeeds...)
		in.FlatWebSeeds = append([]string(nil), base.FlatWebSeeds...)
		in.Categories = append([]string(nil), base.Categories...)
		tc.mutate(&in)
		if _, err := BuildModelTags(in); err == nil {
			t.Errorf("%s: expected error", tc.name)
		}
	}
	// dataset type is allowed
	in := base
	in.Files = append([]ModelFile(nil), base.Files...)
	in.Type = ModelTypeDataset
	if _, err := BuildModelTags(in); err != nil {
		t.Errorf("dataset type rejected: %v", err)
	}
}

func cloneTags(tags [][]string) [][]string {
	out := make([][]string, len(tags))
	for i, t := range tags {
		out[i] = append([]string(nil), t...)
	}
	return out
}