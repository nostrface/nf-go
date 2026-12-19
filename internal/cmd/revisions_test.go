package cmd

import (
	"net/url"
	"testing"

	"github.com/nostrface/nf-go/internal/cli"
	"github.com/nostrface/nf-go/internal/nostr"
)

func testHTTPS(host, path string) string {
	return (&url.URL{Scheme: "https", Host: host, Path: path}).String()
}

func TestBuildRevisionListGenesisAndLatest(t *testing.T) {
	ev1 := &nostr.ParsedModelEvent{
		ModelID:     "org/demo",
		Revision:    "aaaa1111bbbb2222cccc3333dddd4444eeee5555",
		InfoHashHex: "1111111111111111111111111111111111111111",
		TotalSize:   1000,
		Files:       []nostr.ParsedModelFile{{Name: "a.bin", Size: 1000}},
		Event:       &nostr.Event{ID: "e1", Pubkey: "pk1", CreatedAt: 1700000100},
	}
	ev1Dup := &nostr.ParsedModelEvent{
		ModelID:     "org/demo",
		Revision:    "aaaa1111bbbb2222cccc3333dddd4444eeee5555",
		InfoHashHex: "1111111111111111111111111111111111111111",
		TotalSize:   1000,
		Files:       []nostr.ParsedModelFile{{Name: "a.bin", Size: 1000}},
		Event:       &nostr.Event{ID: "e1b", Pubkey: "pk2", CreatedAt: 1700000200},
	}
	ev2 := &nostr.ParsedModelEvent{
		ModelID:     "org/demo",
		Revision:    "ffff9999eeee8888dddd7777cccc6666bbbb5555",
		InfoHashHex: "2222222222222222222222222222222222222222",
		TotalSize:   2000,
		Files:       []nostr.ParsedModelFile{{Name: "a.bin", Size: 2000}},
		Event:       &nostr.Event{ID: "e2", Pubkey: "pk1", CreatedAt: 1700000500},
	}

	revs := buildRevisionList([]*nostr.ParsedModelEvent{ev1, ev1Dup, ev2})
	if len(revs) != 2 {
		t.Fatalf("expected 2 deduplicated revisions, got %d", len(revs))
	}
	if !revs[0].IsLatest || revs[0].IsGenesis {
		t.Fatalf("expected index 0 to be LATEST only: %+v", revs[0])
	}
	if revs[0].EventID != "e2" {
		t.Fatalf("expected newest revision first, got %s", revs[0].EventID)
	}
	if !revs[1].IsGenesis || revs[1].IsLatest {
		t.Fatalf("expected index 1 to be GENESIS only: %+v", revs[1])
	}
	if revs[1].FirstSeen != 1700000100 || revs[1].CreatedAt != 1700000200 {
		t.Fatalf("expected genesis firstSeen=1700000100 createdAt=1700000200, got %+v", revs[1])
	}
}

func TestExpandHFMirrorSeedsPrependsMirrorsAndKeepsFallback(t *testing.T) {
	hfSeed := testHTTPS("huggingface.co", "/org/demo/resolve/abc123/")
	otherSeed := testHTTPS("cdn.example.invalid", "/weights/")
	m1 := testHTTPS("mirror1.invalid", "")
	m2 := testHTTPS("mirror2.invalid", "/hf")

	seeds := []nostr.WebSeed{
		{URL: hfSeed, Flat: true},
		{URL: otherSeed, Flat: false},
	}
	got := expandHFMirrorSeeds(seeds, []string{m1, m2})
	if len(got) != 4 {
		t.Fatalf("expected 4 seeds, got %d: %+v", len(got), got)
	}
	want1 := testHTTPS("mirror1.invalid", "/org/demo/resolve/abc123/")
	want2 := testHTTPS("mirror2.invalid", "/hf/org/demo/resolve/abc123/")
	if got[0].URL != want1 || !got[0].Flat {
		t.Fatalf("unexpected mirror1 seed: %+v (want %s)", got[0], want1)
	}
	if got[1].URL != want2 || !got[1].Flat {
		t.Fatalf("unexpected mirror2 seed: %+v (want %s)", got[1], want2)
	}
	if got[2].URL != seeds[0].URL || got[3].URL != seeds[1].URL {
		t.Fatalf("expected original seeds preserved as fallback: %+v", got)
	}
}

func TestResolveHFMirrorsCombinesFlagsAndEnv(t *testing.T) {
	envMirror := testHTTPS("env-mirror.invalid", "")
	flagMirror := testHTTPS("flag-mirror.invalid", "")
	t.Setenv("NF_HF_MIRRORS", envMirror+"/, not-a-url")
	args := &cli.ParsedArgs{
		Flags: map[string][]string{
			"hf-mirrors": {flagMirror + ", " + envMirror},
		},
	}
	got := resolveHFMirrors(args)
	if len(got) != 2 || got[0] != flagMirror || got[1] != envMirror {
		t.Fatalf("unexpected mirrors: %#v", got)
	}
}

func TestProbeLocalBTPortEphemeral(t *testing.T) {
	diag := probeLocalBTPort(0)
	if diag.Port != 0 {
		t.Fatalf("expected port 0, got %d", diag.Port)
	}
	if !diag.TCP && !diag.UDP && diag.Error != "" {
		// Sandboxed environments without socket bind permission return EPERM;
		// verify the diagnostic captures the error cleanly rather than panicking.
		return
	}
	if !diag.TCP || !diag.UDP {
		t.Fatalf("expected ephemeral port 0 to bind both TCP and UDP: %+v", diag)
	}
}
