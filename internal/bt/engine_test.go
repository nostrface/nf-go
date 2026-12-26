package bt

import (
	"bytes"
	"context"
	"fmt"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/anacrolix/torrent/metainfo"
)

func TestEngineSeedAndFetchHybridWithVirtualPads(t *testing.T) {
	tmp := t.TempDir()
	seedDir := filepath.Join(tmp, "seed")
	leechDir := filepath.Join(tmp, "leech")
	if err := os.MkdirAll(filepath.Join(seedDir, "sub"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(leechDir, 0o755); err != nil {
		t.Fatal(err)
	}

	payloadA := bytes.Repeat([]byte("A"), 512*1024+123) // unaligned -> BEP-47 pad
	payloadB := []byte("nested-bep52-payload-hello")
	if err := os.WriteFile(filepath.Join(seedDir, "weights.bin"), payloadA, 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(seedDir, "sub", "config.json"), payloadB, 0o644); err != nil {
		t.Fatal(err)
	}

	hybrid, err := CreateHybridTorrent(Options{
		Name:        "test-hybrid",
		PieceLength: 256 * 1024,
		PadStyle:    PadStyleIndexed,
		Files: []FileSource{
			{Path: "weights.bin", FilePath: filepath.Join(seedDir, "weights.bin"), Size: -1},
			{Path: "sub/config.json", FilePath: filepath.Join(seedDir, "sub", "config.json"), Size: -1},
		},
	})
	if err != nil {
		t.Fatalf("CreateHybridTorrent: %v", err)
	}

	seeder, err := NewEngine(EngineOptions{
		DisableDHT:      true,
		DisableTrackers: true,
		DisableUTP:      true,
		UploadLimit:     5 * 1024 * 1024,
	})
	if err != nil {
		t.Fatalf("NewEngine seeder: %v", err)
	}
	defer seeder.Close()

	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()

	sess, err := seeder.Seed(ctx, hybrid.TorrentBytes, seedDir, nil, false)
	if err != nil {
		t.Fatalf("seeder.Seed: %v", err)
	}
	defer sess.Stop()
	if !sess.Complete() || sess.Missing() != 0 {
		t.Fatalf("seeder incomplete: complete=%v missing=%d", sess.Complete(), sess.Missing())
	}

	leecher, err := NewEngine(EngineOptions{
		DisableDHT:      true,
		DisableTrackers: true,
		DisableUTP:      true,
	})
	if err != nil {
		t.Fatalf("NewEngine leecher: %v", err)
	}
	defer leecher.Close()

	res, err := leecher.Fetch(ctx, FetchOptions{
		Magnet:          hybrid.Magnet,
		Dir:             leechDir,
		MetadataTimeout: 10 * time.Second,
		StallTimeout:    10 * time.Second,
		InitialPeers:    []string{fmt.Sprintf("127.0.0.1:%d", seeder.ListenPort())},
	})
	if err != nil {
		t.Fatalf("leecher.Fetch: %v", err)
	}
	if !res.Complete {
		t.Fatalf("leecher incomplete: reason=%s err=%s", res.Reason, res.Error)
	}

	// Verify exact file contents landed in leechDir AND no .pad directory was written to disk.
	gotA, err := os.ReadFile(filepath.Join(leechDir, "weights.bin"))
	if err != nil || !bytes.Equal(gotA, payloadA) {
		t.Fatalf("weights.bin mismatch (err=%v len=%d)", err, len(gotA))
	}
	gotB, err := os.ReadFile(filepath.Join(leechDir, "sub", "config.json"))
	if err != nil || !bytes.Equal(gotB, payloadB) {
		t.Fatalf("sub/config.json mismatch (err=%v)", err)
	}
	if _, err := os.Stat(filepath.Join(leechDir, ".pad")); !os.IsNotExist(err) {
		t.Fatal("BEP-47 .pad directory leaked onto disk")
	}
}

func TestEnginePartialSliceFetchAndSeed(t *testing.T) {
	tmp := t.TempDir()
	fullDir := filepath.Join(tmp, "full")
	sliceDir := filepath.Join(tmp, "slice-s00")
	peerDir := filepath.Join(tmp, "peer2")
	for _, d := range []string{fullDir, sliceDir, peerDir} {
		if err := os.MkdirAll(d, 0o755); err != nil {
			t.Fatal(err)
		}
	}

	payloadA := bytes.Repeat([]byte("A"), 300*1024)
	payloadB := bytes.Repeat([]byte("B"), 300*1024)
	if err := os.WriteFile(filepath.Join(fullDir, "shard-00.safetensors"), payloadA, 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(fullDir, "shard-01.safetensors"), payloadB, 0o644); err != nil {
		t.Fatal(err)
	}

	hybrid, err := CreateHybridTorrent(Options{
		Name:        "slice-model",
		PieceLength: 128 * 1024,
		Files: []FileSource{
			{Path: "shard-00.safetensors", FilePath: filepath.Join(fullDir, "shard-00.safetensors"), Size: -1},
			{Path: "shard-01.safetensors", FilePath: filepath.Join(fullDir, "shard-01.safetensors"), Size: -1},
		},
	})
	if err != nil {
		t.Fatalf("CreateHybridTorrent: %v", err)
	}

	fullSeeder, err := NewEngine(EngineOptions{DisableDHT: true, DisableTrackers: true, DisableUTP: true})
	if err != nil {
		t.Fatal(err)
	}
	defer fullSeeder.Close()

	ctx, cancel := context.WithTimeout(context.Background(), 25*time.Second)
	defer cancel()

	fullSess, err := fullSeeder.Seed(ctx, hybrid.TorrentBytes, fullDir, nil, false)
	if err != nil || !fullSess.Complete() {
		t.Fatalf("fullSeeder.Seed: err=%v complete=%v", err, fullSess != nil && fullSess.Complete())
	}
	defer fullSess.Stop()

	// Slice node fetches ONLY shard-00.safetensors
	sliceNode, err := NewEngine(EngineOptions{DisableDHT: true, DisableTrackers: true, DisableUTP: true})
	if err != nil {
		t.Fatal(err)
	}
	defer sliceNode.Close()

	fres, err := sliceNode.Fetch(ctx, FetchOptions{
		Magnet:          hybrid.Magnet,
		Dir:             sliceDir,
		SelectFiles:     []string{"shard-00.safetensors"},
		MetadataTimeout: 10 * time.Second,
		StallTimeout:    10 * time.Second,
		InitialPeers:    []string{fmt.Sprintf("127.0.0.1:%d", fullSeeder.ListenPort())},
	})
	if err != nil || !fres.Complete {
		t.Fatalf("slice fetch failed: err=%v res=%+v", err, fres)
	}

	gotA, err := os.ReadFile(filepath.Join(sliceDir, "shard-00.safetensors"))
	if err != nil || !bytes.Equal(gotA, payloadA) {
		t.Fatalf("shard-00 mismatch: err=%v len=%d", err, len(gotA))
	}
	if _, err := os.Stat(filepath.Join(sliceDir, "shard-01.safetensors")); !os.IsNotExist(err) {
		t.Fatal("unselected shard-01.safetensors should NOT have been downloaded")
	}

	// Now verify partial-slice seeding (allowPartial=true) without shard-01 on disk!
	partialSess, err := sliceNode.Seed(ctx, fres.TorrentBytes, sliceDir, nil, true)
	if err != nil {
		t.Fatalf("partial slice Seed: %v", err)
	}
	defer partialSess.Stop()
	if !partialSess.Complete() {
		t.Fatalf("expected partial slice seed to report complete (have > 0), missing=%d", partialSess.Missing())
	}
	if partialSess.Missing() == 0 {
		t.Fatal("expected missing > 0 pieces for partial slice (shard-01 absent)")
	}

	// Peer 3 fetches shard-00 directly from the partial slice seeder!
	peer3, err := NewEngine(EngineOptions{DisableDHT: true, DisableTrackers: true, DisableUTP: true})
	if err != nil {
		t.Fatal(err)
	}
	defer peer3.Close()

	res3, err := peer3.Fetch(ctx, FetchOptions{
		TorrentBytes:    fres.TorrentBytes,
		Dir:             peerDir,
		SelectFiles:     []string{"shard-00.safetensors"},
		MetadataTimeout: 10 * time.Second,
		StallTimeout:    10 * time.Second,
		InitialPeers:    []string{fmt.Sprintf("127.0.0.1:%d", sliceNode.ListenPort())},
	})
	if err != nil || !res3.Complete {
		t.Fatalf("peer3 partial fetch from slice seeder failed: err=%v res=%+v", err, res3)
	}
	gotA3, err := os.ReadFile(filepath.Join(peerDir, "shard-00.safetensors"))
	if err != nil || !bytes.Equal(gotA3, payloadA) {
		t.Fatalf("peer3 shard-00 mismatch: err=%v len=%d", err, len(gotA3))
	}
}

func TestOpenTorrentRejectsUnsafePaths(t *testing.T) {
	sc := newDirStorage(t.TempDir(), false)
	badSegments := [][]string{
		{"..", "evil.bin"},
		{".", "evil.bin"},
		{"a/b", "evil.bin"},
		{`sub\evil.bin`},
		{"file.gguf:Zone.Identifier"},
		{"C:evil.bin"},
		{"CON"},
		{"sub", "NUL.gguf"},
		{"COM1"},
		{"LPT9.txt"},
		{"bad*name.bin"},
		{"bad?name.bin"},
	}
	for _, segs := range badSegments {
		info := &metainfo.Info{
			Name:        "safe-root",
			PieceLength: 16384,
			Files: []metainfo.FileInfo{
				{Length: 10, Path: segs},
			},
		}
		if _, err := sc.OpenTorrent(context.Background(), info, metainfo.Hash{}); err == nil {
			t.Fatalf("expected OpenTorrent to reject unsafe path segments %v", segs)
		}
	}
	// Single-file torrent with unsafe info.Name
	for _, badName := range []string{"model.gguf:ads", `sub\model.gguf`, "NUL", "CON.gguf", "bad|name.gguf"} {
		info := &metainfo.Info{
			Name:        badName,
			PieceLength: 16384,
			Length:      10,
		}
		if _, err := sc.OpenTorrent(context.Background(), info, metainfo.Hash{}); err == nil {
			t.Fatalf("expected OpenTorrent to reject unsafe single-file name %q", badName)
		}
	}
}
