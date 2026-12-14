package bt

import (
	"bytes"
	"context"
	"fmt"
	"os"
	"path/filepath"
	"testing"
	"time"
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
