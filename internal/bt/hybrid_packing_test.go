package bt

import (
	"bytes"
	"crypto/sha1"
	"encoding/hex"
	"fmt"
	"os"
	"path/filepath"
	"testing"
)

// writePackingFixture writes a size-byte file of 'x' and returns its source.
func writePackingFixture(t *testing.T, dir, name string, size int) FileSource {
	t.Helper()
	abs := filepath.Join(dir, name)
	content := bytes.Repeat([]byte("x"), size)
	if err := os.WriteFile(abs, content, 0o644); err != nil {
		t.Fatal(err)
	}
	return FileSource{Path: name, FilePath: abs, Size: int64(size)}
}

// decodeInfoDict decodes a torrent and returns its info dict.
func decodeInfoDict(t *testing.T, torrentBytes []byte) *Dict {
	t.Helper()
	rootVal, err := Decode(torrentBytes)
	if err != nil {
		t.Fatal(err)
	}
	root, ok := rootVal.(*Dict)
	if !ok {
		t.Fatal("torrent is not a dict")
	}
	info, ok := root.Get("info").(*Dict)
	if !ok {
		t.Fatal("torrent has no info dict")
	}
	return info
}

func infoHashOfBytes(t *testing.T, info *Dict) string {
	t.Helper()
	b, err := Encode(info)
	if err != nil {
		t.Fatal(err)
	}
	sum := sha1.Sum(b)
	return hex.EncodeToString(sum[:])
}

// TestPirateFacePieceLengthLadder covers the PirateFace Canonical Packing
// Standard v1 ladder (packages/core/src/hybrid.ts:337-341):
// 256 KiB..64 MiB targeting <= 2000 pieces, scaling to 128/256 MiB above
// 57,000 pieces.
func TestPirateFacePieceLengthLadder(t *testing.T) {
	const mib = 1024 * 1024
	cases := []struct {
		total int64
		want  int
	}{
		{30 * mib, 256 * 1024},            // 30MiB → 262144 (the reference case)
		{2000 * 256 * 1024, 256 * 1024},   // exactly 2000 pieces stays at 256 KiB
		{2001 * 256 * 1024, 512 * 1024},   // 2001 pieces → 512 KiB
		{60000 * mib, 32 * mib},           // 60000MiB → 1875 pieces at 32MiB
		{4000000 * mib, 128 * mib},        // > 57,000 pieces at 64MiB → 128MiB
	}
	for _, c := range cases {
		if got := PirateFacePieceLength(c.total); got != c.want {
			t.Errorf("PirateFacePieceLength(%d) = %d, want %d", c.total, got, c.want)
		}
	}
}

// TestWithIndexedPadsRewritesBarePads checks that bare BEP-47 pads
// [".pad","<len>"] are rewritten to PirateFace PACKING_SPEC v1 indexed paths
// [".pad","<n>-<len>"], matching the byte-level output of direct indexed
// creation.
func TestWithIndexedPadsRewritesBarePads(t *testing.T) {
	dir := t.TempDir()
	f1 := writePackingFixture(t, dir, "a.bin", 1000)
	f2 := writePackingFixture(t, dir, "b.bin", 2000)
	base, err := CreateHybridTorrent(Options{
		Name:        "m",
		Files:       []FileSource{f1, f2},
		PieceLength: 16384,
	})
	if err != nil {
		t.Fatal(err)
	}
	idx, err := WithIndexedPads(base.TorrentBytes)
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Equal(idx, base.TorrentBytes) {
		t.Fatal("WithIndexedPads returned the torrent unchanged")
	}
	info := decodeInfoDict(t, idx)
	files, ok := info.Get("files").(List)
	if !ok {
		t.Fatal("indexed torrent has no files list")
	}
	pads := 0
	for _, item := range files {
		d, ok := item.(*Dict)
		if !ok {
			continue
		}
		attr, _ := d.Get("attr").(Text)
		if attr != "p" {
			continue
		}
		pads++
		path, ok := d.Get("path").(List)
		if !ok || len(path) != 2 {
			t.Fatalf("pad %d has invalid path", pads)
		}
		got, _ := path[1].(Text)
		length, _ := d.Get("length").(Int)
		want := fmt.Sprintf("%d-%d", pads, int64(length))
		if string(got) != want {
			t.Errorf("pad %d path = %q, want %q", pads, string(got), want)
		}
	}
	if pads != 2 {
		t.Fatalf("expected 2 pad entries, got %d", pads)
	}
	// The rewrite must match the direct indexed creation.
	direct, err := CreateHybridTorrent(Options{
		Name:        "m",
		Files:       []FileSource{f1, f2},
		PieceLength: 16384,
		PadStyle:    PadStyleIndexed,
	})
	if err != nil {
		t.Fatal(err)
	}
	if infoHashOfBytes(t, decodeInfoDict(t, idx)) != infoHashOfBytes(t, decodeInfoDict(t, direct.TorrentBytes)) {
		t.Fatal("WithIndexedPads rewrite differs from direct PadStyle=indexed creation")
	}
}

// TestWithIndexedPadsNoPadsUnchanged checks the zero-rewrite cases: no
// files list (single-file) and aligned (pad-less) multi-file torrents are
// returned unchanged.
func TestWithIndexedPadsNoPadsUnchanged(t *testing.T) {
	dir := t.TempDir()
	f := writePackingFixture(t, dir, "c.bin", 16384)
	aligned, err := CreateHybridTorrent(Options{
		Name:        "m",
		Files:       []FileSource{f},
		PieceLength: 16384,
	})
	if err != nil {
		t.Fatal(err)
	}
	same, err := WithIndexedPads(aligned.TorrentBytes)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(same, aligned.TorrentBytes) {
		t.Fatal("pad-less multi-file torrent was rewritten")
	}
	single, err := CreateHybridTorrent(Options{
		Name:        "c.bin",
		Files:       []FileSource{f},
		PieceLength: 16384,
	})
	if err != nil {
		t.Fatal(err)
	}
	same, err = WithIndexedPads(single.TorrentBytes)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(same, single.TorrentBytes) {
		t.Fatal("single-file torrent was rewritten")
	}
}

// TestForceMultiFileSingleFile checks the PirateFace PACKING_SPEC v1
// single-file forceMultiFile variant: info.files layout, no pads, path-based
// file tree.
func TestForceMultiFileSingleFile(t *testing.T) {
	dir := t.TempDir()
	f := writePackingFixture(t, dir, "a.bin", 1000)
	tor, err := CreateHybridTorrent(Options{
		Name:           "m",
		Files:          []FileSource{f},
		PieceLength:    16384,
		ForceMultiFile: true,
	})
	if err != nil {
		t.Fatal(err)
	}
	if tor.SingleFile {
		t.Fatal("ForceMultiFile reported singleFile=true")
	}
	info := decodeInfoDict(t, tor.TorrentBytes)
	if info.Get("length") != nil {
		t.Fatal("forceMultiFile torrent has info.length")
	}
	files, ok := info.Get("files").(List)
	if !ok || len(files) != 1 {
		t.Fatalf("forceMultiFile torrent has unexpected files list: %v", info.Get("files"))
	}
	d := files[0].(*Dict)
	if d.Get("path").(List)[0].(Text) != "a.bin" {
		t.Fatalf("unexpected file path: %v", d.Get("path"))
	}
	if attr, _ := d.Get("attr").(Text); attr == "p" {
		t.Fatal("forceMultiFile single-file torrent emitted a pad entry")
	}
	tree, ok := info.Get("file tree").(*Dict)
	if !ok {
		t.Fatal("forceMultiFile torrent has no file tree")
	}
	if tree.Get("a.bin") == nil {
		t.Fatal("file tree missing the file path (not [name])")
	}
}

// TestPadLastFileFalse checks the OpenFace/compact BEP-52 variant: no pad
// after the final unaligned file.
func TestPadLastFileFalse(t *testing.T) {
	dir := t.TempDir()
	f1 := writePackingFixture(t, dir, "a.bin", 1000)
	f2 := writePackingFixture(t, dir, "b.bin", 2000)
	no := false
	tor, err := CreateHybridTorrent(Options{
		Name:        "m",
		Files:       []FileSource{f1, f2},
		PieceLength: 16384,
		PadLastFile: &no,
	})
	if err != nil {
		t.Fatal(err)
	}
	info := decodeInfoDict(t, tor.TorrentBytes)
	files, ok := info.Get("files").(List)
	if !ok {
		t.Fatal("no files list")
	}
	lastIsPad := false
	pads := 0
	for _, item := range files {
		d := item.(*Dict)
		if attr, _ := d.Get("attr").(Text); attr == "p" {
			pads++
		}
	}
	if pads != 1 {
		t.Fatalf("expected 1 pad (after a.bin only), got %d", pads)
	}
	last := files[len(files)-1].(*Dict)
	if attr, _ := last.Get("attr").(Text); attr == "p" {
		lastIsPad = true
	}
	if lastIsPad {
		t.Fatal("padLastFile=false still padded the final file")
	}
	// The default (nil) keeps the libtorrent-style final pad.
	def, err := CreateHybridTorrent(Options{
		Name:        "m",
		Files:       []FileSource{f1, f2},
		PieceLength: 16384,
	})
	if err != nil {
		t.Fatal(err)
	}
	if def.InfoHashV1 == tor.InfoHashV1 {
		t.Fatal("PadLastFile=false produced the same infohash as the padded default")
	}
	defInfo := decodeInfoDict(t, def.TorrentBytes)
	defFiles, _ := defInfo.Get("files").(List)
	defPads := 0
	for _, item := range defFiles {
		if attr, _ := item.(*Dict).Get("attr").(Text); attr == "p" {
			defPads++
		}
	}
	if defPads != 2 {
		t.Fatalf("default layout expected 2 pads, got %d", defPads)
	}
}