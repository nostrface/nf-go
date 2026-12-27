package bt

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func sha256Hex(data []byte) string {
	sum := sha256.Sum256(data)
	return hex.EncodeToString(sum[:])
}

// content mirrors gen-hybrid.py: byte[i] = (i*7 + seed*13 + (i >> 8)) & 0xff
func fixtureContent(seed, size int64) []byte {
	b := make([]byte, size)
	for i := int64(0); i < size; i++ {
		b[i] = byte((i*7 + seed*13 + (i >> 8)) & 0xff)
	}
	return b
}

type fixtureFile struct {
	Path string `json:"path"`
	Size int64  `json:"size"`
	Seed int64  `json:"seed"`
}

type fixtureCase struct {
	Name          string        `json:"name"`
	PieceLength   int           `json:"pieceLength"`
	Single        bool          `json:"single"`
	Dir           string        `json:"dir"`
	Files         []fixtureFile `json:"files"`
	InfoHashV1    string        `json:"infoHashV1"`
	InfoHashV2    string        `json:"infoHashV2"`
	TorrentSha256 string        `json:"torrentSha256"`
}

func TestGoldenHybridVectors(t *testing.T) {
	raw, err := os.ReadFile(filepath.Join("testdata", "vectors.json"))
	if err != nil {
		t.Fatal(err)
	}
	var vec struct {
		Generator string        `json:"generator"`
		Cases     []fixtureCase `json:"cases"`
	}
	if err := json.Unmarshal(raw, &vec); err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(vec.Generator, "libtorrent 2.") {
		t.Fatalf("unexpected generator %q", vec.Generator)
	}
	if len(vec.Cases) < 7 {
		t.Fatalf("expected >= 7 fixture cases, got %d", len(vec.Cases))
	}

	for _, c := range vec.Cases {
		t.Run(c.Name, func(t *testing.T) {
			name := c.Files[0].Path
			if !c.Single {
				name = c.Dir
			}
			var sources []FileSource
			for _, f := range c.Files {
				sources = append(sources, FileSource{
					Path: f.Path,
					Data: fixtureContent(f.Seed, f.Size),
					Size: f.Size,
				})
			}
			tr, err := CreateHybridTorrent(Options{
				Name:             name,
				PieceLength:      c.PieceLength,
				Files:            sources,
				OmitCreationDate: true,
				SHA256:           true,
			})
			if err != nil {
				t.Fatal(err)
			}
			if tr.InfoHashV1 != c.InfoHashV1 {
				t.Errorf("infoHashV1 = %s, want %s", tr.InfoHashV1, c.InfoHashV1)
			}
			if tr.InfoHashV2 != c.InfoHashV2 {
				t.Errorf("infoHashV2 = %s, want %s", tr.InfoHashV2, c.InfoHashV2)
			}
			if tr.SingleFile != c.Single {
				t.Errorf("singleFile = %v, want %v", tr.SingleFile, c.Single)
			}
			// The golden .torrent files carry only `info` + `piece layers` at
			// the root, so the full bytes must match exactly.
			golden, err := os.ReadFile(filepath.Join("testdata", c.Name+".torrent"))
			if err != nil {
				t.Fatal(err)
			}
			if !bytes.Equal(tr.TorrentBytes, golden) {
				t.Errorf("torrent bytes differ from golden (%d vs %d bytes)", len(tr.TorrentBytes), len(golden))
			}
			// whole-file sha256 computed in the same pass
			for _, f := range c.Files {
				var entry *FileEntry
				for i := range tr.Files {
					if tr.Files[i].Path == f.Path {
						entry = &tr.Files[i]
					}
				}
				if entry == nil {
					t.Fatalf("file %q missing from result", f.Path)
				}
				if entry.Length != f.Size {
					t.Errorf("%q length = %d, want %d", f.Path, entry.Length, f.Size)
				}
				want := sha256Hex(fixtureContent(f.Seed, f.Size))
				if entry.SHA256 != want {
					t.Errorf("%q sha256 = %s, want %s", f.Path, entry.SHA256, want)
				}
			}
		})
	}
}

func TestGoldenHybridFromDisk(t *testing.T) {
	raw, err := os.ReadFile(filepath.Join("testdata", "vectors.json"))
	if err != nil {
		t.Fatal(err)
	}
	var vec struct {
		Cases []fixtureCase `json:"cases"`
	}
	if err := json.Unmarshal(raw, &vec); err != nil {
		t.Fatal(err)
	}
	var c fixtureCase
	for _, x := range vec.Cases {
		if x.Name == "multi-nested" {
			c = x
		}
	}
	if c.Name == "" {
		t.Fatal("multi-nested case missing")
	}
	root := t.TempDir()
	var sources []FileSource
	for _, f := range c.Files {
		p := filepath.Join(root, filepath.FromSlash(f.Path))
		if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, fixtureContent(f.Seed, f.Size), 0o644); err != nil {
			t.Fatal(err)
		}
		sources = append(sources, FileSource{Path: f.Path, FilePath: p, Size: f.Size})
	}
	tr, err := CreateHybridTorrent(Options{
		Name:             c.Dir,
		PieceLength:      c.PieceLength,
		Files:            sources,
		OmitCreationDate: true,
	})
	if err != nil {
		t.Fatal(err)
	}
	if tr.InfoHashV1 != c.InfoHashV1 || tr.InfoHashV2 != c.InfoHashV2 {
		t.Errorf("disk-streamed hashes mismatch: v1=%s v2=%s", tr.InfoHashV1, tr.InfoHashV2)
	}
}

func TestPadFileLayout(t *testing.T) {
	tr, err := CreateHybridTorrent(Options{
		Name:             "pads",
		PieceLength:      16384,
		OmitCreationDate: true,
		Files: []FileSource{
			{Path: "b.bin", Data: make([]byte, 16384), Size: 16384},
			{Path: "a.bin", Data: make([]byte, 100), Size: 100},
			{Path: "c/empty", Data: nil, Size: 0},
			{Path: "d.bin", Data: make([]byte, 20000), Size: 20000},
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	info, err := Decode(tr.InfoBytes)
	if err != nil {
		t.Fatal(err)
	}
	id := info.(*Dict)
	filesList := id.Get("files").(List)

	type wantFile struct {
		Path   string
		Length int64
		Attr   string
	}
	want := []wantFile{
		{"a.bin", 100, ""},
		{".pad/16284", 16284, "p"},
		{"b.bin", 16384, ""},
		{"c/empty", 0, ""},
		{"d.bin", 20000, ""},
		{".pad/12768", 12768, "p"},
	}
	if len(filesList) != len(want) {
		t.Fatalf("files list has %d entries, want %d", len(filesList), len(want))
	}
	for i, w := range want {
		fd := filesList[i].(*Dict)
		pathList := fd.Get("path").(List)
		var parts []string
		for _, p := range pathList {
			parts = append(parts, string(p.(Text)))
		}
		got := wantFile{
			Path:   strings.Join(parts, "/"),
			Length: int64(fd.Get("length").(Int)),
		}
		if attr := fd.Get("attr"); attr != nil {
			got.Attr = string(attr.(Text))
		}
		if got != w {
			t.Errorf("files[%d] = %+v, want %+v", i, got, w)
		}
	}
	// 1 + 1 + 0 + 2 pieces, 20 bytes each
	pieces := id.Get("pieces").(Text)
	if len(pieces) != 4*20 {
		t.Errorf("pieces blob = %d bytes, want 80", len(pieces))
	}
	// result files exclude pads, empty file has no pieces root
	var paths []string
	for _, e := range tr.Files {
		paths = append(paths, e.Path)
	}
	if strings.Join(paths, ",") != "a.bin,b.bin,c/empty,d.bin" {
		t.Errorf("result files = %v", paths)
	}
	for _, e := range tr.Files {
		if e.Path == "c/empty" && e.PiecesRoot != "" {
			t.Errorf("empty file should have no pieces root, got %s", e.PiecesRoot)
		}
	}
	if PadLength(0, 16384) != 0 || PadLength(16385, 16384) != 16383 || PadLength(16384, 16384) != 0 {
		t.Errorf("PadLength wrong: %d %d %d", PadLength(0, 16384), PadLength(16385, 16384), PadLength(16384, 16384))
	}
}

func TestCompareTorrentPathsOrder(t *testing.T) {
	paths := []string{"a-b.bin", "a/b.bin", "Z", "é/x", "a"}
	// component-wise byte order, mirroring the TS test
	want := []string{"Z", "a", "a/b.bin", "a-b.bin", "é/x"}
	sorted := make([]string, len(paths))
	copy(sorted, paths)
	// simple insertion sort via CompareTorrentPaths
	for i := 1; i < len(sorted); i++ {
		for j := i; j > 0 && CompareTorrentPaths(sorted[j], sorted[j-1]) < 0; j-- {
			sorted[j], sorted[j-1] = sorted[j-1], sorted[j]
		}
	}
	if strings.Join(sorted, "|") != strings.Join(want, "|") {
		t.Errorf("sorted = %v, want %v", sorted, want)
	}
}

func TestSuggestPieceLength(t *testing.T) {
	cases := []struct{ total, want int }{
		{0, 16384},
		{1000, 16384},
		{2000 * 16384, 16384},            // exactly 2000 pieces -> stays
		{2001 * 16384, 32768},            // just over -> double
		{4_000_000_000, 2 * 1024 * 1024}, // ~1907 pieces at 2MiB
	}
	for _, c := range cases {
		got := SuggestPieceLength(int64(c.total))
		if got != c.want {
			t.Errorf("SuggestPieceLength(%d) = %d, want %d", c.total, got, c.want)
		}
	}
	// clamped at 16 MiB
	if got := SuggestPieceLength(1 << 40); got != 16*1024*1024 {
		t.Errorf("SuggestPieceLength(1TiB) = %d, want 16MiB", got)
	}
}

func TestHybridValidation(t *testing.T) {
	ok := []FileSource{{Path: "a.bin", Data: []byte("x"), Size: 1}}
	bad := []struct {
		name string
		opts Options
	}{
		{"piece length too small", Options{Name: "n", PieceLength: 8192, Files: ok}},
		{"piece length not power of two", Options{Name: "n", PieceLength: 24576, Files: ok}},
		{"empty name", Options{Name: "", PieceLength: 16384, Files: ok}},
		{"dot name", Options{Name: ".", PieceLength: 16384, Files: ok}},
		{"name with slash", Options{Name: "a/b", PieceLength: 16384, Files: ok}},
		{"name with backslash", Options{Name: `a\b`, PieceLength: 16384, Files: ok}},
		{"name with colon", Options{Name: "C:model", PieceLength: 16384, Files: ok}},
		{"no files", Options{Name: "n", PieceLength: 16384}},
		{"duplicate path", Options{Name: "n", PieceLength: 16384, Files: []FileSource{
			{Path: "a", Data: []byte("x")}, {Path: "a", Data: []byte("y")},
		}}},
		{"duplicate nested path", Options{Name: "n", PieceLength: 16384, Files: []FileSource{
			{Path: "dir/sub/a.bin", Data: []byte("x")}, {Path: "dir/sub/a.bin", Data: []byte("y")},
		}}},
		{"file and dir conflict", Options{Name: "n", PieceLength: 16384, Files: []FileSource{
			{Path: "a", Data: []byte("x")}, {Path: "a/b", Data: []byte("y")},
		}}},
		{"file and dir conflict reverse order", Options{Name: "n", PieceLength: 16384, Files: []FileSource{
			{Path: "a/b/c", Data: []byte("y")}, {Path: "a", Data: []byte("x")},
		}}},
		{"deep file and dir conflict", Options{Name: "n", PieceLength: 16384, Files: []FileSource{
			{Path: "dir/sub/file.bin", Data: []byte("y")}, {Path: "dir/sub", Data: []byte("x")},
		}}},
		{"invalid path", Options{Name: "n", PieceLength: 16384, Files: []FileSource{
			{Path: "../escape", Data: []byte("x")},
		}}},
		{"path with backslash", Options{Name: "n", PieceLength: 16384, Files: []FileSource{
			{Path: `sub\file.bin`, Data: []byte("x")},
		}}},
		{"path with colon ADS", Options{Name: "n", PieceLength: 16384, Files: []FileSource{
			{Path: "file.bin:stream", Data: []byte("x")},
		}}},
		{"declared size mismatch", Options{Name: "n", PieceLength: 16384, Files: []FileSource{
			{Path: "a", Data: []byte("x"), Size: 99},
		}}},
	}
	for _, c := range bad {
		if _, err := CreateHybridTorrent(c.opts); err == nil {
			t.Errorf("%s: expected error", c.name)
		}
	}

	// Non-colliding sibling prefixes ("a" and "a-b/file.bin", "a/x" and "a-b") must be accepted.
	if _, err := CreateHybridTorrent(Options{
		Name:             "siblings",
		PieceLength:      16384,
		OmitCreationDate: true,
		Files: []FileSource{
			{Path: "a", Data: []byte("1"), Size: 1},
			{Path: "a-b", Data: []byte("2"), Size: 1},
			{Path: "a_dir/sub/f.bin", Data: []byte("3"), Size: 1},
		},
	}); err != nil {
		t.Errorf("non-colliding sibling prefixes should succeed: %v", err)
	}
}

func TestSingleFileTorrentShape(t *testing.T) {
	tr, err := CreateHybridTorrent(Options{
		Name:             "model.gguf",
		PieceLength:      16384,
		OmitCreationDate: true,
		Trackers:         []string{"http://t1/announce", "udp://t2"},
		URLList:          []string{"https://seed.example/"},
		Files:            []FileSource{{Path: "model.gguf", Data: make([]byte, 40000), Size: 40000}},
	})
	if err != nil {
		t.Fatal(err)
	}
	if !tr.SingleFile {
		t.Fatal("expected single-file torrent")
	}
	info, _ := Decode(tr.InfoBytes)
	id := info.(*Dict)
	if id.Get("length") == nil {
		t.Error("single-file info should carry `length`")
	}
	if id.Get("files") != nil {
		t.Error("single-file info should not carry `files`")
	}
	root, _ := Decode(tr.TorrentBytes)
	rd := root.(*Dict)
	if rd.Get("announce") != Text("http://t1/announce") {
		t.Error("announce missing")
	}
	if rd.Get("url-list") == nil {
		t.Error("url-list missing")
	}
	if !strings.HasPrefix(tr.Magnet, "magnet:?xt=urn:btih:"+tr.InfoHashV1+"&xt=urn:btmh:1220"+tr.InfoHashV2) {
		t.Errorf("magnet = %s", tr.Magnet)
	}
	if !strings.Contains(tr.Magnet, "xl=40000") {
		t.Errorf("magnet missing xl: %s", tr.Magnet)
	}
}
