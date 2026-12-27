package bt

import (
	"crypto/sha1"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"hash"
	"io"
	"os"
	"sort"
	"strings"
	"time"
)

// FileSource describes one file to include in a torrent.
type FileSource struct {
	// Path is the POSIX-style relative path inside the torrent (ee.g. "sub/a.bin").
	Path string
	// FilePath is the filesystem path to stream from. When empty, Data is used.
	FilePath string
	// Data holds the bytes themselves when FilePath is empty.
	Data []byte
	// Size is the expected length; -1 means unspecified.
	Size int64
}

// PadStyle is the BEP-47 pad file path style inside info.files:
// "bare" = [".pad", "<len>"] (libtorrent default), "indexed" =
// [".pad", "<n>-<len>"] (PirateFace PACKING_SPEC v1).
type PadStyle string

const (
	PadStyleBare    PadStyle = "bare"
	PadStyleIndexed PadStyle = "indexed"
)

// Options configures hybrid torrent creation.
type Options struct {
	// Name is the torrent name (directory name, or the file name for single-file).
	Name  string
	Files []FileSource
	// PieceLength must be a power of two >= 16 KiB.
	PieceLength int
	// Trackers: announce + announce-list (one tier per tracker), in order.
	Trackers []string
	// URLList holds BEP-19 web seeds (root-level `url-list`).
	URLList   []string
	Comment   string
	CreatedBy string
	// CreationDate is unix seconds; used only when OmitCreationDate is false.
	CreationDate int64
	// OmitCreationDate omits the `creation date` key entirely.
	OmitCreationDate bool
	Private          bool
	// PadLastFile controls whether a BEP-47 pad is appended after the final
	// unaligned file in multi-file torrents (nil defaults to true, libtorrent
	// style; false = OpenFace/compact BEP-52 style, no final pad).
	PadLastFile *bool
	// PadStyle selects the BEP-47 pad path style (default "bare").
	PadStyle PadStyle
	// ForceMultiFile always emits the multi-file layout (`info.files` +
	// file tree, never `info.length`) even for a single file; single-file
	// multi-file torrents emit no pad entries (PirateFace PACKING_SPEC v1).
	ForceMultiFile bool
	// SHA256 also computes the whole-file SHA-256 for each file.
	SHA256 bool
	// OnProgress is called after each chunk with cumulative bytes hashed.
	OnProgress func(bytesDone, bytesTotal int64)
}

// FileEntry is one real file in the finished torrent.
type FileEntry struct {
	Path   string
	Length int64
	// PiecesRoot is the v2 pieces root (hex); "" for empty files.
	PiecesRoot string
	// SHA256 is the whole-file SHA-256 (hex); "" when not computed.
	SHA256 string
}

// Torrent is the result of hybrid torrent creation.
type Torrent struct {
	Name        string
	PieceLength int
	SingleFile  bool
	// InfoHashV1 is the v1 infohash (SHA-1 of the info dict), 40 hex chars.
	InfoHashV1 string
	// InfoHashV2 is the v2 infohash (SHA-256 of the info dict), 64 hex chars.
	InfoHashV2 string
	// TorrentBytes is the full bencoded .torrent.
	TorrentBytes []byte
	// InfoBytes is the bencoded info dict both infohashes are computed over.
	InfoBytes []byte
	// Files holds the real files in torrent order (pad files excluded).
	Files       []FileEntry
	TotalLength int64
	// Magnet carries both xt topics, trackers, web seeds and xl.
	Magnet string
}

// PadLength returns the BEP-47 pad needed after a file of length bytes.
func PadLength(length int64, pieceLength int) int64 {
	r := length % int64(pieceLength)
	if r == 0 {
		return 0
	}
	return int64(pieceLength) - r
}

// CompareTorrentPaths orders two torrent paths like a BEP-52 `file tree`
// traversal: component by component, each compared as raw bytes.
func CompareTorrentPaths(a, b string) int {
	ca := strings.Split(a, "/")
	cb := strings.Split(b, "/")
	n := min(len(ca), len(cb))
	for i := 0; i < n; i++ {
		if d := strings.Compare(ca[i], cb[i]); d != 0 {
			return d
		}
	}
	return len(ca) - len(cb)
}

func validatePath(p string) ([]string, error) {
	if p == "" || strings.ContainsAny(p, "\x00\\:") {
		return nil, fmt.Errorf("hybrid torrent: invalid file path %q", p)
	}
	parts := strings.Split(p, "/")
	for _, c := range parts {
		if c == "" || c == "." || c == ".." {
			return nil, fmt.Errorf("hybrid torrent: invalid file path %q", p)
		}
	}
	return parts, nil
}

func readSource(f FileSource, onChunk func([]byte) error) (int64, error) {
	var total int64
	if f.FilePath != "" {
		r, err := os.Open(f.FilePath)
		if err != nil {
			return 0, err
		}
		defer r.Close()
		buf := make([]byte, 1<<20)
		for {
			n, err := r.Read(buf)
			if n > 0 {
				if err := onChunk(buf[:n]); err != nil {
					return total, err
				}
				total += int64(n)
			}
			if err == io.EOF {
				return total, nil
			}
			if err != nil {
				return total, err
			}
		}
	}
	if err := onChunk(f.Data); err != nil {
		return int64(len(f.Data)), err
	}
	return int64(len(f.Data)), nil
}

// v1Accumulator feeds a continuous v1 piece-hash stream across files.
type v1Accumulator struct {
	pieceLength int
	fill        int
	cur         []byte
	pieces      [][]byte
}

func (a *v1Accumulator) feed(chunk []byte) {
	for off := 0; off < len(chunk); {
		n := min(a.pieceLength-a.fill, len(chunk)-off)
		if a.cur == nil {
			a.cur = make([]byte, 0, a.pieceLength)
		}
		a.cur = append(a.cur, chunk[off:off+n]...)
		a.fill += n
		off += n
		if a.fill == a.pieceLength {
			sum := sha1.Sum(a.cur)
			a.pieces = append(a.pieces, sum[:])
			a.cur = nil
			a.fill = 0
		}
	}
}

func (a *v1Accumulator) finish() {
	if a.fill > 0 {
		sum := sha1.Sum(a.cur)
		a.pieces = append(a.pieces, sum[:])
		a.cur = nil
		a.fill = 0
	}
}

// CreateHybridTorrent builds a BEP-52 hybrid v1+v2 torrent with BEP-47 pad
// files, streaming every file once. Mirrors packages/core/src/hybrid.ts.
func CreateHybridTorrent(opts Options) (*Torrent, error) {
	if err := AssertV2PieceLength(opts.PieceLength); err != nil {
		return nil, err
	}
	if opts.Name == "" || opts.Name == "." || opts.Name == ".." || strings.ContainsAny(opts.Name, "/\\:\x00") {
		return nil, fmt.Errorf("hybrid torrent: invalid name %q", opts.Name)
	}
	if len(opts.Files) == 0 {
		return nil, errors.New("hybrid torrent: at least one file is required")
	}
	seen := make(map[string]struct{}, len(opts.Files))
	dirs := make(map[string]struct{})
	for _, f := range opts.Files {
		if _, err := validatePath(f.Path); err != nil {
			return nil, err
		}
		if _, dup := seen[f.Path]; dup {
			return nil, fmt.Errorf("hybrid torrent: duplicate path %q", f.Path)
		}
		seen[f.Path] = struct{}{}
		for i := 0; i < len(f.Path); i++ {
			if f.Path[i] == '/' {
				dirs[f.Path[:i]] = struct{}{}
			}
		}
	}
	for _, f := range opts.Files {
		// a path can't be both a file and a directory
		if _, isDir := dirs[f.Path]; isDir {
			return nil, fmt.Errorf("hybrid torrent: %q is both a file and a directory", f.Path)
		}
	}

	files := make([]FileSource, len(opts.Files))
	copy(files, opts.Files)
	sort.SliceStable(files, func(i, j int) bool {
		return CompareTorrentPaths(files[i].Path, files[j].Path) < 0
	})

	var declaredTotal int64 = -1
	for _, f := range files {
		if f.Size < 0 {
			declaredTotal = -1
			break
		}
		declaredTotal += f.Size
	}

	v1 := &v1Accumulator{pieceLength: opts.PieceLength}
	zeroChunk := make([]byte, min(opts.PieceLength, 1<<20))

	var entries []FileEntry
	var pieceLayers []pieceLayer
	var v1Files []Entry
	fileTree := &Dict{}
	var done int64
	// Single-file layout unless forced multi-file (PirateFace PACKING_SPEC v1).
	single := !opts.ForceMultiFile && len(files) == 1 && files[0].Path == opts.Name
	padIndex := 0

	for idx, f := range files {
		isLast := idx == len(files)-1
		merkle, err := NewMerkleFileHasher(opts.PieceLength)
		if err != nil {
			return nil, err
		}
		var shaH hash.Hash
		if opts.SHA256 {
			shaH = sha256.New()
		}
		var shaSum []byte
		n, err := readSource(f, func(chunk []byte) error {
			if err := merkle.Update(chunk); err != nil {
				return err
			}
			if shaH != nil {
				shaH.Write(chunk)
			}
			v1.feed(chunk)
			done += int64(len(chunk))
			if opts.OnProgress != nil {
				opts.OnProgress(done, declaredTotal)
			}
			return nil
		})
		if err != nil {
			return nil, err
		}
		_ = n
		d, err := merkle.Digest()
		if err != nil {
			return nil, err
		}
		if shaH != nil {
			shaSum = shaH.Sum(nil)
		}
		if f.Size >= 0 && f.Size != d.Length {
			return nil, fmt.Errorf("hybrid torrent: %q is %d bytes, expected %d (changed while hashing?)", f.Path, d.Length, f.Size)
		}
		pad := int64(0)
		// BEP-47 pad rules (mirroring packages/core/src/hybrid.ts):
		//  - never for single-file torrents;
		//  - never for forceMultiFile single-file torrents (PirateFace v1);
		//  - never after the final file when PadLastFile is explicitly false;
		//  - otherwise after every unaligned file.
		if !single &&
			!(opts.ForceMultiFile && len(files) == 1) &&
			!(isLast && opts.PadLastFile != nil && !*opts.PadLastFile) {
			pad = PadLength(d.Length, opts.PieceLength)
		}
		// v1 view: pad with zeros to the next piece boundary
		for left := pad; left > 0; {
			c := zeroChunk
			if int64(len(c)) > left {
				c = c[:left]
			}
			v1.feed(c)
			left -= int64(len(c))
		}

		entry := FileEntry{Path: f.Path, Length: d.Length}
		if d.PiecesRoot != nil {
			entry.PiecesRoot = hex.EncodeToString(d.PiecesRoot)
		}
		if opts.SHA256 {
			entry.SHA256 = hex.EncodeToString(shaSum)
		}
		entries = append(entries, entry)
		if d.PiecesRoot != nil && d.PieceLayer != nil {
			pieceLayers = append(pieceLayers, pieceLayer{root: d.PiecesRoot, layer: d.PieceLayer})
		}

		// v2 file tree leaf
		leaf := &Dict{}
		leaf.Set("length", Int(d.Length))
		if d.PiecesRoot != nil {
			leaf.Set("pieces root", RawString{Data: d.PiecesRoot})
		}
		parts := strings.Split(f.Path, "/")
		if single {
			parts = []string{opts.Name}
		}
		node := fileTree
		for _, part := range parts {
			child := node.Get(part)
			cd, ok := child.(*Dict)
			if !ok {
				cd = &Dict{}
				node.Set(part, cd)
			}
			node = cd
		}
		node.Set("", leaf)

		// v1 files list (+ BEP-47 pad entry)
		if !single {
			vf := &Dict{}
			vf.Set("length", Int(d.Length))
			vf.Set("path", pathList(f.Path))
			v1Files = append(v1Files, Entry{Key: Text("unused"), Val: vf})
			if pad > 0 {
				padIndex += 1
				pf := &Dict{}
				pf.Set("attr", Text("p"))
				pf.Set("length", Int(pad))
				p2 := fmt.Sprintf("%d", pad)
				if opts.PadStyle == PadStyleIndexed {
					p2 = fmt.Sprintf("%d-%d", padIndex, pad)
				}
				pf.Set("path", List{Text(".pad"), Text(p2)})
				v1Files = append(v1Files, Entry{Key: Text("unused"), Val: pf})
			}
		}
	}
	v1.finish()

	var totalLength int64
	for _, e := range entries {
		totalLength += e.Length
	}

	info := &Dict{}
	info.Set("file tree", fileTree)
	if single {
		info.Set("length", Int(entries[0].Length))
	} else {
		info.Set("files", listFromDicts(v1Files))
	}
	info.Set("meta version", Int(2))
	info.Set("name", Text(opts.Name))
	info.Set("piece length", Int(int64(opts.PieceLength)))
	piecesBlob := make([]byte, 0, len(v1.pieces)*20)
	for _, p := range v1.pieces {
		piecesBlob = append(piecesBlob, p...)
	}
	info.Set("pieces", RawString{Data: piecesBlob})
	if opts.Private {
		info.Set("private", Int(1))
	}
	infoBytes, err := Encode(info)
	if err != nil {
		return nil, err
	}
	v1Sum := sha1.Sum(infoBytes)
	v2Sum := sha256.Sum256(infoBytes)

	root := &Dict{}
	if len(opts.Trackers) > 0 {
		root.Set("announce", Text(opts.Trackers[0]))
		announceList := make(List, 0, len(opts.Trackers))
		for _, t := range opts.Trackers {
			announceList = append(announceList, List{Text(t)})
		}
		root.Set("announce-list", announceList)
	}
	if opts.Comment != "" {
		root.Set("comment", Text(opts.Comment))
	}
	if opts.CreatedBy != "" {
		root.Set("created by", Text(opts.CreatedBy))
	}
	if !opts.OmitCreationDate {
		cd := opts.CreationDate
		if cd == 0 {
			cd = time.Now().Unix()
		}
		root.Set("creation date", Int(cd))
	}
	root.Set("info", Raw{Data: infoBytes})
	root.Set("piece layers", encodePieceLayersDict(pieceLayers))
	if len(opts.URLList) > 0 {
		urlList := make(List, 0, len(opts.URLList))
		for _, u := range opts.URLList {
			urlList = append(urlList, Text(u))
		}
		root.Set("url-list", urlList)
	}
	torrentBytes, err := Encode(root)
	if err != nil {
		return nil, err
	}

	magnet, err := CreateMagnet(MagnetOptions{
		InfoHashV1: hex.EncodeToString(v1Sum[:]),
		InfoHashV2: hex.EncodeToString(v2Sum[:]),
		Name:       opts.Name,
		Trackers:   opts.Trackers,
		WebSeeds:   opts.URLList,
		Length:     totalLength,
	})
	if err != nil {
		return nil, err
	}

	return &Torrent{
		Name:         opts.Name,
		PieceLength:  opts.PieceLength,
		SingleFile:   single,
		InfoHashV1:   hex.EncodeToString(v1Sum[:]),
		InfoHashV2:   hex.EncodeToString(v2Sum[:]),
		TorrentBytes: torrentBytes,
		InfoBytes:    infoBytes,
		Files:        entries,
		TotalLength:  totalLength,
		Magnet:       magnet,
	}, nil
}

// SuggestPieceLength is the heuristic piece length for v2/hybrid: aim for
// ~1500–3000 pieces, clamped to [16 KiB, 16 MiB], always a power of two.
func SuggestPieceLength(totalBytes int64) int {
	pl := 16 * 1024
	for pl < 16*1024*1024 && float64(totalBytes)/float64(pl) > 2000 {
		pl *= 2
	}
	return pl
}

// PirateFacePieceLength is the Canonical Packing Standard v1.1 / OAP v0.6 §6
// piece-length ladder using exact integer comparisons: 256 KiB..64 MiB
// targeting <= 2000 pieces, scaling to 128/256 MiB above 57,000 pieces.
func PirateFacePieceLength(totalBytes int64) int {
	pl := int64(256 * 1024)
	for pl < 64*1024*1024 && totalBytes > 2000*pl {
		pl *= 2
	}
	for pl < 256*1024*1024 && totalBytes > 57000*pl {
		pl *= 2
	}
	return int(pl)
}

func pathList(p string) List {
	parts := strings.Split(p, "/")
	out := make(List, 0, len(parts))
	for _, s := range parts {
		out = append(out, Text(s))
	}
	return out
}

// listFromDicts wraps dict values as a bencode List. The v1 `files` list holds
// bare dicts; the sentinel keys are dropped.
func listFromDicts(entries []Entry) List {
	out := make(List, 0, len(entries))
	for _, e := range entries {
		out = append(out, e.Val)
	}
	return out
}

// pieceLayer pairs a pieces root with its piece layer.
type pieceLayer struct{ root, layer []byte }

func encodePieceLayersDict(layers []pieceLayer) *Dict {
	d := &Dict{}
	for _, l := range layers {
		d.SetRawKey(l.root, RawString{Data: l.layer})
	}
	return d
}

// WithIndexedPads returns a copy of torrent whose bare BEP-47 pad entries
// [".pad", "<len>"] inside info.files are rewritten to PirateFace PACKING_SPEC
// v1 indexed paths [".pad", "<n>-<len>"] (n starting at 1). Real file entries
// are left untouched. If the metainfo has no info dict, no files list, or no
// bare pad entries, the input is returned unchanged.
func WithIndexedPads(torrentBytes []byte) ([]byte, error) {
	rootVal, err := Decode(torrentBytes)
	if err != nil {
		return nil, err
	}
	root, ok := rootVal.(*Dict)
	if !ok {
		return nil, errors.New("torrent: not a bencoded dict")
	}
	infoVal := root.Get("info")
	if infoVal == nil {
		return nil, errors.New("metainfo has no info dict")
	}
	info, ok := infoVal.(*Dict)
	if !ok {
		return nil, errors.New("torrent: info is not a dict")
	}
	filesVal, ok := info.Get("files").(List)
	if !ok {
		return torrentBytes, nil
	}
	padIndex := 0
	for _, item := range filesVal {
		d, ok := item.(*Dict)
		if !ok {
			continue
		}
		attr, ok := d.Get("attr").(Text)
		if !ok || attr != "p" {
			continue
		}
		pathVal, ok := d.Get("path").(List)
		if !ok || len(pathVal) != 2 {
			continue
		}
		dirName, ok := pathVal[0].(Text)
		if !ok || dirName != ".pad" {
			continue
		}
		num, ok := pathVal[1].(Text)
		if !ok || !allDigits(string(num)) {
			continue
		}
		padIndex += 1
		d.Set("path", List{Text(".pad"), Text(fmt.Sprintf("%d-%s", padIndex, num))})
	}
	if padIndex == 0 {
		return torrentBytes, nil
	}
	return Encode(root)
}

func allDigits(s string) bool {
	if s == "" {
		return false
	}
	for i := 0; i < len(s); i++ {
		if s[i] < '0' || s[i] > '9' {
			return false
		}
	}
	return true
}
