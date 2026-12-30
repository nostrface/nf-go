package cmd

import (
	"bytes"
	"context"
	"crypto/sha1"
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"github.com/nostrface/nf-go/internal/bt"
	"github.com/nostrface/nf-go/internal/cli"
	"github.com/nostrface/nf-go/internal/download"
	hfgo "github.com/nostrface/nf-go/internal/hf"
	"github.com/nostrface/nf-go/internal/nostr"
)

func init() { cli.Hooks["seed"] = runSeed }

// runSeed mirrors apps/cli/src/seed.ts runSeed:
//
//	nf seed <dir> --id <org/name> [--torrent f.torrent] [--name N]
//	           [--piece-length N] [--revision sha] [--author npub]...
//
// 1. resolve the kind-2003 event for --id on the configured relays;
// 2. the event must carry a v1 infohash (x);
// 3. match metainfo whose v1 infohash equals the event's x:
//   - --torrent file or any top-level *.torrent in <dir> (accepted only if
//     its v1 infohash equals the event's x);
//   - otherwise a rebuild of the BEP-52 hybrid torrent from the event's file
//     list (--piece-length or the size-based suggestion, name candidates).
//
// 4. verify local data via the native Go anacrolix/torrent engine (virtual
//    BEP-47 .pad/* storage) and announce/seed until SIGINT/SIGTERM,
//    --seed-ratio, or --seed-time.

// torrentV1InfoHash computes the SHA-1 of the re-encoded info dict,
// mirroring infoHashesOf in TS engine/torrent-file.ts.
func torrentV1InfoHash(torrentBytes []byte) (string, error) {
	v, err := bt.Decode(torrentBytes)
	if err != nil {
		return "", err
	}
	top, ok := v.(*bt.Dict)
	if !ok {
		return "", errors.New("torrent: not a bencoded dict")
	}
	info := top.Get("info")
	if info == nil {
		return "", errors.New("torrent: no info dict")
	}
	infoBytes, err := bt.Encode(info)
	if err != nil {
		return "", err
	}
	sum := sha1.Sum(infoBytes)
	return hex.EncodeToString(sum[:]), nil
}

// nameCandidates mirrors seed.ts nameCandidates: deduped, ordered by
// likelihood (explicit name, dir basename, model-id tail, title, ...).
func nameCandidates(dir string, p *nostr.ParsedModelEvent, explicit string) []string {
	if explicit != "" {
		return []string{explicit}
	}
	tail := p.ModelID
	if i := strings.LastIndex(tail, "/"); i >= 0 {
		tail = tail[i+1:]
	}
	dbl := strings.ReplaceAll(p.ModelID, "/", "--")
	absDir, err := filepath.Abs(dir)
	if err != nil {
		absDir = dir
	}
	var raw []string
	if rev := strings.TrimSpace(p.Revision); rev != "" {
		for _, n := range []int{12, 8, 7, len(rev)} {
			if n <= len(rev) {
				raw = append(raw, dbl+"@"+rev[:n])
			}
		}
	}
	raw = append(raw,
		filepath.Base(absDir),
		tail,
		p.Title,
		strings.ReplaceAll(p.ModelID, "/", "-"),
		dbl,
		strings.ReplaceAll(p.ModelID, "/", "_"),
		p.ModelID,
	)
	seen := map[string]bool{}
	out := make([]string, 0, len(raw))
	for _, s := range raw {
		if s == "" || s == "." || s == ".." || strings.ContainsAny(s, "/\\:\x00") || seen[s] {
			continue
		}
		seen[s] = true
		out = append(out, s)
	}
	if len(out) == 0 {
		out = append(out, safeModelFolder(p.ModelID))
	}
	return out
}

// torrentFileCandidates mirrors seed.ts torrentFileCandidates.
func torrentFileCandidates(dir, explicit string) []string {
	if explicit != "" {
		abs, err := filepath.Abs(explicit)
		if err != nil {
			abs = explicit
		}
		return []string{abs}
	}
	ents, err := os.ReadDir(dir)
	if err != nil {
		return nil
	}
	var out []string
	for _, e := range ents {
		if !e.IsDir() && strings.HasSuffix(e.Name(), ".torrent") {
			out = append(out, filepath.Join(dir, e.Name()))
		}
	}
	return out
}

type seedTorrentMatch struct {
	Torrent []byte
	// Name/PieceLength are set for rebuild matches.
	Name          string
	PieceLength   int
	MatchedByFile bool
}

// matchTorrent mirrors seed.ts matchTorrent: find metainfo whose v1
// infohash equals the event's x. Throws on sha256 mismatch against the
// event (tampered local data).
func matchSeedTorrent(dir string, p *nostr.ParsedModelEvent, torrentPath, name string, pieceLength int) (*seedTorrentMatch, []string, error) {
	want := strings.ToLower(p.InfoHashHex)
	tried := []string{}

	for _, f := range torrentFileCandidates(dir, torrentPath) {
		buf, err := os.ReadFile(f)
		if err != nil {
			if torrentPath != "" {
				return nil, nil, errStr("seed: cannot read --torrent " + f + ": " + err.Error())
			}
			continue
		}
		v1, verr := torrentV1InfoHash(buf)
		if verr == nil {
			tried = append(tried, "torrent-file "+filepath.Base(f)+" → "+v1)
			if v1 == want {
				return &seedTorrentMatch{Torrent: buf, MatchedByFile: true}, tried, nil
			}
		}
	}

	var sources []bt.FileSource
	var total int64
	for _, f := range p.Files {
		abs, ok := download.SafeJoin(dir, f.Name)
		if !ok {
			return nil, nil, errStr("seed: unsafe path in event: " + f.Name)
		}
		sources = append(sources, bt.FileSource{Path: f.Name, FilePath: abs, Size: f.Size})
		total += f.Size
	}
	if len(sources) == 0 {
		return nil, nil, errStr("seed: event lists no files")
	}
	// PirateFace / OpenFace classification (seed.ts:143-153).
	isPirateFace := false
	for _, tr := range p.Trackers {
		if strings.Contains(strings.ToLower(tr), "pirateface") {
			isPirateFace = true
			break
		}
	}
	if !isPirateFace {
		for _, c := range p.Categories {
			if strings.ToLower(c) == "pirateface" {
				isPirateFace = true
				break
			}
		}
	}
	isOpenFace := false
	if !isPirateFace {
		for _, c := range p.Categories {
			if strings.ToLower(c) == "openface" {
				isOpenFace = true
				break
			}
		}
		if !isOpenFace {
			isOpenFace = p.InfoHashV2 != "" && p.Revision != ""
		}
	}

	// Piece-length attempt ladder (seed.ts:155-174), deduped by
	// "pieceLength:padLastFile".
	type seedAttempt struct {
		pieceLength int
		padLastFile bool
	}
	attempts := []seedAttempt{}
	seenAttempt := map[string]bool{}
	addAttempt := func(pl int, padLastFile bool) {
		key := strconv.Itoa(pl) + ":" + strconv.FormatBool(padLastFile)
		if seenAttempt[key] {
			return
		}
		seenAttempt[key] = true
		attempts = append(attempts, seedAttempt{pl, padLastFile})
	}
	if pieceLength > 0 {
		addAttempt(pieceLength, !isOpenFace)
		addAttempt(pieceLength, isOpenFace)
	} else if isPirateFace {
		addAttempt(bt.PirateFacePieceLength(total), len(sources) > 1)
		addAttempt(bt.SuggestPieceLength(total), true)
		addAttempt(openFacePieceLength(total), false)
	} else if isOpenFace {
		addAttempt(openFacePieceLength(total), false)
		addAttempt(bt.PirateFacePieceLength(total), len(sources) > 1)
		addAttempt(bt.SuggestPieceLength(total), true)
		addAttempt(openFacePieceLength(total), true)
		addAttempt(bt.SuggestPieceLength(total), false)
	} else {
		addAttempt(bt.SuggestPieceLength(total), true)
		addAttempt(bt.PirateFacePieceLength(total), len(sources) > 1)
		addAttempt(openFacePieceLength(total), false)
	}
	names := nameCandidates(dir, p, name)

	for _, at := range attempts {
		padLastFile := at.padLastFile
		// multi-file layout: hash once, swap pad paths & names byte-exactly
		base, err := bt.CreateHybridTorrent(bt.Options{
			Name:        names[0],
			Files:       sources,
			PieceLength: at.pieceLength,
			SHA256:      true,
			PadLastFile: &padLastFile,
		})
		if err != nil {
			return nil, nil, errStr("seed: rebuild failed: " + err.Error())
		}
		var bad []string
		for _, bf := range base.Files {
			evSHA := ""
			for _, ef := range p.Files {
				if ef.Name == bf.Path {
					evSHA = strings.ToLower(ef.SHA256)
					break
				}
			}
			if evSHA != "" && bf.SHA256 != "" && evSHA != strings.ToLower(bf.SHA256) {
				bad = append(bad, bf.Path)
			}
		}
		if len(bad) > 0 {
			return nil, nil, errStr("seed: local files differ from the event's sha256: " +
				strings.Join(bad, ", ") + " — refusing to seed")
		}

		if !base.SingleFile {
			type padVariant struct {
				label   string
				style   bt.PadStyle
				torrent *bt.Torrent
			}
			bare := padVariant{label: "bare", style: bt.PadStyleBare, torrent: base}
			variants := []padVariant{bare}
			// Indexed PACKING_SPEC v1 pad variant (seed.ts:200-215).
			if at.padLastFile && len(sources) > 1 {
				idx, err := bt.CreateHybridTorrent(bt.Options{
					Name:        names[0],
					Files:       sources,
					PieceLength: at.pieceLength,
					PadLastFile: &padLastFile,
					PadStyle:    bt.PadStyleIndexed,
				})
				if err == nil && !bytes.Equal(idx.InfoBytes, base.InfoBytes) {
					indexed := padVariant{label: "indexed", style: bt.PadStyleIndexed, torrent: idx}
					if isPirateFace {
						variants = []padVariant{indexed, bare}
					} else {
						variants = append(variants, indexed)
					}
				}
			}
			for _, v := range variants {
				for _, n := range names {
					t := v.torrent
					if n != names[0] {
						t2, err := bt.CreateHybridTorrent(bt.Options{
							Name:        n,
							Files:       sources,
							PieceLength: at.pieceLength,
							PadLastFile: &padLastFile,
							PadStyle:    v.style,
						})
						if err != nil {
							continue
						}
						t = t2
					}
					tried = append(tried, fmt.Sprintf(
						`rebuild name="%s" pieceLength=%d padLast=%v padStyle=%s → %s`,
						n, at.pieceLength, at.padLastFile, v.label, t.InfoHashV1))
					if t.InfoHashV1 == want {
						return &seedTorrentMatch{Torrent: t.TorrentBytes, Name: n, PieceLength: at.pieceLength}, tried, nil
					}
				}
			}
		} else {
			tried = append(tried, fmt.Sprintf(
				`rebuild single-file "%s" pieceLength=%d → %s`, base.Name, at.pieceLength, base.InfoHashV1))
			if base.InfoHashV1 == want {
				return &seedTorrentMatch{Torrent: base.TorrentBytes, Name: base.Name, PieceLength: at.pieceLength}, tried, nil
			}
		}

		// Single-file edge cases (seed.ts:224-250):
		//  - libtorrent single-file layout (info.length) when name === file path
		//  - PirateFace PACKING_SPEC v1 1-file multi-file layout (info.files, no pad)
		if len(sources) == 1 {
			if !base.SingleFile {
				single, err := bt.CreateHybridTorrent(bt.Options{
					Name:        sources[0].Path,
					Files:       sources,
					PieceLength: at.pieceLength,
					PadLastFile: &padLastFile,
				})
				if err == nil {
					tried = append(tried, fmt.Sprintf(
						`rebuild single-file "%s" pieceLength=%d → %s`, sources[0].Path, at.pieceLength, single.InfoHashV1))
					if single.InfoHashV1 == want {
						return &seedTorrentMatch{Torrent: single.TorrentBytes, Name: sources[0].Path, PieceLength: at.pieceLength}, tried, nil
					}
				}
			}
			if base.SingleFile || at.padLastFile {
				multiOpts := bt.Options{
					Name:           names[0],
					Files:          sources,
					PieceLength:    at.pieceLength,
					ForceMultiFile: true,
				}
				multi, err := bt.CreateHybridTorrent(multiOpts)
				if err == nil {
					for _, n := range names {
						t := multi
						if n != names[0] {
							opts2 := multiOpts
							opts2.Name = n
							t2, err := bt.CreateHybridTorrent(opts2)
							if err != nil {
								continue
							}
							t = t2
						}
						tried = append(tried, fmt.Sprintf(
							`rebuild multi-1file "%s" pieceLength=%d → %s`, n, at.pieceLength, t.InfoHashV1))
						if t.InfoHashV1 == want {
							return &seedTorrentMatch{Torrent: t.TorrentBytes, Name: n, PieceLength: at.pieceLength}, tried, nil
						}
					}
				}
			}
		}
	}
	return nil, tried, nil
}

// openFacePieceLength is the OpenFace deterministic BEP-52 piece-length
// schedule (64MiB / 512MiB / 4GiB / 32GiB), mirroring seed.ts:67-74.
func openFacePieceLength(totalBytes int64) int {
	const mib = 1024 * 1024
	const gib = 1024 * mib
	switch {
	case totalBytes < 64*mib:
		return 256 * 1024
	case totalBytes < 512*mib:
		return 1 * mib
	case totalBytes < 4*gib:
		return 4 * mib
	case totalBytes < 32*gib:
		return 8 * mib
	default:
		return 16 * mib
	}
}

// errStr wraps a message as an error (TS throws).
func errStr(msg string) error { return errors.New(msg) }

// seedOutputNoMatch is the seed.ts no-metainfo document.
type seedOutputNoMatch struct {
	OK       bool     `json:"ok"`
	Error    string   `json:"error"`
	InfoHash string   `json:"infoHash"`
	Tried    []string `json:"tried"`
}

func runSeed(a *cli.ParsedArgs) (int, error) {
	dir := a.Positional[0]
	rawID := cli.Flag(a, "id")
	cleanID, repoType, _ := normalizeHFTarget(rawID, a)
	modelID := rawID
	if cleanID != "" {
		modelID = cleanID
	}
	relays := resolveRelays(a)

	p, _, err := resolveModelEvent(relays, modelID, cli.Flag(a, "revision"), trustedAuthors(a))
	if err != nil && !cli.HasFlag(a, "publish") {
		return 0, err
	}
	if p == nil {
		if cli.HasFlag(a, "publish") {
			rk, kerr := RequireSigningKey(a, "seed --publish", true)
			if kerr != nil {
				return 0, kerr
			}
			absDir, aerr := filepath.Abs(dir)
			if aerr != nil {
				absDir = dir
			}
			var hfImp *hfgo.Import
			if !isUpstreamDisabled(a) {
				hfImp, _ = fetchHFUpstreamRepo(rawID, cli.Flag(a, "revision"), false, a)
			}
			if hfImp == nil {
				hfImp = &hfgo.Import{ModelID: modelID, Title: modelID, Type: repoType}
			}
			_, ev, _, perr := packAndOptionallyPublishHFDir(
				absDir,
				hfImp,
				relays,
				cli.FlagAll(a, "tracker"),
				cli.HasFlag(a, "no-default-trackers"),
				true,
				rk.Nsec,
			)
			if perr != nil {
				return 0, perr
			}
			p, err = nostr.ParseModelEvent(ev)
			if err != nil {
				return 0, err
			}
		} else {
			// seed.ts:167 — compact JSON.stringify + exit 1
			_ = writeJSONCompact(os.Stdout, jsonError{OK: false, Error: "no kind-2003 event found for " + modelID})
			return 1, nil
		}
	}
	if v1InfoHash(p.InfoHashHex) == "" {
		_ = writeJSONCompact(os.Stdout, jsonError{OK: false, Error: "event has no v1 infohash (x); cannot seed with the v1 engine"})
		return 1, nil
	}

	absDir, err := filepath.Abs(dir)
	if err != nil {
		absDir = dir
	}
	pieceLength := 0
	if v := cli.Flag(a, "piece-length"); v != "" {
		pieceLength = int(tsIntSafe(v))
	}
	match, tried, err := matchSeedTorrent(absDir, p, cli.Flag(a, "torrent"), cli.Flag(a, "name"), pieceLength)
	if err != nil {
		return 0, err
	}
	if match == nil {
		_ = writeJSON(os.Stdout, seedOutputNoMatch{
			OK:       false,
			Error:    "no metainfo matches the event infohash; pass --torrent <file>, --name <torrent name> or --piece-length <n>",
			InfoHash: p.InfoHashHex,
			Tried:    tried,
		})
		return 1, nil
	}

	engOpts, err := engineOptionsFromArgs(a)
	if err != nil {
		return 0, err
	}
	seedRatio, seedTime, err := seedStopParams(a)
	if err != nil {
		return 0, err
	}
	sig := signalChan()

	eng, err := bt.NewEngine(engOpts)
	if err != nil {
		_ = writeJSONCompact(os.Stdout, jsonError{OK: false, Error: "torrent engine unavailable: " + err.Error()})
		return 1, nil
	}
	defer eng.Close()

	trackers := mergeTrackers(p.Trackers, cli.FlagAll(a, "tracker"))
	started := time.Now()
	sess, err := eng.Seed(context.Background(), match.Torrent, absDir, trackers, false)
	if err != nil {
		_ = writeJSONCompact(os.Stdout, jsonError{OK: false, Error: "seed failed: " + err.Error()})
		return 1, nil
	}
	defer sess.Stop()
	if !sess.Complete() {
		_ = writeJSON(os.Stdout, map[string]any{
			"ok":            false,
			"error":         fmt.Sprintf("local data failed torrent verification (%d piece(s) missing)", sess.Missing()),
			"infoHash":      p.InfoHashHex,
			"missingPieces": sess.Missing(),
		})
		return 1, nil
	}

	_ = writeJSON(os.Stdout, map[string]any{
		"ok":         true,
		"seeding":    true,
		"modelId":    p.ModelID,
		"infoHash":   p.InfoHashHex,
		"infoHashV2": p.InfoHashV2,
		"engine":     eng.Name(),
		"transports": eng.Transports(),
		"port":       eng.ListenPort(),
		"dir":        absDir,
		"matchedBy":  map[bool]string{true: "torrent-file", false: "rebuild"}[match.MatchedByFile],
	})

	uploaded, stopReason := waitForSeedSessions([]*bt.SeedSession{sess}, seedRatio, seedTime, sig)
	_ = writeJSON(os.Stdout, map[string]any{
		"ok":       true,
		"seeded":   true,
		"stopped":  true,
		"reason":   stopReason,
		"modelId":  p.ModelID,
		"infoHash": p.InfoHashHex,
		"uploaded": uploaded,
		"ms":       time.Since(started).Milliseconds(),
	})
	return 0, nil
}

// tsIntSafe parses a TS Number()-style integer string; invalid → 0.
func tsIntSafe(v string) int64 {
	n, err := strconv.ParseFloat(strings.TrimSpace(v), 64)
	if err != nil {
		return 0
	}
	return int64(n)
}
