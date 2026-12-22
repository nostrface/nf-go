package cmd

import (
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"math"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"

	"github.com/nostrface/nf-go/internal/cli"
	"github.com/nostrface/nf-go/internal/nostr"
)

// `nf patch <inspect|list|publish|export|apply>` — Nostr-native safetensors
// weight patches & QR micro-adapters (kind: 2006), mirroring apps/cli/src/patch.ts.

func init() { cli.Hooks["patch"] = runPatch }

const patchRelayTimeoutMs = 15000

func runPatch(a *cli.ParsedArgs) (int, error) {
	sub := ""
	if len(a.Positional) > 0 {
		sub = a.Positional[0]
	}
	relays := resolveRelays(a)

	switch sub {
	case "inspect":
		target := ""
		if len(a.Positional) > 1 {
			target = a.Positional[1]
		}
		if strings.TrimSpace(target) == "" {
			return 0, fmt.Errorf("patch inspect: usage: nf patch inspect <file.safetensors|file.zlib|event-id>")
		}
		return runPatchInspect(target, relays, os.Stdout)

	case "list":
		limit := 0
		if raw := cli.Flag(a, "limit"); raw != "" {
			n, err := strconv.Atoi(strings.TrimSpace(raw))
			if err != nil || n <= 0 {
				return 0, fmt.Errorf("patch list: --limit must be a positive integer")
			}
			limit = n
		}
		return runPatchList(cli.Flag(a, "base"), limit, relays, os.Stdout)

	case "publish":
		file := ""
		if len(a.Positional) > 1 {
			file = a.Positional[1]
		}
		baseModelID := cli.Flag(a, "base")
		if baseModelID == "" {
			baseModelID = cli.Flag(a, "id")
		}
		if file == "" || baseModelID == "" {
			return 0, fmt.Errorf("patch publish: usage: nf patch publish <file.safetensors|file.zlib> --base <org/model> [--title T] [--summary S] [--relays ...] [--nsec ...]")
		}
		infoHash := cli.Flag(a, "infohash")
		if infoHash == "" {
			infoHash = cli.Flag(a, "x")
		}
		summary := cli.Flag(a, "summary")
		if summary == "" {
			summary = cli.Flag(a, "content")
		}
		nsec := cli.Flag(a, "nsec")
		if nsec == "" {
			nsec = envNsec()
		}
		return runPatchPublish(patchPublishOpts{
			File:            file,
			BaseModelID:     baseModelID,
			Title:           cli.Flag(a, "title"),
			BaseInfoHashHex: infoHash,
			Summary:         summary,
			Tags:            cli.FlagAll(a, "tag"),
			DryRun:          cli.HasFlag(a, "dry-run"),
			Relays:          relays,
			Nsec:            nsec,
		}, os.Stdout)

	case "export":
		eventID := ""
		if len(a.Positional) > 1 {
			eventID = a.Positional[1]
		}
		outPath := cli.Flag(a, "out")
		if outPath == "" {
			outPath = cli.Flag(a, "o")
		}
		if eventID == "" || outPath == "" {
			return 0, fmt.Errorf("patch export: usage: nf patch export <event-id> --out <patch.safetensors> [--zlib]")
		}
		return runPatchExport(eventID, outPath, cli.HasFlag(a, "zlib"), relays, os.Stdout)

	case "apply":
		target := ""
		if len(a.Positional) > 1 {
			target = a.Positional[1]
		}
		modelPath := cli.Flag(a, "model")
		if modelPath == "" {
			modelPath = cli.Flag(a, "dir")
		}
		if target == "" || modelPath == "" {
			return 0, fmt.Errorf("patch apply: usage: nf patch apply <file|event-id> --model <model.safetensors|dir> [--out patched.safetensors] [--dry-run]")
		}
		outPath := cli.Flag(a, "out")
		if outPath == "" {
			outPath = cli.Flag(a, "o")
		}
		return runPatchApply(patchApplyOpts{
			Target:    target,
			ModelPath: modelPath,
			OutPath:   outPath,
			DryRun:    cli.HasFlag(a, "dry-run"),
			Relays:    relays,
		}, os.Stdout)

	default:
		return 0, fmt.Errorf("patch: usage: nf patch <inspect|list|publish|export|apply> ...")
	}
}

func nullableStr(s string) *string {
	if s == "" {
		return nil
	}
	v := s
	return &v
}

func encodeNpubHex(pubkeyHex string) string {
	b, err := hex.DecodeString(pubkeyHex)
	if err != nil || len(b) != 32 {
		return ""
	}
	npub, err := nostr.EncodePublicKey(b)
	if err != nil {
		return ""
	}
	return npub
}

func fetchPatchEventByID(eventID string, relays []string) (*nostr.ParsedWeightPatchEvent, error) {
	if len(relays) == 0 {
		return nil, fmt.Errorf("patch: --relays ws://... or NF_RELAYS env is required to fetch an event ID")
	}
	pool := nostr.NewRelayPool(relays, patchRelayTimeoutMs)
	if err := pool.Connect(); err != nil {
		return nil, err
	}
	defer pool.Close()

	events, err := pool.Query(map[string]any{
		"ids":   []string{strings.ToLower(eventID)},
		"kinds": []int{nostr.WeightPatchEventKind},
		"limit": 1,
	})
	if err != nil {
		return nil, err
	}
	if len(events) == 0 {
		return nil, fmt.Errorf("patch: event %s not found on relays", eventID)
	}
	parsed := nostr.ParseWeightPatchEvent(events[0])
	if parsed == nil {
		return nil, fmt.Errorf("patch: event %s failed signature or payload validation", eventID)
	}
	return parsed, nil
}

// ---------------------------------------------------------------------------
// nf patch inspect
// ---------------------------------------------------------------------------

type patchInspectNostrOut struct {
	OK              bool                          `json:"ok"`
	Source          string                        `json:"source"`
	EventID         string                        `json:"eventId"`
	Pubkey          string                        `json:"pubkey"`
	Npub            string                        `json:"npub"`
	CreatedAt       int64                         `json:"createdAt"`
	Title           string                        `json:"title"`
	BaseModelID     string                        `json:"baseModelId"`
	BaseInfoHashHex *string                       `json:"baseInfoHashHex"`
	Summary         *string                       `json:"summary"`
	Format          nostr.WeightPatchFormat       `json:"format"`
	SHA256          string                        `json:"sha256"`
	ZlibSHA256      *string                       `json:"zlibSha256"`
	RawSize         int                           `json:"rawSize"`
	ZlibSize        int                           `json:"zlibSize"`
	QRReady         bool                          `json:"qrReady"`
	QRMaxBytes      int                           `json:"qrMaxBytes"`
	Layers          []string                      `json:"layers"`
	Rank1Layers     []nostr.Rank1LayerInfo        `json:"rank1Layers"`
	Tensors         []nostr.SafetensorsTensorInfo `json:"tensors"`
}

type patchInspectFileOut struct {
	OK          bool                          `json:"ok"`
	Source      string                        `json:"source"`
	File        string                        `json:"file"`
	Format      nostr.WeightPatchFormat       `json:"format"`
	SHA256      string                        `json:"sha256"`
	ZlibSHA256  string                        `json:"zlibSha256"`
	RawSize     int                           `json:"rawSize"`
	ZlibSize    int                           `json:"zlibSize"`
	QRReady     bool                          `json:"qrReady"`
	QRMaxBytes  int                           `json:"qrMaxBytes"`
	Layers      []string                      `json:"layers"`
	Rank1Layers []nostr.Rank1LayerInfo        `json:"rank1Layers"`
	Tensors     []nostr.SafetensorsTensorInfo `json:"tensors"`
}

func runPatchInspect(target string, relays []string, w io.Writer) (int, error) {
	trimmed := strings.TrimSpace(target)
	if hex64Re.MatchString(trimmed) {
		parsed, err := fetchPatchEventByID(trimmed, relays)
		if err != nil {
			return 0, err
		}
		verified, err := nostr.DecodeAndVerifyWeightPatch(parsed)
		if err != nil {
			return 0, err
		}
		return 0, writeJSON(w, patchInspectNostrOut{
			OK:              true,
			Source:          "nostr",
			EventID:         parsed.ID,
			Pubkey:          parsed.Pubkey,
			Npub:            encodeNpubHex(parsed.Pubkey),
			CreatedAt:       parsed.CreatedAt,
			Title:           parsed.Title,
			BaseModelID:     parsed.BaseModelID,
			BaseInfoHashHex: nullableStr(parsed.BaseInfoHashHex),
			Summary:         nullableStr(parsed.Summary),
			Format:          verified.Header.Format,
			SHA256:          parsed.SHA256,
			ZlibSHA256:      nullableStr(parsed.ZlibSHA256),
			RawSize:         len(verified.SafetensorsBytes),
			ZlibSize:        len(verified.ZlibBytes),
			QRReady:         parsed.QRReady,
			QRMaxBytes:      nostr.MaxQRBinaryBytes,
			Layers:          verified.Header.Layers,
			Rank1Layers:     verified.Header.Rank1Layers,
			Tensors:         verified.Header.Tensors,
		})
	}

	absPath, err := filepath.Abs(trimmed)
	if err != nil {
		return 0, err
	}
	raw, err := os.ReadFile(absPath)
	if err != nil {
		return 0, err
	}
	inspected, err := nostr.InspectWeightPatchBytes(raw)
	if err != nil {
		return 0, err
	}
	return 0, writeJSON(w, patchInspectFileOut{
		OK:          true,
		Source:      "file",
		File:        absPath,
		Format:      inspected.Header.Format,
		SHA256:      inspected.SHA256,
		ZlibSHA256:  inspected.ZlibSHA256,
		RawSize:     len(inspected.SafetensorsBytes),
		ZlibSize:    len(inspected.ZlibBytes),
		QRReady:     inspected.QRReady,
		QRMaxBytes:  nostr.MaxQRBinaryBytes,
		Layers:      inspected.Header.Layers,
		Rank1Layers: inspected.Header.Rank1Layers,
		Tensors:     inspected.Header.Tensors,
	})
}

// ---------------------------------------------------------------------------
// nf patch list
// ---------------------------------------------------------------------------

type patchListEntry struct {
	ID              string                  `json:"id"`
	Title           string                  `json:"title"`
	BaseModelID     string                  `json:"baseModelId"`
	BaseInfoHashHex *string                 `json:"baseInfoHashHex"`
	Format          nostr.WeightPatchFormat `json:"format"`
	RawSize         int                     `json:"rawSize"`
	ZlibSize        int                     `json:"zlibSize"`
	QRReady         bool                    `json:"qrReady"`
	Layers          []string                `json:"layers"`
	SHA256          string                  `json:"sha256"`
	Pubkey          string                  `json:"pubkey"`
	Npub            string                  `json:"npub"`
	CreatedAt       int64                   `json:"createdAt"`
	Summary         *string                 `json:"summary"`
}

type patchListOut struct {
	OK      bool             `json:"ok"`
	Count   int              `json:"count"`
	Patches []patchListEntry `json:"patches"`
}

func runPatchList(base string, limit int, relays []string, w io.Writer) (int, error) {
	if len(relays) == 0 {
		return 0, fmt.Errorf("patch list: --relays ws://... or NF_RELAYS env is required")
	}
	queryLimit := 100
	outLimit := 50
	if limit > 0 {
		queryLimit = limit
		outLimit = limit
	}

	pool := nostr.NewRelayPool(relays, patchRelayTimeoutMs)
	if err := pool.Connect(); err != nil {
		return 0, err
	}
	defer pool.Close()

	events, err := pool.Query(map[string]any{
		"kinds": []int{nostr.WeightPatchEventKind},
		"limit": queryLimit,
	})
	if err != nil {
		return 0, err
	}

	baseFilter := strings.ToLower(strings.TrimSpace(base))
	seen := map[string]bool{}
	var parsedList []*nostr.ParsedWeightPatchEvent
	for _, ev := range events {
		p := nostr.ParseWeightPatchEvent(ev)
		if p == nil || seen[p.ID] {
			continue
		}
		if baseFilter != "" && !strings.Contains(strings.ToLower(p.BaseModelID), baseFilter) {
			continue
		}
		seen[p.ID] = true
		parsedList = append(parsedList, p)
	}
	sort.Slice(parsedList, func(i, j int) bool {
		return parsedList[i].CreatedAt > parsedList[j].CreatedAt
	})
	if len(parsedList) > outLimit {
		parsedList = parsedList[:outLimit]
	}

	patches := make([]patchListEntry, 0, len(parsedList))
	for _, p := range parsedList {
		patches = append(patches, patchListEntry{
			ID:              p.ID,
			Title:           p.Title,
			BaseModelID:     p.BaseModelID,
			BaseInfoHashHex: nullableStr(p.BaseInfoHashHex),
			Format:          p.Format,
			RawSize:         p.RawSize,
			ZlibSize:        p.ZlibSize,
			QRReady:         p.QRReady,
			Layers:          p.Layers,
			SHA256:          p.SHA256,
			Pubkey:          p.Pubkey,
			Npub:            encodeNpubHex(p.Pubkey),
			CreatedAt:       p.CreatedAt,
			Summary:         nullableStr(p.Summary),
		})
	}
	return 0, writeJSON(w, patchListOut{
		OK:      true,
		Count:   len(patches),
		Patches: patches,
	})
}

// ---------------------------------------------------------------------------
// nf patch publish
// ---------------------------------------------------------------------------

type patchPublishOpts struct {
	File            string
	BaseModelID     string
	Title           string
	BaseInfoHashHex string
	Summary         string
	Tags            []string
	DryRun          bool
	Relays          []string
	Nsec            string
}

type patchPublishDryRunOut struct {
	OK          bool                    `json:"ok"`
	DryRun      bool                    `json:"dryRun"`
	Title       string                  `json:"title"`
	BaseModelID string                  `json:"baseModelId"`
	Format      nostr.WeightPatchFormat `json:"format"`
	RawSize     int                     `json:"rawSize"`
	ZlibSize    int                     `json:"zlibSize"`
	QRReady     bool                    `json:"qrReady"`
	Layers      []string                `json:"layers"`
	SHA256      string                  `json:"sha256"`
}

type patchPublishOut struct {
	OK             bool                    `json:"ok"`
	EventID        string                  `json:"eventId"`
	Pubkey         string                  `json:"pubkey"`
	Npub           string                  `json:"npub"`
	Title          string                  `json:"title"`
	BaseModelID    string                  `json:"baseModelId"`
	Format         nostr.WeightPatchFormat `json:"format"`
	RawSize        int                     `json:"rawSize"`
	ZlibSize       int                     `json:"zlibSize"`
	QRReady        bool                    `json:"qrReady"`
	SHA256         string                  `json:"sha256"`
	RelaysAccepted int                     `json:"relaysAccepted"`
}

func runPatchPublish(opts patchPublishOpts, w io.Writer) (int, error) {
	absPath, err := filepath.Abs(opts.File)
	if err != nil {
		return 0, err
	}
	raw, err := os.ReadFile(absPath)
	if err != nil {
		return 0, err
	}
	inspected, err := nostr.InspectWeightPatchBytes(raw)
	if err != nil {
		return 0, err
	}

	title := strings.TrimSpace(opts.Title)
	if title == "" {
		parts := strings.Split(opts.BaseModelID, "/")
		shortName := parts[len(parts)-1]
		if shortName == "" {
			shortName = opts.BaseModelID
		}
		title = fmt.Sprintf("%s %s patch", shortName, inspected.Header.Format)
	}

	if opts.DryRun {
		return 0, writeJSON(w, patchPublishDryRunOut{
			OK:          true,
			DryRun:      true,
			Title:       title,
			BaseModelID: opts.BaseModelID,
			Format:      inspected.Header.Format,
			RawSize:     len(inspected.SafetensorsBytes),
			ZlibSize:    len(inspected.ZlibBytes),
			QRReady:     inspected.QRReady,
			Layers:      inspected.Header.Layers,
			SHA256:      inspected.SHA256,
		})
	}

	if opts.Nsec == "" {
		return 0, fmt.Errorf("patch publish: --nsec nsec1... or NF_NSEC env is required")
	}
	if len(opts.Relays) == 0 {
		return 0, fmt.Errorf("patch publish: --relays ws://... or NF_RELAYS env is required")
	}

	secretKey, err := nostr.DecodeSecretKey(opts.Nsec)
	if err != nil {
		return 0, err
	}
	event, err := nostr.CreateWeightPatchEvent(nostr.WeightPatchInput{
		Title:           title,
		BaseModelID:     opts.BaseModelID,
		BaseInfoHashHex: opts.BaseInfoHashHex,
		Summary:         opts.Summary,
		Tags:            opts.Tags,
		ZlibBytes:       inspected.ZlibBytes,
	}, secretKey)
	if err != nil {
		return 0, err
	}

	pool := nostr.NewRelayPool(opts.Relays, patchRelayTimeoutMs)
	if err := pool.Connect(); err != nil {
		return 0, err
	}
	defer pool.Close()

	res, err := pool.Publish(event)
	if err != nil {
		return 0, err
	}
	relaysAccepted := len(res.AcceptedBy)
	if err := writeJSON(w, patchPublishOut{
		OK:             res.Accepted,
		EventID:        event.ID,
		Pubkey:         event.Pubkey,
		Npub:           encodeNpubHex(event.Pubkey),
		Title:          title,
		BaseModelID:    opts.BaseModelID,
		Format:         inspected.Header.Format,
		RawSize:        len(inspected.SafetensorsBytes),
		ZlibSize:       len(inspected.ZlibBytes),
		QRReady:        inspected.QRReady,
		SHA256:         inspected.SHA256,
		RelaysAccepted: relaysAccepted,
	}); err != nil {
		return 0, err
	}
	if res.Accepted {
		return 0, nil
	}
	return 1, nil
}

// ---------------------------------------------------------------------------
// nf patch export
// ---------------------------------------------------------------------------

type patchExportOut struct {
	OK       bool   `json:"ok"`
	EventID  string `json:"eventId"`
	Out      string `json:"out"`
	Encoding string `json:"encoding"`
	Bytes    int    `json:"bytes"`
	SHA256   string `json:"sha256"`
}

func runPatchExport(eventID, outPath string, useZlib bool, relays []string, w io.Writer) (int, error) {
	parsed, err := fetchPatchEventByID(eventID, relays)
	if err != nil {
		return 0, err
	}
	verified, err := nostr.DecodeAndVerifyWeightPatch(parsed)
	if err != nil {
		return 0, err
	}
	outBytes := verified.SafetensorsBytes
	encoding := "safetensors"
	if useZlib {
		outBytes = verified.ZlibBytes
		encoding = "zlib"
	}
	resolved, err := filepath.Abs(outPath)
	if err != nil {
		return 0, err
	}
	if err := os.WriteFile(resolved, outBytes, 0o644); err != nil {
		return 0, err
	}
	return 0, writeJSON(w, patchExportOut{
		OK:       true,
		EventID:  parsed.ID,
		Out:      resolved,
		Encoding: encoding,
		Bytes:    len(outBytes),
		SHA256:   parsed.SHA256,
	})
}

// ---------------------------------------------------------------------------
// BF16 / F16 / F32 conversion helpers for rank-1 Q4 patch application
// ---------------------------------------------------------------------------

func bf16ToF32(u16 uint16) float32 {
	return math.Float32frombits(uint32(u16) << 16)
}

func f32ToBf16(val float32) uint16 {
	bits := math.Float32bits(val)
	if (bits & 0x7fffffff) > 0x7f800000 {
		// Preserve NaN as quiet NaN
		return uint16(bits>>16) | 0x0040
	}
	// Round-to-nearest-even
	lsb := (bits >> 16) & 1
	return uint16((bits + 0x7fff + lsb) >> 16)
}

func f16ToF32(h uint16) float32 {
	s := (h & 0x8000) >> 15
	e := (h & 0x7c00) >> 10
	f := h & 0x03ff
	sign := 1.0
	if s != 0 {
		sign = -1.0
	}
	if e == 0 {
		return float32(sign * math.Ldexp(float64(f), -24))
	}
	if e == 0x1f {
		if f != 0 {
			return float32(math.NaN())
		}
		if s != 0 {
			return float32(math.Inf(-1))
		}
		return float32(math.Inf(1))
	}
	return float32(sign * math.Ldexp(1.0+float64(f)/1024.0, int(e)-15))
}

func f32ToF16(val float32) uint16 {
	x := math.Float32bits(val)
	sign := uint16((x >> 16) & 0x8000)
	rawExp := int((x >> 23) & 0xff)
	mant := x & 0x007fffff

	if rawExp == 0xff {
		if mant != 0 {
			return sign | 0x7e00 | uint16(mant>>13)
		}
		return sign | 0x7c00
	}
	exp := rawExp - 127 + 15
	if exp >= 31 {
		return sign | 0x7c00
	}
	if exp <= 0 {
		if exp < -10 {
			return sign
		}
		sig := mant | 0x00800000
		shift := uint(14 - exp)
		half := uint32(1) << (shift - 1)
		mask := (uint32(1) << shift) - 1
		rem := sig & mask
		frac := sig >> shift
		if rem > half || (rem == half && (frac&1) == 1) {
			frac++
		}
		return sign | uint16(frac)
	}
	frac := mant >> 13
	rem := mant & 0x1fff
	if rem > 0x1000 || (rem == 0x1000 && (frac&1) == 1) {
		frac++
		if frac == 0x0400 {
			frac = 0
			exp++
			if exp >= 31 {
				return sign | 0x7c00
			}
		}
	}
	return sign | uint16(exp<<10) | uint16(frac)
}

// ---------------------------------------------------------------------------
// nf patch apply
// ---------------------------------------------------------------------------

type patchApplyOpts struct {
	Target    string
	ModelPath string
	OutPath   string
	DryRun    bool
	Relays    []string
}

type patchAppliedEntry struct {
	Layer  string `json:"layer"`
	Tensor string `json:"tensor"`
	Shard  string `json:"shard"`
	Dtype  string `json:"dtype"`
	Shape  []int  `json:"shape"`
}

type patchApplyOut struct {
	OK      bool                `json:"ok"`
	DryRun  bool                `json:"dryRun"`
	Applied []patchAppliedEntry `json:"applied"`
}

type loadedShard struct {
	buf    []byte
	header *nostr.ParsedSafetensorsHeader
}

func runPatchApply(opts patchApplyOpts, w io.Writer) (int, error) {
	var safetensorsBytes []byte
	trimmedTarget := strings.TrimSpace(opts.Target)
	if hex64Re.MatchString(trimmedTarget) {
		parsed, err := fetchPatchEventByID(trimmedTarget, opts.Relays)
		if err != nil {
			return 0, err
		}
		verified, err := nostr.DecodeAndVerifyWeightPatch(parsed)
		if err != nil {
			return 0, err
		}
		safetensorsBytes = verified.SafetensorsBytes
	} else {
		absTarget, err := filepath.Abs(trimmedTarget)
		if err != nil {
			return 0, err
		}
		raw, err := os.ReadFile(absTarget)
		if err != nil {
			return 0, err
		}
		inspected, err := nostr.InspectWeightPatchBytes(raw)
		if err != nil {
			return 0, err
		}
		safetensorsBytes = inspected.SafetensorsBytes
	}

	patchHeader, err := nostr.ParseSafetensorsHeader(safetensorsBytes)
	if err != nil {
		return 0, err
	}
	if patchHeader.Format != nostr.WeightPatchFormatRank1Q4 || len(patchHeader.Rank1Layers) == 0 {
		return 0, fmt.Errorf(
			"patch apply: currently supports rank1-q4 patches (got %q); use 'nf patch export' to save raw safetensors",
			patchHeader.Format,
		)
	}

	patchDataStart := int64(8) + patchHeader.HeaderByteLength
	patchTensorMap := make(map[string]nostr.SafetensorsTensorInfo, len(patchHeader.Tensors))
	for _, t := range patchHeader.Tensors {
		patchTensorMap[t.Name] = t
	}

	modelResolved, err := filepath.Abs(opts.ModelPath)
	if err != nil {
		return 0, err
	}
	st, err := os.Stat(modelResolved)
	if err != nil {
		return 0, err
	}

	var indexWeightMap map[string]string
	if st.IsDir() {
		idxPath := filepath.Join(modelResolved, "model.safetensors.index.json")
		if idxRaw, readErr := os.ReadFile(idxPath); readErr == nil {
			var idx struct {
				WeightMap map[string]string `json:"weight_map"`
			}
			if json.Unmarshal(idxRaw, &idx) == nil && len(idx.WeightMap) > 0 {
				indexWeightMap = idx.WeightMap
			}
		}
	}

	var outResolved string
	if opts.OutPath != "" {
		outResolved, err = filepath.Abs(opts.OutPath)
		if err != nil {
			return 0, err
		}
	}

	shards := map[string]*loadedShard{}
	var shardOrder []string
	applied := make([]patchAppliedEntry, 0, len(patchHeader.Rank1Layers))

	for _, r1 := range patchHeader.Rank1Layers {
		uInfo := patchTensorMap[r1.Layer+"::u_q4"]
		vInfo := patchTensorMap[r1.Layer+"::v_q4"]
		uScale, vScale, alpha := float32(1), float32(1), float32(1)
		if r1.Scales != nil {
			uScale, vScale, alpha = r1.Scales[0], r1.Scales[1], r1.Scales[2]
		}
		uVec := nostr.DequantizeQ4NibbleVector(
			safetensorsBytes[patchDataStart+uInfo.DataOffsets[0]:patchDataStart+uInfo.DataOffsets[1]],
			uScale,
		)
		vVec := nostr.DequantizeQ4NibbleVector(
			safetensorsBytes[patchDataStart+vInfo.DataOffsets[0]:patchDataStart+vInfo.DataOffsets[1]],
			vScale,
		)

		candidateNames := []string{
			r1.Layer,
			r1.Layer + ".weight",
			"model." + r1.Layer,
			"model." + r1.Layer + ".weight",
		}

		var shardPath string
		if !st.IsDir() {
			shardPath = modelResolved
		} else if indexWeightMap != nil {
			matched := ""
			for _, name := range candidateNames {
				if rel, ok := indexWeightMap[name]; ok && rel != "" {
					matched = rel
					break
				}
			}
			if matched == "" {
				return 0, fmt.Errorf("patch apply: layer %q not found in model.safetensors.index.json", r1.Layer)
			}
			shardPath = filepath.Join(modelResolved, matched)
			relCheck, relErr := filepath.Rel(modelResolved, shardPath)
			if relErr != nil || strings.HasPrefix(relCheck, "..") || filepath.IsAbs(relCheck) {
				return 0, fmt.Errorf("patch apply: invalid shard path %q in model.safetensors.index.json", matched)
			}
		} else {
			shardPath = filepath.Join(modelResolved, "model.safetensors")
		}

		ls, ok := shards[shardPath]
		if !ok {
			shardBuf, readErr := os.ReadFile(shardPath)
			if readErr != nil {
				return 0, readErr
			}
			shardHeader, hdrErr := nostr.ParseSafetensorsHeader(shardBuf)
			if hdrErr != nil {
				return 0, hdrErr
			}
			ls = &loadedShard{buf: shardBuf, header: shardHeader}
			shards[shardPath] = ls
			shardOrder = append(shardOrder, shardPath)
		}

		var targetTensor *nostr.SafetensorsTensorInfo
		for i := range ls.header.Tensors {
			t := &ls.header.Tensors[i]
			for _, cand := range candidateNames {
				if t.Name == cand {
					targetTensor = t
					break
				}
			}
			if targetTensor != nil {
				break
			}
		}
		if targetTensor == nil {
			return 0, fmt.Errorf("patch apply: tensor for layer %q not found in %s", r1.Layer, shardPath)
		}
		if len(targetTensor.Shape) != 2 || targetTensor.Shape[0] != len(uVec) || targetTensor.Shape[1] != len(vVec) {
			return 0, fmt.Errorf(
				"patch apply: shape mismatch for %q (model %s, patch [%d,%d])",
				targetTensor.Name,
				formatIntSlice(targetTensor.Shape),
				len(uVec),
				len(vVec),
			)
		}
		switch targetTensor.Dtype {
		case "F32", "BF16", "F16":
		default:
			return 0, fmt.Errorf("patch apply: unsupported target tensor dtype %q (need F32, BF16, or F16)", targetTensor.Dtype)
		}

		if !opts.DryRun {
			shardDataStart := int64(8) + ls.header.HeaderByteLength + targetTensor.DataOffsets[0]
			rows := len(uVec)
			cols := len(vVec)
			elemBytes := int64(2)
			if targetTensor.Dtype == "F32" {
				elemBytes = 4
			}
			if shardDataStart+int64(rows)*int64(cols)*elemBytes > int64(len(ls.buf)) {
				return 0, fmt.Errorf("patch apply: tensor %q data exceeds shard size", targetTensor.Name)
			}

			switch targetTensor.Dtype {
			case "F32":
				for r := 0; r < rows; r++ {
					ua := uVec[r] * alpha
					rowOff := shardDataStart + int64(r*cols)*4
					for c := 0; c < cols; c++ {
						off := rowOff + int64(c)*4
						cur := math.Float32frombits(binary.LittleEndian.Uint32(ls.buf[off : off+4]))
						binary.LittleEndian.PutUint32(ls.buf[off:off+4], math.Float32bits(cur+ua*vVec[c]))
					}
				}
			case "BF16":
				for r := 0; r < rows; r++ {
					ua := uVec[r] * alpha
					rowOff := shardDataStart + int64(r*cols)*2
					for c := 0; c < cols; c++ {
						off := rowOff + int64(c)*2
						cur := bf16ToF32(binary.LittleEndian.Uint16(ls.buf[off : off+2]))
						binary.LittleEndian.PutUint16(ls.buf[off:off+2], f32ToBf16(cur+ua*vVec[c]))
					}
				}
			case "F16":
				for r := 0; r < rows; r++ {
					ua := uVec[r] * alpha
					rowOff := shardDataStart + int64(r*cols)*2
					for c := 0; c < cols; c++ {
						off := rowOff + int64(c)*2
						cur := f16ToF32(binary.LittleEndian.Uint16(ls.buf[off : off+2]))
						binary.LittleEndian.PutUint16(ls.buf[off:off+2], f32ToF16(cur+ua*vVec[c]))
					}
				}
			}
		}

		destShard := shardPath
		if outResolved != "" {
			destShard = outResolved
		}
		applied = append(applied, patchAppliedEntry{
			Layer:  r1.Layer,
			Tensor: targetTensor.Name,
			Shard:  destShard,
			Dtype:  targetTensor.Dtype,
			Shape:  targetTensor.Shape,
		})
	}

	if !opts.DryRun {
		if outResolved != "" && len(shardOrder) > 1 {
			return 0, fmt.Errorf("patch apply: --out cannot be used when patch modifies multiple shards (%d shards)", len(shardOrder))
		}
		for _, shardPath := range shardOrder {
			ls := shards[shardPath]
			destPath := shardPath
			if outResolved != "" {
				destPath = outResolved
			}
			if destPath == shardPath {
				if err := copyFileExact(shardPath, shardPath+".bak"); err != nil {
					return 0, err
				}
			}
			if err := os.WriteFile(destPath, ls.buf, 0o644); err != nil {
				return 0, err
			}
		}
	}

	return 0, writeJSON(w, patchApplyOut{
		OK:      true,
		DryRun:  opts.DryRun,
		Applied: applied,
	})
}

func formatIntSlice(xs []int) string {
	parts := make([]string, len(xs))
	for i, x := range xs {
		parts[i] = strconv.Itoa(x)
	}
	return "[" + strings.Join(parts, ",") + "]"
}

func copyFileExact(src, dst string) error {
	in, err := os.Open(src)
	if err != nil {
		return err
	}
	defer in.Close()
	out, err := os.OpenFile(dst, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o644)
	if err != nil {
		return err
	}
	if _, err := io.Copy(out, in); err != nil {
		_ = out.Close()
		return err
	}
	return out.Close()
}
