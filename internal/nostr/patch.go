package nostr

import (
	"bytes"
	"compress/zlib"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math"
	"regexp"
	"strconv"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"
)

// Nostr-native Weight Patches & QR Micro-Adapters (kind: 2006), mirroring
// packages/core/src/patch.ts.
//
// Tiny cryptographically signed safetensors weight deltas (rank-1 Q4 patches,
// micro-LoRAs, steering vectors) fit directly inside a Nostr event (<= 64 KiB
// zlib-compressed) and — when <= 2,953 bytes compressed — inside a single
// scannable Version-40 binary QR code for air-gapped / offline distribution.

const (
	// WeightPatchEventKind is the Nostr event kind for signed weight patches.
	WeightPatchEventKind = 2006

	// MaxPatchZlibBytes is the max zlib-compressed payload size in a kind-2006 event (64 KiB).
	MaxPatchZlibBytes = 64 * 1024

	// MaxPatchRawBytes is the max uncompressed safetensors size (512 KiB zip-bomb safety cap).
	MaxPatchRawBytes = 512 * 1024

	// MaxQRBinaryBytes is the max binary payload capacity of a Version-40 ECC-L QR code.
	MaxQRBinaryBytes = 2953

	// PatchEncoding is the required `encoding` tag value for kind-2006 events.
	PatchEncoding = "safetensors+zlib+base64"
)

// WeightPatchFormat classifies the structure of a safetensors weight patch.
type WeightPatchFormat string

const (
	WeightPatchFormatRank1Q4     WeightPatchFormat = "rank1-q4"
	WeightPatchFormatLoRA        WeightPatchFormat = "lora"
	WeightPatchFormatSteering    WeightPatchFormat = "steering"
	WeightPatchFormatSafetensors WeightPatchFormat = "safetensors"
)

// SafetensorsTensorInfo describes one tensor entry in a `.safetensors` header.
type SafetensorsTensorInfo struct {
	Name        string   `json:"name"`
	Dtype       string   `json:"dtype"`
	Shape       []int    `json:"shape"`
	DataOffsets [2]int64 `json:"dataOffsets"`
	ByteLength  int64    `json:"byteLength"`
}

// Rank1LayerInfo describes an extracted rank-1 Q4 layer triplet.
type Rank1LayerInfo struct {
	Layer  string      `json:"layer"`
	OutDim int         `json:"outDim"`
	InDim  int         `json:"inDim"`
	Scales *[3]float32 `json:"scales,omitempty"`
}

// ParsedSafetensorsHeader is the validated header and classification of a safetensors blob.
type ParsedSafetensorsHeader struct {
	HeaderByteLength int64                   `json:"headerByteLength"`
	DataByteLength   int64                   `json:"dataByteLength"`
	TotalByteLength  int64                   `json:"totalByteLength"`
	Metadata         map[string]string       `json:"metadata"`
	Tensors          []SafetensorsTensorInfo `json:"tensors"`
	Layers           []string                `json:"layers"`
	Format           WeightPatchFormat       `json:"format"`
	Rank1Layers      []Rank1LayerInfo        `json:"rank1Layers"`
}

// WeightPatchInput is the input to BuildWeightPatchEventTemplate / CreateWeightPatchEvent.
type WeightPatchInput struct {
	Title            string
	BaseModelID      string
	BaseInfoHashHex  string
	BaseEventID      string
	Summary          string
	Tags             []string
	SafetensorsBytes []byte
	ZlibBytes        []byte
	CreatedAt        *int64
}

// ParsedWeightPatchEvent is a validated kind-2006 weight patch event.
type ParsedWeightPatchEvent struct {
	Event           *Event
	ID              string
	Pubkey          string
	CreatedAt       int64
	Title           string
	BaseModelID     string
	BaseInfoHashHex string
	BaseEventID     string
	Format          WeightPatchFormat
	Encoding        string
	SHA256          string
	ZlibSHA256      string
	RawSize         int
	ZlibSize        int
	QRReady         bool
	Layers          []string
	Summary         string
	Tags            []string
	PayloadBase64   string
}

// InspectedWeightPatch holds the uncompressed/compressed payloads and parsed metadata.
type InspectedWeightPatch struct {
	SafetensorsBytes []byte
	ZlibBytes        []byte
	Header           *ParsedSafetensorsHeader
	SHA256           string
	ZlibSHA256       string
	QRReady          bool
}

// WeightPatchTemplateResult is returned by BuildWeightPatchEventTemplate.
type WeightPatchTemplateResult struct {
	Template   EventTemplate
	Header     *ParsedSafetensorsHeader
	SHA256     string
	ZlibSHA256 string
	RawSize    int
	ZlibSize   int
	QRReady    bool
}

// DecodedWeightPatch is returned by DecodeAndVerifyWeightPatch.
type DecodedWeightPatch struct {
	SafetensorsBytes []byte
	ZlibBytes        []byte
	Header           *ParsedSafetensorsHeader
}

// ParseWeightPatchOptions configures ParseWeightPatchEvent.
type ParseWeightPatchOptions struct {
	SkipSignatureVerification bool
}

var (
	patchBase64Re  = regexp.MustCompile(`^[A-Za-z0-9+/]*={0,2}$`)
	patchHex40Or64 = regexp.MustCompile(`^(?:[0-9a-f]{40}|[0-9a-f]{64})$`)
	patchHex64Re   = regexp.MustCompile(`^[0-9a-f]{64}$`)
	layerSuffixRe1 = regexp.MustCompile(`(?i)::(u_q4|v_q4|scales|u|v|alpha|weight|bias)$`)
	layerSuffixRe2 = regexp.MustCompile(`(?i)\.(lora_[ab]|lora_down|lora_up|alpha)(\.weight)?$`)
	layerSuffixRe3 = regexp.MustCompile(`(?i)\.(weight|bias)$`)
	loraTensorRe   = regexp.MustCompile(`(?i)lora_[ab]|lora_down|lora_up`)
)

// ---------------------------------------------------------------------------
// Base64 & RFC 1950 zlib helpers
// ---------------------------------------------------------------------------

// BytesToBase64 encodes bytes as standard base64.
func BytesToBase64(b []byte) string {
	return base64.StdEncoding.EncodeToString(b)
}

func stripWhitespace(s string) string {
	return strings.Map(func(r rune) rune {
		if unicode.IsSpace(r) {
			return -1
		}
		return r
	}, s)
}

// Base64ToBytes strictly validates and decodes a base64 string (ignoring whitespace).
func Base64ToBytes(b64 string) ([]byte, error) {
	clean := stripWhitespace(b64)
	if clean == "" || len(clean)%4 == 1 || !patchBase64Re.MatchString(clean) {
		return nil, errors.New("invalid base64 payload")
	}
	var (
		out []byte
		err error
	)
	if len(clean)%4 == 0 {
		out, err = base64.StdEncoding.DecodeString(clean)
	} else if !strings.Contains(clean, "=") {
		out, err = base64.RawStdEncoding.DecodeString(clean)
	} else {
		return nil, errors.New("invalid base64 payload")
	}
	if err != nil {
		return nil, errors.New("invalid base64 payload")
	}
	return out, nil
}

// IsZlibHeader reports whether b begins with a valid RFC 1950 zlib header.
func IsZlibHeader(b []byte) bool {
	if len(b) < 2 {
		return false
	}
	cmf := b[0]
	flg := b[1]
	// RFC 1950: compression method 8 (deflate), CINFO <= 7, (CMF*256 + FLG) % 31 === 0
	return (cmf&0x0f) == 8 && (cmf>>4) <= 7 && ((int(cmf)<<8)|int(flg))%31 == 0
}

// ZlibCompress compresses raw bytes with RFC 1950 zlib.
func ZlibCompress(b []byte) ([]byte, error) {
	var buf bytes.Buffer
	w := zlib.NewWriter(&buf)
	if _, err := w.Write(b); err != nil {
		_ = w.Close()
		return nil, err
	}
	if err := w.Close(); err != nil {
		return nil, err
	}
	return buf.Bytes(), nil
}

// ZlibDecompress decompresses RFC 1950 zlib bytes with a hard maxBytes zip-bomb guard.
func ZlibDecompress(b []byte, maxBytes int) ([]byte, error) {
	if maxBytes <= 0 {
		maxBytes = MaxPatchRawBytes
	}
	if !IsZlibHeader(b) {
		return nil, errors.New("input does not have a valid RFC 1950 zlib header")
	}
	r, err := zlib.NewReader(bytes.NewReader(b))
	if err != nil {
		return nil, err
	}
	defer r.Close()

	limited := io.LimitReader(r, int64(maxBytes)+1)
	out, err := io.ReadAll(limited)
	if err != nil {
		return nil, err
	}
	if len(out) > maxBytes {
		return nil, fmt.Errorf("payload exceeds max size (%d bytes)", maxBytes)
	}
	if err := r.Close(); err != nil {
		return nil, err
	}
	return out, nil
}

func sha256HexBytes(b []byte) string {
	sum := sha256.Sum256(b)
	return hex.EncodeToString(sum[:])
}

// ---------------------------------------------------------------------------
// Safetensors header inspection & format classification
// ---------------------------------------------------------------------------

func extractLayerName(tensorName string) string {
	s := layerSuffixRe1.ReplaceAllString(tensorName, "")
	s = layerSuffixRe2.ReplaceAllString(s, "")
	s = layerSuffixRe3.ReplaceAllString(s, "")
	return s
}

type orderedJSONEntry struct {
	key string
	val json.RawMessage
}

// decodeOrderedJSONObject decodes a top-level JSON object preserving key order
// (matching JS JSON.parse + Object.entries). Duplicate keys overwrite in-place.
func decodeOrderedJSONObject(data []byte) ([]orderedJSONEntry, error) {
	dec := json.NewDecoder(bytes.NewReader(data))
	tok, err := dec.Token()
	if err != nil {
		return nil, err
	}
	delim, ok := tok.(json.Delim)
	if !ok || delim != '{' {
		return nil, errors.New("safetensors header must be a JSON object")
	}
	var entries []orderedJSONEntry
	idxByKey := map[string]int{}
	for dec.More() {
		ktok, err := dec.Token()
		if err != nil {
			return nil, err
		}
		key, ok := ktok.(string)
		if !ok {
			return nil, errors.New("safetensors header must be a JSON object")
		}
		var rawVal json.RawMessage
		if err := dec.Decode(&rawVal); err != nil {
			return nil, err
		}
		if idx, exists := idxByKey[key]; exists {
			entries[idx].val = rawVal
		} else {
			idxByKey[key] = len(entries)
			entries = append(entries, orderedJSONEntry{key: key, val: rawVal})
		}
	}
	endTok, err := dec.Token()
	if err != nil {
		return nil, err
	}
	if endDelim, ok := endTok.(json.Delim); !ok || endDelim != '}' {
		return nil, errors.New("safetensors header must be a JSON object")
	}
	// Ensure no trailing garbage after the root JSON object.
	if _, err := dec.Token(); !errors.Is(err, io.EOF) {
		return nil, errors.New("safetensors header contains trailing data")
	}
	return entries, nil
}

func jsonNumberToNonNegInt64(v any) (int64, bool) {
	num, ok := v.(json.Number)
	if !ok {
		return 0, false
	}
	if n, err := strconv.ParseInt(num.String(), 10, 64); err == nil {
		if n < 0 {
			return 0, false
		}
		return n, true
	}
	f, err := strconv.ParseFloat(num.String(), 64)
	if err != nil || math.IsNaN(f) || math.IsInf(f, 0) || f < 0 || math.Trunc(f) != f || f > float64(math.MaxInt64) {
		return 0, false
	}
	return int64(f), true
}

// ParseSafetensorsHeader strictly parses and validates a `.safetensors` binary
// header and classifies its patch format (`rank1-q4`, `lora`, `steering`, or
// generic `safetensors`).
func ParseSafetensorsHeader(raw []byte) (*ParsedSafetensorsHeader, error) {
	if len(raw) < 10 {
		return nil, errors.New("safetensors payload too short")
	}
	lo := binary.LittleEndian.Uint32(raw[0:4])
	hi := binary.LittleEndian.Uint32(raw[4:8])
	if hi != 0 || lo == 0 || lo > 256*1024 || int64(8)+int64(lo) > int64(len(raw)) {
		return nil, errors.New("invalid safetensors header length")
	}
	headerBytes := raw[8 : 8+lo]
	if !utf8.Valid(headerBytes) {
		return nil, errors.New("safetensors header is not valid UTF-8")
	}
	entries, err := decodeOrderedJSONObject(headerBytes)
	if err != nil {
		return nil, err
	}

	dataByteLength := int64(len(raw)) - 8 - int64(lo)
	metadata := map[string]string{}
	tensors := []SafetensorsTensorInfo{}
	layers := []string{}
	layerSeen := map[string]bool{}

	for _, ent := range entries {
		name := ent.key
		if name == "__metadata__" {
			var metaObj map[string]any
			if err := json.Unmarshal(ent.val, &metaObj); err == nil && metaObj != nil {
				for mk, mv := range metaObj {
					if s, ok := mv.(string); ok {
						metadata[mk] = s
					}
				}
			}
			continue
		}

		dec := json.NewDecoder(bytes.NewReader(ent.val))
		dec.UseNumber()
		var tObj map[string]any
		if err := dec.Decode(&tObj); err != nil || tObj == nil {
			return nil, fmt.Errorf("invalid tensor entry %q", name)
		}

		dtype, _ := tObj["dtype"].(string)
		rawShape, shapeOK := tObj["shape"].([]any)
		var shape []int
		if shapeOK {
			shape = make([]int, 0, len(rawShape))
			for _, elem := range rawShape {
				n, ok := jsonNumberToNonNegInt64(elem)
				if !ok || n > math.MaxInt {
					shapeOK = false
					break
				}
				shape = append(shape, int(n))
			}
		}

		rawOffsets, offOK := tObj["data_offsets"].([]any)
		var offsets [2]int64
		if offOK && len(rawOffsets) == 2 {
			start, ok0 := jsonNumberToNonNegInt64(rawOffsets[0])
			end, ok1 := jsonNumberToNonNegInt64(rawOffsets[1])
			if ok0 && ok1 && end >= start && end <= dataByteLength {
				offsets = [2]int64{start, end}
			} else {
				offOK = false
			}
		} else {
			offOK = false
		}

		if dtype == "" || !shapeOK || !offOK {
			return nil, fmt.Errorf("malformed safetensors descriptor for %q", name)
		}

		var elemBytes int64
		switch strings.ToUpper(dtype) {
		case "BOOL", "U8", "I8", "F8_E4M3", "F8_E5M2":
			elemBytes = 1
		case "F16", "BF16", "I16", "U16":
			elemBytes = 2
		case "F32", "I32", "U32":
			elemBytes = 4
		case "F64", "I64", "U64":
			elemBytes = 8
		default:
			return nil, fmt.Errorf("unsupported safetensors dtype %q for %q", dtype, name)
		}
		byteLength := offsets[1] - offsets[0]
		elemCount := int64(1)
		for _, dim := range shape {
			d := int64(dim)
			if d > 0 && elemCount > math.MaxInt64/d {
				return nil, fmt.Errorf("safetensors shape overflow for %q", name)
			}
			elemCount *= d
		}
		if elemCount > math.MaxInt64/elemBytes || elemCount*elemBytes != byteLength {
			return nil, fmt.Errorf("safetensors byte length mismatch for %q", name)
		}

		tensors = append(tensors, SafetensorsTensorInfo{
			Name:        name,
			Dtype:       strings.ToUpper(dtype),
			Shape:       shape,
			DataOffsets: offsets,
			ByteLength:  byteLength,
		})
		if layer := extractLayerName(name); layer != "" && !layerSeen[layer] {
			layerSeen[layer] = true
			layers = append(layers, layer)
		}
	}

	if len(tensors) == 0 {
		return nil, errors.New("safetensors file contains no tensors")
	}

	var nonEmpty []SafetensorsTensorInfo
	for _, t := range tensors {
		if t.ByteLength > 0 {
			nonEmpty = append(nonEmpty, t)
		}
	}
	for i := 1; i < len(nonEmpty); i++ {
		for j := i; j > 0 && nonEmpty[j-1].DataOffsets[0] > nonEmpty[j].DataOffsets[0]; j-- {
			nonEmpty[j-1], nonEmpty[j] = nonEmpty[j], nonEmpty[j-1]
		}
	}
	for i := 1; i < len(nonEmpty); i++ {
		if nonEmpty[i].DataOffsets[0] < nonEmpty[i-1].DataOffsets[1] {
			return nil, fmt.Errorf("overlapping safetensors data_offsets between %q and %q", nonEmpty[i-1].Name, nonEmpty[i].Name)
		}
	}

	byName := make(map[string]SafetensorsTensorInfo, len(tensors))
	for _, t := range tensors {
		byName[t.Name] = t
	}

	rank1Layers := []Rank1LayerInfo{}
	dataStart := int64(8) + int64(lo)
	for _, layer := range layers {
		u, hasU := byName[layer+"::u_q4"]
		v, hasV := byName[layer+"::v_q4"]
		sc, hasSc := byName[layer+"::scales"]
		if hasU && hasV && len(u.Shape) == 1 && len(v.Shape) == 1 {
			var scales *[3]float32
			if hasSc && sc.Dtype == "F32" && sc.ByteLength >= 12 {
				sOff := dataStart + sc.DataOffsets[0]
				if sOff+12 <= int64(len(raw)) {
					s := [3]float32{
						math.Float32frombits(binary.LittleEndian.Uint32(raw[sOff : sOff+4])),
						math.Float32frombits(binary.LittleEndian.Uint32(raw[sOff+4 : sOff+8])),
						math.Float32frombits(binary.LittleEndian.Uint32(raw[sOff+8 : sOff+12])),
					}
					scales = &s
				}
			}
			if u.Shape[0] > math.MaxInt/2 || v.Shape[0] > math.MaxInt/2 {
				return nil, fmt.Errorf("safetensors rank1-q4 dimension overflow on layer %q", layer)
			}
			rank1Layers = append(rank1Layers, Rank1LayerInfo{
				Layer:  layer,
				OutDim: u.Shape[0] * 2,
				InDim:  v.Shape[0] * 2,
				Scales: scales,
			})
		}
	}

	format := WeightPatchFormatSafetensors
	if len(rank1Layers) > 0 {
		format = WeightPatchFormatRank1Q4
	} else {
		isLoRA := false
		all1D := true
		for _, t := range tensors {
			if loraTensorRe.MatchString(t.Name) {
				isLoRA = true
			}
			if len(t.Shape) != 1 {
				all1D = false
			}
		}
		if isLoRA {
			format = WeightPatchFormatLoRA
		} else if all1D {
			format = WeightPatchFormatSteering
		}
	}

	return &ParsedSafetensorsHeader{
		HeaderByteLength: int64(lo),
		DataByteLength:   dataByteLength,
		TotalByteLength:  int64(len(raw)),
		Metadata:         metadata,
		Tensors:          tensors,
		Layers:           layers,
		Format:           format,
		Rank1Layers:      rank1Layers,
	}, nil
}

// DequantizeQ4NibbleVector unpacks a packed 4-bit unsigned nibble vector
// (`U8[N]` -> `[]float32` of length `2*N`) where each byte holds two
// signed-centered 4-bit integers `(nibble - 8) * scale`.
func DequantizeQ4NibbleVector(packed []byte, scale float32) []float32 {
	out := make([]float32, len(packed)*2)
	for i, b := range packed {
		lo := int(b&0x0f) - 8
		hi := int((b>>4)&0x0f) - 8
		out[i*2] = float32(lo) * scale
		out[i*2+1] = float32(hi) * scale
	}
	return out
}

// InspectWeightPatchBytes decodes a raw (safetensors) or zlib-compressed patch
// payload and inspects its header, SHA-256 digests, and QR eligibility.
func InspectWeightPatchBytes(inputBytes []byte) (*InspectedWeightPatch, error) {
	var (
		safetensorsBytes []byte
		zlibBytes        []byte
		err              error
	)
	if IsZlibHeader(inputBytes) {
		if len(inputBytes) > MaxPatchZlibBytes {
			return nil, fmt.Errorf("compressed patch exceeds max %d bytes", MaxPatchZlibBytes)
		}
		zlibBytes = inputBytes
		safetensorsBytes, err = ZlibDecompress(inputBytes, MaxPatchRawBytes)
		if err != nil {
			return nil, err
		}
	} else {
		if len(inputBytes) > MaxPatchRawBytes {
			return nil, fmt.Errorf("safetensors patch exceeds max %d bytes", MaxPatchRawBytes)
		}
		safetensorsBytes = inputBytes
		zlibBytes, err = ZlibCompress(safetensorsBytes)
		if err != nil {
			return nil, err
		}
		if len(zlibBytes) > MaxPatchZlibBytes {
			return nil, fmt.Errorf("compressed patch (%d B) exceeds max %d bytes", len(zlibBytes), MaxPatchZlibBytes)
		}
	}

	header, err := ParseSafetensorsHeader(safetensorsBytes)
	if err != nil {
		return nil, err
	}
	return &InspectedWeightPatch{
		SafetensorsBytes: safetensorsBytes,
		ZlibBytes:        zlibBytes,
		Header:           header,
		SHA256:           sha256HexBytes(safetensorsBytes),
		ZlibSHA256:       sha256HexBytes(zlibBytes),
		QRReady:          len(zlibBytes) <= MaxQRBinaryBytes,
	}, nil
}

// ---------------------------------------------------------------------------
// kind: 2006 Nostr event builders & strict parser
// ---------------------------------------------------------------------------

// BuildWeightPatchEventTemplate builds an unsigned kind-2006 EventTemplate from
// raw safetensors or pre-compressed zlib bytes.
func BuildWeightPatchEventTemplate(input WeightPatchInput) (*WeightPatchTemplateResult, error) {
	title := strings.TrimSpace(input.Title)
	baseModelID := strings.TrimSpace(input.BaseModelID)
	if title == "" {
		return nil, errors.New("weight patch requires a non-empty title")
	}
	if baseModelID == "" {
		return nil, errors.New("weight patch requires a baseModelId (e.g. org/model)")
	}

	sourceBytes := input.ZlibBytes
	if len(sourceBytes) == 0 {
		sourceBytes = input.SafetensorsBytes
	}
	if len(sourceBytes) == 0 {
		return nil, errors.New("weight patch requires safetensorsBytes or zlibBytes")
	}

	inspected, err := InspectWeightPatchBytes(sourceBytes)
	if err != nil {
		return nil, err
	}
	payloadBase64 := BytesToBase64(inspected.ZlibBytes)

	tags := [][]string{
		{"title", title},
		{"base", baseModelID},
		{"format", string(inspected.Header.Format)},
		{"encoding", PatchEncoding},
		{"sha256", inspected.SHA256},
		{"zsha256", inspected.ZlibSHA256},
		{"size", strconv.Itoa(len(inspected.SafetensorsBytes))},
		{"zsize", strconv.Itoa(len(inspected.ZlibBytes))},
	}

	if input.BaseInfoHashHex != "" {
		h := strings.ToLower(strings.TrimSpace(input.BaseInfoHashHex))
		if !patchHex40Or64.MatchString(h) {
			return nil, fmt.Errorf("invalid baseInfoHashHex %q", input.BaseInfoHashHex)
		}
		tags = append(tags, []string{"x", h})
	}
	if input.BaseEventID != "" {
		eid := strings.ToLower(strings.TrimSpace(input.BaseEventID))
		if !patchHex64Re.MatchString(eid) {
			return nil, fmt.Errorf("invalid baseEventId %q", input.BaseEventID)
		}
		tags = append(tags, []string{"e", eid})
	}
	if s := strings.TrimSpace(input.Summary); s != "" {
		if utf8.RuneCountInString(s) > 500 {
			s = string([]rune(s)[:500])
		}
		tags = append(tags, []string{"summary", s})
	}

	layerCap := len(inspected.Header.Layers)
	if layerCap > 32 {
		layerCap = 32
	}
	for _, layer := range inspected.Header.Layers[:layerCap] {
		tags = append(tags, []string{"layer", layer})
	}

	tagSeen := map[string]bool{}
	addTag := func(t string) {
		if t == "" || tagSeen[t] {
			return
		}
		tagSeen[t] = true
		tags = append(tags, []string{"t", t})
	}
	addTag("weight-patch")
	addTag(string(inspected.Header.Format))
	if inspected.QRReady {
		addTag("qr-ready")
	}
	for _, t := range input.Tags {
		clean := strings.ToLower(strings.TrimSpace(t))
		if clean != "" && utf8.RuneCountInString(clean) <= 48 {
			addTag(clean)
		}
	}

	createdAt := time.Now().Unix()
	if input.CreatedAt != nil {
		createdAt = *input.CreatedAt
	}

	return &WeightPatchTemplateResult{
		Template: EventTemplate{
			Kind:      WeightPatchEventKind,
			CreatedAt: createdAt,
			Tags:      tags,
			Content:   payloadBase64,
		},
		Header:     inspected.Header,
		SHA256:     inspected.SHA256,
		ZlibSHA256: inspected.ZlibSHA256,
		RawSize:    len(inspected.SafetensorsBytes),
		ZlibSize:   len(inspected.ZlibBytes),
		QRReady:    inspected.QRReady,
	}, nil
}

// CreateWeightPatchEvent creates and signs a kind-2006 weight patch event with
// a 32-byte secp256k1 secret key.
func CreateWeightPatchEvent(input WeightPatchInput, secretKey []byte) (*Event, error) {
	built, err := BuildWeightPatchEventTemplate(input)
	if err != nil {
		return nil, err
	}
	pub, err := PublicKey(secretKey)
	if err != nil {
		return nil, err
	}
	pubHex := strings.ToLower(hex.EncodeToString(pub))
	return SignEvent(built.Template, pubHex, secretKey)
}

// ParseWeightPatchEvent performs structural & signature validation for kind-2006
// events: verifies signature (unless skipped), required tags, base64, RFC 1950
// zlib header, and compressed size cap. Returns nil on any validation failure.
func ParseWeightPatchEvent(ev *Event, opts ...ParseWeightPatchOptions) *ParsedWeightPatchEvent {
	if ev == nil || ev.Kind != WeightPatchEventKind {
		return nil
	}
	skipSig := len(opts) > 0 && opts[0].SkipSignatureVerification
	if !skipSig && !VerifyEvent(ev) {
		return nil
	}

	tagVal := func(name string) string {
		for _, t := range ev.Tags {
			if len(t) >= 2 && t[0] == name {
				return strings.TrimSpace(t[1])
			}
		}
		return ""
	}

	title := tagVal("title")
	baseModelID := tagVal("base")
	encoding := tagVal("encoding")
	sha := strings.ToLower(tagVal("sha256"))
	if title == "" || baseModelID == "" || encoding != PatchEncoding || !patchHex64Re.MatchString(sha) {
		return nil
	}

	zlibBytes, err := Base64ToBytes(ev.Content)
	if err != nil {
		return nil
	}
	if len(zlibBytes) == 0 || len(zlibBytes) > MaxPatchZlibBytes {
		return nil
	}
	if !IsZlibHeader(zlibBytes) {
		return nil
	}

	rawSize := 0
	if rawSizeStr := tagVal("size"); rawSizeStr != "" {
		if n, err := strconv.Atoi(rawSizeStr); err == nil && n > 0 && n <= MaxPatchRawBytes {
			rawSize = n
		}
	}

	zlibSha := strings.ToLower(tagVal("zsha256"))
	if !patchHex64Re.MatchString(zlibSha) {
		zlibSha = ""
	}
	baseHash := strings.ToLower(tagVal("x"))
	if !patchHex40Or64.MatchString(baseHash) {
		baseHash = ""
	}
	baseEventID := strings.ToLower(tagVal("e"))
	if !patchHex64Re.MatchString(baseEventID) {
		baseEventID = ""
	}

	formatRaw := tagVal("format")
	format := WeightPatchFormatSafetensors
	switch WeightPatchFormat(formatRaw) {
	case WeightPatchFormatRank1Q4, WeightPatchFormatLoRA, WeightPatchFormatSteering:
		format = WeightPatchFormat(formatRaw)
	}

	layers := []string{}
	tags := []string{}
	for _, t := range ev.Tags {
		if len(t) < 2 {
			continue
		}
		v := strings.TrimSpace(t[1])
		if v == "" {
			continue
		}
		if t[0] == "layer" {
			layers = append(layers, v)
		} else if t[0] == "t" {
			tags = append(tags, v)
		}
	}

	return &ParsedWeightPatchEvent{
		Event:           ev,
		ID:              ev.ID,
		Pubkey:          ev.Pubkey,
		CreatedAt:       ev.CreatedAt,
		Title:           title,
		BaseModelID:     baseModelID,
		BaseInfoHashHex: baseHash,
		BaseEventID:     baseEventID,
		Format:          format,
		Encoding:        encoding,
		SHA256:          sha,
		ZlibSHA256:      zlibSha,
		RawSize:         rawSize,
		ZlibSize:        len(zlibBytes),
		QRReady:         len(zlibBytes) <= MaxQRBinaryBytes,
		Layers:          layers,
		Summary:         tagVal("summary"),
		Tags:            tags,
		PayloadBase64:   stripWhitespace(ev.Content),
	}
}

// DecodeAndVerifyWeightPatch decompresses the zlib payload, parses the
// safetensors header, and verifies SHA-256 digests against the signed tags.
func DecodeAndVerifyWeightPatch(parsed *ParsedWeightPatchEvent) (*DecodedWeightPatch, error) {
	if parsed == nil {
		return nil, errors.New("nil weight patch event")
	}
	zlibBytes, err := Base64ToBytes(parsed.PayloadBase64)
	if err != nil {
		return nil, err
	}
	if parsed.ZlibSHA256 != "" {
		zDigest := sha256HexBytes(zlibBytes)
		if zDigest != parsed.ZlibSHA256 {
			return nil, fmt.Errorf("compressed patch SHA-256 mismatch: expected %s, got %s", parsed.ZlibSHA256, zDigest)
		}
	}
	safetensorsBytes, err := ZlibDecompress(zlibBytes, MaxPatchRawBytes)
	if err != nil {
		return nil, err
	}
	rawDigest := sha256HexBytes(safetensorsBytes)
	if rawDigest != parsed.SHA256 {
		return nil, fmt.Errorf("safetensors SHA-256 mismatch: expected %s, got %s", parsed.SHA256, rawDigest)
	}
	header, err := ParseSafetensorsHeader(safetensorsBytes)
	if err != nil {
		return nil, err
	}
	return &DecodedWeightPatch{
		SafetensorsBytes: safetensorsBytes,
		ZlibBytes:        zlibBytes,
		Header:           header,
	}, nil
}
