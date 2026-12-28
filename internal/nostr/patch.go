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
	"sort"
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

	// PatchEncoding is the required `encoding` tag value for safetensors kind-2006 events.
	PatchEncoding = "safetensors+zlib+base64"

	// GlpGgufEncoding is the required `encoding` tag value for Weightless GLP GGUF v3 kind-2006 events.
	GlpGgufEncoding = "gguf+zlib+base64"

	// MaxGlpPatchZlibBytes is the max zlib-compressed payload size for a GLP GGUF kind-2006 event (1.375 MiB; fits inside 2 MiB relay frame after base64).
	MaxGlpPatchZlibBytes = 1408 * 1024

	// MaxGlpPatchRawBytes is the max uncompressed GLP GGUF size (2 MiB zip-bomb safety cap).
	MaxGlpPatchRawBytes = 2 * 1024 * 1024
)

// WeightPatchFormat classifies the structure of a weight patch.
type WeightPatchFormat string

const (
	WeightPatchFormatRank1Q4     WeightPatchFormat = "rank1-q4"
	WeightPatchFormatLoRA        WeightPatchFormat = "lora"
	WeightPatchFormatSteering    WeightPatchFormat = "steering"
	WeightPatchFormatSafetensors WeightPatchFormat = "safetensors"
	FormatGlpGguf                WeightPatchFormat = "glp-gguf"
)

// ParsedGlpMetadata holds validated Weightless GLP GGUF v3 metadata and digests.
type ParsedGlpMetadata struct {
	SpecVersion           int      `json:"specVersion"`
	Mode                  string   `json:"mode"`
	HookPoint             string   `json:"hookPoint,omitempty"`
	AlphaDefault          *float64 `json:"alphaDefault,omitempty"`
	Rank                  *int     `json:"rank,omitempty"`
	HiddenSize            int      `json:"hiddenSize"`
	BaseModel             string   `json:"baseModel,omitempty"`
	BaseRevision          string   `json:"baseRevision,omitempty"`
	Author                string   `json:"author,omitempty"`
	License               string   `json:"license,omitempty"`
	Name                  string   `json:"name,omitempty"`
	Description           string   `json:"description,omitempty"`
	LayerIndices          []int    `json:"layerIndices"`
	LayerRange            string   `json:"layerRange"`
	ContentSHA256         string   `json:"contentSha256,omitempty"`
	ComputedContentSHA256 string   `json:"computedContentSha256"`
}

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

// ParsedSafetensorsHeader is the validated header and classification of a
// safetensors or GLP GGUF weight patch blob.
type ParsedSafetensorsHeader struct {
	Container        string                  `json:"container,omitempty"`
	HeaderByteLength int64                   `json:"headerByteLength"`
	DataByteLength   int64                   `json:"dataByteLength"`
	TotalByteLength  int64                   `json:"totalByteLength"`
	Metadata         map[string]string       `json:"metadata"`
	Tensors          []SafetensorsTensorInfo `json:"tensors"`
	Layers           []string                `json:"layers"`
	Format           WeightPatchFormat       `json:"format"`
	Rank1Layers      []Rank1LayerInfo        `json:"rank1Layers"`
	Glp              *ParsedGlpMetadata      `json:"glp,omitempty"`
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
	Summary          string
	Tags             []string
	PayloadBase64    string
	GlpVersion       int
	GlpHook          string
	GlpAlpha         *float64
	GlpHidden        int
	GlpLayers        string
	GlpContentSHA256 string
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
	glpTensorRe    = regexp.MustCompile(`^(?:direction\.([0-9]+)|glp\.layers?\.([0-9]+)\.direction|blk\.([0-9]+)\.glp\.direction|layer\.([0-9]+)\.direction)$`)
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
		Container:        "safetensors",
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

// ---------------------------------------------------------------------------
// Weightless GLP GGUF v3 header parser & validator
// ---------------------------------------------------------------------------

const (
	ggufMagic            = "GGUF"
	ggufVersion3         = 3
	ggufMaxTensors       = 512
	ggufMaxKVs           = 2048
	ggufMaxStringLen     = 65536
	ggufMaxArrayLen      = 8192
	ggufMaxArrayDepth    = 4
	ggufDefaultAlignment = 32
	ggufMaxAlignment     = 65536
	ggufTypeF32          = 0
	glpNormTolerance     = 1e-3
)

const (
	ggufKVUint8   uint32 = 0
	ggufKVInt8    uint32 = 1
	ggufKVUint16  uint32 = 2
	ggufKVInt16   uint32 = 3
	ggufKVUint32  uint32 = 4
	ggufKVInt32   uint32 = 5
	ggufKVFloat32 uint32 = 6
	ggufKVBool    uint32 = 7
	ggufKVString  uint32 = 8
	ggufKVArray   uint32 = 9
	ggufKVUint64  uint32 = 10
	ggufKVInt64   uint32 = 11
	ggufKVFloat64 uint32 = 12
)

// IsGgufHeader reports whether b begins with the 4-byte "GGUF" magic prefix.
func IsGgufHeader(b []byte) bool {
	return len(b) >= 4 && string(b[:4]) == ggufMagic
}

type ggufValue struct {
	typ uint32
	val any
}

type ggufArrayValue struct {
	elemType uint32
	values   []ggufValue
}

type ggufReader struct {
	b   []byte
	off int
}

func (r *ggufReader) readBytes(n int) ([]byte, error) {
	if n < 0 || n > len(r.b)-r.off {
		return nil, errors.New("unexpected EOF while parsing GGUF")
	}
	out := r.b[r.off : r.off+n]
	r.off += n
	return out, nil
}

func (r *ggufReader) readU8() (uint8, error) {
	b, err := r.readBytes(1)
	if err != nil {
		return 0, err
	}
	return b[0], nil
}

func (r *ggufReader) readU16() (uint16, error) {
	b, err := r.readBytes(2)
	if err != nil {
		return 0, err
	}
	return binary.LittleEndian.Uint16(b), nil
}

func (r *ggufReader) readU32() (uint32, error) {
	b, err := r.readBytes(4)
	if err != nil {
		return 0, err
	}
	return binary.LittleEndian.Uint32(b), nil
}

func (r *ggufReader) readU64() (uint64, error) {
	b, err := r.readBytes(8)
	if err != nil {
		return 0, err
	}
	return binary.LittleEndian.Uint64(b), nil
}

func (r *ggufReader) readString() (string, error) {
	n, err := r.readU64()
	if err != nil {
		return "", err
	}
	if n > ggufMaxStringLen {
		return "", fmt.Errorf("GGUF string length %d exceeds max %d", n, ggufMaxStringLen)
	}
	b, err := r.readBytes(int(n))
	if err != nil {
		return "", err
	}
	if !utf8.Valid(b) {
		return "", errors.New("GGUF string is not valid UTF-8")
	}
	return string(b), nil
}

func (r *ggufReader) readValue(valType uint32, depth int) (ggufValue, error) {
	switch valType {
	case ggufKVUint8:
		v, err := r.readU8()
		return ggufValue{typ: valType, val: v}, err
	case ggufKVInt8:
		v, err := r.readU8()
		return ggufValue{typ: valType, val: int8(v)}, err
	case ggufKVUint16:
		v, err := r.readU16()
		return ggufValue{typ: valType, val: v}, err
	case ggufKVInt16:
		v, err := r.readU16()
		return ggufValue{typ: valType, val: int16(v)}, err
	case ggufKVUint32:
		v, err := r.readU32()
		return ggufValue{typ: valType, val: v}, err
	case ggufKVInt32:
		v, err := r.readU32()
		return ggufValue{typ: valType, val: int32(v)}, err
	case ggufKVFloat32:
		bits, err := r.readU32()
		if err != nil {
			return ggufValue{}, err
		}
		return ggufValue{typ: valType, val: math.Float32frombits(bits)}, nil
	case ggufKVBool:
		v, err := r.readU8()
		if err != nil {
			return ggufValue{}, err
		}
		if v > 1 {
			return ggufValue{}, fmt.Errorf("invalid GGUF bool byte 0x%02x", v)
		}
		return ggufValue{typ: valType, val: v == 1}, nil
	case ggufKVString:
		s, err := r.readString()
		return ggufValue{typ: valType, val: s}, err
	case ggufKVArray:
		if depth >= ggufMaxArrayDepth {
			return ggufValue{}, errors.New("GGUF array nesting too deep")
		}
		elemType, err := r.readU32()
		if err != nil {
			return ggufValue{}, err
		}
		if elemType > ggufKVFloat64 {
			return ggufValue{}, fmt.Errorf("unsupported GGUF array element type %d", elemType)
		}
		arrLen, err := r.readU64()
		if err != nil {
			return ggufValue{}, err
		}
		if arrLen > ggufMaxArrayLen {
			return ggufValue{}, fmt.Errorf("GGUF array length %d exceeds max %d", arrLen, ggufMaxArrayLen)
		}
		vals := make([]ggufValue, 0, arrLen)
		for i := uint64(0); i < arrLen; i++ {
			ev, err := r.readValue(elemType, depth+1)
			if err != nil {
				return ggufValue{}, err
			}
			vals = append(vals, ev)
		}
		return ggufValue{typ: valType, val: ggufArrayValue{elemType: elemType, values: vals}}, nil
	case ggufKVUint64:
		v, err := r.readU64()
		return ggufValue{typ: valType, val: v}, err
	case ggufKVInt64:
		v, err := r.readU64()
		return ggufValue{typ: valType, val: int64(v)}, err
	case ggufKVFloat64:
		bits, err := r.readU64()
		if err != nil {
			return ggufValue{}, err
		}
		return ggufValue{typ: valType, val: math.Float64frombits(bits)}, nil
	default:
		return ggufValue{}, fmt.Errorf("unsupported GGUF KV value type %d", valType)
	}
}

func ggufValueToInt64(v ggufValue) (int64, bool) {
	switch x := v.val.(type) {
	case uint8:
		return int64(x), true
	case int8:
		return int64(x), true
	case uint16:
		return int64(x), true
	case int16:
		return int64(x), true
	case uint32:
		return int64(x), true
	case int32:
		return int64(x), true
	case uint64:
		if x > math.MaxInt64 {
			return 0, false
		}
		return int64(x), true
	case int64:
		return x, true
	default:
		return 0, false
	}
}

func ggufValueToFloat64(v ggufValue) (float64, bool) {
	switch x := v.val.(type) {
	case float32:
		if math.IsNaN(float64(x)) || math.IsInf(float64(x), 0) {
			return float64(x), true
		}
		// Normalize float32 decimal representation so 0.3f doesn't become 0.30000001192092896.
		if parsed, err := strconv.ParseFloat(strconv.FormatFloat(float64(x), 'g', -1, 32), 64); err == nil {
			return parsed, true
		}
		return float64(x), true
	case float64:
		return x, true
	default:
		if i, ok := ggufValueToInt64(v); ok {
			return float64(i), true
		}
		return 0, false
	}
}

func ggufValueToString(v ggufValue) string {
	switch x := v.val.(type) {
	case string:
		return x
	case bool:
		if x {
			return "true"
		}
		return "false"
	case float32:
		return strconv.FormatFloat(float64(x), 'g', -1, 32)
	case float64:
		return strconv.FormatFloat(x, 'g', -1, 64)
	case uint8:
		return strconv.FormatUint(uint64(x), 10)
	case int8:
		return strconv.FormatInt(int64(x), 10)
	case uint16:
		return strconv.FormatUint(uint64(x), 10)
	case int16:
		return strconv.FormatInt(int64(x), 10)
	case uint32:
		return strconv.FormatUint(uint64(x), 10)
	case int32:
		return strconv.FormatInt(int64(x), 10)
	case uint64:
		return strconv.FormatUint(x, 10)
	case int64:
		return strconv.FormatInt(x, 10)
	case ggufArrayValue:
		parts := make([]string, len(x.values))
		for i, elem := range x.values {
			parts[i] = ggufValueToString(elem)
		}
		return strings.Join(parts, ",")
	default:
		return ""
	}
}

func ggufOptString(kv map[string]ggufValue, key string) (string, bool, error) {
	v, ok := kv[key]
	if !ok {
		return "", false, nil
	}
	s, isStr := v.val.(string)
	if !isStr {
		return "", true, fmt.Errorf("GGUF key %q must be a string", key)
	}
	return strings.TrimSpace(s), true, nil
}

func ggufOptInt(kv map[string]ggufValue, key string) (int64, bool, error) {
	v, ok := kv[key]
	if !ok {
		return 0, false, nil
	}
	n, isInt := ggufValueToInt64(v)
	if !isInt {
		return 0, true, fmt.Errorf("GGUF key %q must be an integer", key)
	}
	return n, true, nil
}

func ggufOptFloat(kv map[string]ggufValue, key string) (float64, bool, error) {
	v, ok := kv[key]
	if !ok {
		return 0, false, nil
	}
	f, isFloat := ggufValueToFloat64(v)
	if !isFloat {
		return 0, true, fmt.Errorf("GGUF key %q must be a number", key)
	}
	return f, true, nil
}

func extractGlpLayerIndex(tensorName string) (int, bool) {
	m := glpTensorRe.FindStringSubmatch(tensorName)
	if m == nil {
		return 0, false
	}
	for _, g := range m[1:] {
		if g != "" {
			idx, err := strconv.Atoi(g)
			if err != nil || idx < 0 {
				return 0, false
			}
			return idx, true
		}
	}
	return 0, false
}

func formatGlpLayerRange(sortedIndices []int) string {
	if len(sortedIndices) == 0 {
		return ""
	}
	var parts []string
	start := sortedIndices[0]
	prev := sortedIndices[0]
	for _, idx := range sortedIndices[1:] {
		if idx == prev+1 {
			prev = idx
			continue
		}
		if start == prev {
			parts = append(parts, strconv.Itoa(start))
		} else {
			parts = append(parts, fmt.Sprintf("%d-%d", start, prev))
		}
		start = idx
		prev = idx
	}
	if start == prev {
		parts = append(parts, strconv.Itoa(start))
	} else {
		parts = append(parts, fmt.Sprintf("%d-%d", start, prev))
	}
	return "L" + strings.Join(parts, ",")
}

func parseGlpLayerIDsKV(v ggufValue) ([]int, error) {
	seen := map[int]bool{}
	var out []int
	switch x := v.val.(type) {
	case string:
		trimmed := strings.TrimSpace(x)
		if trimmed == "" {
			return nil, errors.New("glp.layer_ids_zero_based must not be empty")
		}
		for _, tok := range strings.Split(trimmed, ",") {
			s := strings.TrimSpace(tok)
			if s == "" {
				return nil, fmt.Errorf("invalid empty entry in glp.layer_ids_zero_based %q", x)
			}
			n, err := strconv.Atoi(s)
			if err != nil || n < 0 {
				return nil, fmt.Errorf("invalid layer id %q in glp.layer_ids_zero_based", s)
			}
			if seen[n] {
				return nil, fmt.Errorf("duplicate layer id %d in glp.layer_ids_zero_based", n)
			}
			seen[n] = true
			out = append(out, n)
		}
	case ggufArrayValue:
		if len(x.values) == 0 {
			return nil, errors.New("glp.layer_ids_zero_based array must not be empty")
		}
		for _, elem := range x.values {
			n64, ok := ggufValueToInt64(elem)
			if !ok || n64 < 0 || n64 > math.MaxInt {
				return nil, errors.New("glp.layer_ids_zero_based array must contain non-negative integers")
			}
			n := int(n64)
			if seen[n] {
				return nil, fmt.Errorf("duplicate layer id %d in glp.layer_ids_zero_based", n)
			}
			seen[n] = true
			out = append(out, n)
		}
	default:
		return nil, errors.New("glp.layer_ids_zero_based must be a comma-separated string or integer array")
	}
	sort.Ints(out)
	return out, nil
}

// ParseGlpGgufHeader strictly parses and validates a Weightless GLP GGUF v3
// steering vector file (magic, KV metadata, F32 direction tensors, unit L2
// norms, layer set consistency, and content SHA-256).
func ParseGlpGgufHeader(raw []byte) (*ParsedSafetensorsHeader, error) {
	if len(raw) < 24 || !IsGgufHeader(raw) {
		return nil, errors.New("invalid GGUF header: missing GGUF magic or payload too short")
	}

	r := &ggufReader{b: raw, off: 4}
	version, err := r.readU32()
	if err != nil {
		return nil, err
	}
	if version != ggufVersion3 {
		return nil, fmt.Errorf("unsupported GGUF version %d (expected %d)", version, ggufVersion3)
	}
	tensorCount, err := r.readU64()
	if err != nil {
		return nil, err
	}
	if tensorCount < 1 || tensorCount > ggufMaxTensors {
		return nil, fmt.Errorf("invalid GGUF tensor count %d (expected 1..%d)", tensorCount, ggufMaxTensors)
	}
	kvCount, err := r.readU64()
	if err != nil {
		return nil, err
	}
	if kvCount > ggufMaxKVs {
		return nil, fmt.Errorf("GGUF KV count %d exceeds max %d", kvCount, ggufMaxKVs)
	}

	kv := make(map[string]ggufValue, kvCount)
	metadata := make(map[string]string, kvCount)
	for i := uint64(0); i < kvCount; i++ {
		key, err := r.readString()
		if err != nil {
			return nil, fmt.Errorf("GGUF KV[%d] key: %w", i, err)
		}
		if key == "" {
			return nil, fmt.Errorf("GGUF KV[%d] has empty key", i)
		}
		valType, err := r.readU32()
		if err != nil {
			return nil, fmt.Errorf("GGUF KV %q type: %w", key, err)
		}
		val, err := r.readValue(valType, 0)
		if err != nil {
			return nil, fmt.Errorf("GGUF KV %q value: %w", key, err)
		}
		kv[key] = val
		metadata[key] = ggufValueToString(val)
	}

	// Read and validate general.alignment (default 32, power of 2 in 1..65536).
	alignment := uint64(ggufDefaultAlignment)
	if alignVal, hasAlign, err := ggufOptInt(kv, "general.alignment"); err != nil {
		return nil, err
	} else if hasAlign {
		if alignVal < 1 || alignVal > ggufMaxAlignment || (alignVal&(alignVal-1)) != 0 {
			return nil, fmt.Errorf("invalid general.alignment %d (must be power of 2 in 1..%d)", alignVal, ggufMaxAlignment)
		}
		alignment = uint64(alignVal)
	}

	// Validate GLP metadata KVs.
	specVer1, hasSpecVer1, err := ggufOptInt(kv, "glp.spec_version")
	if err != nil {
		return nil, err
	}
	specVer2, hasSpecVer2, err := ggufOptInt(kv, "glp.version")
	if err != nil {
		return nil, err
	}
	if !hasSpecVer1 && !hasSpecVer2 {
		return nil, errors.New("GGUF missing required glp.spec_version or glp.version metadata")
	}
	if hasSpecVer1 && hasSpecVer2 && specVer1 != specVer2 {
		return nil, fmt.Errorf("conflicting glp.spec_version (%d) and glp.version (%d)", specVer1, specVer2)
	}
	specVersion := int(specVer1)
	if !hasSpecVer1 {
		specVersion = int(specVer2)
	}
	if specVersion < 1 || specVersion > 3 {
		return nil, fmt.Errorf("unsupported glp.spec_version %d (expected 1..3)", specVersion)
	}

	mode := "project"
	if modeVal, hasMode, err := ggufOptString(kv, "glp.mode"); err != nil {
		return nil, err
	} else if hasMode {
		if modeVal != "project" {
			return nil, fmt.Errorf("unsupported glp.mode %q (expected \"project\")", modeVal)
		}
		mode = modeVal
	}

	alpha1, hasAlpha1, err := ggufOptFloat(kv, "glp.alpha_default")
	if err != nil {
		return nil, err
	}
	alpha2, hasAlpha2, err := ggufOptFloat(kv, "glp.alpha")
	if err != nil {
		return nil, err
	}
	if hasAlpha1 && hasAlpha2 && math.Abs(alpha1-alpha2) > 1e-6 {
		return nil, fmt.Errorf("conflicting glp.alpha_default (%g) and glp.alpha (%g)", alpha1, alpha2)
	}
	var alphaDefault *float64
	if hasAlpha1 || hasAlpha2 {
		a := alpha1
		if !hasAlpha1 {
			a = alpha2
		}
		if math.IsNaN(a) || math.IsInf(a, 0) || a < 0.0 || a > 8.0 {
			return nil, fmt.Errorf("invalid glp.alpha_default %v (must be finite in [0.0, 8.0])", a)
		}
		alphaDefault = &a
	}

	var rankPtr *int
	if rankVal, hasRank, err := ggufOptInt(kv, "glp.rank"); err != nil {
		return nil, err
	} else if hasRank {
		if rankVal != 1 {
			return nil, fmt.Errorf("unsupported glp.rank %d (expected 1)", rankVal)
		}
		rk := int(rankVal)
		rankPtr = &rk
	}

	expectedHidden := 0
	if hiddenVal, hasHidden, err := ggufOptInt(kv, "glp.hidden_size"); err != nil {
		return nil, err
	} else if hasHidden {
		if hiddenVal < 1 || hiddenVal > math.MaxInt {
			return nil, fmt.Errorf("invalid glp.hidden_size %d", hiddenVal)
		}
		expectedHidden = int(hiddenVal)
	}

	hookPoint, _, err := ggufOptString(kv, "glp.hook_point")
	if err != nil {
		return nil, err
	}
	if hookPoint == "" {
		if h2, _, err := ggufOptString(kv, "glp.hook"); err == nil {
			hookPoint = h2
		}
	}
	baseModel, _, err := ggufOptString(kv, "glp.base_model")
	if err != nil {
		return nil, err
	}
	baseRevision, _, err := ggufOptString(kv, "glp.base_revision")
	if err != nil {
		return nil, err
	}
	author, _, _ := ggufOptString(kv, "general.author")
	if author == "" {
		author, _, _ = ggufOptString(kv, "glp.author")
	}
	license, _, _ := ggufOptString(kv, "general.license")
	if license == "" {
		license, _, _ = ggufOptString(kv, "glp.license")
	}
	name, _, _ := ggufOptString(kv, "general.name")
	if name == "" {
		name, _, _ = ggufOptString(kv, "glp.name")
	}
	description, _, _ := ggufOptString(kv, "general.description")
	if description == "" {
		description, _, _ = ggufOptString(kv, "glp.description")
	}

	declaredContentSHA, hasContentSHA, err := ggufOptString(kv, "glp.content_sha256")
	if err != nil {
		return nil, err
	}
	if hasContentSHA {
		declaredContentSHA = strings.ToLower(declaredContentSHA)
		if !patchHex64Re.MatchString(declaredContentSHA) {
			return nil, fmt.Errorf("invalid glp.content_sha256 %q (expected 64 lowercase hex chars)", declaredContentSHA)
		}
	}

	// Parse tensor infos.
	type parsedGlpTensor struct {
		name       string
		layerIdx   int
		shape      []int
		hiddenSize int
		offset     uint64
		byteLen    uint64
	}
	parsedTensors := make([]parsedGlpTensor, 0, tensorCount)
	layerSeen := make(map[int]bool, tensorCount)
	hiddenSize := 0

	for i := uint64(0); i < tensorCount; i++ {
		tName, err := r.readString()
		if err != nil {
			return nil, fmt.Errorf("GGUF tensor[%d] name: %w", i, err)
		}
		layerIdx, ok := extractGlpLayerIndex(tName)
		if !ok {
			return nil, fmt.Errorf("GGUF tensor %q does not match a valid GLP direction tensor name", tName)
		}
		if layerSeen[layerIdx] {
			return nil, fmt.Errorf("duplicate GLP direction tensor for layer %d (%q)", layerIdx, tName)
		}
		layerSeen[layerIdx] = true

		nDims, err := r.readU32()
		if err != nil {
			return nil, fmt.Errorf("GGUF tensor %q ndims: %w", tName, err)
		}
		if nDims < 1 || nDims > 2 {
			return nil, fmt.Errorf("GGUF tensor %q has %d dims (expected 1 or 2)", tName, nDims)
		}
		dims := make([]uint64, nDims)
		shape := make([]int, nDims)
		for d := uint32(0); d < nDims; d++ {
			dim, err := r.readU64()
			if err != nil {
				return nil, fmt.Errorf("GGUF tensor %q dim[%d]: %w", tName, d, err)
			}
			if dim < 1 || dim > math.MaxInt {
				return nil, fmt.Errorf("GGUF tensor %q has invalid dimension %d", tName, dim)
			}
			dims[d] = dim
			shape[d] = int(dim)
		}

		var tHidden int
		switch nDims {
		case 1:
			tHidden = int(dims[0])
		case 2:
			if dims[1] == 1 {
				tHidden = int(dims[0])
			} else if dims[0] == 1 {
				tHidden = int(dims[1])
			} else {
				return nil, fmt.Errorf("GGUF tensor %q shape %v is not a 1D direction vector ([H], [H,1], or [1,H])", tName, shape)
			}
		}

		if hiddenSize == 0 {
			hiddenSize = tHidden
		} else if tHidden != hiddenSize {
			return nil, fmt.Errorf("GGUF tensor %q hidden size %d does not match previous %d", tName, tHidden, hiddenSize)
		}

		ggmlType, err := r.readU32()
		if err != nil {
			return nil, fmt.Errorf("GGUF tensor %q ggmlType: %w", tName, err)
		}
		if ggmlType != ggufTypeF32 {
			return nil, fmt.Errorf("GGUF tensor %q has ggmlType %d (expected 0 / F32)", tName, ggmlType)
		}

		tOffset, err := r.readU64()
		if err != nil {
			return nil, fmt.Errorf("GGUF tensor %q offset: %w", tName, err)
		}

		if uint64(tHidden) > math.MaxUint64/4 {
			return nil, fmt.Errorf("GGUF tensor %q byte length overflow", tName)
		}
		byteLen := uint64(tHidden) * 4

		parsedTensors = append(parsedTensors, parsedGlpTensor{
			name:       tName,
			layerIdx:   layerIdx,
			shape:      shape,
			hiddenSize: tHidden,
			offset:     tOffset,
			byteLen:    byteLen,
		})
	}

	if expectedHidden > 0 && expectedHidden != hiddenSize {
		return nil, fmt.Errorf("glp.hidden_size (%d) does not match tensor dimension (%d)", expectedHidden, hiddenSize)
	}

	// Compute aligned dataStart and validate spans.
	headerEnd := uint64(r.off)
	dataStart := headerEnd
	if rem := headerEnd % alignment; rem != 0 {
		pad := alignment - rem
		if dataStart > math.MaxUint64-pad {
			return nil, errors.New("GGUF dataStart overflow")
		}
		dataStart += pad
	}
	totalLen := uint64(len(raw))
	if dataStart > totalLen {
		return nil, fmt.Errorf("GGUF tensor data start (%d) exceeds file size (%d)", dataStart, totalLen)
	}

	type span struct {
		name  string
		start uint64
		end   uint64
	}
	spans := make([]span, 0, len(parsedTensors))
	for _, pt := range parsedTensors {
		if pt.offset > totalLen || dataStart > totalLen-pt.offset {
			return nil, fmt.Errorf("GGUF tensor %q offset out of bounds", pt.name)
		}
		start := dataStart + pt.offset
		if pt.byteLen > totalLen-start {
			return nil, fmt.Errorf("GGUF tensor %q data [%d, +%d) exceeds file size %d", pt.name, start, pt.byteLen, totalLen)
		}
		spans = append(spans, span{name: pt.name, start: start, end: start + pt.byteLen})
	}
	sort.Slice(spans, func(i, j int) bool {
		return spans[i].start < spans[j].start
	})
	for i := 1; i < len(spans); i++ {
		if spans[i].start < spans[i-1].end {
			return nil, fmt.Errorf("overlapping GGUF tensor data spans between %q and %q", spans[i-1].name, spans[i].name)
		}
	}

	// Validate F32 finiteness and unit L2 norm for every direction vector.
	for _, pt := range parsedTensors {
		start := dataStart + pt.offset
		var sumSq float64
		for j := 0; j < pt.hiddenSize; j++ {
			off := int(start) + j*4
			v := math.Float32frombits(binary.LittleEndian.Uint32(raw[off : off+4]))
			f64 := float64(v)
			if math.IsNaN(f64) || math.IsInf(f64, 0) {
				return nil, fmt.Errorf("GGUF tensor %q contains non-finite F32 value at index %d", pt.name, j)
			}
			sumSq += f64 * f64
		}
		norm := math.Sqrt(sumSq)
		if math.IsNaN(norm) || math.IsInf(norm, 0) || math.Abs(norm-1.0) > glpNormTolerance {
			return nil, fmt.Errorf("GGUF tensor %q L2 norm %.6f is not unit-normalized (|norm - 1.0| > %.0e)", pt.name, norm, glpNormTolerance)
		}
	}

	// Sort tensors by ascending layer index for layer list & content SHA-256.
	byLayer := append([]parsedGlpTensor(nil), parsedTensors...)
	sort.Slice(byLayer, func(i, j int) bool {
		return byLayer[i].layerIdx < byLayer[j].layerIdx
	})

	layerIndices := make([]int, len(byLayer))
	layers := make([]string, len(byLayer))
	for i, pt := range byLayer {
		layerIndices[i] = pt.layerIdx
		layers[i] = fmt.Sprintf("L%d", pt.layerIdx)
	}

	// Verify glp.layer_ids_zero_based exact set match if present.
	if layerIDsVal, hasLayerIDs := kv["glp.layer_ids_zero_based"]; hasLayerIDs {
		declaredIDs, err := parseGlpLayerIDsKV(layerIDsVal)
		if err != nil {
			return nil, err
		}
		if len(declaredIDs) != len(layerIndices) {
			return nil, fmt.Errorf("glp.layer_ids_zero_based count (%d) does not match tensor layer count (%d)", len(declaredIDs), len(layerIndices))
		}
		for i := range declaredIDs {
			if declaredIDs[i] != layerIndices[i] {
				return nil, fmt.Errorf("glp.layer_ids_zero_based mismatch at sorted position %d: metadata=%d, tensor=%d", i, declaredIDs[i], layerIndices[i])
			}
		}
	}

	// Compute SHA-256 over raw F32 tensor bytes in ascending layer order.
	contentHash := sha256.New()
	for _, pt := range byLayer {
		start := dataStart + pt.offset
		_, _ = contentHash.Write(raw[start : start+pt.byteLen])
	}
	computedContentSHA := hex.EncodeToString(contentHash.Sum(nil))
	if hasContentSHA && declaredContentSHA != computedContentSHA {
		return nil, fmt.Errorf("glp.content_sha256 mismatch: declared %s, computed %s", declaredContentSHA, computedContentSHA)
	}

	tensors := make([]SafetensorsTensorInfo, 0, len(parsedTensors))
	for _, pt := range parsedTensors {
		tensors = append(tensors, SafetensorsTensorInfo{
			Name:        pt.name,
			Dtype:       "F32",
			Shape:       pt.shape,
			DataOffsets: [2]int64{int64(pt.offset), int64(pt.offset + pt.byteLen)},
			ByteLength:  int64(pt.byteLen),
		})
	}

	glpMeta := &ParsedGlpMetadata{
		SpecVersion:           specVersion,
		Mode:                  mode,
		HookPoint:             hookPoint,
		AlphaDefault:          alphaDefault,
		Rank:                  rankPtr,
		HiddenSize:            hiddenSize,
		BaseModel:             baseModel,
		BaseRevision:          baseRevision,
		Author:                author,
		License:               license,
		Name:                  name,
		Description:           description,
		LayerIndices:          layerIndices,
		LayerRange:            formatGlpLayerRange(layerIndices),
		ContentSHA256:         declaredContentSHA,
		ComputedContentSHA256: computedContentSHA,
	}

	return &ParsedSafetensorsHeader{
		Container:        "gguf",
		HeaderByteLength: int64(dataStart),
		DataByteLength:   int64(totalLen - dataStart),
		TotalByteLength:  int64(totalLen),
		Metadata:         metadata,
		Tensors:          tensors,
		Layers:           layers,
		Format:           FormatGlpGguf,
		Rank1Layers:      []Rank1LayerInfo{},
		Glp:              glpMeta,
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

// InspectWeightPatchBytes decodes a raw (safetensors or GLP GGUF) or
// zlib-compressed patch payload and inspects its header, SHA-256 digests, and
// QR eligibility.
func InspectWeightPatchBytes(inputBytes []byte) (*InspectedWeightPatch, error) {
	var (
		rawBytes  []byte
		zlibBytes []byte
		header    *ParsedSafetensorsHeader
		err       error
	)
	if IsZlibHeader(inputBytes) {
		if len(inputBytes) > MaxGlpPatchZlibBytes {
			return nil, fmt.Errorf("compressed patch exceeds max %d bytes", MaxGlpPatchZlibBytes)
		}
		zlibBytes = inputBytes
		rawBytes, err = ZlibDecompress(inputBytes, MaxGlpPatchRawBytes)
		if err != nil {
			return nil, err
		}
		if IsGgufHeader(rawBytes) {
			header, err = ParseGlpGgufHeader(rawBytes)
			if err != nil {
				return nil, err
			}
		} else {
			if len(zlibBytes) > MaxPatchZlibBytes {
				return nil, fmt.Errorf("compressed patch exceeds max %d bytes", MaxPatchZlibBytes)
			}
			if len(rawBytes) > MaxPatchRawBytes {
				return nil, fmt.Errorf("safetensors patch exceeds max %d bytes", MaxPatchRawBytes)
			}
			header, err = ParseSafetensorsHeader(rawBytes)
			if err != nil {
				return nil, err
			}
		}
	} else if IsGgufHeader(inputBytes) {
		if len(inputBytes) > MaxGlpPatchRawBytes {
			return nil, fmt.Errorf("GLP GGUF patch exceeds max %d bytes", MaxGlpPatchRawBytes)
		}
		rawBytes = inputBytes
		header, err = ParseGlpGgufHeader(rawBytes)
		if err != nil {
			return nil, err
		}
		zlibBytes, err = ZlibCompress(rawBytes)
		if err != nil {
			return nil, err
		}
		if len(zlibBytes) > MaxGlpPatchZlibBytes {
			return nil, fmt.Errorf("compressed GLP patch (%d B) exceeds max %d bytes", len(zlibBytes), MaxGlpPatchZlibBytes)
		}
	} else {
		if len(inputBytes) > MaxPatchRawBytes {
			return nil, fmt.Errorf("safetensors patch exceeds max %d bytes", MaxPatchRawBytes)
		}
		rawBytes = inputBytes
		zlibBytes, err = ZlibCompress(rawBytes)
		if err != nil {
			return nil, err
		}
		if len(zlibBytes) > MaxPatchZlibBytes {
			return nil, fmt.Errorf("compressed patch (%d B) exceeds max %d bytes", len(zlibBytes), MaxPatchZlibBytes)
		}
		header, err = ParseSafetensorsHeader(rawBytes)
		if err != nil {
			return nil, err
		}
	}

	return &InspectedWeightPatch{
		SafetensorsBytes: rawBytes,
		ZlibBytes:        zlibBytes,
		Header:           header,
		SHA256:           sha256HexBytes(rawBytes),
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

	encoding := PatchEncoding
	if inspected.Header.Format == FormatGlpGguf || inspected.Header.Container == "gguf" {
		encoding = GlpGgufEncoding
	}

	tags := [][]string{
		{"title", title},
		{"base", baseModelID},
		{"format", string(inspected.Header.Format)},
		{"encoding", encoding},
		{"sha256", inspected.SHA256},
		{"zsha256", inspected.ZlibSHA256},
		{"size", strconv.Itoa(len(inspected.SafetensorsBytes))},
		{"zsize", strconv.Itoa(len(inspected.ZlibBytes))},
	}

	if glp := inspected.Header.Glp; glp != nil {
		tags = append(tags, []string{"glp_version", strconv.Itoa(glp.SpecVersion)})
		if glp.HookPoint != "" {
			tags = append(tags, []string{"glp_hook", glp.HookPoint})
		}
		if glp.AlphaDefault != nil {
			tags = append(tags, []string{"glp_alpha", strconv.FormatFloat(*glp.AlphaDefault, 'g', -1, 64)})
		}
		if glp.HiddenSize > 0 {
			tags = append(tags, []string{"glp_hidden", strconv.Itoa(glp.HiddenSize)})
		}
		if glp.LayerRange != "" {
			tags = append(tags, []string{"glp_layers", glp.LayerRange})
		}
		contentSHA := glp.ComputedContentSHA256
		if contentSHA == "" {
			contentSHA = glp.ContentSHA256
		}
		if contentSHA != "" {
			tags = append(tags, []string{"glp_content_sha256", contentSHA})
		}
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
	if inspected.Header.Format == FormatGlpGguf {
		addTag("weightless")
		addTag("steering")
	}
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
	isGlp := encoding == GlpGgufEncoding
	if title == "" || baseModelID == "" || (!isGlp && encoding != PatchEncoding) || !patchHex64Re.MatchString(sha) {
		return nil
	}

	maxZlibBytes := MaxPatchZlibBytes
	maxRawBytes := MaxPatchRawBytes
	if isGlp {
		maxZlibBytes = MaxGlpPatchZlibBytes
		maxRawBytes = MaxGlpPatchRawBytes
	}

	zlibBytes, err := Base64ToBytes(ev.Content)
	if err != nil {
		return nil
	}
	if len(zlibBytes) == 0 || len(zlibBytes) > maxZlibBytes {
		return nil
	}
	if !IsZlibHeader(zlibBytes) {
		return nil
	}

	rawSize := 0
	if rawSizeStr := tagVal("size"); rawSizeStr != "" {
		if n, err := strconv.Atoi(rawSizeStr); err == nil && n > 0 && n <= maxRawBytes {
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
	var format WeightPatchFormat
	if isGlp {
		if formatRaw != "" && WeightPatchFormat(formatRaw) != FormatGlpGguf {
			return nil
		}
		format = FormatGlpGguf
	} else {
		if WeightPatchFormat(formatRaw) == FormatGlpGguf {
			return nil
		}
		format = WeightPatchFormatSafetensors
		switch WeightPatchFormat(formatRaw) {
		case WeightPatchFormatRank1Q4, WeightPatchFormatLoRA, WeightPatchFormatSteering:
			format = WeightPatchFormat(formatRaw)
		}
	}

	glpVersion := 0
	if vStr := tagVal("glp_version"); vStr != "" {
		if n, err := strconv.Atoi(vStr); err == nil && n >= 1 && n <= 3 {
			glpVersion = n
		}
	}
	glpHook := tagVal("glp_hook")
	var glpAlpha *float64
	if aStr := tagVal("glp_alpha"); aStr != "" {
		if f, err := strconv.ParseFloat(aStr, 64); err == nil && !math.IsNaN(f) && !math.IsInf(f, 0) && f >= 0.0 && f <= 8.0 {
			glpAlpha = &f
		}
	}
	glpHidden := 0
	if hStr := tagVal("glp_hidden"); hStr != "" {
		if n, err := strconv.Atoi(hStr); err == nil && n > 0 {
			glpHidden = n
		}
	}
	glpLayers := tagVal("glp_layers")
	glpContentSHA := strings.ToLower(tagVal("glp_content_sha256"))
	if !patchHex64Re.MatchString(glpContentSHA) {
		glpContentSHA = ""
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
		Event:            ev,
		ID:               ev.ID,
		Pubkey:           ev.Pubkey,
		CreatedAt:        ev.CreatedAt,
		Title:            title,
		BaseModelID:      baseModelID,
		BaseInfoHashHex:  baseHash,
		BaseEventID:      baseEventID,
		Format:           format,
		Encoding:         encoding,
		SHA256:           sha,
		ZlibSHA256:       zlibSha,
		RawSize:          rawSize,
		ZlibSize:         len(zlibBytes),
		QRReady:          len(zlibBytes) <= MaxQRBinaryBytes,
		Layers:           layers,
		Summary:          tagVal("summary"),
		Tags:             tags,
		PayloadBase64:    stripWhitespace(ev.Content),
		GlpVersion:       glpVersion,
		GlpHook:          glpHook,
		GlpAlpha:         glpAlpha,
		GlpHidden:        glpHidden,
		GlpLayers:        glpLayers,
		GlpContentSHA256: glpContentSHA,
	}
}

// DecodeAndVerifyWeightPatch decompresses the zlib payload, parses the
// safetensors or GLP GGUF header, and verifies SHA-256 digests against the
// signed tags.
func DecodeAndVerifyWeightPatch(parsed *ParsedWeightPatchEvent) (*DecodedWeightPatch, error) {
	if parsed == nil {
		return nil, errors.New("nil weight patch event")
	}
	isGlp := parsed.Encoding == GlpGgufEncoding
	if !isGlp && parsed.Encoding != PatchEncoding {
		return nil, fmt.Errorf("unsupported weight patch encoding %q", parsed.Encoding)
	}
	maxZlibBytes := MaxPatchZlibBytes
	maxRawBytes := MaxPatchRawBytes
	if isGlp {
		maxZlibBytes = MaxGlpPatchZlibBytes
		maxRawBytes = MaxGlpPatchRawBytes
	}

	zlibBytes, err := Base64ToBytes(parsed.PayloadBase64)
	if err != nil {
		return nil, err
	}
	if len(zlibBytes) == 0 || len(zlibBytes) > maxZlibBytes {
		return nil, fmt.Errorf("compressed patch size %d exceeds max %d bytes", len(zlibBytes), maxZlibBytes)
	}
	if parsed.ZlibSHA256 != "" {
		zDigest := sha256HexBytes(zlibBytes)
		if zDigest != parsed.ZlibSHA256 {
			return nil, fmt.Errorf("compressed patch SHA-256 mismatch: expected %s, got %s", parsed.ZlibSHA256, zDigest)
		}
	}
	rawBytes, err := ZlibDecompress(zlibBytes, maxRawBytes)
	if err != nil {
		return nil, err
	}
	rawDigest := sha256HexBytes(rawBytes)
	if rawDigest != parsed.SHA256 {
		return nil, fmt.Errorf("payload SHA-256 mismatch: expected %s, got %s", parsed.SHA256, rawDigest)
	}

	var header *ParsedSafetensorsHeader
	if isGlp {
		if !IsGgufHeader(rawBytes) {
			return nil, errors.New("glp-gguf patch payload does not start with GGUF magic")
		}
		header, err = ParseGlpGgufHeader(rawBytes)
		if err != nil {
			return nil, err
		}
		if parsed.GlpContentSHA256 != "" && header.Glp != nil && header.Glp.ComputedContentSHA256 != parsed.GlpContentSHA256 {
			return nil, fmt.Errorf("glp_content_sha256 tag mismatch: tag %s, computed %s", parsed.GlpContentSHA256, header.Glp.ComputedContentSHA256)
		}
	} else {
		header, err = ParseSafetensorsHeader(rawBytes)
		if err != nil {
			return nil, err
		}
	}
	return &DecodedWeightPatch{
		SafetensorsBytes: rawBytes,
		ZlibBytes:        zlibBytes,
		Header:           header,
	}, nil
}
