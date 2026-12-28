package nostr

import (
	"bytes"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"math"
	"os"
	"strings"
	"testing"
)

func buildTestRank1Patch(t *testing.T) []byte {
	t.Helper()
	scales := make([]byte, 12)
	binary.LittleEndian.PutUint32(scales[0:4], math.Float32bits(0.5))
	binary.LittleEndian.PutUint32(scales[4:8], math.Float32bits(1.0))
	binary.LittleEndian.PutUint32(scales[8:12], math.Float32bits(2.0))
	u := []byte{(7 << 4) | 9, (6 << 4) | 10}
	v := []byte{(10 << 4) | 9}

	hdr := []byte(`{"__metadata__":{"author":"ripley","version":"1"},"layers.0.proj::scales":{"dtype":"F32","shape":[3],"data_offsets":[0,12]},"layers.0.proj::u_q4":{"dtype":"U8","shape":[2],"data_offsets":[12,14]},"layers.0.proj::v_q4":{"dtype":"U8","shape":[1],"data_offsets":[14,15]}}`)
	out := make([]byte, 8+len(hdr)+15)
	binary.LittleEndian.PutUint32(out[0:4], uint32(len(hdr)))
	binary.LittleEndian.PutUint32(out[4:8], 0)
	copy(out[8:], hdr)
	copy(out[8+len(hdr):], scales)
	copy(out[8+len(hdr)+12:], u)
	copy(out[8+len(hdr)+14:], v)
	return out
}

func buildSimpleSafetensors(t *testing.T, hdrJSON string, dataLen int) []byte {
	t.Helper()
	hdr := []byte(hdrJSON)
	out := make([]byte, 8+len(hdr)+dataLen)
	binary.LittleEndian.PutUint32(out[0:4], uint32(len(hdr)))
	binary.LittleEndian.PutUint32(out[4:8], 0)
	copy(out[8:], hdr)
	return out
}

func TestWeightPatchConstants(t *testing.T) {
	if WeightPatchEventKind != 2006 {
		t.Fatalf("WeightPatchEventKind = %d, want 2006", WeightPatchEventKind)
	}
	if MaxPatchZlibBytes != 64*1024 {
		t.Fatalf("MaxPatchZlibBytes = %d, want 65536", MaxPatchZlibBytes)
	}
	if MaxPatchRawBytes != 512*1024 {
		t.Fatalf("MaxPatchRawBytes = %d, want 524288", MaxPatchRawBytes)
	}
	if MaxQRBinaryBytes != 2953 {
		t.Fatalf("MaxQRBinaryBytes = %d, want 2953", MaxQRBinaryBytes)
	}
	if PatchEncoding != "safetensors+zlib+base64" {
		t.Fatalf("PatchEncoding = %q", PatchEncoding)
	}
}

func TestZlibHeaderCompressDecompressAndZipBombGuard(t *testing.T) {
	if IsZlibHeader(nil) || IsZlibHeader([]byte{0x78}) {
		t.Fatal("short slice should not be zlib header")
	}
	if !IsZlibHeader([]byte{0x78, 0x9c}) || !IsZlibHeader([]byte{0x78, 0xda}) || !IsZlibHeader([]byte{0x78, 0x01}) {
		t.Fatal("valid RFC 1950 headers rejected")
	}
	if IsZlibHeader([]byte{0x78, 0x9d}) {
		t.Fatal("bad checksum header accepted")
	}
	if IsZlibHeader([]byte{0x88, 0x00}) { // CINFO = 8 > 7
		t.Fatal("CINFO > 7 accepted")
	}

	raw := buildTestRank1Patch(t)
	if IsZlibHeader(raw) {
		t.Fatal("raw safetensors mistakenly detected as zlib")
	}
	z, err := ZlibCompress(raw)
	if err != nil {
		t.Fatalf("ZlibCompress: %v", err)
	}
	if !IsZlibHeader(z) {
		t.Fatalf("compressed bytes missing RFC 1950 header: %x", z[:2])
	}
	back, err := ZlibDecompress(z, MaxPatchRawBytes)
	if err != nil {
		t.Fatalf("ZlibDecompress: %v", err)
	}
	if !bytes.Equal(back, raw) {
		t.Fatal("round-trip zlib mismatch")
	}

	// Zip-bomb safety cap: 600 KiB of zeros compresses to < 1 KiB, must be rejected at 512 KiB.
	bomb := make([]byte, MaxPatchRawBytes+64*1024)
	bombZ, err := ZlibCompress(bomb)
	if err != nil {
		t.Fatalf("compress bomb: %v", err)
	}
	if len(bombZ) > 4096 {
		t.Fatalf("expected tiny compressed bomb, got %d bytes", len(bombZ))
	}
	if _, err := ZlibDecompress(bombZ, MaxPatchRawBytes); err == nil {
		t.Fatal("expected zip-bomb decompression to fail")
	}
	if _, err := ZlibDecompress([]byte("not zlib data"), MaxPatchRawBytes); err == nil {
		t.Fatal("expected non-zlib input to fail")
	}
}

func TestBase64Helpers(t *testing.T) {
	orig := []byte{0x78, 0x9c, 0x01, 0x02, 0xff, 0x00, 0xab}
	enc := BytesToBase64(orig)
	dec, err := Base64ToBytes("  " + enc[:4] + "\n" + enc[4:] + " ")
	if err != nil {
		t.Fatalf("Base64ToBytes: %v", err)
	}
	if !bytes.Equal(dec, orig) {
		t.Fatalf("got %x, want %x", dec, orig)
	}
	for _, bad := range []string{"", "   ", "a", "ab!d", "a===", "ab=c"} {
		if _, err := Base64ToBytes(bad); err == nil {
			t.Errorf("expected invalid base64 %q to fail", bad)
		}
	}
}

func TestParseSafetensorsHeaderClassifications(t *testing.T) {
	t.Run("rank1-q4", func(t *testing.T) {
		raw := buildTestRank1Patch(t)
		hdr, err := ParseSafetensorsHeader(raw)
		if err != nil {
			t.Fatalf("ParseSafetensorsHeader: %v", err)
		}
		if hdr.Format != WeightPatchFormatRank1Q4 {
			t.Fatalf("format = %q, want rank1-q4", hdr.Format)
		}
		if hdr.Metadata["author"] != "ripley" || hdr.Metadata["version"] != "1" {
			t.Fatalf("metadata = %+v", hdr.Metadata)
		}
		if len(hdr.Tensors) != 3 {
			t.Fatalf("tensors = %d, want 3", len(hdr.Tensors))
		}
		// Key insertion order preserved
		if hdr.Tensors[0].Name != "layers.0.proj::scales" || hdr.Tensors[1].Name != "layers.0.proj::u_q4" {
			t.Fatalf("tensor order not preserved: %+v", hdr.Tensors)
		}
		if len(hdr.Layers) != 1 || hdr.Layers[0] != "layers.0.proj" {
			t.Fatalf("layers = %+v", hdr.Layers)
		}
		if len(hdr.Rank1Layers) != 1 {
			t.Fatalf("rank1Layers = %+v", hdr.Rank1Layers)
		}
		r1 := hdr.Rank1Layers[0]
		if r1.Layer != "layers.0.proj" || r1.OutDim != 4 || r1.InDim != 2 || r1.Scales == nil {
			t.Fatalf("rank1Layer = %+v", r1)
		}
		if *r1.Scales != [3]float32{0.5, 1.0, 2.0} {
			t.Fatalf("scales = %v, want [0.5 1 2]", *r1.Scales)
		}
	})

	t.Run("lora", func(t *testing.T) {
		raw := buildSimpleSafetensors(t, `{"layers.0.q_proj.lora_A.weight":{"dtype":"F16","shape":[4,8],"data_offsets":[0,64]},"layers.0.q_proj.lora_B.weight":{"dtype":"F16","shape":[8,4],"data_offsets":[64,128]}}`, 128)
		hdr, err := ParseSafetensorsHeader(raw)
		if err != nil {
			t.Fatalf("err: %v", err)
		}
		if hdr.Format != WeightPatchFormatLoRA {
			t.Fatalf("format = %q, want lora", hdr.Format)
		}
		if len(hdr.Layers) != 1 || hdr.Layers[0] != "layers.0.q_proj" {
			t.Fatalf("layers = %+v", hdr.Layers)
		}
	})

	t.Run("steering", func(t *testing.T) {
		raw := buildSimpleSafetensors(t, `{"layers.12.residual":{"dtype":"F32","shape":[4],"data_offsets":[0,16]}}`, 16)
		hdr, err := ParseSafetensorsHeader(raw)
		if err != nil {
			t.Fatalf("err: %v", err)
		}
		if hdr.Format != WeightPatchFormatSteering {
			t.Fatalf("format = %q, want steering", hdr.Format)
		}
	})

	t.Run("generic safetensors", func(t *testing.T) {
		raw := buildSimpleSafetensors(t, `{"model.layers.0.proj.weight":{"dtype":"F32","shape":[2,2],"data_offsets":[0,16]}}`, 16)
		hdr, err := ParseSafetensorsHeader(raw)
		if err != nil {
			t.Fatalf("err: %v", err)
		}
		if hdr.Format != WeightPatchFormatSafetensors {
			t.Fatalf("format = %q, want safetensors", hdr.Format)
		}
		if len(hdr.Layers) != 1 || hdr.Layers[0] != "model.layers.0.proj" {
			t.Fatalf("layers = %+v", hdr.Layers)
		}
	})
}

func TestParseSafetensorsHeaderRejectsMalformed(t *testing.T) {
	cases := []struct {
		name string
		raw  []byte
	}{
		{"too short", []byte{1, 2, 3}},
		{"zero len", make([]byte, 16)},
		{"hi non-zero", func() []byte {
			b := make([]byte, 20)
			binary.LittleEndian.PutUint32(b[0:4], 2)
			binary.LittleEndian.PutUint32(b[4:8], 1)
			return b
		}()},
		{"header past EOF", func() []byte {
			b := make([]byte, 16)
			binary.LittleEndian.PutUint32(b[0:4], 100)
			return b
		}()},
		{"invalid utf8", func() []byte {
			b := make([]byte, 12)
			binary.LittleEndian.PutUint32(b[0:4], 4)
			copy(b[8:12], []byte{0xff, 0xfe, 0xfd, 0xfc})
			return b
		}()},
		{"json array", buildSimpleSafetensors(t, `[]`, 0)},
		{"no tensors", buildSimpleSafetensors(t, `{"__metadata__":{"a":"b"}}`, 0)},
		{"bad offset past data", buildSimpleSafetensors(t, `{"w":{"dtype":"F32","shape":[4],"data_offsets":[0,20]}}`, 16)},
		{"inverted offsets", buildSimpleSafetensors(t, `{"w":{"dtype":"F32","shape":[4],"data_offsets":[12,8]}}`, 16)},
		{"negative shape", buildSimpleSafetensors(t, `{"w":{"dtype":"F32","shape":[-1],"data_offsets":[0,4]}}`, 16)},
		{"fractional shape", buildSimpleSafetensors(t, `{"w":{"dtype":"F32","shape":[1.5],"data_offsets":[0,4]}}`, 16)},
		{"missing dtype", buildSimpleSafetensors(t, `{"w":{"shape":[4],"data_offsets":[0,16]}}`, 16)},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if _, err := ParseSafetensorsHeader(tc.raw); err == nil {
				t.Fatalf("expected error for %s", tc.name)
			}
		})
	}
}

func TestDequantizeQ4NibbleVector(t *testing.T) {
	u := []byte{(7 << 4) | 9, (6 << 4) | 10}
	got := DequantizeQ4NibbleVector(u, 0.5)
	want := []float32{0.5, -0.5, 1.0, -1.0}
	if len(got) != len(want) {
		t.Fatalf("len = %d, want %d", len(got), len(want))
	}
	for i := range want {
		if got[i] != want[i] {
			t.Fatalf("got[%d] = %v, want %v", i, got[i], want[i])
		}
	}
}

func TestWeightPatchEventRoundTripAndTamperRejection(t *testing.T) {
	sk := fixedSecretKey()
	raw := buildTestRank1Patch(t)
	createdAt := int64(1735000000)
	infoHash := strings.Repeat("a", 40)
	baseEventID := strings.Repeat("b", 64)

	ev, err := CreateWeightPatchEvent(WeightPatchInput{
		Title:            "Kimi-K3 Coding Patch",
		BaseModelID:      "moonshotai/Kimi-K3",
		BaseInfoHashHex:  infoHash,
		BaseEventID:      baseEventID,
		Summary:          "Tiny rank-1 coding boost",
		Tags:             []string{"Coding", "kimi-k3", "weight-patch"},
		SafetensorsBytes: raw,
		CreatedAt:        &createdAt,
	}, sk)
	if err != nil {
		t.Fatalf("CreateWeightPatchEvent: %v", err)
	}
	if ev.Kind != WeightPatchEventKind {
		t.Fatalf("kind = %d, want 2006", ev.Kind)
	}
	if !VerifyEvent(ev) {
		t.Fatal("signed event failed VerifyEvent")
	}

	parsed := ParseWeightPatchEvent(ev)
	if parsed == nil {
		t.Fatal("ParseWeightPatchEvent returned nil for valid event")
	}
	if parsed.Title != "Kimi-K3 Coding Patch" ||
		parsed.BaseModelID != "moonshotai/Kimi-K3" ||
		parsed.BaseInfoHashHex != infoHash ||
		parsed.BaseEventID != baseEventID ||
		parsed.Format != WeightPatchFormatRank1Q4 ||
		parsed.Encoding != PatchEncoding ||
		parsed.RawSize != len(raw) ||
		!parsed.QRReady ||
		parsed.Summary != "Tiny rank-1 coding boost" {
		t.Fatalf("unexpected parsed fields: %+v", parsed)
	}
	// Verify `t` tags: weight-patch, rank1-q4, qr-ready, coding, kimi-k3 (deduped)
	wantTags := []string{"weight-patch", "rank1-q4", "qr-ready", "coding", "kimi-k3"}
	if strings.Join(parsed.Tags, ",") != strings.Join(wantTags, ",") {
		t.Fatalf("tags = %v, want %v", parsed.Tags, wantTags)
	}
	if len(parsed.Layers) != 1 || parsed.Layers[0] != "layers.0.proj" {
		t.Fatalf("layers = %v", parsed.Layers)
	}

	decoded, err := DecodeAndVerifyWeightPatch(parsed)
	if err != nil {
		t.Fatalf("DecodeAndVerifyWeightPatch: %v", err)
	}
	if !bytes.Equal(decoded.SafetensorsBytes, raw) {
		t.Fatal("decoded safetensors bytes do not match original")
	}

	// Tampered signature rejected
	badSig := *ev
	badSig.Sig = strings.Repeat("0", 128)
	if ParseWeightPatchEvent(&badSig) != nil {
		t.Fatal("tampered signature should be rejected")
	}
	if ParseWeightPatchEvent(&badSig, ParseWeightPatchOptions{SkipSignatureVerification: true}) == nil {
		t.Fatal("SkipSignatureVerification should allow structural parse")
	}

	// Tampered SHA-256 tag (re-signed with wrong sha256) rejected by DecodeAndVerifyWeightPatch
	badTags := make([][]string, len(ev.Tags))
	for i, tag := range ev.Tags {
		cp := append([]string{}, tag...)
		if cp[0] == "sha256" {
			cp[1] = strings.Repeat("f", 64)
		}
		badTags[i] = cp
	}
	tamperedSHA, err := SignEvent(EventTemplate{
		Kind:      ev.Kind,
		CreatedAt: ev.CreatedAt,
		Tags:      badTags,
		Content:   ev.Content,
	}, ev.Pubkey, sk)
	if err != nil {
		t.Fatalf("SignEvent: %v", err)
	}
	parsedTampered := ParseWeightPatchEvent(tamperedSHA)
	if parsedTampered == nil {
		t.Fatal("structural parse should pass before SHA-256 check")
	}
	if _, err := DecodeAndVerifyWeightPatch(parsedTampered); err == nil {
		t.Fatal("expected SHA-256 mismatch error")
	}

	// Tampered zsha256 rejected by DecodeAndVerifyWeightPatch
	badZTags := make([][]string, len(ev.Tags))
	for i, tag := range ev.Tags {
		cp := append([]string{}, tag...)
		if cp[0] == "zsha256" {
			cp[1] = strings.Repeat("e", 64)
		}
		badZTags[i] = cp
	}
	tamperedZSHA, err := SignEvent(EventTemplate{
		Kind:      ev.Kind,
		CreatedAt: ev.CreatedAt,
		Tags:      badZTags,
		Content:   ev.Content,
	}, ev.Pubkey, sk)
	if err != nil {
		t.Fatalf("SignEvent: %v", err)
	}
	if _, err := DecodeAndVerifyWeightPatch(ParseWeightPatchEvent(tamperedZSHA)); err == nil {
		t.Fatal("expected zsha256 mismatch error")
	}

	// Invalid encoding rejected
	badEncTags := make([][]string, len(ev.Tags))
	for i, tag := range ev.Tags {
		cp := append([]string{}, tag...)
		if cp[0] == "encoding" {
			cp[1] = "raw"
		}
		badEncTags[i] = cp
	}
	badEncEv, _ := SignEvent(EventTemplate{Kind: ev.Kind, CreatedAt: ev.CreatedAt, Tags: badEncTags, Content: ev.Content}, ev.Pubkey, sk)
	if ParseWeightPatchEvent(badEncEv) != nil {
		t.Fatal("invalid encoding should be rejected")
	}
}

func TestBuildWeightPatchLayerCapAndNonQR(t *testing.T) {
	// 35 layers should cap `layer` tags at 32.
	headerMap := map[string]any{}
	offset := 0
	for i := 0; i < 35; i++ {
		name := fmt.Sprintf("layers.%d.vec", i)
		headerMap[name] = map[string]any{
			"dtype":        "F32",
			"shape":        []int{1},
			"data_offsets": []int{offset, offset + 4},
		}
		offset += 4
	}
	hdrBytes, _ := json.Marshal(headerMap)
	raw := make([]byte, 8+len(hdrBytes)+offset)
	binary.LittleEndian.PutUint32(raw[0:4], uint32(len(hdrBytes)))
	copy(raw[8:], hdrBytes)

	res, err := BuildWeightPatchEventTemplate(WeightPatchInput{
		Title:            "Many Layers",
		BaseModelID:      "org/model",
		SafetensorsBytes: raw,
	})
	if err != nil {
		t.Fatalf("BuildWeightPatchEventTemplate: %v", err)
	}
	layerTags := 0
	for _, tag := range res.Template.Tags {
		if tag[0] == "layer" {
			layerTags++
		}
	}
	if layerTags != 32 {
		t.Fatalf("layer tags = %d, want 32", layerTags)
	}

	// Incompressible payload > 2953 bytes compressed -> qrReady == false and no `qr-ready` tag.
	incomp := make([]byte, 4096)
	var state uint32 = 0x12345678
	for i := range incomp {
		state = state*1664525 + 1013904223
		incomp[i] = byte(state >> 24)
	}
	bigHdr := []byte(`{"w":{"dtype":"U8","shape":[4096],"data_offsets":[0,4096]}}`)
	bigRaw := make([]byte, 8+len(bigHdr)+len(incomp))
	binary.LittleEndian.PutUint32(bigRaw[0:4], uint32(len(bigHdr)))
	copy(bigRaw[8:], bigHdr)
	copy(bigRaw[8+len(bigHdr):], incomp)

	bigRes, err := BuildWeightPatchEventTemplate(WeightPatchInput{
		Title:            "Large Patch",
		BaseModelID:      "org/model",
		SafetensorsBytes: bigRaw,
	})
	if err != nil {
		t.Fatalf("BuildWeightPatchEventTemplate big: %v", err)
	}
	if bigRes.QRReady {
		t.Fatalf("expected QRReady=false for zlibSize=%d", bigRes.ZlibSize)
	}
	for _, tag := range bigRes.Template.Tags {
		if tag[0] == "t" && tag[1] == "qr-ready" {
			t.Fatal("qr-ready tag should not be present when zlibSize > 2953")
		}
	}
}

// ---------------------------------------------------------------------------
// Synthetic GGUF v3 builder & GLP tests
// ---------------------------------------------------------------------------

type testGgufKV struct {
	key string
	typ uint32
	val any
}

type testGgufTensor struct {
	name     string
	dims     []uint64
	ggmlType uint32
	data     []byte
	offset   *uint64 // optional explicit offset override
}

func appendGgufString(buf *bytes.Buffer, s string) {
	_ = binary.Write(buf, binary.LittleEndian, uint64(len(s)))
	buf.WriteString(s)
}

func appendGgufVal(buf *bytes.Buffer, typ uint32, val any) {
	switch typ {
	case ggufKVUint8:
		_ = binary.Write(buf, binary.LittleEndian, val.(uint8))
	case ggufKVInt8:
		_ = binary.Write(buf, binary.LittleEndian, val.(int8))
	case ggufKVUint16:
		_ = binary.Write(buf, binary.LittleEndian, val.(uint16))
	case ggufKVInt16:
		_ = binary.Write(buf, binary.LittleEndian, val.(int16))
	case ggufKVUint32:
		_ = binary.Write(buf, binary.LittleEndian, val.(uint32))
	case ggufKVInt32:
		_ = binary.Write(buf, binary.LittleEndian, val.(int32))
	case ggufKVFloat32:
		_ = binary.Write(buf, binary.LittleEndian, math.Float32bits(val.(float32)))
	case ggufKVBool:
		if val.(bool) {
			buf.WriteByte(1)
		} else {
			buf.WriteByte(0)
		}
	case ggufKVString:
		appendGgufString(buf, val.(string))
	case ggufKVArray:
		arr := val.(struct {
			elemType uint32
			vals     []any
		})
		_ = binary.Write(buf, binary.LittleEndian, arr.elemType)
		_ = binary.Write(buf, binary.LittleEndian, uint64(len(arr.vals)))
		for _, elem := range arr.vals {
			appendGgufVal(buf, arr.elemType, elem)
		}
	case ggufKVUint64:
		_ = binary.Write(buf, binary.LittleEndian, val.(uint64))
	case ggufKVInt64:
		_ = binary.Write(buf, binary.LittleEndian, val.(int64))
	case ggufKVFloat64:
		_ = binary.Write(buf, binary.LittleEndian, math.Float64bits(val.(float64)))
	default:
		panic(fmt.Sprintf("unsupported test GGUF type %d", typ))
	}
}

func unitF32Bytes(dim int, seed int) []byte {
	vals := make([]float64, dim)
	var sumSq float64
	for i := 0; i < dim; i++ {
		v := float64(((i+1)*(seed+3))%17-8) + 0.25
		vals[i] = v
		sumSq += v * v
	}
	norm := math.Sqrt(sumSq)
	out := make([]byte, dim*4)
	for i, v := range vals {
		binary.LittleEndian.PutUint32(out[i*4:i*4+4], math.Float32bits(float32(v/norm)))
	}
	return out
}

func buildTestGgufRaw(version uint32, alignment uint64, kvs []testGgufKV, tensors []testGgufTensor) []byte {
	if alignment == 0 {
		alignment = 32
	}
	var hdr bytes.Buffer
	hdr.WriteString("GGUF")
	_ = binary.Write(&hdr, binary.LittleEndian, version)
	_ = binary.Write(&hdr, binary.LittleEndian, uint64(len(tensors)))
	_ = binary.Write(&hdr, binary.LittleEndian, uint64(len(kvs)))
	for _, kv := range kvs {
		appendGgufString(&hdr, kv.key)
		_ = binary.Write(&hdr, binary.LittleEndian, kv.typ)
		appendGgufVal(&hdr, kv.typ, kv.val)
	}

	var dataBuf bytes.Buffer
	for _, tc := range tensors {
		appendGgufString(&hdr, tc.name)
		_ = binary.Write(&hdr, binary.LittleEndian, uint32(len(tc.dims)))
		for _, d := range tc.dims {
			_ = binary.Write(&hdr, binary.LittleEndian, d)
		}
		_ = binary.Write(&hdr, binary.LittleEndian, tc.ggmlType)
		var off uint64
		if tc.offset != nil {
			off = *tc.offset
		} else {
			off = uint64(dataBuf.Len())
			dataBuf.Write(tc.data)
		}
		_ = binary.Write(&hdr, binary.LittleEndian, off)
	}
	if dataBuf.Len() == 0 {
		for _, tc := range tensors {
			dataBuf.Write(tc.data)
		}
	}

	pad := (alignment - (uint64(hdr.Len()) % alignment)) % alignment
	for i := uint64(0); i < pad; i++ {
		hdr.WriteByte(0)
	}
	hdr.Write(dataBuf.Bytes())
	return hdr.Bytes()
}

func buildValidSyntheticGlpGguf(dim int, layers []int, hook string, alpha float32, baseModel string) ([]byte, string) {
	h := sha256.New()
	tensors := make([]testGgufTensor, 0, len(layers))
	layerIDStrs := make([]string, 0, len(layers))
	// Build tensors in ascending layer order for SHA-256 computation.
	for _, l := range layers {
		data := unitF32Bytes(dim, l+1)
		_, _ = h.Write(data)
		tensors = append(tensors, testGgufTensor{
			name:     fmt.Sprintf("direction.%d", l),
			dims:     []uint64{uint64(dim)},
			ggmlType: 0,
			data:     data,
		})
		layerIDStrs = append(layerIDStrs, fmt.Sprintf("%d", l))
	}
	contentSHA := hex.EncodeToString(h.Sum(nil))
	kvs := []testGgufKV{
		{key: "general.architecture", typ: ggufKVString, val: "controlvector"},
		{key: "general.name", typ: ggufKVString, val: "glp.synthetic-test"},
		{key: "general.author", typ: ggufKVString, val: "ripley"},
		{key: "general.license", typ: ggufKVString, val: "apache-2.0"},
		{key: "general.description", typ: ggufKVString, val: "Synthetic GLP steering vector"},
		{key: "glp.spec_version", typ: ggufKVUint32, val: uint32(3)},
		{key: "glp.mode", typ: ggufKVString, val: "project"},
		{key: "glp.alpha_default", typ: ggufKVFloat32, val: alpha},
		{key: "glp.rank", typ: ggufKVUint32, val: uint32(1)},
		{key: "glp.hidden_size", typ: ggufKVUint32, val: uint32(dim)},
		{key: "glp.hook_point", typ: ggufKVString, val: hook},
		{key: "glp.base_model", typ: ggufKVString, val: baseModel},
		{key: "glp.base_revision", typ: ggufKVString, val: "abc123"},
		{key: "glp.layer_ids_zero_based", typ: ggufKVString, val: strings.Join(layerIDStrs, ",")},
		{key: "glp.content_sha256", typ: ggufKVString, val: contentSHA},
	}
	return buildTestGgufRaw(3, 32, kvs, tensors), contentSHA
}

func TestGlpGgufConstants(t *testing.T) {
	if GlpGgufEncoding != "gguf+zlib+base64" {
		t.Fatalf("GlpGgufEncoding = %q", GlpGgufEncoding)
	}
	if MaxGlpPatchZlibBytes != 1408*1024 {
		t.Fatalf("MaxGlpPatchZlibBytes = %d, want 1441792", MaxGlpPatchZlibBytes)
	}
	if MaxGlpPatchRawBytes != 2*1024*1024 {
		t.Fatalf("MaxGlpPatchRawBytes = %d, want 2097152", MaxGlpPatchRawBytes)
	}
	if FormatGlpGguf != "glp-gguf" {
		t.Fatalf("FormatGlpGguf = %q", FormatGlpGguf)
	}
}

func TestParseGlpGgufHeaderValidAllKVTypesAndNamePatterns(t *testing.T) {
	// Exercise all 13 GGUF KV types (0..=12), custom alignment 64, all 5 tensor
	// naming patterns, shapes [H], [H,1], [1,H], non-contiguous layer range,
	// uppercase content_sha256, and integer-array glp.layer_ids_zero_based.
	dim := 8
	v1 := unitF32Bytes(dim, 1)
	v2 := unitF32Bytes(dim, 2)
	v3 := unitF32Bytes(dim, 3)
	v7 := unitF32Bytes(dim, 7)
	v8 := unitF32Bytes(dim, 8)
	// Order tensors deliberately out of layer order to verify ascending layer SHA-256 sort.
	h := sha256.New()
	for _, b := range [][]byte{v1, v2, v3, v7, v8} {
		_, _ = h.Write(b)
	}
	wantSHA := hex.EncodeToString(h.Sum(nil))

	kvs := []testGgufKV{
		{key: "general.alignment", typ: ggufKVUint32, val: uint32(64)},
		{key: "test.u8", typ: ggufKVUint8, val: uint8(7)},
		{key: "test.i8", typ: ggufKVInt8, val: int8(-3)},
		{key: "test.u16", typ: ggufKVUint16, val: uint16(512)},
		{key: "test.i16", typ: ggufKVInt16, val: int16(-512)},
		{key: "test.i32", typ: ggufKVInt32, val: int32(-12345)},
		{key: "test.bool", typ: ggufKVBool, val: true},
		{key: "test.u64", typ: ggufKVUint64, val: uint64(999999999)},
		{key: "test.i64", typ: ggufKVInt64, val: int64(-999999999)},
		{key: "test.f64", typ: ggufKVFloat64, val: float64(3.14159)},
		{key: "glp.spec_version", typ: ggufKVUint32, val: uint32(3)},
		{key: "glp.version", typ: ggufKVUint32, val: uint32(3)},
		{key: "glp.mode", typ: ggufKVString, val: "project"},
		{key: "glp.alpha_default", typ: ggufKVFloat32, val: float32(1.25)},
		{key: "glp.rank", typ: ggufKVUint32, val: uint32(1)},
		{key: "glp.hidden_size", typ: ggufKVUint32, val: uint32(dim)},
		{key: "glp.hook_point", typ: ggufKVString, val: "hc_fold_pre_engram"},
		{key: "glp.base_model", typ: ggufKVString, val: "deepseek-ai/DeepSeek-V4.1-Flash-1214"},
		{key: "glp.content_sha256", typ: ggufKVString, val: strings.ToUpper(wantSHA)},
		{
			key: "glp.layer_ids_zero_based",
			typ: ggufKVArray,
			val: struct {
				elemType uint32
				vals     []any
			}{elemType: ggufKVUint32, vals: []any{uint32(1), uint32(2), uint32(3), uint32(7), uint32(8)}},
		},
	}
	tensors := []testGgufTensor{
		{name: "blk.8.glp.direction", dims: []uint64{1, uint64(dim)}, ggmlType: 0, data: v8},
		{name: "direction.1", dims: []uint64{uint64(dim)}, ggmlType: 0, data: v1},
		{name: "glp.layer.2.direction", dims: []uint64{uint64(dim), 1}, ggmlType: 0, data: v2},
		{name: "glp.layers.3.direction", dims: []uint64{uint64(dim)}, ggmlType: 0, data: v3},
		{name: "layer.7.direction", dims: []uint64{1, uint64(dim)}, ggmlType: 0, data: v7},
	}
	raw := buildTestGgufRaw(3, 64, kvs, tensors)
	if !IsGgufHeader(raw) {
		t.Fatal("IsGgufHeader returned false")
	}

	hdr, err := ParseGlpGgufHeader(raw)
	if err != nil {
		t.Fatalf("ParseGlpGgufHeader: %v", err)
	}
	if hdr.Container != "gguf" || hdr.Format != FormatGlpGguf {
		t.Fatalf("container=%q format=%q", hdr.Container, hdr.Format)
	}
	if hdr.Glp == nil {
		t.Fatal("expected non-nil Glp metadata")
	}
	g := hdr.Glp
	if g.SpecVersion != 3 || g.Mode != "project" || g.HookPoint != "hc_fold_pre_engram" ||
		g.AlphaDefault == nil || *g.AlphaDefault != 1.25 ||
		g.Rank == nil || *g.Rank != 1 ||
		g.HiddenSize != dim ||
		g.BaseModel != "deepseek-ai/DeepSeek-V4.1-Flash-1214" ||
		g.LayerRange != "L1-3,7-8" ||
		g.ContentSHA256 != wantSHA ||
		g.ComputedContentSHA256 != wantSHA {
		t.Fatalf("unexpected Glp metadata: %+v", g)
	}
	wantLayers := []int{1, 2, 3, 7, 8}
	if fmt.Sprint(g.LayerIndices) != fmt.Sprint(wantLayers) {
		t.Fatalf("LayerIndices = %v, want %v", g.LayerIndices, wantLayers)
	}
}

func TestParseGlpGgufHeaderRejectsInvalid(t *testing.T) {
	dim := 4
	validVec := unitF32Bytes(dim, 1)

	makeVec := func(vals ...float32) []byte {
		b := make([]byte, len(vals)*4)
		for i, v := range vals {
			binary.LittleEndian.PutUint32(b[i*4:i*4+4], math.Float32bits(v))
		}
		return b
	}
	u64Ptr := func(v uint64) *uint64 { return &v }

	cases := []struct {
		name string
		raw  []byte
	}{
		{"wrong magic", []byte("NOPE" + strings.Repeat("\x00", 32))},
		{"gguf v2", buildTestGgufRaw(2, 32, []testGgufKV{{key: "glp.spec_version", typ: ggufKVUint32, val: uint32(3)}}, []testGgufTensor{{name: "direction.0", dims: []uint64{4}, data: validVec}})},
		{"zero tensors", buildTestGgufRaw(3, 32, []testGgufKV{{key: "glp.spec_version", typ: ggufKVUint32, val: uint32(3)}}, nil)},
		{"bad alignment non-pow2", buildTestGgufRaw(3, 32, []testGgufKV{{key: "general.alignment", typ: ggufKVUint32, val: uint32(24)}, {key: "glp.spec_version", typ: ggufKVUint32, val: uint32(3)}}, []testGgufTensor{{name: "direction.0", dims: []uint64{4}, data: validVec}})},
		{"missing spec version", buildTestGgufRaw(3, 32, nil, []testGgufTensor{{name: "direction.0", dims: []uint64{4}, data: validVec}})},
		{"spec version 4", buildTestGgufRaw(3, 32, []testGgufKV{{key: "glp.spec_version", typ: ggufKVUint32, val: uint32(4)}}, []testGgufTensor{{name: "direction.0", dims: []uint64{4}, data: validVec}})},
		{"conflicting spec_version and version", buildTestGgufRaw(3, 32, []testGgufKV{{key: "glp.spec_version", typ: ggufKVUint32, val: uint32(3)}, {key: "glp.version", typ: ggufKVUint32, val: uint32(2)}}, []testGgufTensor{{name: "direction.0", dims: []uint64{4}, data: validVec}})},
		{"bad mode", buildTestGgufRaw(3, 32, []testGgufKV{{key: "glp.spec_version", typ: ggufKVUint32, val: uint32(3)}, {key: "glp.mode", typ: ggufKVString, val: "add"}}, []testGgufTensor{{name: "direction.0", dims: []uint64{4}, data: validVec}})},
		{"alpha too high", buildTestGgufRaw(3, 32, []testGgufKV{{key: "glp.spec_version", typ: ggufKVUint32, val: uint32(3)}, {key: "glp.alpha_default", typ: ggufKVFloat32, val: float32(8.5)}}, []testGgufTensor{{name: "direction.0", dims: []uint64{4}, data: validVec}})},
		{"alpha negative", buildTestGgufRaw(3, 32, []testGgufKV{{key: "glp.spec_version", typ: ggufKVUint32, val: uint32(3)}, {key: "glp.alpha", typ: ggufKVFloat32, val: float32(-0.1)}}, []testGgufTensor{{name: "direction.0", dims: []uint64{4}, data: validVec}})},
		{"bad rank", buildTestGgufRaw(3, 32, []testGgufKV{{key: "glp.spec_version", typ: ggufKVUint32, val: uint32(3)}, {key: "glp.rank", typ: ggufKVUint32, val: uint32(2)}}, []testGgufTensor{{name: "direction.0", dims: []uint64{4}, data: validVec}})},
		{"hidden size mismatch", buildTestGgufRaw(3, 32, []testGgufKV{{key: "glp.spec_version", typ: ggufKVUint32, val: uint32(3)}, {key: "glp.hidden_size", typ: ggufKVUint32, val: uint32(16)}}, []testGgufTensor{{name: "direction.0", dims: []uint64{4}, data: validVec}})},
		{"bad tensor name", buildTestGgufRaw(3, 32, []testGgufKV{{key: "glp.spec_version", typ: ggufKVUint32, val: uint32(3)}}, []testGgufTensor{{name: "weights.0", dims: []uint64{4}, data: validVec}})},
		{"duplicate layer index", buildTestGgufRaw(3, 32, []testGgufKV{{key: "glp.spec_version", typ: ggufKVUint32, val: uint32(3)}}, []testGgufTensor{{name: "direction.1", dims: []uint64{4}, data: validVec}, {name: "layer.1.direction", dims: []uint64{4}, data: validVec}})},
		{"non-F32 ggmlType", buildTestGgufRaw(3, 32, []testGgufKV{{key: "glp.spec_version", typ: ggufKVUint32, val: uint32(3)}}, []testGgufTensor{{name: "direction.0", dims: []uint64{4}, ggmlType: 1, data: validVec}})},
		{"2D non-vector shape", buildTestGgufRaw(3, 32, []testGgufKV{{key: "glp.spec_version", typ: ggufKVUint32, val: uint32(3)}}, []testGgufTensor{{name: "direction.0", dims: []uint64{2, 2}, data: validVec}})},
		{"bad L2 norm", buildTestGgufRaw(3, 32, []testGgufKV{{key: "glp.spec_version", typ: ggufKVUint32, val: uint32(3)}}, []testGgufTensor{{name: "direction.0", dims: []uint64{4}, data: makeVec(2.0, 0, 0, 0)}})},
		{"NaN value", buildTestGgufRaw(3, 32, []testGgufKV{{key: "glp.spec_version", typ: ggufKVUint32, val: uint32(3)}}, []testGgufTensor{{name: "direction.0", dims: []uint64{4}, data: makeVec(float32(math.NaN()), 1, 0, 0)}})},
		{"bad content_sha256", buildTestGgufRaw(3, 32, []testGgufKV{{key: "glp.spec_version", typ: ggufKVUint32, val: uint32(3)}, {key: "glp.content_sha256", typ: ggufKVString, val: strings.Repeat("0", 64)}}, []testGgufTensor{{name: "direction.0", dims: []uint64{4}, data: validVec}})},
		{"mismatched layer_ids_zero_based", buildTestGgufRaw(3, 32, []testGgufKV{{key: "glp.spec_version", typ: ggufKVUint32, val: uint32(3)}, {key: "glp.layer_ids_zero_based", typ: ggufKVString, val: "0,1"}}, []testGgufTensor{{name: "direction.0", dims: []uint64{4}, data: validVec}})},
		{"overlapping spans", buildTestGgufRaw(3, 32, []testGgufKV{{key: "glp.spec_version", typ: ggufKVUint32, val: uint32(3)}}, []testGgufTensor{{name: "direction.0", dims: []uint64{4}, data: validVec, offset: u64Ptr(0)}, {name: "direction.1", dims: []uint64{4}, data: validVec, offset: u64Ptr(8)}})},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if _, err := ParseGlpGgufHeader(tc.raw); err == nil {
				t.Fatalf("expected error for %s", tc.name)
			}
		})
	}
}

func TestGlpGgufEventRoundTripAndTamperRejection(t *testing.T) {
	sk := fixedSecretKey()
	raw, wantContentSHA := buildValidSyntheticGlpGguf(16, []int{1, 2, 3, 4}, "hc_fold_pre_engram", 1.0, "deepseek-ai/DeepSeek-V4.1-Flash-1214")
	createdAt := int64(1735000100)

	// Inspect both raw and zlib inputs
	inspRaw, err := InspectWeightPatchBytes(raw)
	if err != nil {
		t.Fatalf("InspectWeightPatchBytes(raw): %v", err)
	}
	inspZlib, err := InspectWeightPatchBytes(inspRaw.ZlibBytes)
	if err != nil {
		t.Fatalf("InspectWeightPatchBytes(zlib): %v", err)
	}
	if inspZlib.SHA256 != inspRaw.SHA256 || inspZlib.Header.Format != FormatGlpGguf {
		t.Fatalf("zlib inspect mismatch: %+v", inspZlib.Header)
	}

	ev, err := CreateWeightPatchEvent(WeightPatchInput{
		Title:            "Synthetic GLP Steering",
		BaseModelID:      "deepseek-ai/DeepSeek-V4.1-Flash-1214",
		Summary:          "Zero-repacking steering vector",
		SafetensorsBytes: raw,
		CreatedAt:        &createdAt,
	}, sk)
	if err != nil {
		t.Fatalf("CreateWeightPatchEvent: %v", err)
	}

	parsed := ParseWeightPatchEvent(ev)
	if parsed == nil {
		t.Fatal("ParseWeightPatchEvent returned nil for valid GLP GGUF event")
	}
	if parsed.Encoding != GlpGgufEncoding ||
		parsed.Format != FormatGlpGguf ||
		parsed.GlpVersion != 3 ||
		parsed.GlpHook != "hc_fold_pre_engram" ||
		parsed.GlpAlpha == nil || *parsed.GlpAlpha != 1.0 ||
		parsed.GlpHidden != 16 ||
		parsed.GlpLayers != "L1-4" ||
		parsed.GlpContentSHA256 != wantContentSHA {
		t.Fatalf("unexpected parsed GLP event: %+v", parsed)
	}
	tagSet := map[string]bool{}
	for _, tg := range parsed.Tags {
		tagSet[tg] = true
	}
	for _, req := range []string{"weight-patch", "glp-gguf", "weightless", "steering"} {
		if !tagSet[req] {
			t.Fatalf("missing required t tag %q in %v", req, parsed.Tags)
		}
	}

	decoded, err := DecodeAndVerifyWeightPatch(parsed)
	if err != nil {
		t.Fatalf("DecodeAndVerifyWeightPatch: %v", err)
	}
	if !bytes.Equal(decoded.SafetensorsBytes, raw) {
		t.Fatal("decoded GLP bytes differ from original")
	}
	if decoded.Header.Glp == nil || decoded.Header.Glp.ComputedContentSHA256 != wantContentSHA {
		t.Fatalf("decoded header Glp mismatch: %+v", decoded.Header)
	}

	// Tampered glp_content_sha256 tag rejected on DecodeAndVerifyWeightPatch
	badTags := make([][]string, len(ev.Tags))
	for i, tg := range ev.Tags {
		cp := append([]string{}, tg...)
		if cp[0] == "glp_content_sha256" {
			cp[1] = strings.Repeat("a", 64)
		}
		badTags[i] = cp
	}
	tamperedEv, err := SignEvent(EventTemplate{Kind: ev.Kind, CreatedAt: ev.CreatedAt, Tags: badTags, Content: ev.Content}, ev.Pubkey, sk)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := DecodeAndVerifyWeightPatch(ParseWeightPatchEvent(tamperedEv)); err == nil {
		t.Fatal("expected error when glp_content_sha256 tag mismatches computed digest")
	}

	// Safetensors payload > MaxPatchZlibBytes (64 KiB) must still be rejected
	incomp := make([]byte, 80*1024)
	var state uint32 = 0xdeadbeef
	for i := range incomp {
		state = state*1664525 + 1013904223
		incomp[i] = byte(state >> 24)
	}
	stHdr := fmt.Sprintf(`{"w":{"dtype":"U8","shape":[%d],"data_offsets":[0,%d]}}`, len(incomp), len(incomp))
	stRaw := make([]byte, 8+len(stHdr)+len(incomp))
	binary.LittleEndian.PutUint32(stRaw[0:4], uint32(len(stHdr)))
	copy(stRaw[8:], stHdr)
	copy(stRaw[8+len(stHdr):], incomp)
	stZlib, err := ZlibCompress(stRaw)
	if err != nil {
		t.Fatal(err)
	}
	if len(stZlib) <= MaxPatchZlibBytes {
		t.Fatalf("expected >64KiB compressed safetensors, got %d", len(stZlib))
	}
	if _, err := InspectWeightPatchBytes(stZlib); err == nil {
		t.Fatal("expected >64KiB safetensors zlib to be rejected")
	}
}

func TestGlpGgufRealFixtureIfPresent(t *testing.T) {
	const fixturePath = "/tmp/glp-real-fixture.gguf"
	raw, err := os.ReadFile(fixturePath)
	if err != nil {
		if os.IsNotExist(err) {
			t.Skip("real GLP fixture not present at " + fixturePath)
		}
		t.Fatal(err)
	}

	insp, err := InspectWeightPatchBytes(raw)
	if err != nil {
		t.Fatalf("InspectWeightPatchBytes(real fixture): %v", err)
	}
	if insp.Header.Container != "gguf" || insp.Header.Format != FormatGlpGguf || insp.Header.Glp == nil {
		t.Fatalf("unexpected header: %+v", insp.Header)
	}
	g := insp.Header.Glp
	const wantContentSHA = "59a8ced8ef231d81544de76559a407c48258a1aadd9efb60bb035c0c1836f4cf"
	if g.SpecVersion != 3 ||
		g.HookPoint != "hc_fold_pre_engram" ||
		g.AlphaDefault == nil || *g.AlphaDefault != 1.0 ||
		g.HiddenSize != 5120 ||
		g.LayerRange != "L1-30" ||
		len(g.LayerIndices) != 30 ||
		g.ContentSHA256 != wantContentSHA ||
		g.ComputedContentSHA256 != wantContentSHA ||
		g.BaseModel != "deepseek-ai/DeepSeek-V4.1-Flash-1214" {
		t.Fatalf("unexpected real fixture GLP metadata: %+v", g)
	}
	if insp.QRReady {
		t.Fatalf("expected QRReady=false for real fixture (zlib=%d)", len(insp.ZlibBytes))
	}

	ev, err := CreateWeightPatchEvent(WeightPatchInput{
		Title:            g.Name,
		BaseModelID:      g.BaseModel,
		Summary:          g.Description,
		SafetensorsBytes: raw,
	}, fixedSecretKey())
	if err != nil {
		t.Fatalf("CreateWeightPatchEvent(real fixture): %v", err)
	}
	parsed := ParseWeightPatchEvent(ev)
	if parsed == nil {
		t.Fatal("ParseWeightPatchEvent returned nil for real fixture event")
	}
	decoded, err := DecodeAndVerifyWeightPatch(parsed)
	if err != nil {
		t.Fatalf("DecodeAndVerifyWeightPatch(real fixture): %v", err)
	}
	if !bytes.Equal(decoded.SafetensorsBytes, raw) {
		t.Fatal("real fixture round-trip bytes mismatch")
	}
}
