package nostr

import (
	"bytes"
	"encoding/binary"
	"encoding/json"
	"fmt"
	"math"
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
