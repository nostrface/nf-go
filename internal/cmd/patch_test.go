package cmd

import (
	"bytes"
	"encoding/binary"
	"encoding/json"
	"math"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"sync"
	"testing"

	"github.com/gorilla/websocket"
	"github.com/nostrface/nf-go/internal/nostr"
)

// startStatefulPatchRelay starts an in-memory NIP-01 relay that persists
// published events and filters REQ queries by kinds and ids.
func startStatefulPatchRelay(t *testing.T) string {
	t.Helper()
	var mu sync.Mutex
	var stored []*nostr.Event
	up := websocket.Upgrader{CheckOrigin: func(*http.Request) bool { return true }}

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		conn, err := up.Upgrade(w, r, nil)
		if err != nil {
			return
		}
		defer conn.Close()
		for {
			_, data, err := conn.ReadMessage()
			if err != nil {
				return
			}
			var msg []json.RawMessage
			if err := json.Unmarshal(data, &msg); err != nil || len(msg) < 2 {
				continue
			}
			var typ string
			if err := json.Unmarshal(msg[0], &typ); err != nil {
				continue
			}
			switch typ {
			case "EVENT":
				var ev nostr.Event
				if err := json.Unmarshal(msg[1], &ev); err != nil {
					continue
				}
				accepted := nostr.VerifyEvent(&ev)
				if accepted {
					mu.Lock()
					stored = append(stored, &ev)
					mu.Unlock()
				}
				okFrame, _ := json.Marshal([]any{"OK", ev.ID, accepted, ""})
				if err := conn.WriteMessage(websocket.TextMessage, okFrame); err != nil {
					return
				}
			case "REQ":
				if len(msg) < 3 {
					continue
				}
				var subID string
				_ = json.Unmarshal(msg[1], &subID)
				var filter struct {
					IDs   []string `json:"ids"`
					Kinds []int    `json:"kinds"`
					Limit int      `json:"limit"`
				}
				_ = json.Unmarshal(msg[2], &filter)

				mu.Lock()
				snapshot := append([]*nostr.Event(nil), stored...)
				mu.Unlock()

				sent := 0
				for _, ev := range snapshot {
					if len(filter.IDs) > 0 && !slices.Contains(filter.IDs, ev.ID) {
						continue
					}
					if len(filter.Kinds) > 0 && !slices.Contains(filter.Kinds, ev.Kind) {
						continue
					}
					b, _ := nostr.MarshalJSONEvent(ev)
					frame, _ := json.Marshal([]any{"EVENT", subID, json.RawMessage(b)})
					if err := conn.WriteMessage(websocket.TextMessage, frame); err != nil {
						return
					}
					sent++
					if filter.Limit > 0 && sent >= filter.Limit {
						break
					}
				}
				eose, _ := json.Marshal([]any{"EOSE", subID})
				if err := conn.WriteMessage(websocket.TextMessage, eose); err != nil {
					return
				}
			}
		}
	}))
	t.Cleanup(srv.Close)
	return "ws://" + strings.TrimPrefix(srv.URL, "http://") + "/"
}

// buildMockPatchSafetensors mirrors apps/cli/test/patch.test.ts:
// u = [0.5, -0.5, 1.0, -1.0], v = [1.0, 2.0], alpha = 2.0
// -> alpha * (u @ v^T):
//
//	row 0 = [+1.0, +2.0]
//	row 1 = [-1.0, -2.0]
//	row 2 = [+2.0, +4.0]
//	row 3 = [-2.0, -4.0]
func buildMockPatchSafetensors() []byte {
	scales := make([]byte, 12)
	binary.LittleEndian.PutUint32(scales[0:4], math.Float32bits(0.5))
	binary.LittleEndian.PutUint32(scales[4:8], math.Float32bits(1.0))
	binary.LittleEndian.PutUint32(scales[8:12], math.Float32bits(2.0))
	u := []byte{(7 << 4) | 9, (6 << 4) | 10}
	v := []byte{(10 << 4) | 9}

	hdr := []byte(`{"layers.0.proj::scales":{"dtype":"F32","shape":[3],"data_offsets":[0,12]},"layers.0.proj::u_q4":{"dtype":"U8","shape":[2],"data_offsets":[12,14]},"layers.0.proj::v_q4":{"dtype":"U8","shape":[1],"data_offsets":[14,15]}}`)
	out := make([]byte, 8+len(hdr)+15)
	binary.LittleEndian.PutUint32(out[0:4], uint32(len(hdr)))
	copy(out[8:], hdr)
	copy(out[8+len(hdr):], scales)
	copy(out[8+len(hdr)+12:], u)
	copy(out[8+len(hdr)+14:], v)
	return out
}

func buildMockModelSafetensors(dtype string, tensorName string, rows, cols int, initVal float32) []byte {
	n := rows * cols
	elemSize := 4
	if dtype == "BF16" || dtype == "F16" {
		elemSize = 2
	}
	data := make([]byte, n*elemSize)
	for i := 0; i < n; i++ {
		switch dtype {
		case "F32":
			binary.LittleEndian.PutUint32(data[i*4:i*4+4], math.Float32bits(initVal))
		case "BF16":
			binary.LittleEndian.PutUint16(data[i*2:i*2+2], f32ToBf16(initVal))
		case "F16":
			binary.LittleEndian.PutUint16(data[i*2:i*2+2], f32ToF16(initVal))
		}
	}
	hdrObj := map[string]any{
		tensorName: map[string]any{
			"dtype":        dtype,
			"shape":        []int{rows, cols},
			"data_offsets": []int{0, len(data)},
		},
	}
	hdr, _ := json.Marshal(hdrObj)
	out := make([]byte, 8+len(hdr)+len(data))
	binary.LittleEndian.PutUint32(out[0:4], uint32(len(hdr)))
	copy(out[8:], hdr)
	copy(out[8+len(hdr):], data)
	return out
}

func TestPatchEndToEndLifecycle(t *testing.T) {
	dir := t.TempDir()
	patchFile := filepath.Join(dir, "patch.safetensors")
	modelFile := filepath.Join(dir, "model.safetensors")
	patchedFile := filepath.Join(dir, "model.patched.safetensors")
	exportedFile := filepath.Join(dir, "exported.safetensors")
	exportedZlib := filepath.Join(dir, "exported.zlib")

	patchBytes := buildMockPatchSafetensors()
	if err := os.WriteFile(patchFile, patchBytes, 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(modelFile, buildMockModelSafetensors("F32", "model.layers.0.proj.weight", 4, 2, 10.0), 0o644); err != nil {
		t.Fatal(err)
	}

	relayURL := startStatefulPatchRelay(t)
	sk, err := nostr.GenerateSecretKey()
	if err != nil {
		t.Fatal(err)
	}
	nsec, err := nostr.EncodeSecretKey(sk)
	if err != nil {
		t.Fatal(err)
	}

	// 0. Publish --dry-run (no nsec/relays required)
	var dryBuf bytes.Buffer
	code, err := runPatchPublish(patchPublishOpts{
		File:        patchFile,
		BaseModelID: "moonshotai/Kimi-K3",
		DryRun:      true,
	}, &dryBuf)
	if err != nil || code != 0 {
		t.Fatalf("dry-run publish: code=%d err=%v", code, err)
	}
	var dryDoc map[string]any
	if err := json.Unmarshal(dryBuf.Bytes(), &dryDoc); err != nil {
		t.Fatalf("dry-run json: %v", err)
	}
	if dryDoc["dryRun"] != true || dryDoc["title"] != "Kimi-K3 rank1-q4 patch" {
		t.Fatalf("unexpected dry-run doc: %s", dryBuf.String())
	}

	// 1. Publish
	var pubBuf bytes.Buffer
	code, err = runPatchPublish(patchPublishOpts{
		File:            patchFile,
		BaseModelID:     "moonshotai/Kimi-K3",
		Title:           "Test Rank-1 Patch",
		BaseInfoHashHex: strings.Repeat("a", 40),
		Summary:         "Numerical test patch",
		Tags:            []string{"abliterated"},
		Relays:          []string{relayURL},
		Nsec:            nsec,
	}, &pubBuf)
	if err != nil || code != 0 {
		t.Fatalf("publish: code=%d err=%v", code, err)
	}
	var pubDoc struct {
		OK             bool   `json:"ok"`
		EventID        string `json:"eventId"`
		Npub           string `json:"npub"`
		QRReady        bool   `json:"qrReady"`
		Format         string `json:"format"`
		RelaysAccepted int    `json:"relaysAccepted"`
	}
	if err := json.Unmarshal(pubBuf.Bytes(), &pubDoc); err != nil {
		t.Fatalf("publish json: %v", err)
	}
	if !pubDoc.OK || !pubDoc.QRReady || pubDoc.Format != "rank1-q4" || pubDoc.RelaysAccepted != 1 || !strings.HasPrefix(pubDoc.Npub, "npub1") {
		t.Fatalf("unexpected publish result: %+v", pubDoc)
	}

	// 2. List with base filter
	var listBuf bytes.Buffer
	if code, err := runPatchList("kimi-k3", 0, []string{relayURL}, &listBuf); err != nil || code != 0 {
		t.Fatalf("list: code=%d err=%v", code, err)
	}
	var listDoc struct {
		OK      bool             `json:"ok"`
		Count   int              `json:"count"`
		Patches []patchListEntry `json:"patches"`
	}
	if err := json.Unmarshal(listBuf.Bytes(), &listDoc); err != nil {
		t.Fatalf("list json: %v", err)
	}
	if !listDoc.OK || listDoc.Count != 1 || listDoc.Patches[0].ID != pubDoc.EventID {
		t.Fatalf("unexpected list result: %+v", listDoc)
	}

	// 3. Inspect from relay by event ID
	var inspBuf bytes.Buffer
	if code, err := runPatchInspect(pubDoc.EventID, []string{relayURL}, &inspBuf); err != nil || code != 0 {
		t.Fatalf("inspect nostr: code=%d err=%v", code, err)
	}
	var inspDoc patchInspectNostrOut
	if err := json.Unmarshal(inspBuf.Bytes(), &inspDoc); err != nil {
		t.Fatalf("inspect json: %v", err)
	}
	if !inspDoc.OK || inspDoc.Source != "nostr" || len(inspDoc.Rank1Layers) != 1 ||
		inspDoc.Rank1Layers[0].Layer != "layers.0.proj" ||
		inspDoc.Rank1Layers[0].OutDim != 4 || inspDoc.Rank1Layers[0].InDim != 2 {
		t.Fatalf("unexpected inspect nostr result: %+v", inspDoc)
	}

	// 4. Export verified safetensors & --zlib
	var expBuf bytes.Buffer
	if code, err := runPatchExport(pubDoc.EventID, exportedFile, false, []string{relayURL}, &expBuf); err != nil || code != 0 {
		t.Fatalf("export safetensors: code=%d err=%v", code, err)
	}
	gotExported, err := os.ReadFile(exportedFile)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(gotExported, patchBytes) {
		t.Fatal("exported safetensors bytes differ from original")
	}

	var expZBuf bytes.Buffer
	if code, err := runPatchExport(pubDoc.EventID, exportedZlib, true, []string{relayURL}, &expZBuf); err != nil || code != 0 {
		t.Fatalf("export zlib: code=%d err=%v", code, err)
	}
	gotZlib, err := os.ReadFile(exportedZlib)
	if err != nil {
		t.Fatal(err)
	}
	if !nostr.IsZlibHeader(gotZlib) {
		t.Fatal("exported zlib lacks RFC 1950 header")
	}
	// Inspect exported .zlib file directly
	var inspFileBuf bytes.Buffer
	if code, err := runPatchInspect(exportedZlib, nil, &inspFileBuf); err != nil || code != 0 {
		t.Fatalf("inspect zlib file: code=%d err=%v", code, err)
	}
	var inspFileDoc patchInspectFileOut
	if err := json.Unmarshal(inspFileBuf.Bytes(), &inspFileDoc); err != nil {
		t.Fatalf("inspect file json: %v", err)
	}
	if !inspFileDoc.OK || inspFileDoc.Source != "file" || inspFileDoc.RawSize != len(patchBytes) {
		t.Fatalf("unexpected inspect file doc: %+v", inspFileDoc)
	}

	// 5. Apply directly from relay event ID to F32 model shard
	var applyBuf bytes.Buffer
	if code, err := runPatchApply(patchApplyOpts{
		Target:    pubDoc.EventID,
		ModelPath: modelFile,
		OutPath:   patchedFile,
		Relays:    []string{relayURL},
	}, &applyBuf); err != nil || code != 0 {
		t.Fatalf("apply F32: code=%d err=%v", code, err)
	}
	var applyDoc patchApplyOut
	if err := json.Unmarshal(applyBuf.Bytes(), &applyDoc); err != nil {
		t.Fatalf("apply json: %v", err)
	}
	if !applyDoc.OK || applyDoc.DryRun || len(applyDoc.Applied) != 1 {
		t.Fatalf("unexpected apply doc: %+v", applyDoc)
	}

	// Verify exact F32 math:
	// row 0 = [11, 12], row 1 = [9, 8], row 2 = [12, 14], row 3 = [8, 6]
	outBuf, err := os.ReadFile(patchedFile)
	if err != nil {
		t.Fatal(err)
	}
	hdrLen := int(binary.LittleEndian.Uint32(outBuf[0:4]))
	dataStart := 8 + hdrLen
	wantF32 := []float32{11, 12, 9, 8, 12, 14, 8, 6}
	for i, want := range wantF32 {
		got := math.Float32frombits(binary.LittleEndian.Uint32(outBuf[dataStart+i*4 : dataStart+i*4+4]))
		if math.Abs(float64(got-want)) > 1e-5 {
			t.Fatalf("F32[%d] = %v, want %v", i, got, want)
		}
	}
}

func TestPatchApplyBF16AndF16AndShardedBackup(t *testing.T) {
	dir := t.TempDir()
	patchFile := filepath.Join(dir, "patch.safetensors")
	if err := os.WriteFile(patchFile, buildMockPatchSafetensors(), 0o644); err != nil {
		t.Fatal(err)
	}

	want := []float32{11, 12, 9, 8, 12, 14, 8, 6}

	// BF16 shard
	t.Run("BF16", func(t *testing.T) {
		modelFile := filepath.Join(dir, "bf16.safetensors")
		outFile := filepath.Join(dir, "bf16.patched.safetensors")
		if err := os.WriteFile(modelFile, buildMockModelSafetensors("BF16", "model.layers.0.proj.weight", 4, 2, 10.0), 0o644); err != nil {
			t.Fatal(err)
		}
		var buf bytes.Buffer
		if _, err := runPatchApply(patchApplyOpts{Target: patchFile, ModelPath: modelFile, OutPath: outFile}, &buf); err != nil {
			t.Fatalf("apply BF16: %v", err)
		}
		outBuf, _ := os.ReadFile(outFile)
		dataStart := 8 + int(binary.LittleEndian.Uint32(outBuf[0:4]))
		for i, w := range want {
			got := bf16ToF32(binary.LittleEndian.Uint16(outBuf[dataStart+i*2 : dataStart+i*2+2]))
			if math.Abs(float64(got-w)) > 1e-2 {
				t.Fatalf("BF16[%d] = %v, want %v", i, got, w)
			}
		}
	})

	// F16 shard
	t.Run("F16", func(t *testing.T) {
		modelFile := filepath.Join(dir, "f16.safetensors")
		outFile := filepath.Join(dir, "f16.patched.safetensors")
		if err := os.WriteFile(modelFile, buildMockModelSafetensors("F16", "layers.0.proj.weight", 4, 2, 10.0), 0o644); err != nil {
			t.Fatal(err)
		}
		var buf bytes.Buffer
		if _, err := runPatchApply(patchApplyOpts{Target: patchFile, ModelPath: modelFile, OutPath: outFile}, &buf); err != nil {
			t.Fatalf("apply F16: %v", err)
		}
		outBuf, _ := os.ReadFile(outFile)
		dataStart := 8 + int(binary.LittleEndian.Uint32(outBuf[0:4]))
		for i, w := range want {
			got := f16ToF32(binary.LittleEndian.Uint16(outBuf[dataStart+i*2 : dataStart+i*2+2]))
			if math.Abs(float64(got-w)) > 1e-3 {
				t.Fatalf("F16[%d] = %v, want %v", i, got, w)
			}
		}
	})

	// Sharded directory with model.safetensors.index.json + in-place .bak backup
	t.Run("sharded index in-place backup", func(t *testing.T) {
		modelDir := filepath.Join(dir, "sharded-model")
		if err := os.MkdirAll(modelDir, 0o755); err != nil {
			t.Fatal(err)
		}
		shardName := "model-00001-of-00002.safetensors"
		shardPath := filepath.Join(modelDir, shardName)
		origShard := buildMockModelSafetensors("F32", "model.layers.0.proj.weight", 4, 2, 10.0)
		if err := os.WriteFile(shardPath, origShard, 0o644); err != nil {
			t.Fatal(err)
		}
		idxJSON := `{"weight_map":{"model.layers.0.proj.weight":"` + shardName + `"}}`
		if err := os.WriteFile(filepath.Join(modelDir, "model.safetensors.index.json"), []byte(idxJSON), 0o644); err != nil {
			t.Fatal(err)
		}

		// Dry-run first: must NOT modify shard or create .bak
		var dryBuf bytes.Buffer
		if _, err := runPatchApply(patchApplyOpts{Target: patchFile, ModelPath: modelDir, DryRun: true}, &dryBuf); err != nil {
			t.Fatalf("dry-run apply: %v", err)
		}
		if _, err := os.Stat(shardPath + ".bak"); !os.IsNotExist(err) {
			t.Fatal("dry-run should not create .bak")
		}
		afterDry, _ := os.ReadFile(shardPath)
		if !bytes.Equal(afterDry, origShard) {
			t.Fatal("dry-run modified shard")
		}

		// Real in-place apply: updates shard and writes exact original to .bak
		var applyBuf bytes.Buffer
		if _, err := runPatchApply(patchApplyOpts{Target: patchFile, ModelPath: modelDir}, &applyBuf); err != nil {
			t.Fatalf("in-place apply: %v", err)
		}
		bakBytes, err := os.ReadFile(shardPath + ".bak")
		if err != nil {
			t.Fatalf("missing .bak: %v", err)
		}
		if !bytes.Equal(bakBytes, origShard) {
			t.Fatal(".bak does not match original shard")
		}
		patchedBytes, _ := os.ReadFile(shardPath)
		dataStart := 8 + int(binary.LittleEndian.Uint32(patchedBytes[0:4]))
		for i, w := range want {
			got := math.Float32frombits(binary.LittleEndian.Uint32(patchedBytes[dataStart+i*4 : dataStart+i*4+4]))
			if math.Abs(float64(got-w)) > 1e-5 {
				t.Fatalf("sharded F32[%d] = %v, want %v", i, got, w)
			}
		}
	})

	// Error cases: shape mismatch & unsupported dtype
	t.Run("shape mismatch rejected", func(t *testing.T) {
		badModel := filepath.Join(dir, "badshape.safetensors")
		_ = os.WriteFile(badModel, buildMockModelSafetensors("F32", "model.layers.0.proj.weight", 2, 2, 1.0), 0o644)
		var buf bytes.Buffer
		if _, err := runPatchApply(patchApplyOpts{Target: patchFile, ModelPath: badModel, DryRun: true}, &buf); err == nil || !strings.Contains(err.Error(), "shape mismatch") {
			t.Fatalf("expected shape mismatch error, got %v", err)
		}
	})

	t.Run("unsupported dtype rejected", func(t *testing.T) {
		badModel := filepath.Join(dir, "i8.safetensors")
		hdr := []byte(`{"model.layers.0.proj.weight":{"dtype":"I8","shape":[4,2],"data_offsets":[0,8]}}`)
		raw := make([]byte, 8+len(hdr)+8)
		binary.LittleEndian.PutUint32(raw[0:4], uint32(len(hdr)))
		copy(raw[8:], hdr)
		_ = os.WriteFile(badModel, raw, 0o644)
		var buf bytes.Buffer
		if _, err := runPatchApply(patchApplyOpts{Target: patchFile, ModelPath: badModel, DryRun: true}, &buf); err == nil || !strings.Contains(err.Error(), "unsupported target tensor dtype") {
			t.Fatalf("expected unsupported dtype error, got %v", err)
		}
	})
}

func TestFloat16AndBF16Conversions(t *testing.T) {
	// BF16 round-to-nearest-even tie check:
	// 1.0 = 0x3f800000 -> bf16 0x3f80; tie at +0x00008000 rounds to even (0x3f80)
	if got := f32ToBf16(math.Float32frombits(0x3f808000)); got != 0x3f80 {
		t.Fatalf("bf16 tie-to-even = 0x%04x, want 0x3f80", got)
	}
	// Odd lsb (0x3f81) + 0x00008000 rounds up to even (0x3f82)
	if got := f32ToBf16(math.Float32frombits(0x3f818000)); got != 0x3f82 {
		t.Fatalf("bf16 tie-to-even odd = 0x%04x, want 0x3f82", got)
	}

	// F16 exact values, signs, subnormals, infinities, NaN
	for _, val := range []float32{0, -0.0, 1.0, -1.0, 10.5, 65504.0, -65504.0, 0.00006103515625, 0.000000059604645} {
		h := f32ToF16(val)
		back := f16ToF32(h)
		if math.Abs(float64(back-val)) > 1e-6 {
			t.Fatalf("f16 round-trip(%v): h=0x%04x back=%v", val, h, back)
		}
	}
	if got := f32ToF16(float32(math.Inf(1))); got != 0x7c00 {
		t.Fatalf("f16(+Inf) = 0x%04x, want 0x7c00", got)
	}
	if got := f32ToF16(float32(math.Inf(-1))); got != 0xfc00 {
		t.Fatalf("f16(-Inf) = 0x%04x, want 0xfc00", got)
	}
	if !math.IsNaN(float64(f16ToF32(f32ToF16(float32(math.NaN()))))) {
		t.Fatal("f16(NaN) did not round-trip to NaN")
	}
}

func TestPatchCLIBinaryInspectSmoke(t *testing.T) {
	rootAbs, err := filepath.Abs(filepath.Join("..", ".."))
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	patchFile := filepath.Join(dir, "patch.safetensors")
	if err := os.WriteFile(patchFile, buildMockPatchSafetensors(), 0o644); err != nil {
		t.Fatal(err)
	}
	binName := "nf"
	if runtime.GOOS == "windows" {
		binName += ".exe"
	}
	bin := filepath.Join(dir, binName)
	build := exec.Command("go", "build", "-o", bin, "./cmd/nf")
	build.Dir = rootAbs
	build.Env = append(os.Environ(), "CGO_ENABLED=0")
	if out, err := build.CombinedOutput(); err != nil {
		t.Fatalf("build binary: %v\n%s", err, out)
	}

	cmd := exec.Command(bin, "patch", "inspect", patchFile)
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("nf patch inspect failed: %v\n%s", err, out)
	}
	var doc map[string]any
	if err := json.Unmarshal(out, &doc); err != nil {
		t.Fatalf("not valid JSON: %v\n%s", err, out)
	}
	if doc["ok"] != true || doc["format"] != "rank1-q4" || doc["qrReady"] != true {
		t.Fatalf("unexpected CLI output: %s", out)
	}
}

func TestPatchApplyRejectsUnsafeIndexShardPaths(t *testing.T) {
	dir := t.TempDir()
	patchFile := filepath.Join(dir, "patch.safetensors")
	if err := os.WriteFile(patchFile, buildMockPatchSafetensors(), 0o644); err != nil {
		t.Fatal(err)
	}
	modelDir := filepath.Join(dir, "sharded")
	if err := os.MkdirAll(modelDir, 0o755); err != nil {
		t.Fatal(err)
	}

	unsafePaths := []string{
		"../escape.safetensors",
		"/abs/shard.safetensors",
		`sub\shard.safetensors`,
		"shard.safetensors:ads",
		"C:shard.safetensors",
		"NUL",
		"CON.safetensors",
		"COM1",
		"LPT9.safetensors",
		"bad?.safetensors",
		"bad*.safetensors",
	}
	for _, bad := range unsafePaths {
		idxObj := map[string]any{
			"weight_map": map[string]string{
				"model.layers.0.proj.weight": bad,
			},
		}
		idxRaw, _ := json.Marshal(idxObj)
		if err := os.WriteFile(filepath.Join(modelDir, "model.safetensors.index.json"), idxRaw, 0o644); err != nil {
			t.Fatal(err)
		}
		var buf bytes.Buffer
		if _, err := runPatchApply(patchApplyOpts{Target: patchFile, ModelPath: modelDir, DryRun: true}, &buf); err == nil || !strings.Contains(err.Error(), "invalid shard path") {
			t.Fatalf("expected invalid shard path error for %q, got %v", bad, err)
		}
	}
}
