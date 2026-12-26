package cmd

import (
	"bytes"
	"encoding/hex"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/gorilla/websocket"
	"github.com/nostrface/nf-go/internal/cli"
	"github.com/nostrface/nf-go/internal/nostr"
)

const testValidMoneroSubaddress = "89BX1B9o17G1FD2SGD4U184YP6E22dtSvMjUnDrq9mDwaiqHd8egJKhXdcXuek2N6fCr4k7NsWdD5jFnGmY1G783UbPE1ou"

func TestIsValidLud16(t *testing.T) {
	valid := []string{
		"alice@cake.cash",
		"satoshi+zaps@getalby.com",
		"lab.ops_1-2@sub.nostrface.co",
		"  trimmed@example.org  ",
	}
	for _, v := range valid {
		if !isValidLud16(v) {
			t.Errorf("isValidLud16(%q) = false, want true", v)
		}
	}

	invalid := []string{
		"",
		"notanaddress",
		"@domain.com",
		"user@",
		"user@localhost",
		"user@domain.c",
		"user name@domain.com",
		"lnurl1dp68gurn8ghj7...",
	}
	for _, v := range invalid {
		if isValidLud16(v) {
			t.Errorf("isValidLud16(%q) = true, want false", v)
		}
	}
}

func TestIsValidMoneroAddressShape(t *testing.T) {
	validStandard := "4" + strings.Repeat("A", 94)
	validIntegrated := "4" + strings.Repeat("B", 105)

	valid := []string{
		testValidMoneroSubaddress,
		"  " + testValidMoneroSubaddress + "  ",
		validStandard,
		validIntegrated,
	}
	for _, v := range valid {
		if !isValidMoneroAddressShape(v) {
			t.Errorf("isValidMoneroAddressShape(%q) = false, want true", v)
		}
	}

	invalid := []string{
		"",
		"89BX1B9o17G1FD2",                       // too short
		"8" + strings.Repeat("A", 105),          // 106 chars must start with 4
		"5" + strings.Repeat("A", 94),           // wrong prefix
		"4" + strings.Repeat("0", 94),           // '0' is not base58
		"4" + strings.Repeat("O", 94),           // 'O' is not base58
		"4" + strings.Repeat("I", 94),           // 'I' is not base58
		"4" + strings.Repeat("l", 94),           // 'l' is not base58
		testValidMoneroSubaddress + "X",         // 96 chars
		"4" + strings.Repeat("B", 106),          // 107 chars
		"bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t4",
	}
	for _, v := range invalid {
		if isValidMoneroAddressShape(v) {
			t.Errorf("isValidMoneroAddressShape(%q) = true, want false", v)
		}
	}
}

func TestIsValidMoneroAddressChecksum(t *testing.T) {
	const validStd95 = "43inkCWJ83EAmHxX8AxdozHUs8J3p9VnLQCSJ4rwHWtkWv1TLuRsscpddYRdxcioic1MtiqRqdP8x85TtcMWHtuiAGgCKKu"
	const validInt106 = "4DTfjsYiHyFAw2qWoDNok1Hec1HirZfiMQNBB4XyhgpmX5kLLaUJ3YqddadcpqeNP71Xdbq6t3Z4y8FCmc2Yi4qjExmwNxBtvp5EvFVSon"

	for _, addr := range []string{testValidMoneroSubaddress, validStd95, validInt106} {
		if !isValidMoneroAddress(addr) {
			t.Fatalf("isValidMoneroAddress(%q) = false, want true", addr)
		}
	}
	corrupted := testValidMoneroSubaddress[:len(testValidMoneroSubaddress)-1] + "v"
	if !isValidMoneroAddressShape(corrupted) {
		t.Fatalf("expected corrupted address to pass shape check")
	}
	if isValidMoneroAddress(corrupted) {
		t.Fatalf("expected corrupted Keccak-256 checksum to be rejected")
	}
}

func TestMergeKind0Metadata(t *testing.T) {
	existing := `{"name":"Old Name","nip05":"lab@example.com","banner":"https://example.com/b.png","custom_field":42}`
	name := "New Lab"
	lud16 := "zaps@cake.cash"
	xmr := testValidMoneroSubaddress
	merged := mergeKind0Metadata(existing, profilePatch{
		Name:  &name,
		Lud16: &lud16,
		Xmr:   &xmr,
	})

	if merged["name"] != "New Lab" {
		t.Fatalf("name = %v, want New Lab", merged["name"])
	}
	if merged["display_name"] != "New Lab" {
		t.Fatalf("display_name = %v, want New Lab", merged["display_name"])
	}
	if merged["lud16"] != "zaps@cake.cash" {
		t.Fatalf("lud16 = %v, want zaps@cake.cash", merged["lud16"])
	}
	if merged["monero"] != testValidMoneroSubaddress {
		t.Fatalf("monero = %v, want %s", merged["monero"], testValidMoneroSubaddress)
	}
	// Untouched keys must be preserved
	if merged["nip05"] != "lab@example.com" {
		t.Fatalf("nip05 was not preserved: %v", merged["nip05"])
	}
	if merged["banner"] != "https://example.com/b.png" {
		t.Fatalf("banner was not preserved: %v", merged["banner"])
	}
	if merged["custom_field"] != float64(42) {
		t.Fatalf("custom_field was not preserved: %v", merged["custom_field"])
	}

	// Corrupt existing JSON falls back cleanly without failing
	about := "Open weights seeder"
	recovered := mergeKind0Metadata("{not-json", profilePatch{About: &about})
	if recovered["about"] != "Open weights seeder" {
		t.Fatalf("recovered about = %v", recovered["about"])
	}
}

func TestBuildNipA3Tags(t *testing.T) {
	existing := [][]string{
		{"payto", "lightning", "old@cake.cash"},
		{"payto", "monero", "4" + strings.Repeat("A", 94)},
		{"payto", "XMR", "4" + strings.Repeat("B", 94)},
		{"payto", "bitcoin", "bc1qexample"},
		{"alt", "payment methods"},
	}
	tags := buildNipA3Tags(existing, "  "+testValidMoneroSubaddress+"  ")

	if len(tags) != 4 {
		t.Fatalf("len(tags) = %d, want 4: %+v", len(tags), tags)
	}
	wantFirst := []string{"payto", "monero", testValidMoneroSubaddress}
	for i := range wantFirst {
		if tags[0][i] != wantFirst[i] {
			t.Fatalf("tags[0] = %v, want %v", tags[0], wantFirst)
		}
	}
	if tags[1][0] != "payto" || tags[1][1] != "lightning" {
		t.Fatalf("expected lightning payto preserved at index 1, got %v", tags[1])
	}
	if tags[2][0] != "payto" || tags[2][1] != "bitcoin" {
		t.Fatalf("expected bitcoin payto preserved at index 2, got %v", tags[2])
	}
	if tags[3][0] != "alt" || tags[3][1] != "payment methods" {
		t.Fatalf("expected alt tag preserved at index 3, got %v", tags[3])
	}
}

type profileRelayRecorder struct {
	url       string
	mu        sync.Mutex
	published []*nostr.Event
}

func (r *profileRelayRecorder) events() []*nostr.Event {
	r.mu.Lock()
	defer r.mu.Unlock()
	out := make([]*nostr.Event, len(r.published))
	copy(out, r.published)
	return out
}

func startProfileTestRelay(t *testing.T, initial ...*nostr.Event) *profileRelayRecorder {
	t.Helper()
	rec := &profileRelayRecorder{}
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
			case "REQ":
				var subID string
				_ = json.Unmarshal(msg[1], &subID)
				for _, ev := range initial {
					b, err := nostr.MarshalJSONEvent(ev)
					if err != nil {
						continue
					}
					frame, _ := json.Marshal([]any{"EVENT", subID, json.RawMessage(b)})
					if err := conn.WriteMessage(websocket.TextMessage, frame); err != nil {
						return
					}
				}
				eose, _ := json.Marshal([]any{"EOSE", subID})
				if err := conn.WriteMessage(websocket.TextMessage, eose); err != nil {
					return
				}
			case "EVENT":
				var ev nostr.Event
				if err := json.Unmarshal(msg[1], &ev); err != nil {
					continue
				}
				ok := nostr.VerifyEvent(&ev)
				if ok {
					rec.mu.Lock()
					rec.published = append(rec.published, &ev)
					rec.mu.Unlock()
				}
				reply, _ := json.Marshal([]any{"OK", ev.ID, ok, ""})
				if err := conn.WriteMessage(websocket.TextMessage, reply); err != nil {
					return
				}
			}
		}
	}))
	t.Cleanup(srv.Close)
	rec.url = "ws://" + strings.TrimPrefix(srv.URL, "http://") + "/"
	return rec
}

func TestRunProfileShowAndMutateEndToEnd(t *testing.T) {
	sk, err := nostr.GenerateSecretKey()
	if err != nil {
		t.Fatal(err)
	}
	pk, err := nostr.PublicKey(sk)
	if err != nil {
		t.Fatal(err)
	}
	pubHex := strings.ToLower(hex.EncodeToString(pk))
	nsec, err := nostr.EncodeSecretKey(sk)
	if err != nil {
		t.Fatal(err)
	}
	npub, err := nostr.EncodePublicKey(pk)
	if err != nil {
		t.Fatal(err)
	}

	// Pre-existing kind:0 and kind:10133 on relay
	existingK0, err := nostr.SignEvent(nostr.EventTemplate{
		Kind:      0,
		CreatedAt: time.Now().Unix() - 100,
		Tags:      [][]string{},
		Content:   `{"name":"Old","nip05":"keep@example.com"}`,
	}, pubHex, sk)
	if err != nil {
		t.Fatal(err)
	}
	existingA3, err := nostr.SignEvent(nostr.EventTemplate{
		Kind:      nipA3Kind,
		CreatedAt: time.Now().Unix() - 100,
		Tags:      [][]string{{"payto", "lightning", "old@cake.cash"}},
		Content:   "",
	}, pubHex, sk)
	if err != nil {
		t.Fatal(err)
	}

	relay := startProfileTestRelay(t, existingK0, existingA3)

	// 1. Mutate with --name, --lud16, --xmr, --website, --picture, --json
	args := cli.ParseArgs([]string{
		"--nsec", nsec,
		"--relay", relay.url,
		"--name", "Teske Lab",
		"--about", "Seeding open weights",
		"--lud16", "lab@cake.cash",
		"--xmr", testValidMoneroSubaddress,
		"--website", "https://nostrface.co",
		"--picture", "https://nostrface.co/avatar.png",
		"--json",
	})
	var stdout, stderr bytes.Buffer
	code, err := runProfileWithIO(args, &stdout, &stderr)
	if err != nil || code != 0 {
		t.Fatalf("runProfileWithIO mutate failed: code=%d err=%v", code, err)
	}

	var res profileOutput
	if err := json.Unmarshal(stdout.Bytes(), &res); err != nil {
		t.Fatalf("unmarshal json output: %v\nraw: %s", err, stdout.String())
	}
	if !res.OK || !res.Updated {
		t.Fatalf("expected ok=true updated=true, got %+v", res)
	}
	if res.Npub != npub || res.ProfileURL != "https://nostrface.co/p/"+npub {
		t.Fatalf("unexpected npub/profileUrl: %+v", res)
	}
	if res.Metadata["nip05"] != "keep@example.com" {
		t.Fatalf("existing nip05 lost: %+v", res.Metadata)
	}
	if res.Metadata["monero"] != testValidMoneroSubaddress {
		t.Fatalf("kind:0 monero mismatch: %+v", res.Metadata)
	}
	if res.XmrNipA3 == nil || *res.XmrNipA3 != testValidMoneroSubaddress {
		t.Fatalf("xmrNipA3 mismatch: %+v", res.XmrNipA3)
	}
	if res.Published.Kind0 == nil || len(res.Published.Kind0.AcceptedBy) != 1 {
		t.Fatalf("expected kind0 accepted by 1 relay, got %+v", res.Published.Kind0)
	}
	if res.Published.Kind10133 == nil || len(res.Published.Kind10133.AcceptedBy) != 1 {
		t.Fatalf("expected kind10133 accepted by 1 relay, got %+v", res.Published.Kind10133)
	}

	evs := relay.events()
	if len(evs) != 2 {
		t.Fatalf("expected 2 published events, got %d", len(evs))
	}
	if evs[0].Kind != 0 || evs[1].Kind != nipA3Kind {
		t.Fatalf("expected kinds [0, 10133], got [%d, %d]", evs[0].Kind, evs[1].Kind)
	}
	if evs[1].Content != "" {
		t.Fatalf("kind:10133 content must be empty, got %q", evs[1].Content)
	}
	if len(evs[1].Tags) != 2 || evs[1].Tags[0][0] != "payto" || evs[1].Tags[0][1] != "monero" || evs[1].Tags[0][2] != testValidMoneroSubaddress {
		t.Fatalf("unexpected kind:10133 tags: %+v", evs[1].Tags)
	}
	if evs[1].Tags[1][0] != "payto" || evs[1].Tags[1][1] != "lightning" {
		t.Fatalf("existing lightning payto tag not preserved: %+v", evs[1].Tags)
	}

	// 2. Default --show text summary with auto-created keyfile
	t.Setenv("NF_NSEC", "")
	t.Setenv("OW_NSEC", "")
	keyPath := filepath.Join(t.TempDir(), "publisher.key")
	showArgs := cli.ParseArgs([]string{
		"--key-file", keyPath,
		"--relay", relay.url,
	})
	var showOut, showErr bytes.Buffer
	code, err = runProfileWithIO(showArgs, &showOut, &showErr)
	if err != nil || code != 0 {
		t.Fatalf("runProfileWithIO show failed: code=%d err=%v", code, err)
	}
	text := showOut.String()
	for _, want := range []string{"NostrFace Guardian Profile (current)", "npub1", "https://nostrface.co/p/npub1", "lud16:", "xmr:", "(created)"} {
		if !strings.Contains(text, want) {
			t.Fatalf("summary output missing %q:\n%s", want, text)
		}
	}
	info, err := os.Stat(keyPath)
	if err != nil {
		t.Fatalf("stat keyPath: %v", err)
	}
	if runtime.GOOS != "windows" && info.Mode().Perm() != 0o600 {
		t.Fatalf("expected keyfile mode 0600, got %o", info.Mode().Perm())
	}
}

func TestRunProfileValidationErrors(t *testing.T) {
	cases := []struct {
		name string
		argv []string
		want string
	}{
		{"bad lud16", []string{"--lud16", "bad-addr"}, "invalid Lightning address"},
		{"bad xmr", []string{"--xmr", "not-a-monero-addr"}, "invalid Monero mainnet address"},
		{"bad website", []string{"--website", "http://insecure.example"}, "--website must start with https://"},
		{"bad picture", []string{"--picture", "ftp://example.com/a.png"}, "--picture must start with https://"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			var out, errb bytes.Buffer
			_, err := runProfileWithIO(cli.ParseArgs(tc.argv), &out, &errb)
			if err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("err = %v, want substring %q", err, tc.want)
			}
		})
	}
}

func TestResolveProfileRelaysDefaultsIncludePurplePages(t *testing.T) {
	t.Setenv("NF_RELAYS", "")
	t.Setenv("OW_RELAYS", "")
	// Unset both env vars to test true defaults
	os.Unsetenv("NF_RELAYS")
	os.Unsetenv("OW_RELAYS")

	got := resolveProfileRelays(cli.ParseArgs(nil))
	hasNF := false
	hasPurple := false
	for _, r := range got {
		if r == "wss://relay.nostrface.co" {
			hasNF = true
		}
		if r == "wss://purplepag.es" {
			hasPurple = true
		}
	}
	if !hasNF || !hasPurple {
		t.Fatalf("expected NostrFace relays + wss://purplepag.es, got %v", got)
	}

	custom := resolveProfileRelays(cli.ParseArgs([]string{"--relays", "ws://a,ws://b,ws://a"}))
	if len(custom) != 2 || custom[0] != "ws://a" || custom[1] != "ws://b" {
		t.Fatalf("custom relays mismatch: %v", custom)
	}
}
