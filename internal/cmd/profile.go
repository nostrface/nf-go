package cmd

import (
	"bytes"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"regexp"
	"strings"
	"time"

	"github.com/nostrface/nf-go/internal/cli"
	"github.com/nostrface/nf-go/internal/nostr"
)

func init() {
	cli.Hooks["profile"] = runProfile
}

const (
	nipA3Kind        = 10133
	purplePagesRelay = "wss://purplepag.es"
	profileTimeoutMs = 6000
)

var (
	lud16Re  = regexp.MustCompile(`^[a-zA-Z0-9._+-]+@[a-zA-Z0-9.-]+\.[a-zA-Z]{2,}$`)
	base58Re = regexp.MustCompile(`^[123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz]+$`)
)

// isValidLud16 validates a Lightning Address (user@domain.tld).
func isValidLud16(addr string) bool {
	return lud16Re.MatchString(strings.TrimSpace(addr))
}

var moneroBase58Alphabet = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz"

func keccak256Sum(input []byte) [32]byte {
	rc := [24]uint64{
		0x0000000000000001, 0x0000000000008082, 0x800000000000808a, 0x8000000080008000,
		0x000000000000808b, 0x0000000080000001, 0x8000000080008081, 0x8000000000008009,
		0x000000000000008a, 0x0000000000000088, 0x0000000080008009, 0x000000008000000a,
		0x000000008000808b, 0x800000000000008b, 0x8000000000008089, 0x8000000000008003,
		0x8000000000008002, 0x8000000000000080, 0x000000000000800a, 0x800000008000000a,
		0x8000000080008081, 0x8000000000008080, 0x0000000080000001, 0x8000000080008008,
	}
	rotc := [24]uint{1, 3, 6, 10, 15, 21, 28, 36, 45, 55, 2, 14, 27, 41, 56, 8, 25, 43, 62, 18, 39, 61, 20, 44}
	piln := [24]int{10, 7, 11, 17, 18, 3, 5, 16, 8, 21, 24, 4, 15, 23, 19, 13, 12, 2, 20, 14, 22, 9, 6, 1}
	rotl := func(x uint64, s uint) uint64 { return (x << s) | (x >> (64 - s)) }

	const rate = 136
	var state [25]uint64
	padLen := rate - (len(input) % rate)
	padded := make([]byte, len(input)+padLen)
	copy(padded, input)
	padded[len(input)] ^= 0x01
	padded[len(padded)-1] ^= 0x80

	for off := 0; off < len(padded); off += rate {
		for i := 0; i < 17; i++ {
			var lane uint64
			for b := 0; b < 8; b++ {
				lane |= uint64(padded[off+i*8+b]) << (8 * b)
			}
			state[i] ^= lane
		}
		for r := 0; r < 24; r++ {
			var bc [5]uint64
			for x := 0; x < 5; x++ {
				bc[x] = state[x] ^ state[x+5] ^ state[x+10] ^ state[x+15] ^ state[x+20]
			}
			for x := 0; x < 5; x++ {
				t := bc[(x+4)%5] ^ rotl(bc[(x+1)%5], 1)
				for y := 0; y < 25; y += 5 {
					state[y+x] ^= t
				}
			}
			t := state[1]
			for i := 0; i < 24; i++ {
				j := piln[i]
				bc[0] = state[j]
				state[j] = rotl(t, rotc[i])
				t = bc[0]
			}
			for y := 0; y < 25; y += 5 {
				for x := 0; x < 5; x++ {
					bc[x] = state[y+x]
				}
				for x := 0; x < 5; x++ {
					state[y+x] ^= (^bc[(x+1)%5]) & bc[(x+2)%5]
				}
			}
			state[0] ^= rc[r]
		}
	}
	var out [32]byte
	for i := 0; i < 4; i++ {
		for b := 0; b < 8; b++ {
			out[i*8+b] = byte(state[i] >> (8 * b))
		}
	}
	return out
}

func decodeMoneroBase58(addr string) ([]byte, bool) {
	encodedSizes := [9]int{0, 2, 3, 5, 6, 7, 9, 10, 11}
	fullBlocks := len(addr) / 11
	remChars := len(addr) % 11
	remBytes := -1
	for idx, sz := range encodedSizes {
		if sz == remChars {
			remBytes = idx
			break
		}
	}
	if remBytes < 0 {
		return nil, false
	}
	out := make([]byte, fullBlocks*8+remBytes)
	outPos := 0
	decodeBlock := func(chunk string, byteLen int) bool {
		var hi, lo uint64
		for i := 0; i < len(chunk); i++ {
			d := strings.IndexByte(moneroBase58Alphabet, chunk[i])
			if d < 0 {
				return false
			}
			lo0 := lo & 0xffffffff
			lo1 := lo >> 32
			p0 := lo0*58 + uint64(d)
			p1 := lo1*58 + (p0 >> 32)
			newLo := (p1 << 32) | (p0 & 0xffffffff)
			newHi := hi*58 + (p1 >> 32)
			hi, lo = newHi, newLo
		}
		if hi != 0 {
			return false
		}
		if byteLen < 8 && lo >= (uint64(1)<<uint(byteLen*8)) {
			return false
		}
		for i := byteLen - 1; i >= 0; i-- {
			out[outPos+i] = byte(lo & 0xff)
			lo >>= 8
		}
		outPos += byteLen
		return true
	}
	for b := 0; b < fullBlocks; b++ {
		if !decodeBlock(addr[b*11:b*11+11], 8) {
			return nil, false
		}
	}
	if remChars > 0 && !decodeBlock(addr[fullBlocks*11:], remBytes) {
		return nil, false
	}
	return out, true
}

// isValidMoneroAddress validates a Monero mainnet address including Base58
// 11-char block decoding, network byte (18/42/19), and 4-byte Keccak-256 checksum.
func isValidMoneroAddress(addr string) bool {
	s := strings.TrimSpace(addr)
	if !isValidMoneroAddressShape(s) {
		return false
	}
	decoded, ok := decodeMoneroBase58(s)
	if !ok {
		return false
	}
	netByte := decoded[0]
	validNet := (len(decoded) == 69 && (netByte == 18 || netByte == 42)) ||
		(len(decoded) == 77 && netByte == 19)
	if !validNet {
		return false
	}
	split := len(decoded) - 4
	sum := keccak256Sum(decoded[:split])
	return decoded[split] == sum[0] &&
		decoded[split+1] == sum[1] &&
		decoded[split+2] == sum[2] &&
		decoded[split+3] == sum[3]
}

// isValidMoneroAddressShape validates a Monero mainnet address shape:
// 95-char standard/subaddress starting with '4' or '8', or 106-char integrated
// address starting with '4', using only base58 alphabet characters.
func isValidMoneroAddressShape(addr string) bool {
	s := strings.TrimSpace(addr)
	if !base58Re.MatchString(s) {
		return false
	}
	if len(s) == 95 && (strings.HasPrefix(s, "4") || strings.HasPrefix(s, "8")) {
		return true
	}
	if len(s) == 106 && strings.HasPrefix(s, "4") {
		return true
	}
	return false
}

type profilePatch struct {
	Name    *string
	About   *string
	Lud16   *string
	Xmr     *string
	Website *string
	Picture *string
}

// mergeKind0Metadata merges non-nil patch fields into an existing kind:0 JSON
// object while preserving untouched keys.
func mergeKind0Metadata(existingRaw string, patch profilePatch) map[string]any {
	base := map[string]any{}
	if strings.TrimSpace(existingRaw) != "" {
		var parsed map[string]any
		if err := json.Unmarshal([]byte(existingRaw), &parsed); err == nil && parsed != nil {
			base = parsed
		}
	}
	if patch.Name != nil {
		v := strings.TrimSpace(*patch.Name)
		base["name"] = v
		base["display_name"] = v
	}
	if patch.About != nil {
		base["about"] = strings.TrimSpace(*patch.About)
	}
	if patch.Lud16 != nil {
		base["lud16"] = strings.TrimSpace(*patch.Lud16)
	}
	if patch.Xmr != nil {
		base["monero"] = strings.TrimSpace(*patch.Xmr)
	}
	if patch.Website != nil {
		base["website"] = strings.TrimSpace(*patch.Website)
	}
	if patch.Picture != nil {
		base["picture"] = strings.TrimSpace(*patch.Picture)
	}
	return base
}

// buildNipA3Tags constructs canonical NIP-A3 (kind:10133) tags with
// ["payto", "monero", "<addr>"] first, preserving any other non-monero tags.
func buildNipA3Tags(existingTags [][]string, xmrAddress string) [][]string {
	out := [][]string{{"payto", "monero", strings.TrimSpace(xmrAddress)}}
	for _, t := range existingTags {
		if len(t) >= 2 && t[0] == "payto" {
			net := strings.ToLower(t[1])
			if net == "monero" || net == "xmr" {
				continue
			}
		}
		cp := make([]string, len(t))
		copy(cp, t)
		out = append(out, cp)
	}
	return out
}

func extractMoneroPayto(tags [][]string) string {
	for _, t := range tags {
		if len(t) >= 3 && t[0] == "payto" {
			net := strings.ToLower(t[1])
			if (net == "monero" || net == "xmr") && strings.TrimSpace(t[2]) != "" {
				return strings.TrimSpace(t[2])
			}
		}
	}
	return ""
}

type profilePublishSummary struct {
	EventID    string   `json:"eventId"`
	AcceptedBy []string `json:"acceptedBy"`
	RejectedBy []string `json:"rejectedBy"`
}

type profilePublished struct {
	Kind0     *profilePublishSummary `json:"kind0,omitempty"`
	Kind10133 *profilePublishSummary `json:"kind10133,omitempty"`
}

type profileOutput struct {
	OK         bool             `json:"ok"`
	Pubkey     string           `json:"pubkey"`
	Npub       string           `json:"npub"`
	ProfileURL string           `json:"profileUrl"`
	KeyPath    *string          `json:"keyPath"`
	KeyCreated bool             `json:"keyCreated"`
	Updated    bool             `json:"updated"`
	Metadata   map[string]any   `json:"metadata"`
	XmrNipA3   *string          `json:"xmrNipA3"`
	Published  profilePublished `json:"published"`
}

func optFlag(args *cli.ParsedArgs, name string) *string {
	vals := args.Flags[name]
	if len(vals) == 0 {
		return nil
	}
	v := vals[0]
	return &v
}

func resolveProfileRelays(args *cli.ParsedArgs) []string {
	if relays := cli.RelayList(args); len(relays) > 0 {
		return dedupeStrings(relays)
	}
	if _, ok := envWithFallbackOK("NF_RELAYS", "OW_RELAYS"); ok {
		return dedupeStrings(envRelays())
	}
	out := make([]string, 0, len(cli.DefaultCLIRelays)+1)
	out = append(out, cli.DefaultCLIRelays...)
	out = append(out, purplePagesRelay)
	return dedupeStrings(out)
}

func loadOrCreateProfileSecretKey(nsecFlag, nsecFileFlag, keyFileFlag string) (sk []byte, created bool, keyPath string, err error) {
	if strings.TrimSpace(keyFileFlag) != "" {
		if raw := strings.TrimSpace(nsecFlag); raw != "" {
			decoded, decErr := nostr.DecodeSecretKey(raw)
			if decErr != nil {
				return nil, false, "", fmt.Errorf("profile: invalid nsec: %w", decErr)
			}
			return decoded, false, "", nil
		}
		if rawFile := strings.TrimSpace(nsecFileFlag); rawFile != "" {
			rk, rerr := ResolveNsec("", rawFile)
			if rerr != nil {
				return nil, false, "", fmt.Errorf("profile: %w", rerr)
			}
			return rk.SecretKey, false, rk.Path, nil
		}
		if envVal := strings.TrimSpace(envNsec()); envVal != "" {
			decoded, decErr := nostr.DecodeSecretKey(envVal)
			if decErr != nil {
				return nil, false, "", fmt.Errorf("profile: invalid nsec: %w", decErr)
			}
			return decoded, false, "", nil
		}
		kp, err := resolvePublisherKeyPath(expandTilde(keyFileFlag))
		if err != nil {
			return nil, false, "", err
		}
		sk, created, err = loadOrCreatePublisherKey(kp)
		if err != nil {
			return nil, false, "", err
		}
		return sk, created, kp, nil
	}

	rk, err := ResolveNsec(nsecFlag, nsecFileFlag)
	if err != nil {
		return nil, false, "", fmt.Errorf("profile: %w", err)
	}
	if rk != nil {
		return rk.SecretKey, false, rk.Path, nil
	}
	p := savedKeyPath()
	gen, err := generateAndSaveKey(p)
	if err != nil {
		return nil, false, "", fmt.Errorf("profile: %w", err)
	}
	return gen.SecretKey, true, p, nil
}

func marshalCompactNoEscape(v any) (string, error) {
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)
	if err := enc.Encode(v); err != nil {
		return "", err
	}
	return strings.TrimRight(buf.String(), "\n"), nil
}

func nonNilSlice(s []string) []string {
	if s == nil {
		return []string{}
	}
	return s
}

func stringField(m map[string]any, key, fallback string) string {
	if v, ok := m[key]; ok && v != nil {
		if s, ok := v.(string); ok && strings.TrimSpace(s) != "" {
			return s
		}
	}
	return fallback
}

func shortEventID(id string) string {
	if len(id) > 16 {
		return id[:16]
	}
	return id
}

func runProfile(args *cli.ParsedArgs) (int, error) {
	return runProfileWithIO(args, os.Stdout, os.Stderr)
}

func runProfileWithIO(args *cli.ParsedArgs, stdout, _ io.Writer) (int, error) {
	show := cli.HasFlag(args, "show")
	jsonOut := cli.HasFlag(args, "json")

	patch := profilePatch{
		Name:    optFlag(args, "name"),
		About:   optFlag(args, "about"),
		Lud16:   optFlag(args, "lud16"),
		Xmr:     optFlag(args, "xmr"),
		Website: optFlag(args, "website"),
		Picture: optFlag(args, "picture"),
	}
	if patch.Xmr == nil {
		patch.Xmr = optFlag(args, "monero")
	}

	if patch.Lud16 != nil && !isValidLud16(*patch.Lud16) {
		return 0, fmt.Errorf("profile: invalid Lightning address --lud16 %q (expected user@domain)", *patch.Lud16)
	}
	if patch.Xmr != nil && !isValidMoneroAddress(*patch.Xmr) {
		return 0, fmt.Errorf("profile: invalid Monero mainnet address --xmr (expected checksum-valid 95-char 4.../8... or 106-char 4... base58)")
	}
	if patch.Website != nil && !strings.HasPrefix(strings.TrimSpace(*patch.Website), "https://") {
		return 0, fmt.Errorf("profile: --website must start with https://")
	}
	if patch.Picture != nil && !strings.HasPrefix(strings.TrimSpace(*patch.Picture), "https://") {
		return 0, fmt.Errorf("profile: --picture must start with https://")
	}

	sk, created, keyPath, err := loadOrCreateProfileSecretKey(cli.Flag(args, "nsec"), cli.Flag(args, "nsec-file"), cli.Flag(args, "key-file"))
	if err != nil {
		return 0, err
	}
	pkBytes, err := nostr.PublicKey(sk)
	if err != nil {
		return 0, fmt.Errorf("profile: derive public key: %w", err)
	}
	pubkeyHex := strings.ToLower(hex.EncodeToString(pkBytes))
	npub, err := nostr.EncodePublicKey(pkBytes)
	if err != nil {
		return 0, fmt.Errorf("profile: encode npub: %w", err)
	}

	relays := resolveProfileRelays(args)
	pool := nostr.NewRelayPool(relays, profileTimeoutMs)
	defer pool.Close()

	var latestK0 *nostr.Event
	var latestA3 *nostr.Event

	if connErr := pool.Connect(); connErr == nil {
		events, qErr := pool.Query(map[string]any{
			"kinds":   []int{0, nipA3Kind},
			"authors": []string{pubkeyHex},
			"limit":   8,
		})
		if qErr == nil {
			for _, ev := range events {
				if !strings.EqualFold(ev.Pubkey, pubkeyHex) {
					continue
				}
				if ev.Kind == 0 && (latestK0 == nil || ev.CreatedAt > latestK0.CreatedAt) {
					latestK0 = ev
				}
				if ev.Kind == nipA3Kind && (latestA3 == nil || ev.CreatedAt > latestA3.CreatedAt) {
					latestA3 = ev
				}
			}
		}
	}

	hasMutations := !show && (patch.Name != nil ||
		patch.About != nil ||
		patch.Lud16 != nil ||
		patch.Xmr != nil ||
		patch.Website != nil ||
		patch.Picture != nil)

	existingK0Raw := ""
	if latestK0 != nil {
		existingK0Raw = latestK0.Content
	}
	var existingA3Tags [][]string
	if latestA3 != nil {
		existingA3Tags = latestA3.Tags
	}

	metadata := mergeKind0Metadata(existingK0Raw, profilePatch{})
	xmrNipA3 := extractMoneroPayto(existingA3Tags)
	published := profilePublished{}

	if hasMutations {
		metadata = mergeKind0Metadata(existingK0Raw, patch)
		content, err := marshalCompactNoEscape(metadata)
		if err != nil {
			return 0, fmt.Errorf("profile: marshal kind:0 metadata: %w", err)
		}
		k0Event, err := nostr.SignEvent(nostr.EventTemplate{
			Kind:      0,
			CreatedAt: time.Now().Unix(),
			Tags:      [][]string{},
			Content:   content,
		}, pubkeyHex, sk)
		if err != nil {
			return 0, fmt.Errorf("profile: sign kind:0 event: %w", err)
		}
		k0Pub, err := pool.Publish(k0Event)
		if err != nil {
			return 0, fmt.Errorf("profile: publish kind:0 event: %w", err)
		}
		published.Kind0 = &profilePublishSummary{
			EventID:    k0Event.ID,
			AcceptedBy: nonNilSlice(k0Pub.AcceptedBy),
			RejectedBy: nonNilSlice(k0Pub.RejectedBy),
		}

		if patch.Xmr != nil {
			xmrNipA3 = strings.TrimSpace(*patch.Xmr)
			a3Event, err := nostr.SignEvent(nostr.EventTemplate{
				Kind:      nipA3Kind,
				CreatedAt: time.Now().Unix(),
				Tags:      buildNipA3Tags(existingA3Tags, xmrNipA3),
				Content:   "",
			}, pubkeyHex, sk)
			if err != nil {
				return 0, fmt.Errorf("profile: sign kind:10133 event: %w", err)
			}
			a3Pub, err := pool.Publish(a3Event)
			if err != nil {
				return 0, fmt.Errorf("profile: publish kind:10133 event: %w", err)
			}
			published.Kind10133 = &profilePublishSummary{
				EventID:    a3Event.ID,
				AcceptedBy: nonNilSlice(a3Pub.AcceptedBy),
				RejectedBy: nonNilSlice(a3Pub.RejectedBy),
			}
		}
	}

	var keyPathPtr *string
	if keyPath != "" {
		kp := keyPath
		keyPathPtr = &kp
	}
	var xmrPtr *string
	if xmrNipA3 != "" {
		x := xmrNipA3
		xmrPtr = &x
	}

	out := profileOutput{
		OK:         true,
		Pubkey:     pubkeyHex,
		Npub:       npub,
		ProfileURL: "https://nostrface.co/p/" + npub,
		KeyPath:    keyPathPtr,
		KeyCreated: created,
		Updated:    hasMutations,
		Metadata:   metadata,
		XmrNipA3:   xmrPtr,
		Published:  published,
	}

	if jsonOut {
		return 0, writeJSON(stdout, out)
	}

	status := "current"
	if out.Updated {
		status = "updated"
	}
	nameStr := stringField(out.Metadata, "name", "(unset)")
	lud16Str := stringField(out.Metadata, "lud16", "(unset)")
	xmrStr := "(unset)"
	if out.XmrNipA3 != nil && *out.XmrNipA3 != "" {
		xmrStr = *out.XmrNipA3
	} else if m := stringField(out.Metadata, "monero", ""); m != "" {
		xmrStr = m
	}

	lines := []string{
		fmt.Sprintf("NostrFace Guardian Profile (%s)", status),
		fmt.Sprintf("  npub:     %s", out.Npub),
		fmt.Sprintf("  card:     %s", out.ProfileURL),
		fmt.Sprintf("  name:     %s", nameStr),
		fmt.Sprintf("  lud16:    %s  (Lightning NIP-57 Zaps)", lud16Str),
		fmt.Sprintf("  xmr:      %s  (Monero NKIP-0002 Xaps)", xmrStr),
	}
	if out.KeyPath != nil && *out.KeyPath != "" {
		suffix := ""
		if out.KeyCreated {
			suffix = " (created)"
		}
		lines = append(lines, fmt.Sprintf("  keyfile:  %s%s", *out.KeyPath, suffix))
	}
	if out.Published.Kind0 != nil {
		lines = append(lines, fmt.Sprintf("  kind:0:   %s… (%d relays)", shortEventID(out.Published.Kind0.EventID), len(out.Published.Kind0.AcceptedBy)))
	}
	if out.Published.Kind10133 != nil {
		lines = append(lines, fmt.Sprintf("  kind:10133: %s… (%d relays, NIP-A3)", shortEventID(out.Published.Kind10133.EventID), len(out.Published.Kind10133.AcceptedBy)))
	}
	_, err = fmt.Fprintf(stdout, "%s\n", strings.Join(lines, "\n"))
	return 0, err
}
