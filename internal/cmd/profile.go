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

func loadOrCreateProfileSecretKey(nsecFlag, keyFileFlag string) (sk []byte, created bool, keyPath string, err error) {
	rawNsec := strings.TrimSpace(nsecFlag)
	if rawNsec == "" {
		rawNsec = strings.TrimSpace(os.Getenv("NF_NSEC"))
	}
	if rawNsec == "" {
		rawNsec = strings.TrimSpace(os.Getenv("OW_NSEC"))
	}
	if rawNsec != "" {
		decoded, decErr := nostr.DecodeSecretKey(rawNsec)
		if decErr != nil {
			return nil, false, "", fmt.Errorf("profile: invalid nsec: %w", decErr)
		}
		return decoded, false, "", nil
	}
	kp, err := resolvePublisherKeyPath(keyFileFlag)
	if err != nil {
		return nil, false, "", err
	}
	sk, created, err = loadOrCreatePublisherKey(kp)
	if err != nil {
		return nil, false, "", err
	}
	return sk, created, kp, nil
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
	if patch.Xmr != nil && !isValidMoneroAddressShape(*patch.Xmr) {
		return 0, fmt.Errorf("profile: invalid Monero mainnet address --xmr (expected 95-char 4.../8... or 106-char 4... base58)")
	}
	if patch.Website != nil && !strings.HasPrefix(strings.TrimSpace(*patch.Website), "https://") {
		return 0, fmt.Errorf("profile: --website must start with https://")
	}
	if patch.Picture != nil && !strings.HasPrefix(strings.TrimSpace(*patch.Picture), "https://") {
		return 0, fmt.Errorf("profile: --picture must start with https://")
	}

	sk, created, keyPath, err := loadOrCreateProfileSecretKey(cli.Flag(args, "nsec"), cli.Flag(args, "key-file"))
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
