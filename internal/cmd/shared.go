package cmd

import (
	"crypto/sha1"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"

	"github.com/nostrface/nf-go/internal/bt"
	"github.com/nostrface/nf-go/internal/cli"
	"github.com/nostrface/nf-go/internal/nostr"
)

// ---------------------------------------------------------------------------
// JSON output helpers
// ---------------------------------------------------------------------------

// writeJSON prints one pretty-printed JSON object plus a newline
// (JSON.stringify(x, null, 2) + "\n" per the TS CLI).
func writeJSON(w io.Writer, v any) error {
	b, err := json.MarshalIndent(v, "", "  ")
	if err != nil {
		return err
	}
	_, err = fmt.Fprintf(w, "%s\n", b)
	return err
}

// writeJSONCompact prints one compact JSON object plus a newline
// (JSON.stringify(x) + "\n"), matching the TS error/not-found paths.
func writeJSONCompact(w io.Writer, v any) error {
	b, err := json.Marshal(v)
	if err != nil {
		return err
	}
	_, err = fmt.Fprintf(w, "%s\n", b)
	return err
}

type jsonError struct {
	OK    bool   `json:"ok"`
	Error string `json:"error"`
}

// ---------------------------------------------------------------------------
// Environment helpers (unexported in internal/cli; re-implemented per
// apps/cli/src/cli.ts envNsec/envRelays/trustedAuthors).
// ---------------------------------------------------------------------------

func envNsec() string {
	return envWithFallback("NF_NSEC", "OW_NSEC")
}

// envRelays returns NF_RELAYS ?? OW_RELAYS parsed as a comma-separated list,
// or the default relay list when neither is set.
func envRelays() []string {
	raw, ok := envWithFallbackOK("NF_RELAYS", "OW_RELAYS")
	if !ok {
		return append([]string{}, cli.DefaultCLIRelays...)
	}
	out := []string{}
	for _, s := range strings.Split(raw, ",") {
		trimmed := strings.TrimSpace(s)
		if trimmed != "" {
			out = append(out, trimmed)
		}
	}
	return out
}

// resolveRelays merges --relay/--relays flags, falling back to the env.
func resolveRelays(a *cli.ParsedArgs) []string {
	relays := cli.RelayList(a)
	if len(relays) == 0 {
		relays = envRelays()
	}
	return relays
}

// trustedAuthors mirrors cli.ts trustedAuthors: --author values plus
// NF_TRUSTED_AUTHORS ?? OW_TRUSTED_AUTHORS split on commas. (raw values;
// normalization happens in selectModelEvent.)
func trustedAuthors(a *cli.ParsedArgs) []string {
	out := append([]string{}, cli.FlagAll(a, "author")...)
	raw, _ := envWithFallbackOK("NF_TRUSTED_AUTHORS", "OW_TRUSTED_AUTHORS")
	for _, x := range strings.Split(raw, ",") {
		trimmed := strings.TrimSpace(x)
		if trimmed != "" {
			out = append(out, trimmed)
		}
	}
	return out
}

func envWithFallback(names ...string) string {
	v, _ := envWithFallbackOK(names...)
	return v
}

func envWithFallbackOK(names ...string) (string, bool) {
	for _, name := range names {
		if v, ok := os.LookupEnv(name); ok {
			return v, true
		}
	}
	return "", false
}

// userHomeDir resolves the current user's home directory across Unix and
// Windows, honoring HOME (including test overrides via t.Setenv("HOME", ...))
// and USERPROFILE before falling back to os.UserHomeDir().
func userHomeDir() string {
	if h := strings.TrimSpace(os.Getenv("HOME")); h != "" {
		return h
	}
	if h := strings.TrimSpace(os.Getenv("USERPROFILE")); h != "" {
		return h
	}
	if h, err := os.UserHomeDir(); err == nil && strings.TrimSpace(h) != "" {
		return h
	}
	return ""
}

// nostrfaceConfigDir resolves the nostrface configuration directory:
// NF_CONFIG_DIR -> $XDG_CONFIG_HOME/nostrface -> <home>/.config/nostrface ->
// os.UserConfigDir()/nostrface -> os.TempDir()/nostrface (never CWD-relative).
func nostrfaceConfigDir() string {
	if cfgDir := strings.TrimSpace(os.Getenv("NF_CONFIG_DIR")); cfgDir != "" {
		return cfgDir
	}
	if xdg := strings.TrimSpace(os.Getenv("XDG_CONFIG_HOME")); xdg != "" {
		return filepath.Join(xdg, "nostrface")
	}
	if home := userHomeDir(); home != "" {
		return filepath.Join(home, ".config", "nostrface")
	}
	if dir, err := os.UserConfigDir(); err == nil && strings.TrimSpace(dir) != "" {
		return filepath.Join(dir, "nostrface")
	}
	return filepath.Join(os.TempDir(), "nostrface")
}

// expandTilde expands a leading "~", "~/...", or "~\..." using userHomeDir().
func expandTilde(p string) string {
	if p == "~" {
		if h := userHomeDir(); h != "" {
			return h
		}
		return p
	}
	if strings.HasPrefix(p, "~/") || strings.HasPrefix(p, `~\`) {
		if h := userHomeDir(); h != "" {
			return filepath.Join(h, p[2:])
		}
	}
	return p
}

// ---------------------------------------------------------------------------
// Trackers (packages/core/src/trackers.ts)
// ---------------------------------------------------------------------------

var defaultTrackers = []string{
	"udp://tracker.nostrface.co:6969/announce",
	"udp://tracker.opentrackr.org:1337/announce",
	"udp://open.stealth.si:80/announce",
	"udp://tracker.torrent.eu.org:451/announce",
	"udp://exodus.desync.com:6969/announce",
}

// resolveTrackers: explicit trackers first, then the defaults (unless
// disabled); de-duplicated, order-preserving, blank entries dropped.
func resolveTrackers(explicit []string, noDefault bool) []string {
	var out []string
	seen := map[string]bool{}
	add := func(t string) {
		s := strings.TrimSpace(t)
		if s == "" || seen[s] {
			return
		}
		seen[s] = true
		out = append(out, s)
	}
	for _, t := range explicit {
		add(t)
	}
	if !noDefault {
		for _, t := range defaultTrackers {
			add(t)
		}
	}
	return out
}

// ---------------------------------------------------------------------------
// Relay queries
// ---------------------------------------------------------------------------

// queryModelEvents connects to the relay pool, runs one REQ filter and
// returns the signature-verified parsed kind-2003 events.
func queryModelEvents(relays []string, filter map[string]any) ([]*nostr.ParsedModelEvent, error) {
	pool := nostr.NewRelayPool(relays, nostr.DefaultTimeoutMs)
	if err := pool.Connect(); err != nil {
		return nil, err
	}
	defer pool.Close()
	events, err := pool.Query(filter)
	if err != nil {
		return nil, err
	}
	out := make([]*nostr.ParsedModelEvent, 0, len(events))
	for _, ev := range events {
		parsed, perr := nostr.ParseModelEvent(ev)
		if perr != nil {
			continue // TS: parseModelEvent returns null → skipped
		}
		out = append(out, parsed)
	}
	return out, nil
}

// A tag-only claim must not suppress discovery of valid legacy events.
func queryOAPEvents(relays []string, target string) ([]*nostr.ParsedModelEvent, error) {
	direct, err := queryModelEvents(relays, map[string]any{"kinds": []int{nostr.ModelEventKind}, "#i": []string{target}})
	if err != nil {
		return nil, err
	}
	for _, e := range direct {
		if e.OAPContentID == target {
			return direct, nil
		}
	}
	return queryModelEvents(relays, map[string]any{"kinds": []int{nostr.ModelEventKind}, "limit": 1000})
}

// resolveModelEvent queries relays for kind-2003 events of modelID (or an
// OAP v0.5 content ID `oap:tree:...` / `oap:blob:...`) and picks one
// honouring revision/authors (download.ts resolveModelEvent).
func resolveModelEvent(relays []string, modelID, revision string, authors []string) (*nostr.ParsedModelEvent, []string, error) {
	targetLower := strings.ToLower(strings.TrimSpace(modelID))
	var (
		events []*nostr.ParsedModelEvent
		err    error
	)
	if nostr.IsValidOAPContentID(targetLower) {
		events, err = queryOAPEvents(relays, targetLower)
		if err != nil {
			return nil, nil, err
		}
	} else {
		events, err = queryModelEvents(relays, map[string]any{
			"kinds": []int{nostr.ModelEventKind},
			"#d":    []string{modelID},
		})
		if err != nil {
			return nil, nil, err
		}
	}
	return selectModelEvent(events, modelID, revision, authors)
}

// OfficialNostrFacePubkey is the verified _@nostrface.co indexer pubkey.
// When no explicit --author allowlist is provided, events from the official
// publisher take priority over unknown pubkeys so untrusted keys cannot
// hijack indexed models with a newer timestamp.
const OfficialNostrFacePubkey = "abab7fb1838a7aa61cedb1398107651aba219b79c5835eb0c70b58a676d46742"

// selectModelEvent picks the best parsed event for modelID honouring
// revision/authors and preferring the official NostrFace publisher when no
// explicit allowlist is set.
func selectModelEvent(parsed []*nostr.ParsedModelEvent, modelID, revision string, authors []string) (*nostr.ParsedModelEvent, []string, error) {
	var authorSet map[string]bool
	if len(authors) > 0 {
		authorSet = map[string]bool{}
		for _, a := range authors {
			h, err := normalizePubkey(a)
			if err != nil {
				return nil, nil, err
			}
			authorSet[h] = true
		}
	}
	wantOAP := strings.ToLower(strings.TrimSpace(modelID))
	byOAP := nostr.IsValidOAPContentID(wantOAP)
	var candidates []*nostr.ParsedModelEvent
	revSeen := map[string]bool{}
	var revisions []string
	for _, p := range parsed {
		if byOAP {
			if !strings.EqualFold(p.OAPContentID, wantOAP) {
				continue
			}
		} else if p.ModelID != modelID {
			continue
		}
		if authorSet != nil && !authorSet[strings.ToLower(p.Event.Pubkey)] {
			continue
		}
		candidates = append(candidates, p)
		if p.Revision != "" && !revSeen[p.Revision] {
			revSeen[p.Revision] = true
			revisions = append(revisions, p.Revision)
		}
	}
	var selected *nostr.ParsedModelEvent
	for _, p := range candidates {
		if revision != "" && !revisionMatches(p.Revision, revision) {
			continue
		}
		if selected == nil {
			selected = p
			continue
		}
		if authorSet == nil {
			pTrusted := strings.EqualFold(p.Event.Pubkey, OfficialNostrFacePubkey)
			sTrusted := strings.EqualFold(selected.Event.Pubkey, OfficialNostrFacePubkey)
			if pTrusted != sTrusted {
				if pTrusted {
					selected = p
				}
				continue
			}
		}
		if p.Event.CreatedAt > selected.Event.CreatedAt {
			selected = p
		}
	}
	return selected, revisions, nil
}

func revisionMatches(eventRev, wanted string) bool {
	if eventRev == "" {
		return false
	}
	a := strings.ToLower(eventRev)
	b := strings.ToLower(wanted)
	return a == b || (len(b) >= 7 && strings.HasPrefix(a, b))
}

// normalizePubkey converts npub or 64-hex to lowercase hex (download.ts).
var hex64Re = regexp.MustCompile(`^[0-9a-fA-F]{64}$`)

func normalizePubkey(p string) (string, error) {
	s := strings.TrimSpace(p)
	if hex64Re.MatchString(s) {
		return strings.ToLower(s), nil
	}
	if strings.HasPrefix(s, "npub1") {
		b, err := nostr.DecodePublicKey(s)
		if err == nil {
			return strings.ToLower(hex.EncodeToString(b)), nil
		}
	}
	return "", fmt.Errorf("invalid author pubkey %q (expected npub1... or 64-hex)", p)
}

// ---------------------------------------------------------------------------
// Magnet (apps/cli/src/magnet.ts magnetForEvent)
// ---------------------------------------------------------------------------

var v1HexRe = regexp.MustCompile(`^[0-9a-fA-F]{40}$`)
var v2HexRe = regexp.MustCompile(`^[0-9a-fA-F]{64}$`)

func v1InfoHash(hexStr string) string {
	x := strings.ToLower(hexStr)
	if v1HexRe.MatchString(x) {
		return x
	}
	return ""
}

// magnetForEvent builds the CLI magnet: v1 + v2 exact topics, the event's
// trackers and BEP-19 web seeds only (flat seeds are event-only).
func magnetForEvent(p *nostr.ParsedModelEvent) string {
	v1 := v1InfoHash(p.InfoHashHex)
	v2 := p.InfoHashV2
	if v2 == "" {
		x := strings.ToLower(p.InfoHashHex)
		if v2HexRe.MatchString(x) {
			v2 = x
		}
	}
	entries := p.WebSeedEntries
	if len(entries) == 0 {
		entries = make([]nostr.WebSeed, 0, len(p.WebSeeds))
		for _, u := range p.WebSeeds {
			entries = append(entries, nostr.WebSeed{URL: u})
		}
	}
	var bep19 []string
	for _, w := range entries {
		if !w.Flat {
			bep19 = append(bep19, w.URL)
		}
	}
	magnet, err := bt.CreateMagnet(bt.MagnetOptions{
		InfoHashV1: v1,
		InfoHashV2: v2,
		Name:       p.ModelID,
		Trackers:   p.Trackers,
		WebSeeds:   bep19,
		Length:     p.TotalSize,
	})
	if err != nil {
		return ""
	}
	return magnet
}

// ---------------------------------------------------------------------------
// Directory walking (publish.ts walkFiles)
// ---------------------------------------------------------------------------

type dirEntry struct {
	rel  string
	size int64
}

var skipDirs = map[string]bool{
	".git":               true,
	".cache/huggingface": true,
}

func walkFiles(root string) ([]dirEntry, error) {
	var out []dirEntry
	rootName := filepath.Base(root)
	var walk func(abs, rel string) error
	walk = func(abs, rel string) error {
		ents, err := os.ReadDir(abs)
		if err != nil {
			return err
		}
		for _, ent := range ents {
			childRel := ent.Name()
			if rel != "" {
				childRel = rel + "/" + ent.Name()
			}
			childAbs := filepath.Join(abs, ent.Name())
			if ent.IsDir() {
				if skipDirs[childRel] || nostr.ShouldExcludeOAPPath(childRel) {
					continue
				}
				if err := walk(childAbs, childRel); err != nil {
					return err
				}
				continue
			}
			if nostr.ShouldExcludeOAPPath(childRel) ||
				strings.EqualFold(ent.Name(), "thumbs.db") ||
				strings.EqualFold(ent.Name(), "desktop.ini") {
				continue
			}
			st, err := os.Stat(childAbs) // follows symlinks, like TS stat()
			if err != nil {
				continue // broken symlink: skip
			}
			if !st.Mode().IsRegular() {
				continue
			}
			if childRel == rootName+".torrent" ||
				strings.HasSuffix(childRel, ".torrent.part") ||
				strings.HasSuffix(childRel, ".part") {
				continue
			}
			out = append(out, dirEntry{rel: childRel, size: st.Size()})
		}
		return nil
	}
	if err := walk(root, ""); err != nil {
		return nil, err
	}
	sort.Slice(out, func(i, j int) bool { return out[i].rel < out[j].rel })
	return out, nil
}

// gitBlobOid computes sha1("blob <size>\0" + content), streamed.
func gitBlobOid(absPath string, size int64) (string, error) {
	f, err := os.Open(absPath)
	if err != nil {
		return "", err
	}
	defer f.Close()
	h := sha1.New()
	fmt.Fprintf(h, "blob %d\x00", size)
	if _, err := io.Copy(h, f); err != nil {
		return "", err
	}
	return hex.EncodeToString(h.Sum(nil)), nil
}
