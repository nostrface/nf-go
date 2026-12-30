package cmd

import (
	"encoding/hex"
	"fmt"
	"os"
	"strings"
	"time"

	"github.com/nostrface/nf-go/internal/cli"
	"github.com/nostrface/nf-go/internal/nostr"
)

// Social event kinds (apps/cli/src/social.ts).
const (
	commentKind    = 2004
	seedStatusKind = 2005
	reportKind     = 1984 // NIP-56
)

var reportTypes = map[string]bool{
	"spam": true, "scam": true, "mislabeled": true, "malware": true, "other": true,
}

func init() {
	cli.Hooks["comment"] = runComment
	cli.Hooks["seed-status"] = runSeedStatus
	cli.Hooks["report"] = runReport
}

// socialOutput is the shared social.ts SocialRunResult shape.
type socialOutput struct {
	OK           bool         `json:"ok"`
	Kind         int          `json:"kind"`
	ModelID      string       `json:"modelId"`
	ModelEventID string       `json:"modelEventId"`
	InfoHash     string       `json:"infoHash"`
	Event        *nostr.Event `json:"event"`
	Publish      any          `json:"publish"`
}

// resolveSocialModel resolves the latest kind-2003 event for modelID
// (social.ts resolveModelEvent).
func resolveSocialModel(a *cli.ParsedArgs) (*nostr.ParsedModelEvent, string, error) {
	modelID := ""
	if len(a.Positional) > 0 {
		modelID = a.Positional[0]
	}
	if modelID == "" {
		return nil, "", fmt.Errorf("usage: <modelId> is required")
	}
	relays := resolveRelays(a)
	if len(relays) == 0 {
		return nil, "", fmt.Errorf("no relays configured (use --relay or --relays)")
	}
	selected, _, err := resolveModelEvent(relays, modelID, "", nil)
	if err != nil {
		return nil, "", err
	}
	if selected == nil {
		return nil, "", fmt.Errorf("no kind-2003 event found for %s on the configured relays", modelID)
	}
	return selected, modelID, nil
}

func signSocialEvent(kind int, tags [][]string, content, nsec string) (*nostr.Event, error) {
	secret, err := nostr.DecodeSecretKey(nsec)
	if err != nil {
		return nil, err
	}
	pub, err := nostr.PublicKey(secret)
	if err != nil {
		return nil, err
	}
	pubHex := strings.ToLower(hex.EncodeToString(pub))
	return nostr.SignEvent(nostr.EventTemplate{
		Kind:      kind,
		CreatedAt: time.Now().Unix(),
		Tags:      tags,
		Content:   content,
	}, pubHex, secret)
}

func publishSocialEvent(event *nostr.Event, relays []string) (any, error) {
	if len(relays) == 0 {
		return publishSkipped{Skipped: true}, nil
	}
	pool := nostr.NewRelayPool(relays, nostr.DefaultTimeoutMs)
	if err := pool.Connect(); err != nil {
		return nil, err
	}
	defer pool.Close()
	res, err := pool.Publish(event)
	if err != nil {
		return nil, err
	}
	return res, nil
}

// runComment implements `ow comment <modelId> --content ...`: kind-2004
// comment on the kind-2003 model event (social.ts runComment).
func runComment(a *cli.ParsedArgs) (int, error) {
	model, modelID, err := resolveSocialModel(a)
	if err != nil {
		return 0, err
	}
	content := cli.Flag(a, "content")
	if strings.TrimSpace(content) == "" {
		return 0, fmt.Errorf("comment: --content is required")
	}
	rk, err := RequireSigningKey(a, "comment", true)
	if err != nil {
		return 0, err
	}
	event, err := signSocialEvent(commentKind, [][]string{
		{"e", model.Event.ID}, // root = the kind-2003 model event
		{"a", "2003:" + model.Event.Pubkey + ":" + modelID, ""},
		{"p", model.Event.Pubkey},
		{"d", modelID},
	}, content, rk.Nsec)
	if err != nil {
		return 0, err
	}
	pub, err := publishSocialEvent(event, resolveRelays(a))
	if err != nil {
		return 0, err
	}
	return 0, writeJSON(os.Stdout, socialOutput{
		OK: true, Kind: commentKind, ModelID: model.ModelID,
		ModelEventID: model.Event.ID, InfoHash: model.InfoHashHex,
		Event: event, Publish: pub,
	})
}

// runSeedStatus implements `nf seed-status <modelId> [--slice s00]...`: kind-2005 seeding
// status (social.ts runSeedStatus).
func runSeedStatus(a *cli.ParsedArgs) (int, error) {
	model, modelID, err := resolveSocialModel(a)
	if err != nil {
		return 0, err
	}
	rk, err := RequireSigningKey(a, "seed-status", true)
	if err != nil {
		return 0, err
	}
	seeding := true
	if cli.Flag(a, "seeding") == "false" {
		seeding = false
	}
	if cli.HasFlag(a, "no-seeding") {
		seeding = false
	}
	var sliceIDs []string
	seenSlices := map[string]bool{}
	for _, raw := range cli.FlagAll(a, "slice") {
		norm, ok := nostr.NormalizeSliceID(raw)
		if !ok || seenSlices[norm] {
			continue
		}
		seenSlices[norm] = true
		sliceIDs = append(sliceIDs, norm)
	}
	content := cli.Flag(a, "content")
	if !cli.HasFlag(a, "content") {
		if seeding {
			if len(sliceIDs) > 0 {
				content = "seeding slices " + strings.Join(sliceIDs, ",")
			} else {
				content = "seeding"
			}
		} else {
			content = "stopped"
		}
	}
	tags := [][]string{
		{"x", model.InfoHashHex},
		{"t", modelID},
		{"e", model.Event.ID},
	}
	for _, sid := range sliceIDs {
		tags = append(tags, []string{"slice", sid})
	}
	event, err := signSocialEvent(seedStatusKind, tags, content, rk.Nsec)
	if err != nil {
		return 0, err
	}
	pub, err := publishSocialEvent(event, resolveRelays(a))
	if err != nil {
		return 0, err
	}
	return 0, writeJSON(os.Stdout, socialOutput{
		OK: true, Kind: seedStatusKind, ModelID: model.ModelID,
		ModelEventID: model.Event.ID, InfoHash: model.InfoHashHex,
		Event: event, Publish: pub,
	})
}

// runReport implements `ow report <modelId> --type ...`: NIP-56 kind-1984
// report (social.ts runReport).
func runReport(a *cli.ParsedArgs) (int, error) {
	reportType := strings.ToLower(cli.Flag(a, "type"))
	if !reportTypes[reportType] {
		return 0, fmt.Errorf("report: --type must be one of spam|scam|mislabeled|malware|other (got %q)", cli.Flag(a, "type"))
	}
	model, modelID, err := resolveSocialModel(a)
	if err != nil {
		return 0, err
	}
	rk, err := RequireSigningKey(a, "report", true)
	if err != nil {
		return 0, err
	}
	content := cli.Flag(a, "content")
	if !cli.HasFlag(a, "content") {
		content = reportType
	}
	event, err := signSocialEvent(reportKind, [][]string{
		{"e", model.Event.ID},
		{"p", model.Event.Pubkey}, // reported user
		{"x", model.InfoHashHex},
		{"t", modelID},
		{"l", reportType},
	}, content, rk.Nsec)
	if err != nil {
		return 0, err
	}
	pub, err := publishSocialEvent(event, resolveRelays(a))
	if err != nil {
		return 0, err
	}
	return 0, writeJSON(os.Stdout, socialOutput{
		OK: true, Kind: reportKind, ModelID: model.ModelID,
		ModelEventID: model.Event.ID, InfoHash: model.InfoHashHex,
		Event: event, Publish: pub,
	})
}
