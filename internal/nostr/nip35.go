package nostr

import (
	"encoding/hex"
	"errors"
	"fmt"
	"net/url"
	"regexp"
	"strconv"
	"strings"
	"time"
)

// NIP-35 (kind 2003) model/dataset publish events, mirroring
// packages/core/src/nip35.ts.
//
// Tag layout (PRD §5.1 + P2P slice extensions; all additive):
//
//	["title", title]                 human title (NIP-35)
//	["t", title]                     legacy title, emitted alongside `title`
//	["d", modelId]                   org/name identifier (HuggingFace-style)
//	["x", infoHashHex]               BitTorrent v1 infohash
//	["i", "btmh:1220<v2hex>"]         BitTorrent v2 infohash (multihash)
//	["tracker", url]                  repeatable, NIP-35 trackers
//	["type", "model" | "dataset"]    missing ⇒ model
//	["revision", commitSha]          upstream pin (e.g. HF commit)
//	["upstream", url]                 e.g. https://huggingface.co/<id>
//	["format", fmt]                  repeatable: gguf, safetensors, parquet…
//	["size", totalBytes]             total payload size
//	["license", license]             e.g. apache-2.0, mit
//	["architecture", arch]           e.g. llama
//	["quantization", quant]          e.g. Q4_K_M, fp16
//	["params", paramCount]           e.g. 70B
//	["file", name, size, piecesRoot?] repeatable; 4th = v2 pieces root hex
//	["sha256", name, hex]            repeatable, official SHA-256 per file
//	["webseed", url, "flat"?]        repeatable web seeds; "flat" ⇒ file URL
//	                                   is base + path (HF resolve layout)
//	["ipfs", cid]                    optional repeatable IPFS root directory CID
//	                                   (e.g. 6529-ai pins) for SHA-256-verified fallback
//	["category", cat]                repeatable
//	["seeders", n] ["leechers", n]   optional self-reported swarm stats

// ModelEventKind is the NIP-35 model/dataset event kind.
const ModelEventKind = 2003

// DefaultIPFSGateways are public IPFS HTTP gateways used as SHA-256-verified
// fallbacks when P2P and Hugging Face WebSeeds are unreachable.
var DefaultIPFSGateways = []string{
	"https://ipfs.orbitor.dev/ipfs/",
	"https://ipfs.filebase.io/ipfs/",
	"https://dweb.link/ipfs/",
}

var (
	ipfsCIDv0Re = regexp.MustCompile(`^Qm[1-9A-HJ-NP-Za-km-z]{44}$`)
	ipfsCIDv1Re = regexp.MustCompile(`(?i)^(?:bafy|bafk|k51)[a-z0-9]{20,}$`)
)

// IsValidIPFSCID reports whether raw is a syntactically valid CIDv0 or CIDv1.
func IsValidIPFSCID(raw string) bool {
	s := strings.TrimSpace(raw)
	return ipfsCIDv0Re.MatchString(s) || ipfsCIDv1Re.MatchString(s)
}

func encodeURIComponent(s string) string {
	const unreserved = "-_.!~*'()"
	var b strings.Builder
	for i := 0; i < len(s); i++ {
		c := s[i]
		if (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') ||
			strings.IndexByte(unreserved, c) >= 0 {
			b.WriteByte(c)
		} else {
			fmt.Fprintf(&b, "%%%02X", c)
		}
	}
	return b.String()
}

// IPFSGatewayURLs builds flat HTTP gateway URLs for an IPFS directory CID
// (and optional relative path), mirroring packages/core/src/nip35.ts.
func IPFSGatewayURLs(cid, relPath string, gateways []string) []string {
	clean := strings.TrimSpace(cid)
	if !IsValidIPFSCID(clean) {
		return nil
	}
	if len(gateways) == 0 {
		gateways = DefaultIPFSGateways
	}
	var suffix string
	if relPath != "" {
		rawParts := strings.Split(relPath, "/")
		parts := make([]string, 0, len(rawParts))
		for _, p := range rawParts {
			if p != "" {
				parts = append(parts, encodeURIComponent(p))
			}
		}
		suffix = strings.Join(parts, "/")
	}
	out := make([]string, 0, len(gateways))
	for _, gw := range gateways {
		base := gw
		if !strings.HasSuffix(base, "/") {
			base += "/"
		}
		if suffix != "" {
			out = append(out, base+clean+"/"+suffix)
		} else {
			out = append(out, base+clean+"/")
		}
	}
	return out
}

// ModelType distinguishes models from datasets.
type ModelType string

// Model types accepted by NIP-35.
const (
	ModelTypeModel   ModelType = "model"
	ModelTypeDataset ModelType = "dataset"
)

var compactedTree = regexp.MustCompile("(?i)\\b[0-9]+\\s+total\\s+files;\\s+[0-9]+\\s+inline\\s+entries\\b")

var modelTypes = map[ModelType]bool{ModelTypeModel: true, ModelTypeDataset: true}

// ModelFile describes one file in the published payload.
type ModelFile struct {
	Name string
	Size int64
	// SHA256 is the official SHA-256 (hex), when published.
	SHA256 string
	// PiecesRoot is the BEP-52 v2 pieces root (hex), when the torrent is v2/hybrid.
	PiecesRoot string
}

// ModelPublishInput is the input to CreateModelEvent; mirrors the TS
// ModelPublishInput interface.
type ModelPublishInput struct {
	Title       string
	ModelID     string // org/model, e.g. "meta-llama/Llama-3-70B"
	InfoHashHex string
	// InfoHashV2Hex is the v2 infohash (64 hex) for hybrid/v2 torrents.
	InfoHashV2Hex string
	// Type defaults to "model"; always emitted explicitly.
	Type ModelType
	// Revision is the upstream commit (e.g. HF `sha`) the bytes are pinned to.
	Revision string
	// Upstream is the upstream page, e.g. https://huggingface.co/<id>
	Upstream string
	// Formats are file formats (see detectFormats in the TS source).
	Formats []string
	// TotalSize is the total payload bytes (nil ⇒ omitted).
	TotalSize            *int64
	Trackers             []string
	License              string
	Architecture         string
	Quantization         string
	Params               string
	BaseModel            string
	Files                []ModelFile
	WebSeeds             []string // BEP-19 web seeds (`["webseed", url]`)
	FlatWebSeeds         []string // flat web seeds (`["webseed", url, "flat"]`)
	IPFSCIDs             []string // optional IPFS root directory CIDs (`["ipfs", cid]`)
	Categories           []string
	Description          string
	OAPContentID         string // explicit OAP v0.5 content ID override (e.g. compacted files)
	SuppressOAPContentID bool   // omit ["i", "oap:..."] even when files carry SHA256
	Seeders              *int64 // reported swarm stats, optional
	Leechers             *int64
	CreatedAt            *int64 // override created_at (seconds) for deterministic tests
}

const MaxFutureSkewSec = 600

var (
	infoHashRe       = regexp.MustCompile(`^[0-9a-f]{40,64}$`)
	strictInfoHashRe = regexp.MustCompile(`^[0-9a-f]{40}([0-9a-f]{24})?$`)
	hex64Re2         = regexp.MustCompile(`^[0-9a-f]{64}$`)
	safeRevisionRe   = regexp.MustCompile(`^[0-9a-f]{40}$|^[A-Za-z0-9._-]{1,64}$`)
)

// BuildModelTags constructs the NIP-35 tag array in the exact order used by
// the TypeScript client (buildModelTags).
func BuildModelTags(input ModelPublishInput) ([][]string, error) {
	infoHashHex := strings.ToLower(input.InfoHashHex)
	if !infoHashRe.MatchString(infoHashHex) {
		return nil, fmt.Errorf("buildModelTags: invalid infohash %q", input.InfoHashHex)
	}
	if input.Type != "" && !modelTypes[input.Type] {
		return nil, fmt.Errorf("buildModelTags: invalid type %q (model|dataset)", input.Type)
	}
	tags := [][]string{
		{"title", input.Title},
		{"t", input.Title}, // legacy title (one release), see header
		{"d", input.ModelID},
		{"x", infoHashHex},
	}
	if input.InfoHashV2Hex != "" {
		v2 := strings.ToLower(input.InfoHashV2Hex)
		if !hex64Re2.MatchString(v2) {
			return nil, fmt.Errorf("buildModelTags: invalid v2 infohash %q", input.InfoHashV2Hex)
		}
		tags = append(tags, []string{"i", "btmh:1220" + v2})
	}
	if !input.SuppressOAPContentID {
		var size int64
		for _, f := range input.Files {
			if f.Size < 0 || f.Size > (1<<53-1)-size {
				return nil, errors.New("invalid file tree size")
			}
			size += f.Size
		}
		var computed string
		if (input.TotalSize == nil || *input.TotalSize == size) && !compactedTree.MatchString(input.Description) {
			computed = ComputeOAPTreeSHA256(input.Files)
		}
		oapID := strings.ToLower(strings.TrimSpace(input.OAPContentID))
		if oapID != "" {
			if !IsValidOAPContentID(oapID) || (computed != "" && oapID != computed) {
				return nil, fmt.Errorf("buildModelTags: invalid OAP content ID %q", input.OAPContentID)
			}
		} else {
			oapID = computed
		}
		if oapID != "" {
			tags = append(tags, []string{"i", oapID})
		}
	}
	if input.Type != "" {
		tags = append(tags, []string{"type", string(input.Type)})
	} else {
		tags = append(tags, []string{"type", "model"})
	}
	if input.Revision != "" {
		tags = append(tags, []string{"revision", input.Revision})
	}
	if input.Upstream != "" {
		tags = append(tags, []string{"upstream", input.Upstream})
	}
	for _, f := range input.Formats {
		tags = append(tags, []string{"format", f})
	}
	if input.TotalSize != nil {
		if *input.TotalSize < 0 {
			return nil, errors.New("buildModelTags: totalSize must be a non-negative integer")
		}
		tags = append(tags, []string{"size", strconv.FormatInt(*input.TotalSize, 10)})
	}
	for _, tr := range input.Trackers {
		tags = append(tags, []string{"tracker", tr})
	}
	if input.License != "" {
		tags = append(tags, []string{"license", input.License})
	}
	if input.Architecture != "" {
		tags = append(tags, []string{"architecture", input.Architecture})
	}
	if input.Quantization != "" {
		tags = append(tags, []string{"quantization", input.Quantization})
	}
	if input.Params != "" {
		tags = append(tags, []string{"params", input.Params})
	}
	if input.BaseModel != "" {
		tags = append(tags, []string{"base_model", input.BaseModel})
	}
	for _, f := range input.Files {
		ft := []string{"file", f.Name, strconv.FormatInt(f.Size, 10)}
		if f.PiecesRoot != "" {
			pr := strings.ToLower(f.PiecesRoot)
			if !hex64Re2.MatchString(pr) {
				return nil, fmt.Errorf("buildModelTags: invalid pieces root for %q", f.Name)
			}
			ft = append(ft, pr)
		}
		tags = append(tags, ft)
		if f.SHA256 != "" {
			tags = append(tags, []string{"sha256", f.Name, strings.ToLower(f.SHA256)})
		}
	}
	for _, ws := range input.WebSeeds {
		tags = append(tags, []string{"webseed", ws})
	}
	for _, ws := range input.FlatWebSeeds {
		tags = append(tags, []string{"webseed", ws, "flat"})
	}
	seenIPFS := map[string]bool{}
	for _, rawCID := range input.IPFSCIDs {
		cid := strings.TrimSpace(rawCID)
		if cid == "" || !IsValidIPFSCID(cid) {
			return nil, fmt.Errorf("buildModelTags: invalid IPFS CID %q", rawCID)
		}
		if !seenIPFS[cid] {
			seenIPFS[cid] = true
			tags = append(tags, []string{"ipfs", cid})
		}
	}
	for _, c := range input.Categories {
		tags = append(tags, []string{"category", c})
	}
	if input.Seeders != nil {
		tags = append(tags, []string{"seeders", strconv.FormatInt(*input.Seeders, 10)})
	}
	if input.Leechers != nil {
		tags = append(tags, []string{"leechers", strconv.FormatInt(*input.Leechers, 10)})
	}
	return tags, nil
}

// CreateModelEvent builds and signs a kind-2003 NIP-35 model event.
func CreateModelEvent(input ModelPublishInput, secretKey []byte) (*Event, error) {
	pubkey, err := PublicKey(secretKey)
	if err != nil {
		return nil, err
	}
	pubkeyHex := strings.ToLower(hex.EncodeToString(pubkey))
	tags, err := BuildModelTags(input)
	if err != nil {
		return nil, err
	}
	createdAt := time.Now().Unix()
	if input.CreatedAt != nil {
		createdAt = *input.CreatedAt
	}
	return SignEvent(EventTemplate{
		Kind:      ModelEventKind,
		CreatedAt: createdAt,
		Tags:      tags,
		Content:   input.Description,
	}, pubkeyHex, secretKey)
}

// ParsedModelFile is a file entry extracted from a parsed event.
type ParsedModelFile struct {
	Name       string
	Size       int64
	SHA256     string
	PiecesRoot string
}

// WebSeed is a web seed with its URL semantics.
type WebSeed struct {
	URL  string
	Flat bool
}

// ParsedModelEvent is the structured view of a verified kind-2003 event.
type ParsedModelEvent struct {
	Event               *Event
	Title               string
	ModelID             string
	InfoHashHex         string
	InfoHashV2          string // v2 infohash (64 hex) from `["i", "btmh:1220…"]`
	ClaimedOAPContentID string // Unconfirmed publisher tag, never used for lookups.
	OAPContentID        string // OAP v0.5 content ID (`oap:tree:sha256:<hex>`) derived from complete file metadata
	Type                ModelType
	Revision            string
	Upstream            string
	Formats             []string // de-duplicated, lowercase
	TotalSize           int64    // `size` tag when valid, else the sum of file sizes
	Trackers            []string
	License             string
	Architecture        string
	Quantization        string
	Params              string
	BaseModel           string
	Files               []ParsedModelFile
	WebSeeds            []string // every web seed URL (flat and BEP-19), in tag order
	WebSeedEntries      []WebSeed
	IPFSCIDs            []string // optional IPFS root directory CIDs from `["ipfs", "<cid>"]` tags
	Categories          []string
	Description         string
}

// ErrInvalidModelEvent is returned by ParseModelEvent for wrong kind, bad
// signature, or missing required tags (the TS parser returns null there).
var ErrInvalidModelEvent = errors.New("invalid model event")

// ParseModelEvent verifies the signature (strict, PRD §6) and extracts
// structured fields. It returns ErrInvalidModelEvent for wrong kind, bad
// signature, or missing title/d/x tags.
func ParseModelEvent(ev *Event) (*ParsedModelEvent, error) {
	if ev == nil || ev.Kind != ModelEventKind {
		return nil, ErrInvalidModelEvent
	}
	if ev.CreatedAt > time.Now().Unix()+MaxFutureSkewSec {
		return nil, ErrInvalidModelEvent
	}
	if !VerifyEvent(ev) {
		return nil, ErrInvalidModelEvent
	}
	byTag := func(name string) [][]string {
		var out [][]string
		for _, t := range ev.Tags {
			if len(t) > 0 && t[0] == name {
				out = append(out, t)
			}
		}
		return out
	}
	first := func(name string) string {
		tags := byTag(name)
		if len(tags) == 0 || len(tags[0]) < 2 || tags[0][1] == "" {
			return ""
		}
		return tags[0][1]
	}
	// NIP-35 `title` wins; legacy events carry the title in `t`
	title := first("title")
	if title == "" {
		title = first("t")
	}
	var ofType, ofRepoID, ofSubset, ofRevision string
	if ofTags := byTag("openface_repo"); len(ofTags) > 0 {
		t := ofTags[0]
		ofType = strings.ToLower(strings.TrimSpace(tagAt(t, 1)))
		ofRepoID = strings.TrimSpace(tagAt(t, 2))
		ofSubset = strings.TrimSpace(tagAt(t, 3))
		ofRevision = strings.TrimSpace(tagAt(t, 4))
	}
	modelID := first("d")
	if ofRepoID != "" {
		if ofSubset != "" {
			modelID = ofRepoID + "--" + ofSubset
		} else {
			modelID = ofRepoID
		}
	}

	var infoHashV2 string
	var oapContentID string
	for _, t := range byTag("i") {
		v := strings.ToLower(tagAt(t, 1))
		if infoHashV2 == "" && strings.HasPrefix(v, "btmh:1220") && hex64Re2.MatchString(v[9:]) {
			infoHashV2 = v[9:]
		} else if oapContentID == "" && IsValidOAPContentID(v) {
			oapContentID = v
		}
	}
	if infoHashV2 == "" {
		for _, t := range byTag("btmh") {
			v := strings.ToLower(tagAt(t, 1))
			if strings.HasPrefix(v, "1220") && hex64Re2.MatchString(v[4:]) {
				infoHashV2 = v[4:]
				break
			}
		}
	}

	infoHashHex := strings.ToLower(first("x"))
	if infoHashHex == "" {
		infoHashHex = infoHashV2
	}
	if title == "" || modelID == "" || infoHashHex == "" {
		return nil, ErrInvalidModelEvent
	}
	if !IsSafeModelID(modelID) {
		return nil, ErrInvalidModelEvent
	}
	if !strictInfoHashRe.MatchString(infoHashHex) {
		return nil, ErrInvalidModelEvent
	}
	revision := first("revision")
	if revision == "" {
		revision = ofRevision
	}
	if revision != "" && (!safeRevisionRe.MatchString(revision) || revision == "." || revision == ".." || strings.Contains(revision, "..")) {
		return nil, ErrInvalidModelEvent
	}

	sha256ByName := map[string]string{}
	for _, t := range byTag("sha256") {
		if len(t) >= 3 && t[1] != "" && t[2] != "" {
			h := strings.ToLower(t[2])
			if hex64Re2.MatchString(h) {
				sha256ByName[t[1]] = h
			}
		}
	}
	var files []ParsedModelFile
	for _, t := range byTag("file") {
		name := ""
		if len(t) >= 2 {
			name = t[1]
		}
		rawSize := tagAt(t, 2)
		var size int64
		if rawSize != "" {
			parsedSize, serr := strconv.ParseInt(rawSize, 10, 64)
			if serr != nil || parsedSize < 0 {
				return nil, ErrInvalidModelEvent
			}
			size = parsedSize
		}
		f := ParsedModelFile{Name: name, Size: size}
		if sha, ok := sha256ByName[name]; ok {
			f.SHA256 = sha
		} else if inlineSha := strings.ToLower(tagAt(t, 4)); inlineSha != "" && hex64Re2.MatchString(inlineSha) {
			f.SHA256 = inlineSha
		}
		pr := strings.ToLower(tagAt(t, 3))
		if pr != "" && hex64Re2.MatchString(pr) {
			f.PiecesRoot = pr
		}
		files = append(files, f)
	}

	modelType := ModelTypeModel
	if first("type") == "dataset" || (first("type") == "" && ofType == "dataset") {
		modelType = ModelTypeDataset
	}

	var filesTotalSize int64
	for _, f := range files {
		if f.Size > (1<<53-1)-filesTotalSize {
			return nil, ErrInvalidModelEvent
		}
		filesTotalSize += f.Size
	}
	sizeTag := first("size")
	hasExplicitSize := sizeTag != "" && isDigits(sizeTag)
	var totalSize int64
	if hasExplicitSize {
		var err error
		totalSize, err = strconv.ParseInt(sizeTag, 10, 54)
		if err != nil {
			return nil, ErrInvalidModelEvent
		}
	} else {
		totalSize = filesTotalSize
	}
	claimed := oapContentID
	oapContentID = ""
	if filesTotalSize == totalSize && !compactedTree.MatchString(ev.Content) {
		oapContentID = ComputeOAPTreeSHA256FromParsed(files)
	}

	if claimed == oapContentID {
		claimed = ""
	}
	isFlatHFResolveURL := func(u string) bool {
		lower := strings.TrimRight(strings.ToLower(u), "/")
		if !strings.HasPrefix(lower, "https://huggingface.co/") {
			return false
		}
		rest := strings.TrimPrefix(lower, "https://huggingface.co/")
		rest = strings.TrimPrefix(rest, "datasets/")
		segs := strings.Split(rest, "/")
		return len(segs) == 4 && segs[2] == "resolve" && segs[0] != "" && segs[1] != "" && segs[3] != ""
	}

	var webSeedEntries []WebSeed
	for _, t := range byTag("webseed") {
		url := tagAt(t, 1)
		if url == "" {
			continue
		}
		webSeedEntries = append(webSeedEntries, WebSeed{
			URL:  url,
			Flat: tagAt(t, 2) == "flat" || isFlatHFResolveURL(url),
		})
	}
	var webSeeds []string
	for _, w := range webSeedEntries {
		webSeeds = append(webSeeds, w.URL)
	}

	seenIPFS := map[string]bool{}
	var ipfsCIDs []string
	for _, t := range byTag("ipfs") {
		cid := strings.TrimSpace(tagAt(t, 1))
		if cid != "" && IsValidIPFSCID(cid) && !seenIPFS[cid] {
			seenIPFS[cid] = true
			ipfsCIDs = append(ipfsCIDs, cid)
		}
	}

	// de-duplicated lowercase formats
	seenFormat := map[string]bool{}
	var formats []string
	for _, t := range byTag("format") {
		f := strings.ToLower(tagAt(t, 1))
		if f != "" && !seenFormat[f] {
			seenFormat[f] = true
			formats = append(formats, f)
		}
	}
	// de-duplicated trackers
	seenTracker := map[string]bool{}
	var trackers []string
	for _, t := range byTag("tracker") {
		tr := tagAt(t, 1)
		if tr != "" && !seenTracker[tr] {
			seenTracker[tr] = true
			trackers = append(trackers, tr)
		}
	}
	var categories []string
	for _, t := range byTag("category") {
		if c := tagAt(t, 1); c != "" {
			categories = append(categories, c)
		}
	}

	out := &ParsedModelEvent{
		Event:               ev,
		Title:               title,
		ModelID:             modelID,
		InfoHashHex:         strings.ToLower(infoHashHex),
		InfoHashV2:          infoHashV2,
		OAPContentID:        oapContentID,
		ClaimedOAPContentID: claimed,
		Type:                modelType,
		Revision:            revision,
		Upstream:            SanitizeUpstreamURL(first("upstream")),
		Formats:             formats,
		TotalSize:           totalSize,
		Trackers:            trackers,
		License:             first("license"),
		Architecture:        first("architecture"),
		Quantization:        first("quantization"),
		Params:              first("params"),
		BaseModel:           first("base_model"),
		Files:               files,
		WebSeeds:            webSeeds,
		WebSeedEntries:      webSeedEntries,
		IPFSCIDs:            ipfsCIDs,
		Categories:          categories,
		Description:         ev.Content,
	}
	return out, nil
}

func tagAt(t []string, i int) string {
	if i < len(t) {
		return t[i]
	}
	return ""
}

func isDigits(s string) bool {
	if s == "" {
		return false
	}
	for i := 0; i < len(s); i++ {
		if s[i] < '0' || s[i] > '9' {
			return false
		}
	}
	return true
}

// IsSafeModelID validates a kind:2003 d / modelId tag against path traversal
// and control characters.
func IsSafeModelID(raw string) bool {
	if raw == "" || len(raw) > 256 || strings.TrimSpace(raw) == "" {
		return false
	}
	if strings.HasPrefix(raw, "/") || strings.HasSuffix(raw, "/") || strings.Contains(raw, "\\") {
		return false
	}
	for i := 0; i < len(raw); i++ {
		if raw[i] < 0x20 || raw[i] == 0x7f {
			return false
		}
	}
	for _, seg := range strings.Split(raw, "/") {
		if seg == "" || seg == "." || seg == ".." {
			return false
		}
	}
	return true
}

// SanitizeUpstreamURL strips invalid or path-traversal upstream URLs while
// preserving clean http(s) URLs without embedded credentials.
func SanitizeUpstreamURL(raw string) string {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" || len(trimmed) > 2048 || strings.Contains(trimmed, "\\") {
		return ""
	}
	for i := 0; i < len(trimmed); i++ {
		if trimmed[i] < 0x20 || trimmed[i] == 0x7f {
			return ""
		}
	}
	lower := strings.ToLower(trimmed)
	var afterScheme string
	switch {
	case strings.HasPrefix(lower, "https://"):
		afterScheme = trimmed[len("https://"):]
	case strings.HasPrefix(lower, "http://"):
		afterScheme = trimmed[len("http://"):]
	default:
		return ""
	}
	var authority, pathPart string
	if idx := strings.IndexByte(afterScheme, '/'); idx != -1 {
		authority = afterScheme[:idx]
		pathPart = afterScheme[idx:]
	} else {
		authority = afterScheme
		if q := strings.IndexAny(authority, "?#"); q != -1 {
			authority = authority[:q]
		}
	}
	if authority == "" || strings.Contains(authority, "@") {
		return ""
	}
	if pathPart != "" {
		if q := strings.IndexAny(pathPart, "?#"); q != -1 {
			pathPart = pathPart[:q]
		}
		for _, seg := range strings.Split(pathPart, "/") {
			decoded, err := url.PathUnescape(seg)
			if err != nil {
				return ""
			}
			if decoded == "." || decoded == ".." || strings.Contains(decoded, "/") || strings.Contains(decoded, "\\") {
				return ""
			}
		}
	}
	return trimmed
}
