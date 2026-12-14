package bt

import (
	"errors"
	"fmt"
	"net/url"
	"regexp"
	"strings"
)

// BtmhSHA256Prefix is the multihash prefix for sha2-256 (code 0x12) with a
// 32-byte digest (0x20).
const BtmhSHA256Prefix = "1220"

var v1HexRe = regexp.MustCompile(`^[0-9a-f]{40}$`)
var v2HexRe = regexp.MustCompile(`^[0-9a-f]{64}$`)
var schemeRe = regexp.MustCompile(`^[a-zA-Z][a-zA-Z0-9+.\-]*://`)

// MagnetOptions configures magnet URI creation. At least one of the hashes is
// required.
type MagnetOptions struct {
	// InfoHashV1 is the v1 infohash (40 hex chars).
	InfoHashV1 string
	// InfoHashV2 is the v2 infohash (64 hex chars, without the 1220 prefix).
	InfoHashV2 string
	Name       string
	Trackers   []string
	WebSeeds   []string
	// Length is the exact total length (xl); use -1 to omit.
	Length int64
}

// CreateMagnet builds a magnet URI with raw (non-percent-encoded) `xt`
// topics, mirroring packages/core/src/magnet-uri.ts.
func CreateMagnet(opts MagnetOptions) (string, error) {
	v1 := strings.ToLower(opts.InfoHashV1)
	v2 := strings.ToLower(opts.InfoHashV2)
	if v1 == "" && v2 == "" {
		return "", errors.New("createMagnet: invalid v1 infohash (none given)")
	}
	if v1 != "" && !v1HexRe.MatchString(v1) {
		return "", fmt.Errorf("createMagnet: invalid v1 infohash %q", opts.InfoHashV1)
	}
	if v2 != "" && !v2HexRe.MatchString(v2) {
		return "", fmt.Errorf("createMagnet: invalid v2 infohash %q", opts.InfoHashV2)
	}
	var parts []string
	if v1 != "" {
		parts = append(parts, "xt=urn:btih:"+v1)
	}
	if v2 != "" {
		parts = append(parts, "xt=urn:btmh:"+BtmhSHA256Prefix+v2)
	}
	if opts.Name != "" {
		parts = append(parts, "dn="+encodeURIComponent(opts.Name))
	}
	for _, tr := range opts.Trackers {
		parts = append(parts, "tr="+encodeURIComponent(tr))
	}
	for _, ws := range opts.WebSeeds {
		parts = append(parts, "ws="+encodeURIComponent(ws))
	}
	if opts.Length >= 0 {
		parts = append(parts, fmt.Sprintf("xl=%d", opts.Length))
	}
	return "magnet:?" + strings.Join(parts, "&"), nil
}

// ParsedMagnet is the result of parsing a magnet URI. Empty strings mean the
// field is absent; HasLength guards Length.
type ParsedMagnet struct {
	InfoHashV1 string
	InfoHashV2 string
	Name       string
	Trackers   []string
	WebSeeds   []string
	Length     int64
	HasLength  bool
}

// ParseMagnet parses a magnet URI.
func ParseMagnet(uri string) (*ParsedMagnet, error) {
	const prefix = "magnet:?"
	if !strings.HasPrefix(uri, prefix) {
		return nil, errors.New("parseMagnet: not a magnet URI")
	}
	values, err := url.ParseQuery(uri[len(prefix):])
	if err != nil {
		return nil, fmt.Errorf("parseMagnet: %w", err)
	}
	xts := values["xt"]
	if len(xts) == 0 {
		return nil, errors.New("parseMagnet: missing xt")
	}

	var infoHashV1, infoHashV2 string
	for _, xt := range xts {
		if strings.HasPrefix(xt, "urn:btih:") {
			hexStr := xt[len("urn:btih:"):]
			if !regexp.MustCompile(`^[0-9a-fA-F]{40}$`).MatchString(hexStr) {
				return nil, errors.New("parseMagnet: invalid infohash (expected 40 hex chars)")
			}
			if infoHashV1 == "" {
				infoHashV1 = strings.ToLower(hexStr)
			}
		} else if strings.HasPrefix(xt, "urn:btmh:") {
			mh := strings.ToLower(xt[len("urn:btmh:"):])
			if !strings.HasPrefix(mh, BtmhSHA256Prefix) || !v2HexRe.MatchString(mh[4:]) {
				return nil, errors.New("parseMagnet: invalid v2 infohash (expected urn:btmh:1220<64 hex>)")
			}
			if infoHashV2 == "" {
				infoHashV2 = mh[4:]
			}
		}
	}
	if infoHashV1 == "" && infoHashV2 == "" {
		return nil, fmt.Errorf("parseMagnet: unsupported xt %q (expected urn:btih or urn:btmh)", xts[0])
	}

	// `ws`: one per seed (standard), or the legacy comma-joined single value.
	var webSeeds []string
	for _, raw := range values["ws"] {
		pieces := strings.Split(raw, ",")
		legacyJoined := len(pieces) > 1 && allMatchScheme(pieces)
		if legacyJoined {
			for _, p := range pieces {
				if p != "" {
					webSeeds = append(webSeeds, p)
				}
			}
		} else if raw != "" {
			webSeeds = append(webSeeds, raw)
		}
	}

	out := &ParsedMagnet{
		InfoHashV1: infoHashV1,
		InfoHashV2: infoHashV2,
		Trackers:   values["tr"],
		WebSeeds:   webSeeds,
	}
	if dn := values.Get("dn"); dn != "" {
		out.Name = dn
	}
	if xl := values.Get("xl"); xl != "" {
		var n int64
		if _, err := fmt.Sscanf(xl, "%d", &n); err == nil {
			out.Length = n
			out.HasLength = true
		}
	}
	return out, nil
}

func allMatchScheme(pieces []string) bool {
	for _, p := range pieces {
		if !schemeRe.MatchString(p) {
			return false
		}
	}
	return true
}

// encodeURIComponent mirrors JS encodeURIComponent (keeps A-Z a-z 0-9 - _ . ! ~ * ' ( )).
func encodeURIComponent(s string) string {
	const keep = "-_.!~*'()"
	var b strings.Builder
	for i := 0; i < len(s); i++ {
		c := s[i]
		if (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') ||
			strings.ContainsRune(keep, rune(c)) {
			b.WriteByte(c)
		} else {
			fmt.Fprintf(&b, "%%%02X", c)
		}
	}
	return b.String()
}
