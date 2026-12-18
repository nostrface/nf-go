package nostr

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"unicode/utf8"
)

const (
	// OAPVersion is the supported Open Archive Protocol specification version.
	OAPVersion = "0.5"
	// OAPManifestEventKind is the oap.nostr@1.0 regular append-only catalog record kind
	// (NIP-01 regular range 1000..9999 so standard relays never overwrite per-pubkey across models).
	OAPManifestEventKind = 3420
	// OAPLegacyManifestEventKind is the historical OAP v0.5 catalog kind accepted by relays.
	OAPLegacyManifestEventKind = 13420
	// OAPLocationEventKind is the oap.nostr@1.0 addressable location heartbeat kind.
	OAPLocationEventKind = 33420

	oapLeafDomainPrefix = "OAP-TREE-LEAF-v0.5\x00"
	oapNodeDomainPrefix = "OAP-TREE-NODE-v0.5\x00"
)

var (
	oapContentIDRe = regexp.MustCompile(`^oap:(?:tree|blob):(?:blake3|sha256|sha3-256):[0-9a-f]{64}$`)

	oapExcludedDirNames = map[string]bool{
		".git":         true,
		".pad":         true,
		".huggingface": true,
		".cache":       true,
		"__pycache__":  true,
	}

	oapExcludedExactFiles = map[string]bool{
		".DS_Store":   true,
		"Thumbs.db":   true,
		"desktop.ini": true,
		".env":        true,
	}

	oapExcludedFileSuffixes = []string{
		".lock",
		".tmp",
		".part",
		".partial",
		".aria2",
		".crdownload",
	}
)

// IsValidOAPContentID reports whether id is a valid OAP v0.5 content identifier.
func IsValidOAPContentID(id string) bool {
	return oapContentIDRe.MatchString(id)
}

// ShouldExcludeOAPPath checks whether a relative POSIX path is excluded under
// OAP Core v0.5 §4.4 / Canonical Packing Standard v1.1. Note that
// ".gitattributes" is explicitly preserved.
func ShouldExcludeOAPPath(relPath string) bool {
	parts := strings.Split(relPath, "/")
	for i := 0; i < len(parts)-1; i++ {
		if oapExcludedDirNames[parts[i]] {
			return true
		}
	}
	base := parts[len(parts)-1]
	if base == ".gitattributes" {
		return false
	}
	if oapExcludedDirNames[base] || oapExcludedExactFiles[base] {
		return true
	}
	if strings.HasPrefix(base, ".env.") {
		return true
	}
	for _, suffix := range oapExcludedFileSuffixes {
		if strings.HasSuffix(base, suffix) {
			return true
		}
	}
	return false
}

// IsValidOAPRelativePath validates OAP Core v0.5 §4.4 path invariants with
// zero Unicode normalization.
func IsValidOAPRelativePath(relPath string) bool {
	if relPath == "" || !utf8.ValidString(relPath) {
		return false
	}
	if strings.IndexByte(relPath, 0x00) >= 0 || strings.IndexByte(relPath, '\\') >= 0 {
		return false
	}
	if relPath[0] == '/' || relPath[len(relPath)-1] == '/' {
		return false
	}
	for _, seg := range strings.Split(relPath, "/") {
		if seg == "" || seg == "." || seg == ".." {
			return false
		}
	}
	return true
}

// CompareOAPPathsComponentWise compares two relative `/` paths component by
// component using raw unsigned UTF-8 byte order ("a/b" sorts BEFORE "a.txt").
func CompareOAPPathsComponentWise(a, b string) int {
	if a == b {
		return 0
	}
	for {
		var segA, restA string
		if idx := strings.IndexByte(a, '/'); idx >= 0 {
			segA, restA = a[:idx], a[idx+1:]
		} else {
			segA, restA = a, ""
		}

		var segB, restB string
		if idx := strings.IndexByte(b, '/'); idx >= 0 {
			segB, restB = b[:idx], b[idx+1:]
		} else {
			segB, restB = b, ""
		}

		if cmp := bytes.Compare([]byte(segA), []byte(segB)); cmp != 0 {
			return cmp
		}
		if restA == "" && restB == "" {
			return 0
		}
		if restA == "" {
			return -1
		}
		if restB == "" {
			return 1
		}
		a, b = restA, restB
	}
}

type oapNormalizedEntry struct {
	path   string
	size   uint64
	digest [32]byte
}

// ComputeOAPTreeSHA256 computes the deterministic OAP v0.5
// "oap:tree:sha256:<64-lowercase-hex>" binary Merkle root (promoting odd
// trailing nodes unchanged) over ModelFile entries. Returns "" if zero eligible
// files remain, if any eligible file lacks a 64-hex SHA256, or if any path is
// invalid or duplicated.
func ComputeOAPTreeSHA256(files []ModelFile) string {
	entries := make([]oapNormalizedEntry, 0, len(files))
	for _, f := range files {
		if !IsValidOAPRelativePath(f.Name) {
			return ""
		}
		if ShouldExcludeOAPPath(f.Name) {
			continue
		}
		if f.Size < 0 {
			return ""
		}
		sha := strings.ToLower(f.SHA256)
		if !hex64Re2.MatchString(sha) {
			return ""
		}
		raw, err := hex.DecodeString(sha)
		if err != nil || len(raw) != 32 {
			return ""
		}
		var d [32]byte
		copy(d[:], raw)
		entries = append(entries, oapNormalizedEntry{
			path:   f.Name,
			size:   uint64(f.Size),
			digest: d,
		})
	}
	return computeOAPTreeFromNormalized(entries)
}

// ComputeOAPTreeSHA256FromParsed computes the OAP v0.5 SHA-256 tree ID over
// ParsedModelFile entries.
func ComputeOAPTreeSHA256FromParsed(files []ParsedModelFile) string {
	mf := make([]ModelFile, len(files))
	for i, f := range files {
		mf[i] = ModelFile{
			Name:       f.Name,
			Size:       f.Size,
			SHA256:     f.SHA256,
			PiecesRoot: f.PiecesRoot,
		}
	}
	return ComputeOAPTreeSHA256(mf)
}

func computeOAPTreeFromNormalized(entries []oapNormalizedEntry) string {
	if len(entries) == 0 {
		return ""
	}
	sort.Slice(entries, func(i, j int) bool {
		return CompareOAPPathsComponentWise(entries[i].path, entries[j].path) < 0
	})
	for i := 1; i < len(entries); i++ {
		if entries[i].path == entries[i-1].path {
			return ""
		}
	}

	level := make([][32]byte, len(entries))
	for i, e := range entries {
		sizeASCII := strconv.FormatUint(e.size, 10)
		buf := make([]byte, 0, len(oapLeafDomainPrefix)+len(e.path)+1+len(sizeASCII)+1+32)
		buf = append(buf, oapLeafDomainPrefix...)
		buf = append(buf, e.path...)
		buf = append(buf, 0x00)
		buf = append(buf, sizeASCII...)
		buf = append(buf, 0x00)
		buf = append(buf, e.digest[:]...)
		level[i] = sha256.Sum256(buf)
	}

	var nodeBuf [len(oapNodeDomainPrefix) + 64]byte
	copy(nodeBuf[:len(oapNodeDomainPrefix)], oapNodeDomainPrefix)

	for len(level) > 1 {
		next := make([][32]byte, 0, (len(level)+1)/2)
		for i := 0; i < len(level); i += 2 {
			if i+1 < len(level) {
				copy(nodeBuf[len(oapNodeDomainPrefix):len(oapNodeDomainPrefix)+32], level[i][:])
				copy(nodeBuf[len(oapNodeDomainPrefix)+32:], level[i+1][:])
				next = append(next, sha256.Sum256(nodeBuf[:]))
			} else {
				next = append(next, level[i])
			}
		}
		level = next
	}

	return "oap:tree:sha256:" + hex.EncodeToString(level[0][:])
}
