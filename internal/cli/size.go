package cli

import (
	"errors"
	"fmt"
	"math"
	"regexp"
	"strconv"
	"strings"
)

// rateRe mirrors parseByteRate in apps/cli/src/cli.ts:117.
var rateRe = regexp.MustCompile(`(?i)^(\d+(?:\.\d+)?)\s*(b|k|kb|kib|m|mb|mib|g|gb|gib)?(?:/s)?$`)

// diskRe mirrors parseDiskSize in apps/cli/src/pledge.ts:90.
var diskRe = regexp.MustCompile(`(?i)^(\d+(?:\.\d+)?)\s*(b|k|kb|kib|m|mb|mib|g|gb|gib|t|tb|tib)?$`)

// ParseByteRate mirrors parseByteRate (apps/cli/src/cli.ts): human-readable
// byte rates like "500K", "10M", "10MB/s", "5MB"; bare numbers mean bytes.
// Returns bytes/second as a positive integer; errors match the TS messages.
func ParseByteRate(raw, flagName string) (int64, error) {
	m := rateRe.FindStringSubmatch(strings.TrimSpace(raw))
	if m == nil {
		return 0, fmt.Errorf("--%s invalid rate %q (e.g. 500K, 10M, 10MB/s)", flagName, raw)
	}
	n, err := strconv.ParseFloat(m[1], 64)
	if err != nil || math.IsNaN(n) || math.IsInf(n, 0) {
		return 0, fmt.Errorf("--%s invalid rate %q (e.g. 500K, 10M, 10MB/s)", flagName, raw)
	}
	unit := strings.ToLower(m[2])
	if unit == "" {
		unit = "b"
	}
	var mult float64 = 1
	switch unit {
	case "k", "kb", "kib":
		mult = 1024
	case "m", "mb", "mib":
		mult = 1024 * 1024
	case "g", "gb", "gib":
		mult = 1024 * 1024 * 1024
	}
	b := math.Round(n * mult)
	if math.IsNaN(b) || math.IsInf(b, 0) || b <= 0 || b >= float64(math.MaxInt64) {
		return 0, fmt.Errorf("--%s must be a positive byte rate", flagName)
	}
	return int64(b), nil
}

// ParseDiskSize mirrors parseDiskSize (apps/cli/src/pledge.ts): human disk
// sizes like "50G", "200GB", "1.5T", "500M", "4096B"; bare numbers mean GiB.
func ParseDiskSize(raw string) (int64, error) {
	m := diskRe.FindStringSubmatch(strings.TrimSpace(raw))
	if m == nil {
		return 0, fmt.Errorf("invalid disk size %q (e.g. 20G, 50GB, 500G, 1T)", raw)
	}
	n, err := strconv.ParseFloat(m[1], 64)
	if err != nil || math.IsNaN(n) || math.IsInf(n, 0) {
		return 0, fmt.Errorf("invalid disk size %q", raw)
	}
	unit := strings.ToLower(m[2])
	if unit == "" {
		unit = "g"
	}
	var mult float64 = 1024 * 1024 * 1024
	switch unit {
	case "b":
		mult = 1
	case "k", "kb", "kib":
		mult = 1024
	case "m", "mb", "mib":
		mult = 1024 * 1024
	case "t", "tb", "tib":
		mult = 1024 * 1024 * 1024 * 1024
	}
	b := math.Round(n * mult)
	if math.IsNaN(b) || math.IsInf(b, 0) || b < 0 || b >= float64(math.MaxInt64) {
		return 0, fmt.Errorf("invalid disk size %q", raw)
	}
	return int64(b), nil
}

// ParseHumanSize parses a human-readable byte size with TS Number()-style
// numeric semantics (decimals, exponents, 0x hex via tsNumber) and binary
// 1024-based unit multipliers: "5M", "1024K", "1.5G", "500g", "2T", "5MB",
// plus bare byte counts. Returns the size in bytes; errors when the value is
// empty, not a finite number, not a whole number of bytes, or not positive.
//
// The TS reference has no --upload-limit flag, so this parser is the Go
// replica's design for the flag (see the pledge/cross-seed commit message).
func ParseHumanSize(v string) (int64, error) {
	s := strings.TrimSpace(v)
	if s == "" {
		return 0, errors.New("empty size")
	}
	// Optional trailing "B" after a unit letter ("5MB"), but keep hex like 0xB.
	if len(s) > 2 {
		last := s[len(s)-1]
		prev := s[len(s)-2]
		if (last == 'B' || last == 'b') && strings.ContainsRune("KkMmGgTtPp", rune(prev)) {
			s = s[:len(s)-1]
		}
	}
	mult := int64(1)
	if len(s) > 0 {
		switch s[len(s)-1] {
		case 'K', 'k':
			mult = 1 << 10
		case 'M', 'm':
			mult = 1 << 20
		case 'G', 'g':
			mult = 1 << 30
		case 'T', 't':
			mult = 1 << 40
		case 'P', 'p':
			mult = 1 << 50
		}
	}
	if mult != 1 {
		s = s[:len(s)-1]
	}
	f, ok := tsNumber(s)
	if !ok || math.IsNaN(f) || math.IsInf(f, 0) {
		return 0, fmt.Errorf("invalid size %q", v)
	}
	b := f * float64(mult)
	if !(b > 0) || b != math.Trunc(b) || b >= float64(math.MaxInt64) {
		return 0, fmt.Errorf("invalid size %q", v)
	}
	return int64(b), nil
}

// ValidLimitForCmd exposes the TS Number()-style positive-integer limit
// parsing to command hooks.
func ValidLimitForCmd(v string) (int64, error) { return validLimit(v) }

// ModelTypeForCmd exposes the --type/--dataset model-type resolution to
// command hooks ("" when unset).
func ModelTypeForCmd(args *ParsedArgs) string { return modelTypeFlag(args) }