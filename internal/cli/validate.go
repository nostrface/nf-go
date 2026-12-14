package cli

import (
	"errors"
	"fmt"
	"math"
	"regexp"
	"strconv"
	"strings"
)

var (
	plainSecondsRe = regexp.MustCompile(`^\d+(\.\d+)?$`)
	durationRe     = regexp.MustCompile(`(\d+(?:\.\d+)?)(ms|s|m|h|d)`)
	digitsRe       = regexp.MustCompile(`^\d+$`)
)

// ParseDuration mirrors server/relay/src/scrape.ts parseDuration:
// "90s" | "15m" | "1h30m" | "2d" | "5000ms" | plain seconds -> milliseconds.
func ParseDuration(s string) (int64, error) {
	str := strings.ToLower(strings.TrimSpace(s))
	if plainSecondsRe.MatchString(str) {
		f, err := strconv.ParseFloat(str, 64)
		if err != nil {
			return 0, fmt.Errorf("invalid duration %q (examples: 90s, 15m, 1h30m)", s)
		}
		return int64(math.Round(f * 1000)), nil
	}
	unit := map[string]float64{"ms": 1, "s": 1000, "m": 60000, "h": 3600000, "d": 86400000}
	total := 0.0
	consumed := 0
	rest := str
	for {
		loc := durationRe.FindStringSubmatchIndex(rest)
		if loc == nil {
			break
		}
		num, err := strconv.ParseFloat(rest[loc[2]:loc[3]], 64)
		if err != nil {
			return 0, fmt.Errorf("invalid duration %q (examples: 90s, 15m, 1h30m)", s)
		}
		total += num * unit[rest[loc[4]:loc[5]]]
		consumed += loc[1] - loc[0]
		rest = rest[loc[1]:]
	}
	if consumed != len(str) || consumed == 0 {
		return 0, fmt.Errorf("invalid duration %q (examples: 90s, 15m, 1h30m)", s)
	}
	return int64(math.Round(total)), nil
}

// durationFlag mirrors cli.ts durationFlag: "--name true" (flag with no
// value) is an error; otherwise parse the duration.
func durationFlag(args *ParsedArgs, name string) (int64, error) {
	v := Flag(args, name)
	if v == "" {
		return 0, nil
	}
	if v == "true" {
		return 0, fmt.Errorf("--%s needs a value (e.g. 30s, 15m, 1h)", name)
	}
	return ParseDuration(v)
}

// tsDecimalRe matches the decimal number literal syntax accepted by JS Number().
var tsDecimalRe = regexp.MustCompile(`^[+-]?(?:\d+\.?\d*|\.\d+)(?:[eE][+-]?\d+)?$`)

// tsNumber mirrors JavaScript's Number(str) for flag values: decimal ints
// ("16384"), floats ("16384.0"), exponents ("1e3"), hex ("0x1F90"), octal
// ("0o17"), binary ("0b111") and the Infinity/NaN literals. It returns false
// for strings that Number() coerces to NaN (e.g. "abc", "12abc", "inf").
// Note: "" maps to 0 like Number(""), but callers treat "" as "flag unset".
func tsNumber(v string) (float64, bool) {
	s := strings.TrimSpace(v)
	if s == "" {
		return 0, true
	}
	neg := false
	body := s
	if body[0] == '+' || body[0] == '-' {
		neg = body[0] == '-'
		body = body[1:]
	}
	if len(body) > 1 && body[0] == '0' {
		switch body[1] {
		case 'x', 'X':
			return radixNumber(body[2:], 16, neg)
		case 'b', 'B':
			return radixNumber(body[2:], 2, neg)
		case 'o', 'O':
			return radixNumber(body[2:], 8, neg)
		}
	}
	switch s {
	case "Infinity", "+Infinity":
		return math.Inf(1), true
	case "-Infinity":
		return math.Inf(-1), true
	case "NaN":
		return math.NaN(), true
	}
	if !tsDecimalRe.MatchString(s) {
		return 0, false
	}
	f, err := strconv.ParseFloat(s, 64)
	if err != nil {
		return 0, false
	}
	return f, true
}

// radixNumber parses digits in the given radix with sign, digit by digit
// (no int64 overflow, like JS's double accumulation). Invalid digits → false.
func radixNumber(digits string, radix int, neg bool) (float64, bool) {
	if digits == "" {
		return 0, false // Number("0x") === NaN
	}
	f := 0.0
	for i := 0; i < len(digits); i++ {
		c := digits[i]
		var d float64
		switch {
		case c >= '0' && c <= '9':
			d = float64(c - '0')
		case c >= 'a' && c <= 'z':
			d = float64(c-'a') + 10
		case c >= 'A' && c <= 'Z':
			d = float64(c-'A') + 10
		default:
			return 0, false
		}
		if d >= float64(radix) {
			return 0, false
		}
		f = f*float64(radix) + d
	}
	if neg {
		f = -f
	}
	return f, true
}

// tsInt parses a flag with TS Number() semantics and then requires
// Number.isInteger(f) semantics (finite, no fractional part), returning int64.
func tsInt(v string) (int64, bool) {
	f, ok := tsNumber(v)
	if !ok {
		return 0, false
	}
	if math.IsNaN(f) || math.IsInf(f, 0) || math.Trunc(f) != f {
		return 0, false
	}
	if f > float64(math.MaxInt64) || f < -float64(math.MaxInt64) {
		return 0, false
	}
	return int64(f), true
}

// validPieceLength mirrors cli.ts piece-length validation: TS Number()
// parse, Number.isInteger, >= 16384 and power of two (BEP-52).
func validPieceLength(v string) (int64, error) {
	if v == "" {
		return 0, nil
	}
	n, ok := tsInt(v)
	if !ok {
		return 0, errors.New("not an integer")
	}
	if n < 16384 || n&(n-1) != 0 {
		return 0, errors.New("bad power of two")
	}
	return n, nil
}

// validPort mirrors cli.ts port validation: TS Number() (accepts "0x1F90",
// "8080.0"), Number.isInteger, 1..65535.
func validPort(v string) (int64, error) {
	if v == "" {
		return 0, nil
	}
	n, ok := tsInt(v)
	if !ok || n <= 0 || n > 65535 {
		return 0, errors.New("bad port")
	}
	return n, nil
}

// validLimit mirrors cli.ts limit validation: TS Number(), Number.isInteger,
// positive.
func validLimit(v string) (int64, error) {
	if v == "" {
		return 0, nil
	}
	n, ok := tsInt(v)
	if !ok || n <= 0 {
		return 0, errors.New("bad limit")
	}
	return n, nil
}

// validMinSeeders mirrors cli.ts import --min-seeders: TS Number(),
// Number.isInteger, >= 0 (no /^\d+$/ regex, unlike seeders/leechers).
func validMinSeeders(v string) (int64, error) {
	if v == "" {
		return 0, nil
	}
	n, ok := tsInt(v)
	if !ok || n < 0 {
		return 0, errors.New("bad min-seeders")
	}
	return n, nil
}

// validNonNegativeInt mirrors cli.ts non-negative integer validation.
func validNonNegativeInt(v string) (int64, error) {
	if v == "" {
		return 0, nil
	}
	if !digitsRe.MatchString(v) || v == "true" {
		return 0, errors.New("bad count")
	}
	n, err := strconv.ParseInt(v, 10, 64)
	if err != nil {
		return 0, err
	}
	return n, nil
}

// validSeeders mirrors cli.ts publish seeders/leechers validation:
// /^\d+$/ and not "true".
func validSeeders(v string) (int64, error) {
	if v == "" {
		return 0, nil
	}
	return validNonNegativeInt(v)
}

// validRatio mirrors cli.ts --seed-ratio validation: finite, > 0.
func validRatio(v string) (float64, error) {
	if v == "" {
		return 0, nil
	}
	r, err := strconv.ParseFloat(v, 64)
	if err != nil || math.IsNaN(r) || math.IsInf(r, 0) || r <= 0 {
		return 0, errors.New("--seed-ratio must be a positive number")
	}
	return r, nil
}

// modelTypeFlag mirrors cli.ts: --type flag, defaulting to "dataset" when the
// boolean --dataset flag is present.
func modelTypeFlag(args *ParsedArgs) string {
	if t := Flag(args, "type"); t != "" {
		return t
	}
	if HasFlag(args, "dataset") {
		return "dataset"
	}
	return ""
}

func checkModelType(t string) error {
	if t != "" && t != "model" && t != "dataset" {
		return errors.New("must be model or dataset")
	}
	return nil
}
