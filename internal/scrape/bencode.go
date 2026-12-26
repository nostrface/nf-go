package scrape

import (
	"errors"
	"fmt"
	"net/url"
	"strconv"
)

// parseURL parses a tracker URL.
func parseURL(raw string) (*url.URL, error) { return url.Parse(raw) }

// schemeOf returns the lowercase scheme of a tracker URL, or "" if invalid.
func schemeOf(raw string) string {
	u, err := url.Parse(raw)
	if err != nil {
		return ""
	}
	s := u.Scheme
	if s == "" {
		return ""
	}
	// normalize "udp:" → "udp", "http:" → "http"
	return s
}

// BValue is a decoded bencode value: []byte | int64 | []BValue | map[string]BValue.
type BValue any

const maxScrapeBdecodeDepth = 64

// Bdecode is a minimal bencode decoder; dict keys are raw byte strings.
func Bdecode(buf []byte) (BValue, error) {
	i := 0
	var next func(depth int) (BValue, error)
	next = func(depth int) (BValue, error) {
		if depth > maxScrapeBdecodeDepth {
			return nil, errors.New("bdecode: maximum nesting depth exceeded")
		}
		if i >= len(buf) {
			return nil, errors.New("bdecode: unexpected end")
		}
		switch buf[i] {
		case 'd':
			i++
			m := map[string]BValue{}
			for {
				if i >= len(buf) {
					return nil, errors.New("bdecode: unterminated dict")
				}
				if buf[i] == 'e' {
					i++
					return m, nil
				}
				k, err := next(depth + 1)
				if err != nil {
					return nil, err
				}
				ks, ok := k.([]byte)
				if !ok {
					return nil, errors.New("bdecode: non-string dict key")
				}
				v, err := next(depth + 1)
				if err != nil {
					return nil, err
				}
				m[string(ks)] = v
			}
		case 'l':
			i++
			a := []BValue{}
			for {
				if i >= len(buf) {
					return nil, errors.New("bdecode: unterminated list")
				}
				if buf[i] == 'e' {
					i++
					return a, nil
				}
				v, err := next(depth + 1)
				if err != nil {
					return nil, err
				}
				a = append(a, v)
			}
		case 'i':
			end := indexByte(buf[i:], 'e')
			if end < 0 {
				return nil, errors.New("bdecode: unterminated int")
			}
			n, err := strconv.ParseInt(string(buf[i+1:i+end]), 10, 64)
			if err != nil {
				return nil, fmt.Errorf("bdecode: bad int")
			}
			i += end + 1
			return n, nil
		default:
			colon := indexByte(buf[i:], ':')
			if colon < 0 {
				return nil, errors.New("bdecode: bad string")
			}
			length, err := strconv.Atoi(string(buf[i : i+colon]))
			if err != nil || length < 0 {
				return nil, errors.New("bdecode: bad string length")
			}
			start := i + colon + 1
			end := start + length
			if end > len(buf) {
				return nil, errors.New("bdecode: truncated string")
			}
			s := buf[start:end]
			i = end
			return s, nil
		}
	}
	return next(0)
}

func indexByte(buf []byte, b byte) int {
	for i, c := range buf {
		if c == b {
			return i
		}
	}
	return -1
}

// bnum returns v as a non-negative int64, or 0.
func bnum(v BValue) int64 {
	if n, ok := v.(int64); ok && n >= 0 {
		return n
	}
	return 0
}
