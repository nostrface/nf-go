// Package bt implements the BitTorrent primitives used by nostrface:
// BEP-3 bencode encode/decode, BEP-52 merkle hashing (16 KiB blocks),
// hybrid v1+v2 torrent creation with BEP-47 pad files, and magnet URIs.
// It is a pure-Go port of packages/core/src/{bencode,merkle,hybrid,magnet-uri}.ts.
package bt

import (
	"errors"
	"fmt"
	"sort"
	"strconv"
)

// Value is the bencode value model.
type Value interface{ isValue() }

// Raw is emitted as-is: pre-bencoded content (e.g. the already-bencoded info
// dict embedded in the root dict).
type Raw struct{ Data []byte }

// RawString is a length-prefixed string whose content is raw bytes
// (bencodeRawString in the TS reference): `<len>:<bytes>`.
type RawString struct{ Data []byte }

// Text is a UTF-8 string encoded with a length prefix.
type Text string

// Int is an integer encoded as i<value>e.
type Int int64

// List is a list of values encoded as l...e.
type List []Value

// Entry is one dict key/value pair.
type Entry struct {
	Key Value
	Val Value
}

// Dict is an ordered dict; keys are sorted by raw bytes when encoded (BEP-3).
type Dict struct{ Entries []Entry }

func (Raw) isValue()       {}
func (RawString) isValue() {}
func (Text) isValue()      {}
func (Int) isValue()       {}
func (List) isValue()      {}
func (Dict) isValue()      {}

// Set returns a dict with key set to value, replacing an existing key.
func (d *Dict) Set(key string, value Value) {
	for i := range d.Entries {
		if keyEq(d.Entries[i].Key, Text(key)) {
			d.Entries[i].Val = value
			return
		}
	}
	d.Entries = append(d.Entries, Entry{Key: Text(key), Val: value})
}

// SetRawKey sets a key holding raw bytes (BEP-52 `piece layers`).
func (d *Dict) SetRawKey(key []byte, value Value) {
	for i := range d.Entries {
		if keyEq(d.Entries[i].Key, RawString{Data: key}) {
			d.Entries[i].Val = value
			return
		}
	}
	d.Entries = append(d.Entries, Entry{Key: RawString{Data: key}, Val: value})
}

// Get returns the value for key, or nil.
func (d *Dict) Get(key string) Value {
	for i := range d.Entries {
		if keyEq(d.Entries[i].Key, Text(key)) {
			return d.Entries[i].Val
		}
	}
	return nil
}

func keyEq(a, b Value) bool {
	ab, okA := keyBytes(a)
	bb, okB := keyBytes(b)
	return okA && okB && string(ab) == string(bb)
}

// keyBytes returns the raw byte representation of a string-like value.
func keyBytes(v Value) ([]byte, bool) {
	switch k := v.(type) {
	case Text:
		return []byte(k), true
	case Raw:
		return k.Data, true
	case RawString:
		return k.Data, true
	}
	return nil, false
}

var errUnsupportedValue = errors.New("bencode: unsupported value type")

// Encode bencodes a value. Dict keys are emitted sorted by raw bytes.
func Encode(v Value) ([]byte, error) {
	var buf []byte
	switch t := v.(type) {
	case Int:
		buf = []byte(fmt.Sprintf("i%d", int64(t)))
		buf = append(buf, 'e')
		return buf, nil
	case Text:
		buf = []byte(strconv.Itoa(len(string(t))))
		buf = append(buf, ':')
		buf = append(buf, string(t)...)
		return buf, nil
	case Raw:
		out := make([]byte, len(t.Data))
		copy(out, t.Data)
		return out, nil
	case RawString:
		out := []byte(strconv.Itoa(len(t.Data)))
		out = append(out, ':')
		return append(out, t.Data...), nil
	case List:
		buf = append(buf, 'l')
		for _, item := range t {
			b, err := Encode(item)
			if err != nil {
				return nil, err
			}
			buf = append(buf, b...)
		}
		return append(buf, 'e'), nil
	case *Dict:
		buf = append(buf, 'd')
		sorted := make([]Entry, len(t.Entries))
		copy(sorted, t.Entries)
		sort.SliceStable(sorted, func(i, j int) bool {
			ki, _ := keyBytes(sorted[i].Key)
			kj, _ := keyBytes(sorted[j].Key)
			return string(ki) < string(kj)
		})
		for _, e := range sorted {
			kb, err := Encode(e.Key)
			if err != nil {
				return nil, err
			}
			vb, err := Encode(e.Val)
			if err != nil {
				return nil, err
			}
			buf = append(buf, kb...)
			buf = append(buf, vb...)
		}
		return append(buf, 'e'), nil
	}
	return nil, errUnsupportedValue
}

const maxDecodeDepth = 64

// Decode parses exactly one bencode value from data (the whole input).
func Decode(data []byte) (Value, error) {
	v, n, err := decodeAtDepth(data, 0, 0)
	if err != nil {
		return nil, err
	}
	if n != len(data) {
		return nil, fmt.Errorf("bencode: %d trailing bytes", len(data)-n)
	}
	return v, nil
}

// decodeAt parses one value starting at data[off], returning the value and
// the offset just past it.
func decodeAt(data []byte, off int) (Value, int, error) {
	return decodeAtDepth(data, off, 0)
}

func decodeAtDepth(data []byte, off int, depth int) (Value, int, error) {
	if depth > maxDecodeDepth {
		return nil, 0, errors.New("bencode: maximum nesting depth exceeded")
	}
	if off >= len(data) {
		return nil, 0, errors.New("bencode: unexpected end of input")
	}
	switch data[off] {
	case 'i':
		end := -1
		for i := off + 1; i < len(data); i++ {
			if data[i] == 'e' {
				end = i
				break
			}
		}
		if end < 0 {
			return nil, 0, errors.New("bencode: unterminated integer")
		}
		n, err := strconv.ParseInt(string(data[off+1:end]), 10, 64)
		if err != nil {
			return nil, 0, fmt.Errorf("bencode: bad integer: %w", err)
		}
		return Int(n), end + 1, nil
	case 'l':
		var out List
		i := off + 1
		for i < len(data) && data[i] != 'e' {
			v, n, err := decodeAtDepth(data, i, depth+1)
			if err != nil {
				return nil, 0, err
			}
			out = append(out, v)
			i = n
		}
		if i >= len(data) {
			return nil, 0, errors.New("bencode: unterminated list")
		}
		return out, i + 1, nil
	case 'd':
		d := &Dict{}
		i := off + 1
		for i < len(data) && data[i] != 'e' {
			k, n, err := decodeAtDepth(data, i, depth+1)
			if err != nil {
				return nil, 0, err
			}
			ks, ok := k.(Text)
			if !ok {
				return nil, 0, errors.New("bencode: non-string dict key")
			}
			v, n2, err := decodeAtDepth(data, n, depth+1)
			if err != nil {
				return nil, 0, err
			}
			d.Entries = append(d.Entries, Entry{Key: ks, Val: v})
			i = n2
		}
		if i >= len(data) {
			return nil, 0, errors.New("bencode: unterminated dict")
		}
		return d, i + 1, nil
	default:
		colon := -1
		for i := off; i < len(data); i++ {
			if data[i] == ':' {
				colon = i
				break
			}
			if data[i] < '0' || data[i] > '9' {
				return nil, 0, fmt.Errorf("bencode: unexpected byte %q at %d", data[i], off)
			}
		}
		if colon < 0 {
			return nil, 0, errors.New("bencode: bad string length")
		}
		n, err := strconv.Atoi(string(data[off:colon]))
		if err != nil {
			return nil, 0, fmt.Errorf("bencode: bad string length: %w", err)
		}
		start := colon + 1
		if start+n > len(data) {
			return nil, 0, errors.New("bencode: truncated string")
		}
		return Text(string(data[start : start+n])), start + n, nil
	}
}
