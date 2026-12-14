package nostr

import (
	"errors"
	"fmt"
	"strings"
)

// BIP-173 bech32 encoding/decoding (no BIP-173m), as used by nostr-tools
// nip19 for nsec/npub values.

const bech32Charset = "qpzry9x8gf2tvdw0s3jn54khce6mua7l"

var bech32CharMap = func() map[byte]int8 {
	m := make(map[byte]int8, len(bech32Charset))
	for i := 0; i < len(bech32Charset); i++ {
		m[bech32Charset[i]] = int8(i)
	}
	return m
}()

func bech32Polymod(values []int8) int32 {
	gen := [5]int32{0x3b6a57b2, 0x26508e6d, 0x1ea119fa, 0x3d4233dd, 0x2a1462b3}
	chk := int32(1)
	for _, v := range values {
		top := chk >> 25
		chk = (chk&0x1ffffff)<<5 ^ int32(v)
		for i := 0; i < 5; i++ {
			if (top>>uint(i))&1 == 1 {
				chk ^= gen[i]
			}
		}
	}
	return chk
}

func bech32HRPExpand(hrp string) []int8 {
	ret := make([]int8, 0, len(hrp)*2+1)
	for i := 0; i < len(hrp); i++ {
		ret = append(ret, int8(hrp[i]>>5))
	}
	ret = append(ret, 0)
	for i := 0; i < len(hrp); i++ {
		ret = append(ret, int8(hrp[i]&31))
	}
	return ret
}

// convertBits regroups a byte slice from `from`-bit to `to`-bit groups.
// pad=true zero-pads the final group.
func convertBits(data []byte, from, to uint8, pad bool) ([]byte, bool) {
	acc, bits := uint32(0), uint8(0)
	var ret []byte
	maxv := uint32(1)<<to - 1
	for _, b := range data {
		acc = acc<<from | uint32(b)
		bits += from
		for bits >= to {
			bits -= to
			ret = append(ret, byte((acc>>bits)&maxv))
		}
	}
	if pad {
		if bits > 0 {
			ret = append(ret, byte((acc<<(to-bits))&maxv))
		}
	} else if bits >= from {
		return nil, false
	} else if (acc<<(to-bits))&maxv != 0 {
		return nil, false
	}
	return ret, true
}

// Bech32Encode encodes 8-bit payload data as bech32 (BIP-173) with hrp prefix.
func Bech32Encode(hrp string, data8 []byte) (string, error) {
	if hrp == "" {
		return "", errors.New("bech32: empty hrp")
	}
	for i := 0; i < len(hrp); i++ {
		c := hrp[i]
		if c < 33 || c > 126 {
			return "", fmt.Errorf("bech32: invalid hrp character %q", c)
		}
	}
	conv, ok := convertBits(data8, 8, 5, true)
	if !ok {
		return "", errors.New("bech32: conversion failed")
	}
	values := append(bech32HRPExpand(hrp), bytesToInt8s(conv)...)
	values = append(values, 0, 0, 0, 0, 0, 0)
	polymod := bech32Polymod(values) ^ 1
	var sb strings.Builder
	sb.WriteString(hrp)
	sb.WriteByte('1')
	for _, c := range conv {
		sb.WriteByte(bech32Charset[c])
	}
	for i := 5; i >= 0; i-- {
		sb.WriteByte(bech32Charset[(polymod>>uint(5*i))&31])
	}
	return sb.String(), nil
}

// Bech32Decode decodes a bech32 string, returning the hrp and 8-bit payload.
func Bech32Decode(s string) (string, []byte, error) {
	if s == "" {
		return "", nil, errors.New("bech32: empty string")
	}
	lower := strings.ToLower(s)
	if s != lower && s != strings.ToUpper(s) {
		return "", nil, errors.New("bech32: mixed case")
	}
	idx := strings.LastIndexByte(lower, '1')
	if idx < 1 || idx+7 > len(lower) {
		return "", nil, errors.New("bech32: no long enough separator")
	}
	hrp := lower[:idx]
	data := make([]int8, 0, len(lower)-idx-1)
	for i := idx + 1; i < len(lower); i++ {
		v, ok := bech32CharMap[lower[i]]
		if !ok {
			return "", nil, errors.New("bech32: invalid data character")
		}
		data = append(data, v)
	}
	if bech32Polymod(append(bech32HRPExpand(hrp), data...)) != 1 {
		return "", nil, errors.New("bech32: checksum mismatch")
	}
	payload, ok := convertBits(int8sToBytes(data[:len(data)-6]), 5, 8, false)
	if !ok {
		return "", nil, errors.New("bech32: invalid padding")
	}
	return hrp, payload, nil
}

func int8sToBytes(b []int8) []byte {
	out := make([]byte, len(b))
	for i, v := range b {
		out[i] = byte(v)
	}
	return out
}

func bytesToInt8s(b []byte) []int8 {
	out := make([]int8, len(b))
	for i, v := range b {
		out[i] = int8(v)
	}
	return out
}