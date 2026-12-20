package nostr

import (
	"encoding/hex"
	"errors"
	"regexp"
	"strings"
)

// nsec/npub key handling, mirroring apps/cli/src/nsec.ts and nostr-tools nip19:
// accepts `nsec1...` / `npub1...` bech32 or raw 64-char hex.

const (
	hrpNsec = "nsec"
	hrpNpub = "npub"
)

var hex64Re = regexp.MustCompile(`^[0-9a-fA-F]{64}$`)

func hexToBytes(input string) ([]byte, error) {
	b, err := hex.DecodeString(input)
	if err != nil {
		return nil, err
	}
	return b, nil
}

// DecodeSecretKey accepts `nsec1...` bech32 or raw 64-char hex and returns
// the validated 32-byte secp256k1 secret key (`1 <= k < n`).
func DecodeSecretKey(input string) ([]byte, error) {
	trimmed := strings.TrimSpace(input)
	if trimmed == "" {
		return nil, errors.New("decodeSecretKey: expected nsec1... or 64-char hex secret key")
	}
	var data []byte
	if strings.HasPrefix(trimmed, "nsec1") {
		hrp, raw, err := Bech32Decode(trimmed)
		if err != nil {
			return nil, err
		}
		if hrp != hrpNsec || len(raw) != 32 {
			return nil, errors.New("decodeSecretKey: not an nsec value")
		}
		data = raw
	} else if hex64Re.MatchString(trimmed) {
		var err error
		data, err = hexToBytes(strings.ToLower(trimmed))
		if err != nil {
			return nil, err
		}
	} else {
		return nil, errors.New("decodeSecretKey: expected nsec1... or 64-char hex secret key")
	}
	if _, err := PublicKey(data); err != nil {
		return nil, errors.New("decodeSecretKey: secret key is out of secp256k1 scalar range")
	}
	return data, nil
}

// EncodeSecretKey returns the `nsec1...` bech32 encoding of a 32-byte key.
func EncodeSecretKey(secretKey []byte) (string, error) {
	if len(secretKey) != 32 {
		return "", errors.New("encodeSecretKey: secret key must be 32 bytes")
	}
	return Bech32Encode(hrpNsec, secretKey)
}

// DecodePublicKey accepts `npub1...` bech32 or raw 64-char hex and returns
// the 32-byte x-only public key.
func DecodePublicKey(input string) ([]byte, error) {
	trimmed := strings.TrimSpace(input)
	if trimmed == "" {
		return nil, errors.New("decodePublicKey: expected npub1... or 64-char hex public key")
	}
	if strings.HasPrefix(trimmed, "npub1") {
		hrp, data, err := Bech32Decode(trimmed)
		if err != nil {
			return nil, err
		}
		if hrp != hrpNpub || len(data) != 32 {
			return nil, errors.New("decodePublicKey: not an npub value")
		}
		return data, nil
	}
	if hex64Re.MatchString(trimmed) {
		return hexToBytes(strings.ToLower(trimmed))
	}
	return nil, errors.New("decodePublicKey: expected npub1... or 64-char hex public key")
}

// EncodePublicKey returns the `npub1...` bech32 encoding of a 32-byte key.
func EncodePublicKey(publicKey []byte) (string, error) {
	if len(publicKey) != 32 {
		return "", errors.New("encodePublicKey: public key must be 32 bytes")
	}
	return Bech32Encode(hrpNpub, publicKey)
}