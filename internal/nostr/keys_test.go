package nostr

import (
	"strings"
	"testing"
)

func TestBech32BIP173Vectors(t *testing.T) {
	// Valid BIP-173 vectors (decode must succeed, hrp must match).
	valid := map[string]string{
		"A12UEL5L": "a",
		"a12uel5l": "a",
	}
	for s, wantHRP := range valid {
		hrp, _, err := Bech32Decode(s)
		if err != nil {
			t.Errorf("Bech32Decode(%q) error: %v", s, err)
			continue
		}
		if hrp != wantHRP {
			t.Errorf("Bech32Decode(%q) hrp = %q, want %q", s, hrp, wantHRP)
		}
	}
	// Invalid: bad checksum, mixed case, bad charset, no separator.
	for _, s := range []string{
		"A12UEL5M",                                     // checksum broken
		"bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t4X",   // extra char
		"bc1QW508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t4",    // mixed case
		"bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t4!",   // invalid charset char
		"no-separator-here",                             // no '1'
	} {
		if _, _, err := Bech32Decode(s); err == nil {
			t.Errorf("Bech32Decode(%q) unexpectedly succeeded", s)
		}
	}
}

func TestBech32RoundTrip(t *testing.T) {
	data := []byte{0x00, 0x11, 0x22, 0x33, 0xff, 0xaa, 0x55}
	s, err := Bech32Encode("test", data)
	if err != nil {
		t.Fatalf("Bech32Encode: %v", err)
	}
	if !strings.HasPrefix(s, "test1") {
		t.Fatalf("encoded string %q lacks hrp prefix", s)
	}
	hrp, out, err := Bech32Decode(s)
	if err != nil {
		t.Fatalf("Bech32Decode(%q): %v", s, err)
	}
	if hrp != "test" {
		t.Errorf("hrp = %q, want test", hrp)
	}
	if string(out) != string(data) {
		t.Errorf("round-trip data = %x, want %x", out, data)
	}
}

func TestSecretKeyBech32AndHex(t *testing.T) {
	sk, err := GenerateSecretKey()
	if err != nil {
		t.Fatalf("GenerateSecretKey: %v", err)
	}
	nsec, err := EncodeSecretKey(sk)
	if err != nil {
		t.Fatalf("EncodeSecretKey: %v", err)
	}
	if !strings.HasPrefix(nsec, "nsec1") {
		t.Fatalf("nsec = %q, want nsec1... prefix", nsec)
	}
	dec, err := DecodeSecretKey(nsec)
	if err != nil {
		t.Fatalf("DecodeSecretKey(nsec): %v", err)
	}
	if !equalBytes(dec, sk) {
		t.Errorf("nsec round-trip mismatch: %x != %x", dec, sk)
	}
	// 64-hex form decodes to the same bytes.
	hexForm := encodeHex(sk)
	dec2, err := DecodeSecretKey(hexForm)
	if err != nil {
		t.Fatalf("DecodeSecretKey(hex): %v", err)
	}
	if !equalBytes(dec2, sk) {
		t.Errorf("hex decode mismatch")
	}
	// uppercase hex also accepted (nostr-tools accepts 64-hex case-insensitively)
	dec3, err := DecodeSecretKey(strings.ToUpper(hexForm))
	if err != nil || !equalBytes(dec3, sk) {
		t.Errorf("uppercase hex decode failed: %v", err)
	}
}

func TestSecretKeyRejectsGarbage(t *testing.T) {
	zeroNsec, _ := EncodeSecretKey(make([]byte, 32))
	for _, in := range []string{"", "nsec1xxxxx", "not-a-key", "abcd1234",
		strings.Repeat("00", 32), strings.Repeat("ff", 32), zeroNsec,
		"nsec1qqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqvfs6zy"} {
		if _, err := DecodeSecretKey(in); err == nil {
			t.Errorf("DecodeSecretKey(%q) unexpectedly succeeded", in)
		}
	}
}

func TestPublicKeyBech32AndHex(t *testing.T) {
	sk, _ := GenerateSecretKey()
	pk, err := PublicKey(sk)
	if err != nil {
		t.Fatalf("PublicKey: %v", err)
	}
	npub, err := EncodePublicKey(pk)
	if err != nil {
		t.Fatalf("EncodePublicKey: %v", err)
	}
	if !strings.HasPrefix(npub, "npub1") {
		t.Fatalf("npub = %q, want npub1... prefix", npub)
	}
	dec, err := DecodePublicKey(npub)
	if err != nil {
		t.Fatalf("DecodePublicKey(npub): %v", err)
	}
	if !equalBytes(dec, pk) {
		t.Errorf("npub round-trip mismatch")
	}
	dec2, err := DecodePublicKey(encodeHex(pk))
	if err != nil || !equalBytes(dec2, pk) {
		t.Errorf("hex npub decode failed: %v", err)
	}
	if _, err := DecodePublicKey("nsec1qqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqvfs6zy"); err == nil {
		t.Error("DecodePublicKey accepted an nsec value")
	}
	if _, err := DecodePublicKey("npub1notvalid"); err == nil {
		t.Error("DecodePublicKey accepted garbage")
	}
}

func equalBytes(a, b []byte) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if a[i] != b[i] {
			return false
		}
	}
	return true
}