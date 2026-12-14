package nostr

import (
	"bytes"
	"crypto/sha256"
	"testing"
)

func TestSchnorrSignVerifyRoundTrip(t *testing.T) {
	sk, err := GenerateSecretKey()
	if err != nil {
		t.Fatalf("GenerateSecretKey: %v", err)
	}
	pk, err := PublicKey(sk)
	if err != nil {
		t.Fatalf("PublicKey: %v", err)
	}
	msg := sha256.Sum256([]byte("open-weights nostr test message"))
	sig, err := Sign(sk, msg[:])
	if err != nil {
		t.Fatalf("Sign: %v", err)
	}
	if len(sig) != 64 {
		t.Fatalf("signature length = %d, want 64", len(sig))
	}
	if !Verify(pk, msg[:], sig) {
		t.Fatal("Verify rejected a valid signature")
	}
}

func TestSchnorrRejectsTamperedSignature(t *testing.T) {
	sk, _ := GenerateSecretKey()
	pk, _ := PublicKey(sk)
	msg := sha256.Sum256([]byte("tamper test"))
	otherMsg := sha256.Sum256([]byte("other message"))
	sig, err := Sign(sk, msg[:])
	if err != nil {
		t.Fatalf("Sign: %v", err)
	}
	if !Verify(pk, msg[:], sig) {
		t.Fatal("baseline Verify failed")
	}
	// flip one bit in s
	bad := bytes.Clone(sig)
	bad[40] ^= 0x01
	if Verify(pk, msg[:], bad) {
		t.Error("Verify accepted a tampered signature (s bit flipped)")
	}
	// flip one bit in r
	bad2 := bytes.Clone(sig)
	bad2[10] ^= 0x80
	if Verify(pk, msg[:], bad2) {
		t.Error("Verify accepted a tampered signature (r bit flipped)")
	}
	// wrong message
	if Verify(pk, otherMsg[:], sig) {
		t.Error("Verify accepted a signature over a different message")
	}
	// wrong public key
	otherSk, _ := GenerateSecretKey()
	otherPk, _ := PublicKey(otherSk)
	if Verify(otherPk, msg[:], sig) {
		t.Error("Verify accepted a signature under the wrong public key")
	}
	// malformed lengths
	if Verify(pk[:31], msg[:], sig) {
		t.Error("Verify accepted a 31-byte pubkey")
	}
	if Verify(pk, msg[:], sig[:63]) {
		t.Error("Verify accepted a 63-byte signature")
	}
}

func TestSchnorrDeterministicAcrossCalls(t *testing.T) {
	// Same key/message produce different (randomized) sigs that both verify.
	sk := sha256.Sum256([]byte("fixed-key-for-schnorr-test"))
	pk, err := PublicKey(sk[:])
	if err != nil {
		t.Fatalf("PublicKey: %v", err)
	}
	msg := sha256.Sum256([]byte("same message"))
	sig1, err := Sign(sk[:], msg[:])
	if err != nil {
		t.Fatalf("Sign 1: %v", err)
	}
	sig2, err := Sign(sk[:], msg[:])
	if err != nil {
		t.Fatalf("Sign 2: %v", err)
	}
	if !Verify(pk, msg[:], sig1) || !Verify(pk, msg[:], sig2) {
		t.Fatal("one of two valid signatures failed verification")
	}
}

func TestPublicKeyKnownBIP340Values(t *testing.T) {
	// Regression guard for curve constants: BIP-340 vector 0 uses sk=3 and
	// pk=F9308A019258C31049344F85F89D5229B531C845836F99B08601F113BCE036F9.
	sk := make([]byte, 32)
	sk[31] = 3
	pk, err := PublicKey(sk)
	if err != nil {
		t.Fatalf("PublicKey: %v", err)
	}
	const want = "f9308a019258c31049344f85f89d5229b531c845836f99b08601f113bce036f9"
	if got := encodeHex(pk); got != want {
		t.Errorf("PublicKey(3) = %s, want %s (curve constant corruption?)", got, want)
	}
}

func TestPublicKeyMatchesKnownGeneratorOrder(t *testing.T) {
	// sk = 1 must yield the generator point's x coordinate.
	sk := make([]byte, 32)
	sk[31] = 1
	pk, err := PublicKey(sk)
	if err != nil {
		t.Fatalf("PublicKey: %v", err)
	}
	const gx = "79be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798"
	if got := encodeHex(pk); got != gx {
		t.Errorf("PublicKey(1) = %s, want %s", got, gx)
	}
}

func encodeHex(b []byte) string {
	const hexc = "0123456789abcdef"
	var out []byte
	for _, c := range b {
		out = append(out, hexc[c>>4], hexc[c&0xf])
	}
	return string(out)
}