// Package nostr implements the Nostr primitives used by the nostrface CLI:
// NIP-01 events (id computation, constant-time secp256k1 BIP-340 Schnorr
// signing and verification via btcec/v2/schnorr), NIP-35 kind-2003 model
// events, nsec/npub Bech32 key encoding, and a NIP-01 websocket relay pool.
package nostr

import (
	"crypto/rand"
	"errors"

	"github.com/btcsuite/btcd/btcec/v2"
	"github.com/btcsuite/btcd/btcec/v2/schnorr"
)

// GenerateSecretKey returns a cryptographically random valid 32-byte secp256k1 secret key.
func GenerateSecretKey() ([]byte, error) {
	priv, err := btcec.NewPrivateKey()
	if err != nil {
		return nil, err
	}
	return priv.Serialize(), nil
}

// PublicKey derives the 32-byte BIP-340 x-only public key from a 32-byte secret key.
func PublicKey(secretKey []byte) ([]byte, error) {
	if len(secretKey) != 32 {
		return nil, errors.New("nostr: secret key must be 32 bytes")
	}
	var scalar btcec.ModNScalar
	if overflow := scalar.SetByteSlice(secretKey); overflow || scalar.IsZero() {
		return nil, errors.New("nostr: secret key out of range")
	}
	priv := btcec.PrivKeyFromScalar(&scalar)
	return schnorr.SerializePubKey(priv.PubKey()), nil
}

// Sign produces a 64-byte constant-time BIP-340 Schnorr signature over a 32-byte
// message digest with secretKey using fresh crypto/rand auxiliary randomness.
func Sign(secretKey, msg []byte) ([]byte, error) {
	if len(secretKey) != 32 {
		return nil, errors.New("nostr: secret key must be 32 bytes")
	}
	if len(msg) != 32 {
		return nil, errors.New("nostr: BIP-340 message digest must be 32 bytes")
	}
	var scalar btcec.ModNScalar
	if overflow := scalar.SetByteSlice(secretKey); overflow || scalar.IsZero() {
		return nil, errors.New("nostr: secret key out of range")
	}
	priv := btcec.PrivKeyFromScalar(&scalar)
	var aux [32]byte
	if _, err := rand.Read(aux[:]); err != nil {
		return nil, err
	}
	sig, err := schnorr.Sign(priv, msg, schnorr.CustomNonce(aux))
	if err != nil {
		return nil, err
	}
	return sig.Serialize(), nil
}

// Verify checks a 64-byte BIP-340 Schnorr signature of a 32-byte message digest
// under a 32-byte x-only public key. Returns false on any malformed input.
func Verify(pubkey, msg, sig []byte) bool {
	if len(pubkey) != 32 || len(msg) != 32 || len(sig) != 64 {
		return false
	}
	pk, err := schnorr.ParsePubKey(pubkey)
	if err != nil {
		return false
	}
	parsedSig, err := schnorr.ParseSignature(sig)
	if err != nil {
		return false
	}
	return parsedSig.Verify(msg, pk)
}
