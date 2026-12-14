// Package nostr implements the Nostr primitives used by the nostrface CLI:
// NIP-01 events (id computation, secp256k1 BIP-340 Schnorr signing and
// verification), the NIP-35 (kind 2003) model/dataset publish event,
// nsec/npub bech32 key encoding, and a minimal NIP-01 websocket relay pool.
//
// Mirrors packages/core/src/nip35.ts, packages/core/src/relay.ts and
// apps/cli/src/nsec.ts of the original TypeScript CLI.
package nostr

import (
	"crypto/rand"
	"crypto/sha256"
	"errors"
	"math/big"
)

// secp256k1 curve constants.
var (
	schnorrP  *big.Int // field prime 2^256 - 2^32 - 977
	schnorrN  *big.Int // group order
	schnorrGx *big.Int // generator x
	schnorrGy *big.Int // generator y
)

func init() {
	schnorrP, _ = new(big.Int).SetString("fffffffffffffffffffffffffffffffffffffffffffffffffffffffefffffc2f", 16)
	schnorrN, _ = new(big.Int).SetString("fffffffffffffffffffffffffffffffebaaedce6af48a03bbfd25e8cd0364141", 16)
	schnorrGx, _ = new(big.Int).SetString("79be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798", 16)
	schnorrGy, _ = new(big.Int).SetString("483ada7726a3c4655da4fbfc0e1108a8fd17b448a68554199c47d08ffb10d4b8", 16)
}

// ecPoint is a secp256k1 point in affine coordinates; x == nil means infinity.
type ecPoint struct {
	x, y *big.Int
}

func pointInfinity() *ecPoint { return &ecPoint{} }

func pointIsInfinity(p *ecPoint) bool { return p.x == nil }

// ecDouble returns 2*p.
func ecDouble(p *ecPoint) *ecPoint {
	if pointIsInfinity(p) {
		return pointInfinity()
	}
	// lambda = 3x^2 / 2y mod P
	num := new(big.Int).Mul(p.x, p.x)
	num.Mul(num, big.NewInt(3))
	num.Mod(num, schnorrP)
	den := new(big.Int).Mul(p.y, big.NewInt(2))
	den.Mod(den, schnorrP)
	if den.Sign() == 0 {
		return pointInfinity()
	}
	lam := new(big.Int).ModInverse(den, schnorrP)
	lam.Mul(lam, num)
	lam.Mod(lam, schnorrP)
	if lam.Sign() < 0 {
		lam.Add(lam, schnorrP)
	}
	x3 := new(big.Int).Mul(lam, lam)
	x3.Sub(x3, new(big.Int).Mul(p.x, big.NewInt(2)))
	x3.Mod(x3, schnorrP)
	if x3.Sign() < 0 {
		x3.Add(x3, schnorrP)
	}
	y3 := new(big.Int).Sub(p.x, x3)
	y3.Mul(y3, lam)
	y3.Sub(y3, p.y)
	y3.Mod(y3, schnorrP)
	if y3.Sign() < 0 {
		y3.Add(y3, schnorrP)
	}
	return &ecPoint{x: x3, y: y3}
}

// ecAdd returns p1 + p2.
func ecAdd(p1, p2 *ecPoint) *ecPoint {
	if pointIsInfinity(p1) {
		return p2
	}
	if pointIsInfinity(p2) {
		return p1
	}
	if p1.x.Cmp(p2.x) == 0 {
		if p1.y.Cmp(p2.y) != 0 {
			return pointInfinity()
		}
		return ecDouble(p1)
	}
	num := new(big.Int).Sub(p2.y, p1.y)
	den := new(big.Int).Sub(p2.x, p1.x)
	den.Mod(den, schnorrP)
	if den.Sign() == 0 {
		return pointInfinity()
	}
	lam := new(big.Int).ModInverse(den, schnorrP)
	lam.Mul(lam, num)
	lam.Mod(lam, schnorrP)
	if lam.Sign() < 0 {
		lam.Add(lam, schnorrP)
	}
	x3 := new(big.Int).Mul(lam, lam)
	x3.Sub(x3, p1.x)
	x3.Sub(x3, p2.x)
	x3.Mod(x3, schnorrP)
	if x3.Sign() < 0 {
		x3.Add(x3, schnorrP)
	}
	y3 := new(big.Int).Sub(p1.x, x3)
	y3.Mul(y3, lam)
	y3.Sub(y3, p1.y)
	y3.Mod(y3, schnorrP)
	if y3.Sign() < 0 {
		y3.Add(y3, schnorrP)
	}
	return &ecPoint{x: x3, y: y3}
}

// ecNeg returns -p.
func ecNeg(p *ecPoint) *ecPoint {
	if pointIsInfinity(p) {
		return pointInfinity()
	}
	y := new(big.Int).Neg(p.y)
	y.Mod(y, schnorrP)
	return &ecPoint{x: new(big.Int).Set(p.x), y: y}
}

// scalarMul computes k*base with simple double-and-add (MSB first, Horner).
func scalarMul(k *big.Int, base *ecPoint) *ecPoint {
	res := pointInfinity()
	g := &ecPoint{x: new(big.Int).Set(base.x), y: new(big.Int).Set(base.y)}
	kk := new(big.Int).Mod(k, schnorrN)
	for i := kk.BitLen() - 1; i >= 0; i-- {
		res = ecDouble(res)
		if kk.Bit(i) == 1 {
			res = ecAdd(res, g)
		}
	}
	return res
}

// scalarMulG computes k*G.
func scalarMulG(k *big.Int) *ecPoint {
	return scalarMul(k, &ecPoint{x: new(big.Int).Set(schnorrGx), y: new(big.Int).Set(schnorrGy)})
}

// taggedHash computes sha256(sha256(tag) || sha256(tag) || data...) as per BIP-340.
func taggedHash(tag string, parts ...[]byte) []byte {
	th := sha256.Sum256([]byte(tag))
	h := sha256.New()
	h.Write(th[:])
	h.Write(th[:])
	for _, p := range parts {
		h.Write(p)
	}
	return h.Sum(nil)
}

func bigToBytes32(v *big.Int) []byte {
	b := v.Bytes()
	out := make([]byte, 32)
	copy(out[32-len(b):], b)
	return out
}

// GenerateSecretKey returns a random valid secp256k1 secret key (32 bytes).
func GenerateSecretKey() ([]byte, error) {
	sk := make([]byte, 32)
	for {
		if _, err := rand.Read(sk); err != nil {
			return nil, err
		}
		d := new(big.Int).SetBytes(sk)
		if d.Sign() > 0 && d.Cmp(schnorrN) < 0 {
			return sk, nil
		}
	}
}

// PublicKey derives the 32-byte BIP-340 x-only public key for a secret key.
func PublicKey(secretKey []byte) ([]byte, error) {
	if len(secretKey) != 32 {
		return nil, errors.New("nostr: secret key must be 32 bytes")
	}
	d := new(big.Int).SetBytes(secretKey)
	if d.Sign() == 0 || d.Cmp(schnorrN) >= 0 {
		return nil, errors.New("nostr: secret key out of range")
	}
	pt := scalarMulG(d)
	if pointIsInfinity(pt) {
		return nil, errors.New("nostr: invalid secret key (point at infinity)")
	}
	return bigToBytes32(pt.x), nil
}

// Sign produces a 64-byte BIP-340 Schnorr signature over msg with secretKey.
// aux randomness is drawn from crypto/rand (BIP-340 non-deterministic mode).
func Sign(secretKey, msg []byte) ([]byte, error) {
	if len(secretKey) != 32 {
		return nil, errors.New("nostr: secret key must be 32 bytes")
	}
	d := new(big.Int).SetBytes(secretKey)
	if d.Sign() == 0 || d.Cmp(schnorrN) >= 0 {
		return nil, errors.New("nostr: secret key out of range")
	}
	pt := scalarMulG(d)
	if pointIsInfinity(pt) {
		return nil, errors.New("nostr: invalid secret key (point at infinity)")
	}
	// BIP-340: negate the scalar if P has odd y.
	if pt.y.Bit(0) == 1 {
		d = new(big.Int).Sub(schnorrN, d)
	}
	px := bigToBytes32(pt.x)
	var aux [32]byte
	if _, err := rand.Read(aux[:]); err != nil {
		return nil, err
	}
	hx := taggedHash("BIP0340/aux", aux[:])
	var t [32]byte
	for i := range t {
		t[i] = px[i] ^ hx[i]
	}
	var nonceIn [64]byte
	copy(nonceIn[:32], t[:])
	copy(nonceIn[32:], msg)
	nr := taggedHash("BIP0340/nonce", nonceIn[:])
	var r [32]byte
	for i := range r {
		r[i] = aux[i] ^ nr[i]
	}
	k := new(big.Int).Mod(new(big.Int).SetBytes(r[:]), schnorrN)
	if k.Sign() == 0 {
		// BIP-340: retry with rand = all zeros (probability ~2^-128).
		for i := range r {
			r[i] = 0
		}
		k = new(big.Int)
		if k.Sign() == 0 {
			return nil, errors.New("nostr: failed to derive nonce")
		}
	}
	R := scalarMulG(k)
	if pointIsInfinity(R) {
		return nil, errors.New("nostr: nonce point at infinity")
	}
	// BIP-340: if R has odd y, negate the nonce (R := -R, same x).
	if R.y.Bit(0) == 1 {
		k = new(big.Int).Sub(schnorrN, k)
		R = ecNeg(R)
	}
	rBytes := bigToBytes32(R.x)
	challengeIn := make([]byte, 0, 96)
	challengeIn = append(challengeIn, rBytes...)
	challengeIn = append(challengeIn, px...)
	challengeIn = append(challengeIn, msg...)
	e := new(big.Int).Mod(new(big.Int).SetBytes(taggedHash("BIP0340/challenge", challengeIn)), schnorrN)
	s := new(big.Int).Mul(e, d)
	s.Add(s, k)
	s.Mod(s, schnorrN)
	sig := make([]byte, 64)
	copy(sig[:32], rBytes)
	copy(sig[32:], bigToBytes32(s))
	return sig, nil
}

// Verify checks a 64-byte BIP-340 signature of msg under the 32-byte x-only
// public key. Returns false (never an error) on any malformed input.
func Verify(pubkey, msg, sig []byte) bool {
	if len(pubkey) != 32 || len(sig) != 64 {
		return false
	}
	r := new(big.Int).SetBytes(sig[:32])
	s := new(big.Int).SetBytes(sig[32:])
	if r.Cmp(schnorrP) >= 0 {
		return false
	}
	if s.Sign() <= 0 || s.Cmp(schnorrN) >= 0 {
		return false
	}
	// lift_x: recover the even-y point for pubkey.
	x := new(big.Int).SetBytes(pubkey)
	if x.Cmp(schnorrP) >= 0 {
		return false
	}
	y2 := new(big.Int).Mul(x, x)
	y2.Mul(y2, x)
	y2.Add(y2, big.NewInt(7))
	y2.Mod(y2, schnorrP)
	// P ≡ 3 (mod 4): sqrt via exponentiation.
	exp := new(big.Int).Add(schnorrP, big.NewInt(1))
	exp.Rsh(exp, 2)
	y := new(big.Int).Exp(y2, exp, schnorrP)
	sq := new(big.Int).Mul(y, y)
	sq.Mod(sq, schnorrP)
	if sq.Cmp(y2) != 0 {
		return false
	}
	if y.Bit(0) == 1 {
		y = new(big.Int).Sub(schnorrP, y)
	}
	pk := &ecPoint{x: x, y: y}
	challengeIn := make([]byte, 0, 96)
	challengeIn = append(challengeIn, sig[:32]...)
	challengeIn = append(challengeIn, pubkey...)
	challengeIn = append(challengeIn, msg...)
	e := new(big.Int).Mod(new(big.Int).SetBytes(taggedHash("BIP0340/challenge", challengeIn)), schnorrN)
	// R = sG - eP
	eP := scalarMul(e, pk)
	eP = ecNeg(eP)
	sG := scalarMulG(s)
	R := ecAdd(sG, eP)
	if pointIsInfinity(R) {
		return false
	}
	if R.x.Cmp(r) != 0 {
		return false
	}
	if R.y.Bit(0) == 1 {
		return false
	}
	return true
}