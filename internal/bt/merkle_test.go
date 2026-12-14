package bt

import (
	"bytes"
	"encoding/hex"
	"testing"
)

func TestNextPowerOfTwo(t *testing.T) {
	cases := map[int]int{1: 1, 2: 2, 3: 4, 5: 8, 16: 16, 17: 32}
	for n, want := range cases {
		if got := NextPowerOfTwo(n); got != want {
			t.Errorf("NextPowerOfTwo(%d) = %d, want %d", n, got, want)
		}
	}
}

func TestMerkleRootSmallTrees(t *testing.T) {
	leaf := sha256sum([]byte("leaf"))
	// single leaf: root == leaf
	root, err := MerkleRoot([][]byte{leaf}, nil, 0)
	if err != nil || !bytes.Equal(root, leaf) {
		t.Fatalf("single leaf root = %x, err %v", root, err)
	}
	// two leaves: root == sha256(a+b)
	leaf2 := sha256sum([]byte("leaf2"))
	root, err = MerkleRoot([][]byte{leaf, leaf2}, nil, 0)
	if err != nil {
		t.Fatal(err)
	}
	want := sha256sum(append(append([]byte{}, leaf...), leaf2...))
	if !bytes.Equal(root, want) {
		t.Errorf("two-leaf root = %x, want %x", root, want)
	}
	// three leaves padded with zero leaf: root == sha256(sha256(a,b), sha256(c,zero))
	root, err = MerkleRoot([][]byte{leaf, leaf2, leaf}, nil, 0)
	if err != nil {
		t.Fatal(err)
	}
	right := hashPair(leaf, zeroLeaf32())
	want = sha256sum(append(append([]byte{}, hashPair(leaf, leaf2)...), right...))
	if !bytes.Equal(root, want) {
		t.Errorf("three-leaf root = %x, want %x", root, want)
	}
}

func TestMerkleRootWidthValidation(t *testing.T) {
	leaf := sha256sum([]byte("x"))
	if _, err := MerkleRoot([][]byte{leaf, leaf, leaf}, nil, 4); err != nil {
		t.Errorf("width 4 should be valid: %v", err)
	}
	if _, err := MerkleRoot([][]byte{leaf, leaf, leaf, leaf, leaf}, nil, 4); err == nil {
		t.Error("width < len(leaves) should fail")
	}
	if _, err := MerkleRoot([][]byte{leaf}, nil, 3); err == nil {
		t.Error("non-power-of-two width should fail")
	}
}

func TestZeroPieceHash(t *testing.T) {
	// one block per piece -> zero leaf itself
	if !bytes.Equal(ZeroPieceHash(MerkleBlockSize), zeroLeaf32()) {
		t.Error("ZeroPieceHash(16KiB) should be the zero leaf")
	}
	// two blocks: sha256(zero,zero)
	h := hashPair(zeroLeaf32(), zeroLeaf32())
	if !bytes.Equal(ZeroPieceHash(2*MerkleBlockSize), h) {
		t.Error("ZeroPieceHash(32KiB) mismatch")
	}
}

func TestAssertV2PieceLength(t *testing.T) {
	for _, ok := range []int{16384, 32768, 65536, 16 * 1024 * 1024} {
		if err := AssertV2PieceLength(ok); err != nil {
			t.Errorf("piece length %d should be valid: %v", ok, err)
		}
	}
	for _, bad := range []int{0, 8192, 16383, 16385, 24576, -1} {
		if err := AssertV2PieceLength(bad); err == nil {
			t.Errorf("piece length %d should be rejected", bad)
		}
	}
}

func TestMerkleDigestSingleBlock(t *testing.T) {
	data := bytes.Repeat([]byte{0xab}, MerkleBlockSize)
	d, err := MerkleDigest(data, MerkleBlockSize)
	if err != nil {
		t.Fatal(err)
	}
	if d.Length != MerkleBlockSize || d.PieceLayer != nil {
		t.Fatalf("digest = %+v", d)
	}
	want := sha256sum(data)
	if !bytes.Equal(d.PiecesRoot, want) {
		t.Errorf("piecesRoot = %x, want %x (sha256 of the block)", d.PiecesRoot, want)
	}
}

func TestMerkleDigestEmptyFile(t *testing.T) {
	d, err := MerkleDigest(nil, MerkleBlockSize)
	if err != nil {
		t.Fatal(err)
	}
	if d.Length != 0 || d.PiecesRoot != nil || d.PieceLayer != nil {
		t.Errorf("empty digest = %+v", d)
	}
}

func TestMerkleDigestSubPiece(t *testing.T) {
	// 3 blocks (48 KiB) with a 128 KiB piece: root over 3 leaves padded to 4
	data := make([]byte, 3*MerkleBlockSize)
	for i := range data {
		data[i] = byte(i)
	}
	d, err := MerkleDigest(data, 128*1024)
	if err != nil {
		t.Fatal(err)
	}
	if d.PieceLayer != nil {
		t.Errorf("sub-piece file should have no piece layer, got %x", d.PieceLayer)
	}
	l0 := sha256sum(data[0:MerkleBlockSize])
	l1 := sha256sum(data[MerkleBlockSize : 2*MerkleBlockSize])
	l2 := sha256sum(data[2*MerkleBlockSize : 3*MerkleBlockSize])
	want := sha256sum(append(append([]byte{}, hashPair(l0, l1)...), hashPair(l2, zeroLeaf32())...))
	if !bytes.Equal(d.PiecesRoot, want) {
		t.Errorf("piecesRoot = %x, want %x", d.PiecesRoot, want)
	}
}

func TestMerkleDigestMultiPiece(t *testing.T) {
	pl := 32 * 1024 // two blocks per piece
	data := make([]byte, 2*pl)
	for i := range data {
		data[i] = byte(i * 31)
	}
	d, err := MerkleDigest(data, pl)
	if err != nil {
		t.Fatal(err)
	}
	if len(d.PieceLayer) != 2*32 {
		t.Fatalf("piece layer = %x, want 64 bytes", d.PieceLayer)
	}
	// piece 0 root and piece 1 root computed independently
	h0, err := MerkleDigest(data[:pl], pl)
	if err != nil {
		t.Fatal(err)
	}
	h1, err := MerkleDigest(data[pl:2*pl], pl)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(d.PieceLayer[:32], h0.PiecesRoot) || !bytes.Equal(d.PieceLayer[32:], h1.PiecesRoot) {
		t.Error("piece layer roots mismatch")
	}
	// root over exactly [h0, h1]
	want := sha256sum(append(append([]byte{}, h0.PiecesRoot...), h1.PiecesRoot...))
	if !bytes.Equal(d.PiecesRoot, want) {
		t.Errorf("piecesRoot = %x, want %x", d.PiecesRoot, want)
	}
}

func TestMerkleFileHasherChunkedEquivalence(t *testing.T) {
	data := make([]byte, 5*MerkleBlockSize+1234)
	for i := range data {
		data[i] = byte(i * 17)
	}
	// one-shot
	one, err := MerkleDigest(data, 16*1024)
	if err != nil {
		t.Fatal(err)
	}
	// fed in odd chunks
	h, err := NewMerkleFileHasher(16 * 1024)
	if err != nil {
		t.Fatal(err)
	}
	for off := 0; off < len(data); off += 997 {
		end := min(off+997, len(data))
		if err := h.Update(data[off:end]); err != nil {
			t.Fatal(err)
		}
	}
	two, err := h.Digest()
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(one.PiecesRoot, two.PiecesRoot) {
		t.Errorf("chunked root %x != one-shot %x", two.PiecesRoot, one.PiecesRoot)
	}
	if !bytes.Equal(one.PieceLayer, two.PieceLayer) {
		t.Error("chunked piece layer mismatch")
	}
	t.Logf("piecesRoot=%s", hex.EncodeToString(one.PiecesRoot))
}
