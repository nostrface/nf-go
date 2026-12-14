package bt

import (
	"crypto/sha256"
	"errors"
	"fmt"
)

// MerkleBlockSize is the BEP-52 block size (16 KiB).
const MerkleBlockSize = 16 * 1024

func zeroLeaf32() []byte { return make([]byte, 32) }

func sha256sum(data []byte) []byte {
	h := sha256.Sum256(data)
	return h[:]
}

func hashPair(a, b []byte) []byte {
	h := sha256.New()
	h.Write(a)
	h.Write(b)
	return h.Sum(nil)
}

// NextPowerOfTwo returns the smallest power of two >= n (n >= 1).
func NextPowerOfTwo(n int) int {
	p := 1
	for p < n {
		p *= 2
	}
	return p
}

// MerkleRoot returns the root of the merkle tree over leaves, padded to width
// (a power of two >= len(leaves), default the next power of two of len(leaves))
// with pad (default 32 zero bytes).
func MerkleRoot(leaves [][]byte, pad []byte, width int) ([]byte, error) {
	if pad == nil {
		pad = zeroLeaf32()
	}
	if width == 0 {
		width = NextPowerOfTwo(max(1, len(leaves)))
	}
	if width < len(leaves) || width&(width-1) != 0 {
		return nil, errors.New("merkleRoot: width must be a power of two >= leaves.length")
	}
	layer := leaves
	var padHash []byte = pad
	w := width
	for w > 1 {
		var next [][]byte
		for i := 0; i < w; i += 2 {
			if i >= len(layer) {
				break
			}
			l := layer[i]
			r := padHash
			if i+1 < len(layer) {
				r = layer[i+1]
			}
			next = append(next, hashPair(l, r))
		}
		padHash = hashPair(padHash, padHash)
		layer = next
		w /= 2
	}
	if len(layer) > 0 {
		return layer[0], nil
	}
	return padHash, nil
}

// ZeroPieceHash returns the hash of a full piece subtree whose leaves are
// all zero.
func ZeroPieceHash(pieceLength int) []byte {
	blocks := pieceLength / MerkleBlockSize
	h := zeroLeaf32()
	for w := blocks; w > 1; w /= 2 {
		h = hashPair(h, h)
	}
	return h
}

// AssertV2PieceLength validates a BEP-52 piece length: power of two >= 16 KiB.
func AssertV2PieceLength(pieceLength int) error {
	if pieceLength < MerkleBlockSize || pieceLength&(pieceLength-1) != 0 {
		return fmt.Errorf("BEP-52: piece length must be a power of two >= %d (got %d)", MerkleBlockSize, pieceLength)
	}
	return nil
}

// MerkleFileDigest is the result of hashing one file.
type MerkleFileDigest struct {
	Length int64
	// PiecesRoot is the 32-byte pieces root; nil for empty files (BEP-52 omits it).
	PiecesRoot []byte
	// PieceLayer holds the concatenated per-piece subtree roots; nil when the
	// file fits in one piece.
	PieceLayer []byte
}

// MerkleFileHasher incrementally hashes one file for BEP-52.
type MerkleFileHasher struct {
	PieceLength    int
	blocksPerPiece int
	block          []byte
	blockFill      int
	leaves         [][]byte
	pieceHashes    [][]byte
	total          int64
	done           bool
}

// NewMerkleFileHasher creates a hasher for the given piece length.
func NewMerkleFileHasher(pieceLength int) (*MerkleFileHasher, error) {
	if err := AssertV2PieceLength(pieceLength); err != nil {
		return nil, err
	}
	return &MerkleFileHasher{
		PieceLength:    pieceLength,
		blocksPerPiece: pieceLength / MerkleBlockSize,
		block:          make([]byte, MerkleBlockSize),
	}, nil
}

// Update feeds a chunk of file data.
func (h *MerkleFileHasher) Update(chunk []byte) error {
	if h.done {
		return errors.New("MerkleFileHasher: update after digest")
	}
	h.total += int64(len(chunk))
	for off := 0; off < len(chunk); {
		n := min(MerkleBlockSize-h.blockFill, len(chunk)-off)
		copy(h.block[h.blockFill:h.blockFill+n], chunk[off:off+n])
		h.blockFill += n
		off += n
		if h.blockFill == MerkleBlockSize {
			h.flushBlock()
		}
	}
	return nil
}

func (h *MerkleFileHasher) flushBlock() {
	h.leaves = append(h.leaves, sha256sum(h.block[:h.blockFill]))
	h.blockFill = 0
	if len(h.leaves) == h.blocksPerPiece {
		root, err := MerkleRoot(h.leaves, zeroLeaf32(), h.blocksPerPiece)
		if err != nil {
			panic(err) // width is a power of two by construction
		}
		h.pieceHashes = append(h.pieceHashes, root)
		h.leaves = nil
	}
}

// Digest finalizes the hash.
func (h *MerkleFileHasher) Digest() (MerkleFileDigest, error) {
	if h.done {
		return MerkleFileDigest{}, errors.New("MerkleFileHasher: digest called twice")
	}
	h.done = true
	if h.blockFill > 0 {
		h.flushBlock()
	}
	if h.total == 0 {
		return MerkleFileDigest{Length: 0}, nil
	}
	if len(h.pieceHashes) == 0 {
		// file smaller than one piece: tree over its own leaves only
		root, err := MerkleRoot(h.leaves, nil, 0)
		if err != nil {
			return MerkleFileDigest{}, err
		}
		return MerkleFileDigest{Length: h.total, PiecesRoot: root}, nil
	}
	if len(h.leaves) > 0 {
		root, err := MerkleRoot(h.leaves, zeroLeaf32(), h.blocksPerPiece)
		if err != nil {
			return MerkleFileDigest{}, err
		}
		h.pieceHashes = append(h.pieceHashes, root)
		h.leaves = nil
	}
	if len(h.pieceHashes) == 1 {
		return MerkleFileDigest{Length: h.total, PiecesRoot: h.pieceHashes[0]}, nil
	}
	root, err := MerkleRoot(h.pieceHashes, ZeroPieceHash(h.PieceLength), 0)
	if err != nil {
		return MerkleFileDigest{}, err
	}
	layer := make([]byte, 0, len(h.pieceHashes)*32)
	for _, ph := range h.pieceHashes {
		layer = append(layer, ph...)
	}
	return MerkleFileDigest{Length: h.total, PiecesRoot: root, PieceLayer: layer}, nil
}

// MerkleDigest hashes an in-memory buffer in one shot.
func MerkleDigest(data []byte, pieceLength int) (MerkleFileDigest, error) {
	h, err := NewMerkleFileHasher(pieceLength)
	if err != nil {
		return MerkleFileDigest{}, err
	}
	if err := h.Update(data); err != nil {
		return MerkleFileDigest{}, err
	}
	return h.Digest()
}
