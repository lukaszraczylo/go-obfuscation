package pageman

import (
	"crypto/rand"
	"crypto/sha256"
	"encoding/binary"
)

// keyShares is the number of separate allocations that together make the key.
const keyShares = 3

// sealer holds the key of one locked buffer, split so that no heap object holds
// the whole key. The keystream is SHA-256 in counter mode because a cipher object
// would leave an expanded key on the heap. Dead stack memory can still hold key
// bytes after a call.
type sealer struct {
	shares [keyShares]*[sha256.Size]byte
}

func newSealer() sealer {
	var s sealer
	for i := range s.shares {
		s.shares[i] = new([sha256.Size]byte)
	}
	return s
}

// rekey draws a new key. Each lock uses one, so a keystream is never reused.
func (s *sealer) rekey() {
	for _, share := range s.shares {
		if _, err := rand.Read(share[:]); err != nil {
			panic("pageman: failed to generate key: " + err.Error())
		}
	}
}

// xor writes src XOR keystream to dst.
func (s *sealer) xor(dst, src []byte) {
	var block [sha256.Size + 8]byte // key, then counter
	var stream [sha256.Size]byte
	defer clear(block[:])
	defer clear(stream[:])

	for _, share := range s.shares {
		for i, b := range share {
			block[i] ^= b
		}
	}
	for n := 0; n*sha256.Size < len(src); n++ {
		binary.LittleEndian.PutUint64(block[sha256.Size:], uint64(n)) //nolint:gosec // n is not negative
		stream = sha256.Sum256(block[:])
		for i := n * sha256.Size; i < min(len(src), (n+1)*sha256.Size); i++ {
			dst[i] = src[i] ^ stream[i%sha256.Size]
		}
	}
}

func (s *sealer) wipe() {
	for _, share := range s.shares {
		clear(share[:])
	}
}
