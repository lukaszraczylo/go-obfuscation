package pageman

import (
	"bytes"
	"testing"
	"time"
)

func TestLockedBufferUsesAFreshNonRepeatingKey(t *testing.T) {
	plain := make([]byte, 100) // zeros show the keystream itself
	sb := NewSecureBuffer(bytes.Clone(plain), time.Hour)
	defer sb.Close()

	first := bytes.Clone(sb.encrypted)
	if bytes.Equal(first[:32], first[32:64]) {
		t.Error("the keystream repeats")
	}
	for _, share := range sb.seal.shares {
		if bytes.Equal(share[:], first[:32]) {
			t.Error("one key share alone decrypts the buffer")
		}
	}

	if err := sb.Access(func(b []byte) {
		if !bytes.Equal(b, plain) {
			t.Errorf("plaintext = %x", b)
		}
	}); err != nil {
		t.Fatal(err)
	}
	if bytes.Equal(first, sb.encrypted) {
		t.Error("the next lock reused the key")
	}
}

func TestCloseWipesTheKeyShares(t *testing.T) {
	sb := NewSecureBuffer([]byte("DUMMY-SECRET"), time.Hour)
	sb.Close()
	for i, share := range sb.seal.shares {
		if *share != [32]byte{} {
			t.Errorf("share %d was not wiped", i)
		}
	}
}
