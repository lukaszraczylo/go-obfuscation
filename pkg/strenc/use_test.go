package strenc

import (
	"bytes"
	"testing"
)

func TestUseWipesThePlaintext(t *testing.T) {
	entry := func() *Pool {
		seed := [32]byte{1}
		iv := [16]byte{2}
		p := NewPool(seed, []Entry{{}})
		return NewPool(seed, []Entry{EncryptEntry("hunter2-secret", p.deriveSubkey(iv), iv)})
	}

	var kept []byte
	if err := entry().Use(0, func(b []byte) {
		if string(b) != "hunter2-secret" {
			t.Errorf("plaintext = %q", b)
		}
		kept = b
	}); err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(kept, make([]byte, len(kept))) {
		t.Errorf("plaintext not wiped: %q", kept)
	}

	func() {
		defer func() { _ = recover() }()
		_ = entry().Use(0, func(b []byte) { kept = b; panic("boom") })
	}()
	if !bytes.Equal(kept, make([]byte, len(kept))) {
		t.Errorf("plaintext not wiped after a panic: %q", kept)
	}

	if err := entry().Use(1, func([]byte) { t.Error("called for a bad index") }); err == nil {
		t.Error("want an error for a bad index")
	}
}
