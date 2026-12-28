//go:build linux || darwin

package syscallobf

import (
	"syscall"
	"testing"
)

func TestObfMmapMprotect(t *testing.T) {
	size := uintptr(syscall.Getpagesize())
	addr, err := ObfMmap(0, size, syscall.PROT_READ|syscall.PROT_WRITE, syscall.MAP_PRIVATE|syscall.MAP_ANON, -1, 0)
	if err != nil {
		t.Fatal(err)
	}
	if err := ObfMprotect(addr, size, syscall.PROT_READ); err != nil {
		t.Errorf("ObfMprotect(0x%x) = %v", addr, err)
	}
}
