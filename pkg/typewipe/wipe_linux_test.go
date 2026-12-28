//go:build linux

package typewipe

import (
	"bytes"
	"syscall"
	"testing"
	"unsafe"
)

func TestWipeSectionZeroesMappedRange(t *testing.T) {
	size := syscall.Getpagesize()
	mem, err := syscall.Mmap(-1, 0, size, syscall.PROT_READ|syscall.PROT_WRITE, syscall.MAP_PRIVATE|syscall.MAP_ANON)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = syscall.Munmap(mem) }()
	for i := range mem {
		mem[i] = 0xAA
	}

	target := wipeTarget{name: "test", addr: uintptr(unsafe.Pointer(&mem[16])), size: 64, xtype: wipeZero}
	if err := wipeSection(target, 0); err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(mem[16:80], make([]byte, 64)) || mem[15] != 0xAA || mem[80] != 0xAA {
		t.Error("wrong range wiped")
	}
}
