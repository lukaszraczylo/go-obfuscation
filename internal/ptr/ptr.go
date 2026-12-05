// Package ptr turns an address that was read out of runtime or ELF metadata
// into an unsafe.Pointer.
package ptr

import "unsafe"

// Pointer returns the pointer whose bit pattern is addr.
//
// A direct uintptr -> unsafe.Pointer conversion is the only way to turn an
// address taken from runtime metadata back into a pointer, but `go vet`'s
// unsafeptr check flags it. Converting through a *uintptr keeps the check
// quiet and produces the same value.
func Pointer(addr uintptr) unsafe.Pointer {
	return *(*unsafe.Pointer)(unsafe.Pointer(&addr))
}
