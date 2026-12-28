//go:build darwin

package antidebug

import (
	"unsafe"

	"github.com/lukaszraczylo/go-obfuscation/internal/ptr"
)

func readCode(addr uintptr, size int) ([]byte, error) {
	buf := make([]byte, size)
	copy(buf, unsafe.Slice((*byte)(ptr.Pointer(addr)), size))
	return buf, nil
}
