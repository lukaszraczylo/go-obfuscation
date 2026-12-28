//go:build windows

package antidebug

import (
	"fmt"
	"syscall"
	"unsafe"
)

var procReadProcessMemory = kernel32.NewProc("ReadProcessMemory")

func readCode(addr uintptr, size int) ([]byte, error) {
	currentProc, err := syscall.GetCurrentProcess()
	if err != nil {
		return nil, err
	}
	buf := make([]byte, size)
	var bytesRead uintptr
	ret, _, callErr := procReadProcessMemory.Call(
		uintptr(currentProc),
		addr,
		uintptr(unsafe.Pointer(&buf[0])),
		uintptr(len(buf)),
		uintptr(unsafe.Pointer(&bytesRead)),
	)
	if ret == 0 {
		return nil, fmt.Errorf("antidebug: ReadProcessMemory: %w", callErr)
	}
	return buf[:bytesRead], nil
}
