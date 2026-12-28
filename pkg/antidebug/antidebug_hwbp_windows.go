//go:build windows && amd64

package antidebug

import (
	"syscall"
	"unsafe"
)

func checkHardwareBreakpoints() bool {
	kernel32 := syscall.NewLazyDLL("kernel32.dll")
	getCurrentThread := kernel32.NewProc("GetCurrentThread")
	getThreadContext := kernel32.NewProc("GetThreadContext")

	thread, _, _ := getCurrentThread.Call()

	ctx := newContextAMD64()
	ctx.contextFlags = contextDebugRegisters

	ret, _, _ := getThreadContext.Call(
		thread,
		uintptr(unsafe.Pointer(ctx)),
	)
	if ret == 0 {
		return false
	}

	// DR7 bits 0,2,4,6 enable DR0-DR3.
	return ctx.dr0 != 0 || ctx.dr1 != 0 || ctx.dr2 != 0 || ctx.dr3 != 0 || ctx.dr7&0x55 != 0
}
