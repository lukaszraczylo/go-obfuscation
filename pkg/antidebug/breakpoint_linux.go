//go:build linux

package antidebug

import (
	"fmt"
	"syscall"
)

func CheckHardwareBreakpoints() (bool, error) {
	// Go 1.27 no longer exposes the debug registers on syscall.PtraceRegs, so
	// read them from the traced process's user area with PTRACE_PEEKUSER, the
	// same way checkHardwareBreakpoints does.
	const (
		ptracePeekUser = 3
		offsetofDR0    = 6 * 8 // offsetof(struct user, u_debugreg[0])
	)
	for i := 0; i < 4; i++ {
		dr, _, e := syscall.Syscall6(
			syscall.SYS_PTRACE,
			uintptr(ptracePeekUser),
			0,
			uintptr(offsetofDR0+i*8),
			0, 0, 0,
		)
		if e != 0 {
			return false, fmt.Errorf("antidebug: ptrace PEEKUSER failed: %v", e)
		}
		if dr != 0 {
			return true, nil
		}
	}
	return false, nil
}
