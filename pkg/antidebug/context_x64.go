package antidebug

import "unsafe"

// CONTEXT_AMD64 | CONTEXT_DEBUG_REGISTERS
//
//lint:ignore U1000 used by the windows/amd64 build
const contextDebugRegisters = 0x00100010

// contextAMD64 is the Windows x64 CONTEXT structure. GetThreadContext writes
// all 1232 bytes of it and requires 16-byte alignment.
type contextAMD64 struct {
	_            [6]uint64 // P1Home-P6Home
	contextFlags uint32
	_            uint32    // MxCsr
	_            [6]uint16 // segment registers
	_            uint32    // EFlags
	dr0          uint64
	dr1          uint64
	dr2          uint64
	dr3          uint64
	dr6          uint64
	dr7          uint64
	_            [1112]byte // integer, floating point and vector state
}

//lint:ignore U1000 used by the windows/amd64 build
func newContextAMD64() *contextAMD64 {
	const align = 16
	buf := make([]byte, unsafe.Sizeof(contextAMD64{})+align-1)
	off := -uintptr(unsafe.Pointer(&buf[0])) & (align - 1)
	return (*contextAMD64)(unsafe.Pointer(&buf[off]))
}
