//go:build linux

package syscallobf

import (
	"crypto/rand"
	"syscall"
	"unsafe"
)

// atFDCWD is AT_FDCWD, which the syscall package dropped in Go 1.27.
// The kernel value is fixed per architecture; -100 on linux/amd64 and arm64.
var atFDCWD = -100

var key [4]byte

var (
	obfOpenat   ObfuscatedCall
	obfRead     ObfuscatedCall
	obfWrite    ObfuscatedCall
	obfClose    ObfuscatedCall
	obfMprotect ObfuscatedCall
)

func init() {
	if _, err := rand.Read(key[:]); err != nil {
		panic("syscallobf: failed to generate random key: " + err.Error())
	}

	obfOpenat = encode(syscall.SYS_OPENAT, key)
	obfRead = encode(syscall.SYS_READ, key)
	obfWrite = encode(syscall.SYS_WRITE, key)
	obfClose = encode(syscall.SYS_CLOSE, key)
	obfMprotect = encode(syscall.SYS_MPROTECT, key)
}

//go:nosplit
func OpenFile(path string, flags int, mode uint32) (int, error) {
	p, err := syscall.BytePtrFromString(path)
	if err != nil {
		return 0, err
	}
	r1, _, errno := syscall.Syscall6(
		obfOpenat.Num(),
		uintptr(atFDCWD),
		uintptr(unsafe.Pointer(p)),
		uintptr(flags),
		uintptr(mode),
		0, 0,
	)
	if errno != 0 {
		return int(r1), errno
	}
	return int(r1), nil
}

//go:nosplit
func SysRead(fd int, buf []byte) (int, error) {
	var p *byte
	if len(buf) > 0 {
		p = &buf[0]
	}
	r1, _, errno := syscall.Syscall(
		obfRead.Num(),
		uintptr(fd),
		uintptr(unsafe.Pointer(p)),
		uintptr(len(buf)),
	)
	if errno != 0 {
		return int(r1), errno
	}
	return int(r1), nil
}

//go:nosplit
func SysWrite(fd int, buf []byte) (int, error) {
	var p *byte
	if len(buf) > 0 {
		p = &buf[0]
	}
	r1, _, errno := syscall.Syscall(
		obfWrite.Num(),
		uintptr(fd),
		uintptr(unsafe.Pointer(p)),
		uintptr(len(buf)),
	)
	if errno != 0 {
		return int(r1), errno
	}
	return int(r1), nil
}

//go:nosplit
func SysClose(fd int) error {
	_, _, errno := syscall.Syscall(
		obfClose.Num(),
		uintptr(fd),
		0,
		0,
	)
	if errno != 0 {
		return errno
	}
	return nil
}

//go:nosplit
func SysMprotect(addr uintptr, length int, prot int) error {
	_, _, errno := syscall.Syscall(
		obfMprotect.Num(),
		addr,
		uintptr(length),
		uintptr(prot),
	)
	if errno != 0 {
		return errno
	}
	return nil
}
