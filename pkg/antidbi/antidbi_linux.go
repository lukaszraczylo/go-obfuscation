//go:build linux

package antidbi

import (
	"os"
	"syscall"
	"time"
	"unsafe"
)

// atFDCWD is AT_FDCWD, which the syscall package does not export.
var atFDCWD = -100

// readFileSyscall reads to EOF: procfs returns about a page per read call.
func readFileSyscall(path string) ([]byte, error) {
	pathPtr, err := syscall.BytePtrFromString(path)
	if err != nil {
		return nil, err
	}
	fd, _, errno := syscall.Syscall6(
		syscall.SYS_OPENAT,
		uintptr(atFDCWD),
		uintptr(unsafe.Pointer(pathPtr)),
		uintptr(syscall.O_RDONLY|syscall.O_CLOEXEC),
		0, 0, 0,
	)
	if errno != 0 {
		return nil, errno
	}
	defer syscall.Close(int(fd))

	var out []byte
	buf := make([]byte, 64*1024)
	for {
		n, err := syscall.Read(int(fd), buf)
		switch {
		case err == syscall.EINTR:
			continue
		case err != nil:
			return nil, err
		case n == 0:
			return out, nil
		}
		out = append(out, buf[:n]...)
	}
}

func checkMemoryMaps() bool {
	data, err := readFileSyscall("/proc/self/maps")
	return err == nil && mapsHaveDBI(string(data))
}

func checkUnixSockets() bool {
	data, err := readFileSyscall("/proc/net/unix")
	return err == nil && unixSocketsHaveDBI(string(data))
}

func checkThreadNames() bool {
	return ScanThreadsForFrida()
}

func checkLoadedImages() bool {
	return false
}

func checkMachPorts() bool {
	return false
}

func checkEnvironment() bool {
	suspiciousVars := []string{
		"LD_PRELOAD",
		"FRIDA_DNS_SERVER",
		"_JAVA_OPTIONS",
	}

	for _, v := range suspiciousVars {
		if envHasDBI(os.Getenv(v)) {
			return true
		}
	}
	return false
}

// attachDetected is what AntiAttach exits on. It leaves out the /tmp scan of
// Check, because any local user can create a matching file there.
func attachDetected() bool {
	return checkMemoryMaps() || ScanMemoryMapsForFrida() || checkUnixSockets() ||
		checkFridaPort() || checkThreadNames()
}

func AntiAttach() {
	go func() {
		for {
			time.Sleep(500 * time.Millisecond)
			if attachDetected() {
				syscall.Exit(66)
			}
		}
	}()
}
