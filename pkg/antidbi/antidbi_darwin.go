//go:build darwin

package antidbi

import (
	"bytes"
	"encoding/binary"
	"os"
	"slices"
	"syscall"
	"time"
	"unsafe"
)

// proc_info(2) constants and the layout of struct proc_regionwithpathinfo.
const (
	sysProcInfo           = 336
	procInfoCallPidInfo   = 2
	procPidRegionPathInfo = 8
	regionInfoSize        = 1272
	regionAddress         = 80
	regionSize            = 88
	regionPath            = 248
	maxRegions            = 1 << 16
)

func checkMemoryMaps() bool {
	return false
}

func checkUnixSockets() bool {
	return false
}

func checkThreadNames() bool {
	return false
}

// checkLoadedImages looks at what this process has mapped. A module that is
// only installed on the machine is not a sign of instrumentation.
func checkLoadedImages() bool {
	return envHasDBI(os.Getenv("DYLD_INSERT_LIBRARIES")) || slices.ContainsFunc(mappedFiles(), isDBIFile)
}

// mappedFiles returns the path of each file-backed memory region.
func mappedFiles() []string {
	var (
		files []string
		buf   [regionInfoSize]byte
		addr  uint64
	)
	pid := uintptr(os.Getpid())
	for range maxRegions {
		n, _, errno := syscall.Syscall6(sysProcInfo, procInfoCallPidInfo, pid, procPidRegionPathInfo,
			uintptr(addr), uintptr(unsafe.Pointer(&buf[0])), regionInfoSize) //nolint:gosec // the kernel fills the fixed buffer
		if errno != 0 || n < regionInfoSize {
			break
		}
		if path, _, _ := bytes.Cut(buf[regionPath:], []byte{0}); len(path) > 0 {
			files = append(files, string(path))
		}
		next := binary.LittleEndian.Uint64(buf[regionAddress:]) + binary.LittleEndian.Uint64(buf[regionSize:])
		if next <= addr {
			break
		}
		addr = next
	}
	return files
}

// checkMachPorts reports nothing: a Mach port lookup needs libSystem through
// cgo, and a raw Mach trap kills the process with SIGSYS.
func checkMachPorts() bool {
	return false
}

func checkEnvironment() bool {
	envVars := []string{
		"DYLD_INSERT_LIBRARIES",
		"DYLD_FRAMEWORK_PATH",
		"DYLD_LIBRARY_PATH",
		"DYLD_FALLBACK_FRAMEWORK_PATH",
		"DYLD_FALLBACK_LIBRARY_PATH",
	}

	for _, v := range envVars {
		if envHasDBI(os.Getenv(v)) {
			return true
		}
	}

	return false
}

func AntiAttach() {
	go func() {
		for {
			time.Sleep(500 * time.Millisecond)
			if checkLoadedImages() || checkMachPorts() || checkEnvironment() || checkFridaPort() {
				syscall.Exit(66)
			}
		}
	}()
}
