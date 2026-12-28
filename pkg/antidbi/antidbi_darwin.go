//go:build darwin

package antidbi

import (
	"os"
	"syscall"
	"time"
)

var dylibSearchPaths = []string{
	"/usr/local/lib/",
	"/usr/lib/",
	"/Library/Frameworks/",
}

func checkMemoryMaps() bool {
	return false
}

func checkUnixSockets() bool {
	return false
}

func checkThreadNames() bool {
	return false
}

func checkLoadedImages() bool {
	if envHasDBI(os.Getenv("DYLD_INSERT_LIBRARIES")) {
		return true
	}

	for _, dir := range dylibSearchPaths {
		entries, err := os.ReadDir(dir)
		if err != nil {
			continue
		}
		for _, entry := range entries {
			if isDBIFile(entry.Name()) {
				return true
			}
		}
	}

	return false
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
