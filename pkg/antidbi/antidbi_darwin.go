//go:build darwin

package antidbi

import (
	"os"
	"strings"
	"syscall"
	"time"
)

var dylibSignatures = []string{
	"frida-agent",
	"frida-gadget",
	"frida-tracer",
}

var dylibSearchPaths = []string{
	"/usr/local/lib/",
	"/usr/lib/",
	"/Library/Frameworks/",
}

var darwinEnvSignatures = []string{
	"frida",
	"frida-agent",
	"frida-gadget",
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
	dyld := os.Getenv("DYLD_INSERT_LIBRARIES")
	if dyld != "" {
		lower := strings.ToLower(dyld)
		for _, sig := range dylibSignatures {
			if strings.Contains(lower, sig) {
				return true
			}
		}
	}

	for _, dir := range dylibSearchPaths {
		entries, err := os.ReadDir(dir)
		if err != nil {
			continue
		}
		for _, entry := range entries {
			name := strings.ToLower(entry.Name())
			for _, sig := range dylibSignatures {
				if strings.Contains(name, sig) {
					return true
				}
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
		val := os.Getenv(v)
		if val == "" {
			continue
		}
		lower := strings.ToLower(val)
		for _, sig := range darwinEnvSignatures {
			if strings.Contains(lower, sig) {
				return true
			}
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
