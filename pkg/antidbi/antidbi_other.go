//go:build !linux && !darwin

package antidbi

import (
	"syscall"
	"time"
)

// Only the Frida port probe has an implementation on this platform.

func checkMemoryMaps() bool   { return false }
func checkUnixSockets() bool  { return false }
func checkThreadNames() bool  { return false }
func checkLoadedImages() bool { return false }
func checkMachPorts() bool    { return false }
func checkEnvironment() bool  { return false }

func AntiAttach() {
	go func() {
		for {
			time.Sleep(500 * time.Millisecond)
			if checkFridaPort() {
				syscall.Exit(66)
			}
		}
	}()
}
