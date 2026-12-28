//go:build linux || darwin || windows

package antidebug

import (
	"encoding/binary"
	"fmt"
	"os"
	"reflect"
	"runtime"
)

const prologueSize = 8

// CheckHooks looks for a jump or a breakpoint at the entry of functions that an
// instrumentation tool is likely to hook. It does not scan for INT3 runs: Go
// pads functions with INT3 bytes on amd64.
func CheckHooks() error {
	targets := []struct {
		fn   any
		name string
	}{
		{os.Exit, "os.Exit"},
		{runtime.Goexit, "runtime.Goexit"},
		{fmt.Printf, "fmt.Printf"},
		{os.ReadFile, "os.ReadFile"},
	}

	for _, t := range targets {
		addr := reflect.ValueOf(t.fn).Pointer()
		code, err := readCode(addr, prologueSize)
		if err != nil {
			continue
		}
		if kind := hookedPrologue(code, runtime.GOARCH); kind != "" {
			return fmt.Errorf("antidebug: %s detected at %s (0x%x)", kind, t.name, addr)
		}
	}
	return nil
}

// hookedPrologue names the hook that code, the first bytes of a function, shows.
func hookedPrologue(code []byte, arch string) string {
	switch arch {
	case "amd64", "386":
		switch {
		case len(code) >= 1 && code[0] == 0xE9:
			return "JMP hook"
		case len(code) >= 1 && code[0] == 0xEB:
			return "short JMP hook"
		case len(code) >= 2 && code[0] == 0xFF && code[1] == 0x25:
			return "indirect JMP hook"
		case len(code) >= 1 && code[0] == 0xCC:
			return "INT3 breakpoint"
		}
	case "arm64":
		if len(code) < 4 {
			return ""
		}
		instr := binary.LittleEndian.Uint32(code)
		switch {
		case instr&0xFC000000 == 0x14000000:
			return "ARM64 B hook"
		case instr&0xFFFFFC1F == 0xD61F0000:
			return "ARM64 BR hook"
		case instr&0xFFE0001F == 0xD4200000:
			return "ARM64 BRK breakpoint"
		}
		// Frida and similar tools load the target address, then branch.
		if len(code) >= 8 && instr&0xFF000000 == 0x58000000 &&
			binary.LittleEndian.Uint32(code[4:])&0xFFFFFC1F == 0xD61F0000 {
			return "ARM64 LDR/BR hook"
		}
	}
	return ""
}
