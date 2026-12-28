package antidebug

import (
	"encoding/binary"
	"testing"
	"unsafe"
)

func arm64Code(instrs ...uint32) []byte {
	var b []byte
	for _, i := range instrs {
		b = binary.LittleEndian.AppendUint32(b, i)
	}
	return b
}

func TestCheckHooksCleanProcess(t *testing.T) {
	if err := CheckHooks(); err != nil {
		t.Errorf("CheckHooks() on an unmodified binary = %v", err)
	}
}

func TestHookedPrologue(t *testing.T) {
	cases := []struct {
		name string
		arch string
		code []byte
		want bool
	}{
		{"amd64 jmp", "amd64", []byte{0xE9, 0, 0, 0, 0}, true},
		{"amd64 int3", "amd64", []byte{0xCC, 0x90}, true},
		{"amd64 stack check", "amd64", []byte{0x49, 0x3B, 0x66, 0x10}, false},
		{"arm64 b", "arm64", arm64Code(0x14000010), true},
		{"arm64 br", "arm64", arm64Code(0xD61F0200), true},
		{"arm64 ldr br", "arm64", arm64Code(0x58000050, 0xD61F0200), true},
		{"arm64 brk", "arm64", arm64Code(0xD4200000), true},
		{"arm64 stack check", "arm64", arm64Code(0xF9400B90, 0xEB3063FF), false},
		// The low byte 0xE9 is an x86 JMP opcode, but this is an arm64 mov.
		{"arm64 x86 lookalike", "arm64", arm64Code(0xAA0103E9, 0xD503201F), false},
		{"short", "amd64", nil, false},
	}
	for _, c := range cases {
		if got := hookedPrologue(c.code, c.arch) != ""; got != c.want {
			t.Errorf("%s: detected=%v, want %v", c.name, got, c.want)
		}
	}
}

func TestContextAMD64Layout(t *testing.T) {
	var c contextAMD64
	if size := unsafe.Sizeof(c); size != 1232 {
		t.Errorf("size = %d, want 1232", size)
	}
	for name, got := range map[string][2]uintptr{
		"ContextFlags": {unsafe.Offsetof(c.contextFlags), 48},
		"Dr0":          {unsafe.Offsetof(c.dr0), 72},
		"Dr7":          {unsafe.Offsetof(c.dr7), 112},
	} {
		if got[0] != got[1] {
			t.Errorf("offset of %s = %d, want %d", name, got[0], got[1])
		}
	}
	if addr := uintptr(unsafe.Pointer(newContextAMD64())); addr%16 != 0 {
		t.Errorf("address 0x%x is not 16-byte aligned", addr)
	}
}
