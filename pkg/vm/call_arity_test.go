package vm

import (
	"strings"
	"testing"
)

func TestCallRejectsArityBeyondStack(t *testing.T) {
	for _, arity := range []int64{-1, 2, 1 << 40} {
		code := append(EncodeInstr(OpPush, arity), EncodeInstr(OpCall, 1)...)
		callouts := map[int]func([]int64) int64{1: func([]int64) int64 { return 0 }}
		func() {
			defer func() {
				msg, _ := recover().(string)
				if !strings.HasPrefix(msg, "vm: CALL arity") {
					t.Errorf("arity %d: panic = %q, want a VM arity error", arity, msg)
				}
			}()
			NewVM(code, callouts).Run()
		}()
	}
}
