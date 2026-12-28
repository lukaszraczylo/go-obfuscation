package antidebug

import (
	"os"
	"os/exec"
	"strings"
	"syscall"
	"testing"
)

const traceMeEnv = "ANTIDEBUG_TRACE_ME"

func TestCheckPtrace(t *testing.T) {
	if os.Getenv(traceMeEnv) != "" {
		// PT_TRACE_ME sets P_TRACED, as an attached debugger does.
		if _, _, errno := syscall.RawSyscall(syscall.SYS_PTRACE, 0, 0, 0); errno != 0 {
			t.Fatalf("PT_TRACE_ME: %v", errno)
		}
		err := checkPtrace()
		if err == nil || !strings.Contains(err.Error(), "P_TRACED") {
			t.Fatalf("checkPtrace() of a traced process = %v", err)
		}
		return
	}

	if err := checkPtrace(); err != nil {
		t.Skipf("the test process is already traced: %v", err)
	}
	cmd := exec.Command(os.Args[0], "-test.run=^TestCheckPtrace$") //nolint:gosec // reruns this test binary
	cmd.Env = append(os.Environ(), traceMeEnv+"=1")
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Errorf("traced child: %v\n%s", err, out)
	}
}

func TestCheckEnvHidesValue(t *testing.T) {
	t.Setenv("DELVE_LISTENER", "secret-value")
	err := checkEnv()
	if err == nil || strings.Contains(err.Error(), "secret-value") {
		t.Errorf("checkEnv() = %v, want an error without the value", err)
	}
}
