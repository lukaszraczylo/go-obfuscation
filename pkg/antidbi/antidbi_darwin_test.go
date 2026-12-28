package antidbi

import (
	"testing"
	"time"
)

// A raw Mach trap ends the test binary with SIGSYS.
func TestCheckAndAntiAttachSurvive(t *testing.T) {
	_ = Check()
	if checkFridaPort() {
		t.Skip("a process listens on the Frida port")
	}
	AntiAttach()
	time.Sleep(1200 * time.Millisecond)
}
