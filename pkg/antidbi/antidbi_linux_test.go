package antidbi

import (
	"bytes"
	"os"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"unsafe"
)

func TestReadFileSyscallReadsToEOF(t *testing.T) {
	path := filepath.Join(t.TempDir(), "big")
	want := bytes.Repeat([]byte("0123456789abcdef"), 20000)
	if err := os.WriteFile(path, want, 0o600); err != nil {
		t.Fatal(err)
	}
	got, err := readFileSyscall(path)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(got, want) {
		t.Errorf("read %d of %d bytes", len(got), len(want))
	}
}

func mapFile(t *testing.T, path string) {
	t.Helper()
	if err := os.WriteFile(path, []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	f, err := os.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	mem, err := syscall.Mmap(int(f.Fd()), 0, 1, syscall.PROT_READ, syscall.MAP_PRIVATE)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = syscall.Munmap(mem) })
}

func TestMemoryMapsBeyondFirstPage(t *testing.T) {
	if checkMemoryMaps() {
		t.Skip("test process already matches a signature")
	}
	dir := t.TempDir()
	// The kernel places new mappings downwards, so the first one is listed last.
	mapFile(t, filepath.Join(dir, "frida-agent.so"))
	for i := range 200 {
		mapFile(t, filepath.Join(dir, "filler"+strconv.Itoa(i)))
	}

	maps, err := os.ReadFile("/proc/self/maps")
	if err != nil {
		t.Fatal(err)
	}
	if at := strings.Index(string(maps), "frida-agent.so"); at < 8192 {
		t.Fatalf("signature at offset %d, want it beyond the first pages", at)
	}
	if !checkMemoryMaps() {
		t.Error("signature beyond one page not detected")
	}
}

// libpinyin is a common input method library, not Intel Pin.
func TestLegitimateLibraryNames(t *testing.T) {
	if attachDetected() {
		t.Skip("test process already matches a signature")
	}
	mapFile(t, filepath.Join(t.TempDir(), "libpinyin.so.13"))
	if checkMemoryMaps() || ScanMemoryMapsForFrida() || attachDetected() {
		t.Error("libpinyin reported as instrumentation")
	}
}

// withThreadName runs fn while a thread of this process carries name.
func withThreadName(t *testing.T, name string, fn func()) {
	t.Helper()
	ready, done := make(chan error), make(chan struct{})
	go func() {
		// The thread ends with the goroutine, and takes the name with it.
		runtime.LockOSThread()
		p, err := syscall.BytePtrFromString(name)
		if err != nil {
			ready <- err
			return
		}
		if _, _, errno := syscall.RawSyscall(syscall.SYS_PRCTL, syscall.PR_SET_NAME, uintptr(unsafe.Pointer(p)), 0); errno != 0 {
			ready <- errno
			return
		}
		ready <- nil
		<-done
	}()
	if err := <-ready; err != nil {
		t.Fatal(err)
	}
	defer close(done)
	fn()
}

func TestThreadNames(t *testing.T) {
	if attachDetected() || Check() {
		t.Skip("test process already matches a signature")
	}
	for _, name := range []string{"gmain", "gdbus", "fridayreport", "frida-exporter"} {
		withThreadName(t, name, func() {
			if attachDetected() || Check() {
				t.Errorf("legitimate thread %q reported", name)
			}
		})
	}
	withThreadName(t, "gum-js-loop", func() {
		if !checkThreadNames() || !attachDetected() {
			t.Error("Frida thread not detected")
		}
	})
}
