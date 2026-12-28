//go:build linux || darwin

package syscallobf

import (
	"os"
	"path/filepath"
	"syscall"
	"testing"
)

func TestObfWrappers(t *testing.T) {
	if got := ObfGetpid(); got != os.Getpid() {
		t.Errorf("ObfGetpid() = %d, want %d", got, os.Getpid())
	}
	if err := ObfKill(os.Getpid(), 0); err != nil {
		t.Errorf("ObfKill(self, 0) = %v", err)
	}

	path := filepath.Join(t.TempDir(), "f")
	if err := os.WriteFile(path, []byte("abcdef"), 0o600); err != nil {
		t.Fatal(err)
	}
	fd, err := ObfOpen(path, syscall.O_RDONLY, 0)
	if err != nil {
		t.Fatal(err)
	}
	if off, err := ObfLseek(fd, 2, 0); off != 2 || err != nil {
		t.Errorf("ObfLseek = %d, %v", off, err)
	}
	buf := make([]byte, 16)
	if n, err := ObfRead(fd, buf); err != nil || string(buf[:max(n, 0)]) != "cdef" {
		t.Errorf("ObfRead = %q, %v", buf[:max(n, 0)], err)
	}
	if err := ObfClose(fd); err != nil {
		t.Errorf("ObfClose = %v", err)
	}
}

func TestOpenFilePassesMode(t *testing.T) {
	path := filepath.Join(t.TempDir(), "created")
	fd, err := OpenFile(path, syscall.O_CREAT|syscall.O_WRONLY, 0o600)
	if err != nil {
		t.Fatal(err)
	}
	if closeErr := syscall.Close(fd); closeErr != nil {
		t.Fatal(closeErr)
	}
	info, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	if info.Mode().Perm() != 0o600 {
		t.Errorf("mode = %o, want 600", info.Mode().Perm())
	}
}
