//go:build darwin

package antidbi

import (
	"os"
	"path/filepath"
	"slices"
	"syscall"
	"testing"
)

func TestCheckLoadedImagesSeesOnlyMappedModules(t *testing.T) {
	t.Setenv("DYLD_INSERT_LIBRARIES", "")
	name := filepath.Join(t.TempDir(), "frida-gadget.dylib")
	if err := os.WriteFile(name, make([]byte, os.Getpagesize()), 0o600); err != nil {
		t.Fatal(err)
	}
	if checkLoadedImages() {
		t.Fatal("a module that is only on disk was reported")
	}

	f, err := os.Open(name)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = f.Close() })
	data, err := syscall.Mmap(int(f.Fd()), 0, os.Getpagesize(), syscall.PROT_READ, syscall.MAP_PRIVATE)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = syscall.Munmap(data) })

	if !checkLoadedImages() {
		t.Fatalf("mapped module not reported, mapped files: %q", mappedFiles())
	}
}

func TestMappedFilesHoldsTheExecutable(t *testing.T) {
	exe, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	if exe, err = filepath.EvalSymlinks(exe); err != nil {
		t.Fatal(err)
	}
	if files := mappedFiles(); !slices.Contains(files, exe) {
		t.Fatalf("%s is not among %q", exe, files)
	}
}
