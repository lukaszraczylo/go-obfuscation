package integrity

import (
	"bufio"
	"bytes"
	"debug/elf"
	"debug/macho"
	"debug/pe"
	"encoding/binary"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

const patchSymbol = "main.patchTarget"

func buildVictim(t *testing.T, goos, expected string) string {
	t.Helper()
	out := filepath.Join(t.TempDir(), "victim")
	cmd := exec.Command("go", "build", "-buildvcs=false", //nolint:gosec // fixed go build of the test fixture
		"-ldflags=-buildid= -X main.expected="+expected, "-o", out, "./testdata/victim")
	cmd.Env = append(os.Environ(), "GOOS="+goos, "CGO_ENABLED=0")
	if b, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("build victim: %v\n%s", err, b)
	}
	return out
}

// patchOffset returns the file offset of the patch target.
func patchOffset(t *testing.T, path, goos string) int64 {
	t.Helper()
	switch goos {
	case "linux":
		f, err := elf.Open(path)
		if err != nil {
			t.Fatal(err)
		}
		defer f.Close()
		syms, err := f.Symbols()
		if err != nil {
			t.Fatal(err)
		}
		for _, s := range syms {
			if s.Name == patchSymbol {
				sec := f.Sections[s.Section]
				return int64(s.Value - sec.Addr + sec.Offset) //nolint:gosec // offset in a test binary
			}
		}
	case "darwin":
		f, err := macho.Open(path)
		if err != nil {
			t.Fatal(err)
		}
		defer f.Close()
		for _, s := range f.Symtab.Syms {
			if s.Name == patchSymbol {
				sec := f.Sections[s.Sect-1]
				return int64(s.Value-sec.Addr) + int64(sec.Offset) //nolint:gosec // offset in a test binary
			}
		}
	case "windows":
		f, err := pe.Open(path)
		if err != nil {
			t.Fatal(err)
		}
		defer f.Close()
		for _, s := range f.Symbols {
			if s.Name == patchSymbol {
				return int64(f.Sections[s.SectionNumber-1].Offset + s.Value)
			}
		}
	}
	t.Fatalf("symbol %s not found", patchSymbol)
	return 0
}

func patched(t *testing.T, path, goos string) []byte {
	t.Helper()
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	off := patchOffset(t, path, goos)
	for i := range int64(4) {
		data[off+i] ^= 0xff
	}
	return data
}

func writeExe(t *testing.T, data []byte) string {
	t.Helper()
	out := filepath.Join(t.TempDir(), "patched")
	if err := os.WriteFile(out, data, 0o755); err != nil { //nolint:gosec // the test runs the file
		t.Fatal(err)
	}
	return out
}

func codeHash(t *testing.T, path string) string {
	t.Helper()
	h, err := ComputeHashForEmbedding(path)
	if err != nil {
		t.Fatal(err)
	}
	return h
}

// repoint appends a pristine copy of the code section and points its header at
// the copy, which the loader ignores on ELF.
func repoint(t *testing.T, pristine, data []byte, goos string) []byte {
	t.Helper()
	newOff := uint64(len(data))
	switch goos {
	case "linux":
		f, err := elf.NewFile(bytes.NewReader(pristine))
		if err != nil {
			t.Fatal(err)
		}
		for i, s := range f.Sections {
			if s.Name != ".text" {
				continue
			}
			data = append(data, pristine[s.Offset:s.Offset+s.Size]...)
			shoff := binary.LittleEndian.Uint64(data[0x28:])
			shentsize := uint64(binary.LittleEndian.Uint16(data[0x3a:]))
			binary.LittleEndian.PutUint64(data[shoff+uint64(i)*shentsize+0x18:], newOff)
			return data
		}
	case "darwin":
		f, err := macho.NewFile(bytes.NewReader(pristine))
		if err != nil {
			t.Fatal(err)
		}
		s := f.Section("__text")
		data = append(data, pristine[s.Offset:uint64(s.Offset)+s.Size]...)
		name := make([]byte, 16)
		copy(name, "__text")
		hdr := bytes.Index(data, name)
		binary.LittleEndian.PutUint32(data[hdr+48:], uint32(newOff)) //nolint:gosec // offset in a test binary
		return data
	}
	t.Fatalf("no code section for %s", goos)
	return nil
}

func TestCodeHashAcrossFormats(t *testing.T) {
	a, b := strings.Repeat("a", 64), strings.Repeat("b", 64)
	for _, goos := range []string{"linux", "darwin", "windows"} {
		t.Run(goos, func(t *testing.T) {
			victim := buildVictim(t, goos, a)
			want := codeHash(t, victim)

			if got := codeHash(t, buildVictim(t, goos, b)); got != want {
				t.Errorf("embedded value changes the hash: the hash cannot be embedded")
			}
			data := patched(t, victim, goos)
			if codeHash(t, writeExe(t, data)) == want {
				t.Error("patched code keeps the hash")
			}
			if goos == "windows" {
				return
			}
			pristine, err := os.ReadFile(victim)
			if err != nil {
				t.Fatal(err)
			}
			if codeHash(t, writeExe(t, repoint(t, pristine, data, goos))) == want {
				t.Error("repointed section header hides the patch")
			}
		})
	}
}

// resign gives a patched Mach-O a valid signature, without which it cannot run.
func resign(t *testing.T, path string) {
	t.Helper()
	if runtime.GOOS != "darwin" {
		return
	}
	if b, err := exec.Command("codesign", "--force", "--sign", "-", path).CombinedOutput(); err != nil {
		t.Fatalf("codesign: %v\n%s", err, b)
	}
}

func run(t *testing.T, path string) string {
	t.Helper()
	b, err := exec.Command(path).CombinedOutput()
	if err != nil {
		t.Fatalf("run %s: %v\n%s", path, err, b)
	}
	return strings.TrimSpace(string(b))
}

func TestVerifyRunningBinary(t *testing.T) {
	if runtime.GOOS != "linux" && runtime.GOOS != "darwin" {
		t.Skip("needs a runnable ELF or Mach-O victim")
	}
	want := codeHash(t, buildVictim(t, runtime.GOOS, strings.Repeat("0", 64)))
	victim := buildVictim(t, runtime.GOOS, want)

	if got := run(t, victim); got != "ok" {
		t.Fatalf("unmodified binary: %q", got)
	}

	signed := writeExe(t, mustRead(t, victim))
	resign(t, signed)
	if got := run(t, signed); got != "ok" {
		t.Errorf("re-signed binary: %q", got)
	}

	bad := writeExe(t, patched(t, victim, runtime.GOOS))
	resign(t, bad)
	if got := run(t, bad); !strings.Contains(got, "tampered") {
		t.Errorf("patched binary: %q", got)
	}
}

func mustRead(t *testing.T, path string) []byte {
	t.Helper()
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	return data
}

// A pristine file renamed over the path of a patched process must not be hashed.
func TestVerifyReplacedFile(t *testing.T) {
	if runtime.GOOS != "linux" {
		t.Skip("only Linux can reopen the running inode")
	}
	want := codeHash(t, buildVictim(t, runtime.GOOS, strings.Repeat("0", 64)))
	victim := buildVictim(t, runtime.GOOS, want)
	bad := writeExe(t, patched(t, victim, runtime.GOOS))

	cmd := exec.Command(bad, "wait")
	in, err := cmd.StdinPipe()
	if err != nil {
		t.Fatal(err)
	}
	out, err := cmd.StdoutPipe()
	if err != nil {
		t.Fatal(err)
	}
	if startErr := cmd.Start(); startErr != nil {
		t.Fatal(startErr)
	}
	r := bufio.NewReader(out)
	if _, readErr := r.ReadString('\n'); readErr != nil {
		t.Fatal(readErr)
	}
	// An emulator (Rosetta, qemu) is the real executable and reopens the guest by path.
	if exe, linkErr := os.Readlink(fmt.Sprintf("/proc/%d/exe", cmd.Process.Pid)); linkErr == nil && exe != bad {
		_ = in.Close()
		_ = cmd.Wait()
		t.Skipf("victim runs under %s", exe)
	}
	if renameErr := os.Rename(victim, bad); renameErr != nil {
		t.Fatal(renameErr)
	}
	if _, writeErr := io.WriteString(in, "\n"); writeErr != nil {
		t.Fatal(writeErr)
	}
	got, err := r.ReadString('\n')
	if err != nil {
		t.Fatal(err)
	}
	if err := cmd.Wait(); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(got, "tampered") {
		t.Errorf("replaced file: %q", got)
	}
}
