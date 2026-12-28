package integrity

import (
	"bytes"
	"crypto/sha256"
	"debug/elf"
	"debug/macho"
	"debug/pe"
	"encoding/binary"
	"fmt"
	"hash"
	"io"
	"os"
	"runtime"
)

const (
	lcSegment64     = 0x19
	lcUUID          = 0x1b
	lcCodeSignature = 0x1d

	machoHeader32 = 28
	machoHeader64 = 32

	sPureInstructions = 0x80000000
	sSomeInstructions = 0x00000400

	peCntCode    = 0x00000020
	peMemExecute = 0x20000000
)

// selfImage names the running executable. On Linux /proc/self/exe follows the
// running inode, so a file renamed over the original path is not read instead.
func selfImage() (string, error) {
	if runtime.GOOS == "linux" {
		return "/proc/self/exe", nil
	}
	return os.Executable()
}

// hashTextSection hashes the code of the binary at path, in the format that the
// file declares, so that a binary for another OS can be hashed at build time.
func hashTextSection(path string) ([32]byte, error) {
	f, err := os.Open(path) //nolint:gosec // the caller names the binary to hash
	if err != nil {
		return [32]byte{}, err
	}
	defer func() { _ = f.Close() }() // read-only

	var magic [4]byte
	if _, readErr := f.ReadAt(magic[:], 0); readErr != nil {
		return [32]byte{}, fmt.Errorf("integrity: read magic: %w", readErr)
	}

	h := sha256.New()
	switch {
	case bytes.Equal(magic[:], []byte(elf.ELFMAG)):
		err = hashELF(h, f)
	case isMacho(magic):
		err = hashMacho(h, f)
	case magic[0] == 'M' && magic[1] == 'Z':
		err = hashPE(h, f)
	default:
		switch runtime.GOOS {
		case "linux", "darwin", "windows":
			return [32]byte{}, fmt.Errorf("integrity: unknown executable format")
		}
		return hashWholeFile(path)
	}
	if err != nil {
		return [32]byte{}, err
	}

	var out [32]byte
	h.Sum(out[:0])
	return out, nil
}

func isMacho(magic [4]byte) bool {
	m := binary.LittleEndian.Uint32(magic[:])
	return m == macho.Magic32 || m == macho.Magic64
}

// hashELF covers what the loader maps as executable. Section headers are
// ignored by the loader, so they cannot select the bytes.
func hashELF(h hash.Hash, r io.ReaderAt) error {
	f, err := elf.NewFile(r)
	if err != nil {
		return err
	}
	defer func() { _ = f.Close() }() // no-op for NewFile

	writeUints(h, f.Entry)
	found := false
	for _, p := range f.Progs {
		if p.Type != elf.PT_LOAD || p.Flags&elf.PF_X == 0 {
			continue
		}
		writeUints(h, p.Vaddr, p.Filesz, p.Memsz)
		if err := copyExact(h, p.Open(), p.Filesz); err != nil {
			return err
		}
		found = true
	}
	if !found {
		return fmt.Errorf("integrity: no executable segment")
	}
	return nil
}

// hashMacho covers the load commands and the instruction sections. __TEXT as a
// whole also holds read-only data, which includes the embedded expected hash.
// The load commands fix where each instruction section lies.
func hashMacho(h hash.Hash, r io.ReaderAt) error {
	f, err := macho.NewFile(r)
	if err != nil {
		return err
	}
	defer func() { _ = f.Close() }() // no-op for NewFile

	size := machoHeader32
	if f.Magic == macho.Magic64 {
		size = machoHeader64
	}
	head := make([]byte, size+int(f.Cmdsz))
	if _, err := r.ReadAt(head, 0); err != nil {
		return fmt.Errorf("integrity: read load commands: %w", err)
	}
	if err := maskSigningFields(head[size:], f.ByteOrder); err != nil {
		return err
	}
	h.Write(head)

	found := false
	for _, s := range f.Sections {
		if s.Flags&(sPureInstructions|sSomeInstructions) == 0 {
			continue
		}
		if err := copyExact(h, s.Open(), s.Size); err != nil {
			return err
		}
		found = true
	}
	if !found {
		return fmt.Errorf("integrity: no instruction section")
	}
	return nil
}

// maskSigningFields zeroes the load command fields that differ between builds or
// that codesign rewrites: the UUID, the signature location and __LINKEDIT sizes.
func maskSigningFields(cmds []byte, order binary.ByteOrder) error {
	for len(cmds) > 0 {
		if len(cmds) < 8 {
			return fmt.Errorf("integrity: truncated load command")
		}
		cmd, n := order.Uint32(cmds), int(order.Uint32(cmds[4:]))
		if n < 8 || n > len(cmds) {
			return fmt.Errorf("integrity: invalid load command size %d", n)
		}
		c := cmds[:n]
		switch {
		case cmd == lcUUID:
			clear(c[8:])
		case cmd == lcCodeSignature && n >= 16:
			clear(c[8:16])
		case cmd == lcSegment64 && n >= 56 && string(bytes.TrimRight(c[8:24], "\x00")) == "__LINKEDIT":
			clear(c[32:40]) // vmsize
			clear(c[48:56]) // filesize
		}
		cmds = cmds[n:]
	}
	return nil
}

func hashPE(h hash.Hash, r io.ReaderAt) error {
	f, err := pe.NewFile(r)
	if err != nil {
		return err
	}
	defer func() { _ = f.Close() }() // no-op for NewFile

	switch o := f.OptionalHeader.(type) {
	case *pe.OptionalHeader32:
		writeUints(h, uint64(o.AddressOfEntryPoint))
	case *pe.OptionalHeader64:
		writeUints(h, uint64(o.AddressOfEntryPoint))
	}

	found := false
	for _, s := range f.Sections {
		if s.Characteristics&(peCntCode|peMemExecute) == 0 {
			continue
		}
		writeUints(h, uint64(s.VirtualAddress), uint64(s.VirtualSize))
		if err := copyExact(h, s.Open(), uint64(s.Size)); err != nil {
			return err
		}
		found = true
	}
	if !found {
		return fmt.Errorf("integrity: no executable section")
	}
	return nil
}

func writeUints(h hash.Hash, values ...uint64) {
	for _, v := range values {
		var b [8]byte
		binary.LittleEndian.PutUint64(b[:], v)
		h.Write(b[:])
	}
}

func copyExact(dst io.Writer, src io.Reader, want uint64) error {
	n, err := io.Copy(dst, src)
	if err != nil {
		return err
	}
	if uint64(n) != want { //nolint:gosec // io.Copy returns a non-negative count
		return fmt.Errorf("integrity: truncated code: read %d of %d bytes", n, want)
	}
	return nil
}
