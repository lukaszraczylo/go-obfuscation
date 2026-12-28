package main

import (
	"bytes"
	"encoding/hex"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"testing"
)

func pack(t *testing.T, args ...string) (stdout, stderr string, exit int) {
	t.Helper()
	cmd := exec.Command("go", append([]string{"run", "."}, args...)...) //nolint:gosec // test-controlled arguments
	cmd.Dir = "."
	var so, se bytes.Buffer
	cmd.Stdout = &so
	cmd.Stderr = &se
	err := cmd.Run()
	if err != nil {
		if ee, ok := err.(*exec.ExitError); ok {
			return so.String(), se.String(), ee.ExitCode()
		}
		return so.String(), se.String(), -1
	}
	return so.String(), se.String(), 0
}

func TestPackUnpackRoundtrip(t *testing.T) {
	dir := t.TempDir()
	inPath := filepath.Join(dir, "input.bin")
	outPath := filepath.Join(dir, "packed.go")
	stubOut := filepath.Join(dir, "decoded.bin")

	payload := []byte("packer-mvp-roundtrip-\x00\x01\x02binary\xff")
	if err := os.WriteFile(inPath, payload, 0o600); err != nil {
		t.Fatal(err)
	}

	// Use a fixed key so the test is deterministic.
	key := make([]byte, 32)
	for i := range key {
		key[i] = byte(i)
	}

	stdout, stderr, code := pack(t, "-in", inPath, "-out", outPath, "-key", hex.EncodeToString(key))
	if code != 0 {
		t.Fatalf("packer exit %d\nstdout: %s\nstderr: %s", code, stdout, stderr)
	}

	// Run the generated stub with go run, capturing stdout.
	run := exec.Command("go", "run", outPath)
	var runOut, runErr bytes.Buffer
	run.Stdout = &runOut
	run.Stderr = &runErr
	if err := run.Run(); err != nil {
		t.Fatalf("stub run failed: %v\nstderr: %s", err, runErr.String())
	}

	_ = stubOut
	if !bytes.Equal(runOut.Bytes(), payload) {
		t.Fatalf("decoded mismatch:\n got %x\nwant %x", runOut.Bytes(), payload)
	}
}

func TestPackInvalidKey(t *testing.T) {
	dir := t.TempDir()
	inPath := filepath.Join(dir, "input.bin")
	outPath := filepath.Join(dir, "packed.go")
	if err := os.WriteFile(inPath, []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}

	// Non-hex string.
	_, _, code := pack(t, "-in", inPath, "-out", outPath, "-key", "zzznothex")
	if code == 0 {
		t.Fatal("expected non-zero exit for invalid hex key")
	}

	// Valid hex, wrong length.
	_, _, code = pack(t, "-in", inPath, "-out", outPath, "-key", "deadbeef")
	if code == 0 {
		t.Fatal("expected non-zero exit for wrong-length key")
	}
}

func TestPackMissingFlags(t *testing.T) {
	_, _, code := pack(t)
	if code == 0 {
		t.Fatal("expected non-zero exit when -in/-out missing")
	}
	_, _, code = pack(t, "-in", "x")
	if code == 0 {
		t.Fatal("expected non-zero exit when -out missing")
	}
}

func TestPackStubIsPrivate(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("Windows has no POSIX file modes")
	}
	dir := t.TempDir()
	inPath := filepath.Join(dir, "input.bin")
	if err := os.WriteFile(inPath, []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	existing := filepath.Join(dir, "existing.go")
	if err := os.WriteFile(existing, []byte("old"), 0o644); err != nil { //nolint:gosec // the permissive mode is the case under test
		t.Fatal(err)
	}
	for _, out := range []string{filepath.Join(dir, "new.go"), existing} {
		if _, stderr, code := pack(t, "-in", inPath, "-out", out); code != 0 {
			t.Fatalf("packer exit %d: %s", code, stderr)
		}
		info, err := os.Stat(out)
		if err != nil {
			t.Fatal(err)
		}
		if got := info.Mode().Perm(); got != 0o600 {
			t.Errorf("%s: mode %o, want 600", filepath.Base(out), got)
		}
	}
}

type failingClose struct{ bytes.Buffer }

var errClose = errors.New("close failed")

func (*failingClose) Close() error { return errClose }

func TestRenderStubReportsCloseError(t *testing.T) {
	err := renderStub(&failingClose{}, map[string]string{"Payload": "1", "KeyHex": "00"})
	if !errors.Is(err, errClose) {
		t.Fatalf("got %v, want the Close error", err)
	}
}
