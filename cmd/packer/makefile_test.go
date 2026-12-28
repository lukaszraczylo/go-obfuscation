// Makefile gate tests live here because the repository root has no package.
package main

import (
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

const repoRoot = "../.."

// buildStub returns a fake garble step that emits a real executable with the given main body.
func buildStub(t *testing.T, body string) string {
	t.Helper()
	src := filepath.Join(t.TempDir(), "main.go")
	if err := os.WriteFile(src, []byte("package main\n\nimport \"os\"\n\nfunc main() { "+body+" }\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	return `go build -buildvcs=false -o "$out" '` + src + `'`
}

func makeObfuscated(t *testing.T, fakeGarble string) (string, error) {
	t.Helper()
	if runtime.GOOS == "windows" {
		t.Skip("the Makefile needs a POSIX shell")
	}
	script := filepath.Join(t.TempDir(), "garble")
	// The fake receives garble's arguments; $out is the value of -o.
	body := "#!/bin/sh\nwhile [ $# -gt 0 ]; do [ \"$1\" = -o ] && out=$2; shift; done\n" + fakeGarble + "\n"
	if err := os.WriteFile(script, []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
	// BUILD_DIR stays relative because the Makefile prefixes "./" to it.
	build, err := os.MkdirTemp(repoRoot, "build-gate-")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(build) })

	cmd := exec.Command("make", "obfuscated", "BUILD_DIR="+filepath.Base(build), "GARBLE=sh "+script) //nolint:gosec // paths made by this test
	cmd.Dir = repoRoot
	out, err := cmd.CombinedOutput()
	return string(out), err
}

func TestMakeObfuscatedFailsOnSecretLeak(t *testing.T) {
	out, err := makeObfuscated(t, buildStub(t, "os.Exit(0)")+` && printf '\nsuper-secret\n' >> "$out"`)
	if err == nil || !strings.Contains(out, "LEAKED: super-secret") {
		t.Fatalf("want a failed build that names the leak, got err=%v\n%s", err, out)
	}
}

func TestMakeObfuscatedFailsWhenHashFails(t *testing.T) {
	out, err := makeObfuscated(t, "true") // no binary, so inthash cannot read it
	if err == nil || !strings.Contains(out, "integrity hash failed") {
		t.Fatalf("want a failed build at the hash stage, got err=%v\n%s", err, out)
	}
}

func TestMakeObfuscatedPassesCleanBinary(t *testing.T) {
	out, err := makeObfuscated(t, buildStub(t, "os.Exit(0)"))
	if err != nil || !strings.Contains(out, "NOT embedded") {
		t.Fatalf("want success and a not-embedded notice, got err=%v\n%s", err, out)
	}
}

func TestMakeObfuscatedFailsWhenBinaryDoesNotRun(t *testing.T) {
	out, err := makeObfuscated(t, buildStub(t, "os.Exit(3)"))
	if err == nil || !strings.Contains(out, "does not run") {
		t.Fatalf("want a failed build at the smoke run, got err=%v\n%s", err, out)
	}
}
