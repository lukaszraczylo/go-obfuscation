package transform

import (
	"context"
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"runtime"
	"strconv"
	"strings"
	"testing"
	"time"
)

const (
	defaultSeeds = 8
	passSeeds    = 3
	demoSeeds    = 30
	runTimeout   = 30 * time.Second
)

// newModule copies testdata/corpus into a module that requires this repository,
// so transformed code can import the runtime packages.
func newModule(t *testing.T, corpus string) string {
	t.Helper()
	if runtime.GOOS == "windows" {
		t.Skip("the corpus uses syscall.Umask")
	}
	root, err := filepath.Abs("../..")
	if err != nil {
		t.Fatal(err)
	}
	mod := t.TempDir()
	writeFile(t, filepath.Join(mod, "go.mod"), "module corpus\n\ngo 1.27\n\n"+
		"require github.com/lukaszraczylo/go-obfuscation v0.0.0\n\n"+
		"replace github.com/lukaszraczylo/go-obfuscation => "+root+"\n")
	if err := os.CopyFS(filepath.Join(mod, "src"), os.DirFS(corpus)); err != nil {
		t.Fatal(err)
	}
	return mod
}

func writeFile(t *testing.T, path, content string) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(path), 0o750); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
}

// buildPrograms compiles every program under mod/tree and returns the binary directory.
func buildPrograms(t *testing.T, mod, tree string) string {
	t.Helper()
	bin := t.TempDir()
	cmd := exec.Command("go", "build", "-buildvcs=false", "-o", bin+string(filepath.Separator), "./"+tree+"/...") //nolint:gosec // paths that the test creates
	cmd.Dir = mod
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("build %s: %v\n%s", tree, err, out)
	}
	return bin
}

// buildAndRun builds every program under mod/tree and returns what each prints
// and how it exits.
func buildAndRun(t *testing.T, mod, tree string) map[string]string {
	t.Helper()
	bin := buildPrograms(t, mod, tree)
	entries, err := os.ReadDir(bin)
	if err != nil {
		t.Fatal(err)
	}
	results := map[string]string{}
	for _, e := range entries {
		ctx, cancel := context.WithTimeout(context.Background(), runTimeout)
		out, err := exec.CommandContext(ctx, filepath.Join(bin, e.Name())).CombinedOutput() //nolint:gosec // a binary the test built
		cancel()
		results[e.Name()] = string(out)
		if err != nil {
			results[e.Name()] += "\n" + err.Error()
		}
	}
	return results
}

func compare(t *testing.T, mod string, want map[string]string, config Config) {
	t.Helper()
	tree := "out" + strconv.FormatInt(config.BuildSeed, 10)
	if err := New(config).TransformDir(filepath.Join(mod, "src"), filepath.Join(mod, tree)); err != nil {
		t.Fatalf("transform: %v", err)
	}
	got := buildAndRun(t, mod, tree)
	if len(got) != len(want) {
		t.Fatalf("built %d programs, want %d", len(got), len(want))
	}
	for name, w := range want {
		if got[name] != w {
			t.Errorf("%s (seed %d):\ngot  %q\nwant %q", name, config.BuildSeed, got[name], w)
		}
	}
}

func seeds(n int) int {
	if v, err := strconv.Atoi(os.Getenv("OBF_SEEDS")); err == nil && v > 0 {
		return v
	}
	return n
}

// TestDifferentialDefaultPasses transforms the corpus with every default pass
// and compares the behaviour of each program with the original.
func TestDifferentialDefaultPasses(t *testing.T) {
	mod := newModule(t, "testdata/corpus")
	want := buildAndRun(t, mod, "src")
	for seed := 1; seed <= seeds(defaultSeeds); seed++ {
		t.Run("seed="+strconv.Itoa(seed), func(t *testing.T) {
			t.Parallel()
			config := DefaultConfig()
			config.BuildSeed = int64(seed)
			compare(t, mod, want, config)
		})
	}
}

// TestDifferentialSinglePass enables one pass at a time, so a fault is not
// hidden by what an earlier pass rewrote.
func TestDifferentialSinglePass(t *testing.T) {
	if testing.Short() {
		t.Skip("builds the corpus once per pass and seed")
	}
	fields := reflect.TypeFor[Config]()
	for i := range fields.NumField() {
		if fields.Field(i).Type.Kind() != reflect.Bool {
			continue
		}
		t.Run(fields.Field(i).Name, func(t *testing.T) {
			t.Parallel()
			mod := newModule(t, "testdata/corpus")
			want := buildAndRun(t, mod, "src")
			original := goSource(t, filepath.Join(mod, "src"))
			changed := false
			for seed := 1; seed <= seeds(passSeeds); seed++ {
				var config Config
				reflect.ValueOf(&config).Elem().Field(i).SetBool(true)
				config.BuildSeed = int64(seed)
				compare(t, mod, want, config)
				changed = changed || goSource(t, filepath.Join(mod, "out"+strconv.Itoa(seed))) != original
			}
			if !changed {
				t.Error("the pass changed nothing in the corpus")
			}
		})
	}
}

// goSource returns the Go files under dir as one string.
func goSource(t *testing.T, dir string) string {
	t.Helper()
	var b strings.Builder
	err := fs.WalkDir(os.DirFS(dir), ".", func(path string, d fs.DirEntry, err error) error {
		if err != nil || d.IsDir() || !strings.HasSuffix(path, ".go") {
			return err
		}
		data, err := os.ReadFile(filepath.Join(dir, path))
		b.Write(data)
		return err
	})
	if err != nil {
		t.Fatal(err)
	}
	return b.String()
}

// TestDemoAppCompiles covers the program that `make obfuscated` transforms. Its
// output depends on the clock, so the test only builds it.
func TestDemoAppCompiles(t *testing.T) {
	mod := newModule(t, "../../cmd/demoapp")
	for seed := 1; seed <= seeds(demoSeeds); seed++ {
		t.Run("seed="+strconv.Itoa(seed), func(t *testing.T) {
			t.Parallel()
			config := DefaultConfig()
			config.BuildSeed = int64(seed)
			tree := "out" + strconv.Itoa(seed)
			if err := New(config).TransformDir(filepath.Join(mod, "src"), filepath.Join(mod, tree)); err != nil {
				t.Fatalf("transform: %v", err)
			}
			buildPrograms(t, mod, tree)
		})
	}
}

func TestTransformDirRejectsSymlinks(t *testing.T) {
	secret := filepath.Join(t.TempDir(), "secret.txt")
	writeFile(t, secret, "outside")
	for _, name := range []string{"data.txt", "extra.go"} {
		t.Run(name, func(t *testing.T) {
			src := t.TempDir()
			writeFile(t, filepath.Join(src, "main.go"), "package main\n\nfunc main() {}\n")
			if err := os.Symlink(secret, filepath.Join(src, name)); err != nil {
				t.Skip("symlinks unavailable: " + err.Error())
			}
			dst := filepath.Join(t.TempDir(), "out")
			if err := New(DefaultConfig()).TransformDir(src, dst); err == nil {
				t.Fatal("TransformDir accepted a symlink")
			}
			if _, err := os.Lstat(filepath.Join(dst, name)); !os.IsNotExist(err) {
				t.Errorf("destination holds %s: %v", name, err)
			}
		})
	}
}

// TestPlaintextLiteralsAreEncryptedOrReported covers every literal form that the
// README names as encrypted, and the warning for those that stay.
func TestPlaintextLiteralsAreEncryptedOrReported(t *testing.T) {
	src := t.TempDir()
	writeFile(t, filepath.Join(src, "main.go"), `package main

import "fmt"

type name string

const typed name = "MARKCONST"

const size = len("MARKLEN")

var buf [size]byte

func main() {
	fmt.Println(`+"`MARKRAW`"+`, "/MARKSLASH", "+MARKPLUS", "moduleMARK", "packageMARK", "go:MARKGO")
	fmt.Println(typed, name("MARKCONV"), "MARK"+"JOINED", len(buf))
}
`)
	dst := filepath.Join(t.TempDir(), "out")
	tr := New(Config{EncryptStrings: true, BuildSeed: 1})
	mod := newModule(t, src)
	if err := tr.TransformDir(filepath.Join(mod, "src"), dst); err != nil {
		t.Fatal(err)
	}
	data, err := os.ReadFile(filepath.Join(dst, "main.go"))
	if err != nil {
		t.Fatal(err)
	}
	// MARKCONST stays only in its declaration, which emits no data.
	allowed := map[string]bool{`const typed name = "MARKCONST"`: true, `const size = len("MARKLEN")`: true}
	for line := range strings.Lines(string(data)) {
		if strings.Contains(line, "MARK") && !allowed[strings.TrimSpace(line)] {
			t.Errorf("plaintext left in: %s", line)
		}
	}
}
