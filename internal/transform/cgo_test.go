package transform

import (
	"go/build"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
)

// TestDifferentialCgo transforms cgo programs and compares their behaviour with
// the originals. Go code without C values must still be obfuscated.
func TestDifferentialCgo(t *testing.T) {
	if !build.Default.CgoEnabled {
		t.Skip("cgo is disabled")
	}
	mod := newModule(t, "testdata/cgo")
	want := buildAndRun(t, mod, "src")
	for seed := 1; seed <= seeds(defaultSeeds); seed++ {
		t.Run("seed="+strconv.Itoa(seed), func(t *testing.T) {
			t.Parallel()
			config := DefaultConfig()
			config.BuildSeed = int64(seed)
			compare(t, mod, want, config)

			out := goSource(t, filepath.Join(mod, "out"+strconv.Itoa(seed)))
			for _, plain := range []string{`"round trip"`, `"beside a c value"`, `"abcdef"`, `"alpha"`, `"linked without c calls"`} {
				if strings.Contains(out, plain) {
					t.Errorf("%s is still in plaintext", plain)
				}
			}
		})
	}
}

func TestTransformDirCopiesNestedModules(t *testing.T) {
	src, dst := t.TempDir(), t.TempDir()
	nested := "package dep\n\nconst  Name = \"left as written\"\n"
	writeFile(t, filepath.Join(src, "go.mod"), "module outer\n\ngo 1.27\n")
	writeFile(t, filepath.Join(src, "dep", "go.mod"), "module dep\n\ngo 1.27\n")
	writeFile(t, filepath.Join(src, "dep", "dep.go"), nested)

	if err := New(DefaultConfig()).TransformDir(src, dst); err != nil {
		t.Fatalf("transform: %v", err)
	}
	got, err := os.ReadFile(filepath.Join(dst, "dep", "dep.go"))
	if err != nil {
		t.Fatal(err)
	}
	if string(got) != nested {
		t.Errorf("nested module changed:\n%s", got)
	}
}
