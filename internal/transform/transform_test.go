package transform

import (
	"os"
	"path/filepath"
	"testing"
)

func TestTransformDirCopiesAndSkipsTestFiles(t *testing.T) {
	src := t.TempDir()
	dst := filepath.Join(t.TempDir(), "out")
	writeFile(t, filepath.Join(src, "main.go"), "package main\n\nfunc main() {}\n")
	writeFile(t, filepath.Join(src, "main_test.go"), "package main\n")
	writeFile(t, filepath.Join(src, "data.txt"), "hello")

	if err := New(Config{BuildSeed: 1}).TransformDir(src, dst); err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"main.go", "data.txt"} {
		if _, err := os.Stat(filepath.Join(dst, name)); err != nil {
			t.Errorf("%s not copied: %v", name, err)
		}
	}
	if _, err := os.Stat(filepath.Join(dst, "main_test.go")); !os.IsNotExist(err) {
		t.Errorf("main_test.go should not be copied, got err=%v", err)
	}
}

// The config holds only passes whose choices all come from the seed. Other
// passes draw identifiers or keys from crypto/rand.
func TestSameSeedGivesSameOutput(t *testing.T) {
	src := t.TempDir()
	writeFile(t, filepath.Join(src, "main.go"), `package main

func add(a, b int) int { return a + b }

func main() {
	x := add(1000, 2000)
	if x > 100 {
		x += 300
	} else {
		x -= 300
	}
	println(x)
}
`)
	mod := newModule(t, src)
	transformed := func() string {
		dst := filepath.Join(t.TempDir(), "out.go")
		config := Config{BuildSeed: 42, FlattenControl: true, ApplyMBA: true, ReorderBasicBlocks: true, RandomizeOrder: true}
		if err := New(config).TransformFile(filepath.Join(mod, "src", "main.go"), dst); err != nil {
			t.Fatal(err)
		}
		data, err := os.ReadFile(dst)
		if err != nil {
			t.Fatal(err)
		}
		return string(data)
	}
	if a, b := transformed(), transformed(); a != b {
		t.Errorf("same seed, different output:\nA: %s\nB: %s", a, b)
	}
}
