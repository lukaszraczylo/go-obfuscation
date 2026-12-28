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

func TestTransformDirRejectsDestinationInSource(t *testing.T) {
	const source = "package main\n\nfunc main() { println(1000) }\n"
	link := func(t *testing.T, target, name string) string {
		t.Helper()
		if err := os.Symlink(target, name); err != nil {
			t.Skip("symlinks unavailable: " + err.Error())
		}
		return name
	}
	// Each case returns the -src and -dst arguments for a tree at base/src.
	cases := map[string]func(t *testing.T, base string) (string, string){
		"same path": func(_ *testing.T, base string) (string, string) {
			return base + "/src", base + "/src"
		},
		"link to source": func(t *testing.T, base string) (string, string) {
			return base + "/src", link(t, base+"/src", base+"/link")
		},
		"new directory below a link": func(t *testing.T, base string) (string, string) {
			return base + "/src", link(t, base+"/src", base+"/link") + "/new/deeper"
		},
		"both through a linked parent": func(t *testing.T, base string) (string, string) {
			parent := link(t, base, filepath.Join(t.TempDir(), "parent"))
			return parent + "/src", parent + "/src"
		},
		"linked directory in destination": func(t *testing.T, base string) (string, string) {
			writeFile(t, base+"/src/sub/main.go", source)
			writeFile(t, base+"/out/keep", "")
			link(t, base+"/src/sub", base+"/out/sub")
			return base + "/src", base + "/out"
		},
		"destination holds source": func(t *testing.T, base string) (string, string) {
			writeFile(t, base+"/src/src/main.go", source)
			return base + "/src", base
		},
		"other letter case": func(t *testing.T, base string) (string, string) {
			if _, err := os.Stat(base + "/SRC"); err != nil {
				t.Skip("case-sensitive file system")
			}
			return base + "/src", base + "/SRC"
		},
	}
	for name, paths := range cases {
		t.Run(name, func(t *testing.T) {
			base := t.TempDir()
			writeFile(t, base+"/src/main.go", source)
			src, dst := paths(t, base)
			if err := New(Config{ConstantBlind: true, BuildSeed: 1}).TransformDir(src, dst); err == nil {
				t.Error("TransformDir accepted the destination")
			}
			data, err := os.ReadFile(base + "/src/main.go")
			if err != nil {
				t.Fatal(err)
			}
			if string(data) != source {
				t.Errorf("source changed:\n%s", data)
			}
		})
	}
}
