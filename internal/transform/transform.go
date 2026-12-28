package transform

import (
	"crypto/aes"
	"crypto/cipher"
	"errors"
	"fmt"
	"go/build"
	"io/fs"
	"math/rand"
	"os"
	"path/filepath"
	"slices"
	"strings"

	"github.com/lukaszraczylo/go-obfuscation/pkg/strenc"
	"github.com/lukaszraczylo/go-obfuscation/pkg/stringcrypt"
	"github.com/lukaszraczylo/go-obfuscation/pkg/vm"
)

type Config struct {
	EncryptStrings      bool
	InjectOpaquePreds   bool
	InjectDeadCode      bool
	RandomizeOrder      bool
	IndirectDispatch    bool
	BogusControlFlow    bool
	FlattenControl      bool
	SpliceCode          bool
	BuildSeed           int64
	InjectBuildID       bool
	VirtualizeFunctions bool
	AntiDisassembly     bool
	JunkStrings         bool
	ConstantBlind       bool
	ApplyMBA            bool
	FakeSignatures      bool
	FunctionSplit       bool
	ReorderBasicBlocks  bool
}

func DefaultConfig() Config {
	return Config{
		EncryptStrings:      true,
		InjectOpaquePreds:   true,
		InjectDeadCode:      true,
		RandomizeOrder:      true,
		IndirectDispatch:    true,
		BogusControlFlow:    true,
		FlattenControl:      true,
		SpliceCode:          true,
		InjectBuildID:       true,
		VirtualizeFunctions: true,
		AntiDisassembly:     true,
		JunkStrings:         true,
		ConstantBlind:       true,
		ApplyMBA:            true,
		FakeSignatures:      true,
		FunctionSplit:       true,
		ReorderBasicBlocks:  true,
	}
}

type Transformer struct {
	rng      *rand.Rand
	names    map[string]bool
	warnings []string
	config   Config
}

func New(config Config) *Transformer {
	return &Transformer{
		config: config,
		rng:    rand.New(rand.NewSource(config.BuildSeed)), //nolint:gosec // seeded choice of code layout, not a secret
		names:  map[string]bool{},
	}
}

// Warnings returns what the runs left unchanged, one "where: why" line each.
func (t *Transformer) Warnings() []string { return t.warnings }

func (t *Transformer) warn(msg string) {
	if !slices.Contains(t.warnings, msg) {
		t.warnings = append(t.warnings, msg)
	}
}

// name returns an identifier that no earlier call returned. It is random, so the
// symbol table does not tell what the declaration does.
func (t *Transformer) name() string {
	const letters = "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ"
	for {
		b := make([]byte, 10)
		for i := range b {
			b[i] = letters[t.rng.Intn(len(letters))]
		}
		b[0] |= 'a' - 'A' // unexported
		if n := string(b); !t.names[n] {
			t.names[n] = true
			return n
		}
	}
}

// run applies the enabled passes. The package is type-checked after each one.
func (t *Transformer) run(p *pkg) error {
	c := t.config
	p.generated = t.names
	passes := []struct {
		apply   func(*pkg) error
		name    string
		enabled bool
	}{
		{t.passStrings, "strings", c.EncryptStrings},
		// The VM matches single-return functions, so it runs before any body changes.
		{t.passVM, "vm", c.VirtualizeFunctions},
		{t.passOpaque, "opaque", c.InjectOpaquePreds},
		{t.passDeadCode, "deadcode", c.InjectDeadCode},
		{t.passBogus, "bogus-cfg", c.BogusControlFlow},
		{t.passIndirect, "indirect", c.IndirectDispatch},
		{t.passSplice, "splice", c.SpliceCode},
		{t.passFlatten, "flatten", c.FlattenControl},
		{t.passFuncSplit, "funcsplit", c.FunctionSplit},
		{t.passReorder, "bbreorder", c.ReorderBasicBlocks},
		// MBA needs call-free operands, so it runs before constant blinding.
		{t.passMBA, "mba", c.ApplyMBA},
		{t.passConstBlind, "constblind", c.ConstantBlind},
		{t.passAntiDisasm, "anti-disasm", c.AntiDisassembly},
		{t.passFakeSigs, "fakesigs", c.FakeSignatures},
		{t.passBuildID, "buildid", c.InjectBuildID},
		{t.passJunkStrings, "junk-strings", c.JunkStrings},
		{t.passRandomize, "randomize", c.RandomizeOrder},
	}
	for _, pass := range passes {
		if !pass.enabled {
			continue
		}
		if err := pass.apply(p); err != nil {
			return fmt.Errorf("pass %s: %w", pass.name, err)
		}
		if err := p.apply(); err != nil {
			return fmt.Errorf("pass %s produced code that does not type-check: %w", pass.name, err)
		}
	}
	return nil
}

type output struct {
	path string
	data []byte
}

// TransformFile transforms a file that forms a package on its own.
func (t *Transformer) TransformFile(srcPath, dstPath string) error {
	p, err := loadPackage(filepath.Dir(srcPath), []string{filepath.Base(srcPath)})
	if err != nil {
		return err
	}
	if err := t.run(p); err != nil {
		return err
	}
	return writeOutputs([]output{{dstPath, p.units[0].src}})
}

// TransformDir transforms the tree at srcDir into dstDir, one package per
// directory. Test files are left out. Nothing is written unless every package
// transforms and type-checks. A symlink or other irregular entry is an error.
func (t *Transformer) TransformDir(srcDir, dstDir string) error {
	root, err := filepath.EvalSymlinks(srcDir)
	if err != nil {
		return fmt.Errorf("resolve %s: %w", srcDir, err)
	}
	if root, err = filepath.Abs(root); err != nil {
		return fmt.Errorf("resolve %s: %w", srcDir, err)
	}
	dst, err := filepath.Abs(dstDir)
	if err != nil {
		return fmt.Errorf("resolve %s: %w", dstDir, err)
	}
	rootInfo, err := os.Stat(root)
	if err != nil {
		return fmt.Errorf("stat %s: %w", root, err)
	}
	if err := rejectInside(rootInfo, dst); err != nil {
		return err
	}

	var outputs []output
	if err := t.transformTree(root, dst, false, &outputs); err != nil {
		return err
	}
	// A directory below dst can be a link into the source tree.
	for _, o := range outputs {
		if err := rejectInside(rootInfo, filepath.Dir(o.path)); err != nil {
			return err
		}
	}
	return writeOutputs(outputs)
}

// rejectInside fails if dir, or its deepest existing ancestor, is the source
// root or lies below it. It compares files, not names, so links and letter case
// do not hide the root.
func rejectInside(root os.FileInfo, dir string) error {
	existing := dir
	for {
		resolved, err := filepath.EvalSymlinks(existing)
		if err == nil {
			existing = resolved
			break
		}
		if !errors.Is(err, fs.ErrNotExist) {
			return fmt.Errorf("resolve %s: %w", dir, err)
		}
		existing = filepath.Dir(existing)
	}
	for {
		info, err := os.Stat(existing)
		if err != nil {
			return fmt.Errorf("resolve %s: %w", dir, err)
		}
		if os.SameFile(root, info) {
			return fmt.Errorf("destination %s is inside the source tree", dir)
		}
		parent := filepath.Dir(existing)
		if parent == existing {
			return nil
		}
		existing = parent
	}
}

func (t *Transformer) transformTree(srcDir, dstDir string, verbatim bool, outputs *[]output) error {
	entries, err := os.ReadDir(srcDir)
	if err != nil {
		return fmt.Errorf("readdir %s: %w", srcDir, err)
	}

	var sources []string
	for _, entry := range entries {
		name := entry.Name()
		srcPath := filepath.Join(srcDir, name)
		dstPath := filepath.Join(dstDir, name)

		if entry.IsDir() {
			// The go tool does not build these as part of the module.
			skip := verbatim || name == "testdata" || name == "vendor" || strings.HasPrefix(name, ".") || strings.HasPrefix(name, "_") || isModuleRoot(srcPath)
			if subErr := t.transformTree(srcPath, dstPath, skip, outputs); subErr != nil {
				return subErr
			}
			continue
		}
		if !entry.Type().IsRegular() {
			return fmt.Errorf("%s: symlinks and other irregular files are not allowed in the source tree", srcPath)
		}

		if strings.HasSuffix(name, ".go") && !verbatim {
			if strings.HasSuffix(name, "_test.go") {
				continue
			}
			match, matchErr := build.Default.MatchFile(srcDir, name)
			if matchErr != nil {
				return fmt.Errorf("%s: %w", srcPath, matchErr)
			}
			if match {
				sources = append(sources, name)
				continue
			}
			if !strings.HasPrefix(name, ".") && !strings.HasPrefix(name, "_") {
				t.warn(srcPath + ": copied unchanged: excluded by build constraints for " + build.Default.GOOS + "/" + build.Default.GOARCH)
			}
		}

		data, readErr := os.ReadFile(srcPath)
		if readErr != nil {
			return fmt.Errorf("read %s: %w", srcPath, readErr)
		}
		*outputs = append(*outputs, output{dstPath, data})
	}

	if len(sources) == 0 {
		return nil
	}
	fmt.Printf("  transforming: %s (%s)\n", srcDir, strings.Join(sources, ", "))
	p, err := loadPackage(srcDir, sources)
	if err != nil {
		return fmt.Errorf("load %s: %w", srcDir, err)
	}
	if err := t.run(p); err != nil {
		return fmt.Errorf("transform %s: %w", srcDir, err)
	}
	for _, u := range p.units {
		*outputs = append(*outputs, output{filepath.Join(dstDir, u.name), u.src})
	}
	return nil
}

func isModuleRoot(dir string) bool {
	info, err := os.Lstat(filepath.Join(dir, "go.mod"))
	return err == nil && info.Mode().IsRegular()
}

func writeOutputs(outputs []output) error {
	for _, o := range outputs {
		if err := os.MkdirAll(filepath.Dir(o.path), 0755); err != nil { //nolint:gosec // the output is source code, not a secret
			return fmt.Errorf("mkdir %s: %w", filepath.Dir(o.path), err)
		}
		// Replace rather than truncate, so a symlink at the destination is not followed.
		if err := os.Remove(o.path); err != nil && !errors.Is(err, fs.ErrNotExist) {
			return fmt.Errorf("remove %s: %w", o.path, err)
		}
		if err := os.WriteFile(o.path, o.data, 0644); err != nil { //nolint:gosec // the output is source code, not a secret
			return fmt.Errorf("write %s: %w", o.path, err)
		}
	}
	return nil
}

func encryptEntryGCM(plaintext string, key [32]byte, iv [16]byte) strenc.Entry {
	block, err := aes.NewCipher(key[:])
	if err != nil {
		panic(fmt.Sprintf("transform: aes.NewCipher: %v", err))
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		panic(fmt.Sprintf("transform: cipher.NewGCM: %v", err))
	}
	nonceSize := gcm.NonceSize()
	nonce := make([]byte, nonceSize)
	copy(nonce, iv[:nonceSize])
	ct := gcm.Seal(nonce, nonce, []byte(plaintext), nil)
	return strenc.Entry{Ciphertext: ct, IV: iv}
}

func (t *Transformer) generateBogusBranch() string {
	n := t.rng.Intn(4)
	switch n {
	case 0:
		v := stringcrypt.RandomIdent("_bc", 5)
		return fmt.Sprintf(
			"\tif func() bool { %s := int64(1); for i := 0; i < 10; i++ { %s = %s*7%%49999999 }; return %s == 1 }() { _ = struct{}{} }",
			v, v, v, v,
		)
	case 1:
		v := stringcrypt.RandomIdent("_bc", 5)
		a := t.rng.Intn(100) + 1
		return fmt.Sprintf(
			"\tif func() bool { %s := %d*%d; return %s%%2 == 0 && %s > 0 }() { _ = struct{}{} }",
			v, a, a, v, v,
		)
	case 2:
		v := stringcrypt.RandomIdent("_bc", 5)
		return fmt.Sprintf(
			"\tif func() bool { %s := [4]byte{0x72, 0x6F, 0x6F, 0x74}; return len(%s) == 4 }() { _ = struct{}{} }",
			v, v,
		)
	default:
		v := stringcrypt.RandomIdent("_bc", 5)
		return fmt.Sprintf(
			"\t{ %s := func() int { n := 0; for i := 1; i <= 100; i++ { n += i }; return n }(); _ = %s }",
			v, v,
		)
	}
}

func (t *Transformer) generateTrueExpression() string {
	a := t.rng.Intn(1000) + 1
	switch t.rng.Intn(6) {
	case 0:
		return fmt.Sprintf("%d%%%d == 0", a*7, 7)
	case 1:
		return fmt.Sprintf("(%d^%d) == 0", a, a)
	case 2:
		return fmt.Sprintf("^(%d|%d) == ^%d", a, a, a)
	case 3:
		return fmt.Sprintf("(%d & %d) == %d", a, a, a)
	case 4:
		return fmt.Sprintf("len([%d]byte{}) == 0", t.rng.Intn(8)+1)
	default:
		b := t.rng.Intn(100) + 1
		return fmt.Sprintf("(%d+%d) > %d", b, a, b+a-1)
	}
}

func (t *Transformer) generateFalseExpression() string {
	a := t.rng.Intn(0xFFFF) + 1
	switch t.rng.Intn(6) {
	case 0:
		return fmt.Sprintf("(%d - %d) < 0", a, a)
	case 1:
		return "func() bool { return 1 < 0 }()"
	case 2:
		return fmt.Sprintf("func() bool { var _x = %d; return _x > _x }()", a)
	case 3:
		return fmt.Sprintf("func() bool { var _x int = %d; _x -= %d; return _x > 0 }()", a, a)
	case 4:
		return fmt.Sprintf("len([%d]byte{}) < 0", t.rng.Intn(8)+1)
	default:
		return fmt.Sprintf("func() bool { return (%d^%d) > 0 && (%d^%d) < 0 }()", a, a, a, a)
	}
}

func compileLenCmpBytecode(op string, n int64) []byte {
	var bc []byte
	bc = append(bc, vm.EncodeInstr(vm.OpPush, 0)...)
	bc = append(bc, vm.EncodeInstr(vm.OpCall, 0)...)
	bc = append(bc, vm.EncodeInstr(vm.OpPush, n)...)
	switch op {
	case "gt":
		bc = append(bc, vm.EncodeInstr(vm.OpCmpGt, 0)...)
	case "eq":
		bc = append(bc, vm.EncodeInstr(vm.OpCmpEq, 0)...)
	case "lt":
		bc = append(bc, vm.EncodeInstr(vm.OpCmpLt, 0)...)
	case "ge":
		bc = append(bc, vm.EncodeInstr(vm.OpCmpLt, 0)...)
		bc = append(bc, vm.EncodeInstr(vm.OpPush, 0)...)
		bc = append(bc, vm.EncodeInstr(vm.OpCmpEq, 0)...)
	}
	bc = append(bc, vm.EncodeInstr(vm.OpHalt, 0)...)
	return bc
}

func compileArith2Bytecode(op string, leftID, rightID int64) []byte {
	var bc []byte
	bc = append(bc, vm.EncodeInstr(vm.OpPush, 0)...)       // arity=0
	bc = append(bc, vm.EncodeInstr(vm.OpCall, leftID)...)  // get left param
	bc = append(bc, vm.EncodeInstr(vm.OpPush, 0)...)       // arity=0
	bc = append(bc, vm.EncodeInstr(vm.OpCall, rightID)...) // get right param
	switch op {
	case "+":
		bc = append(bc, vm.EncodeInstr(vm.OpAdd, 0)...)
	case "-":
		bc = append(bc, vm.EncodeInstr(vm.OpSub, 0)...)
	case "*":
		bc = append(bc, vm.EncodeInstr(vm.OpMul, 0)...)
	case "/":
		bc = append(bc, vm.EncodeInstr(vm.OpDiv, 0)...)
	case "%":
		bc = append(bc, vm.EncodeInstr(vm.OpMod, 0)...)
	case "^":
		bc = append(bc, vm.EncodeInstr(vm.OpXor, 0)...)
	case "&":
		bc = append(bc, vm.EncodeInstr(vm.OpAnd, 0)...)
	case "|":
		bc = append(bc, vm.EncodeInstr(vm.OpOr, 0)...)
	}
	bc = append(bc, vm.EncodeInstr(vm.OpHalt, 0)...)
	return bc
}

func compileArith1Bytecode(op string, n int64) []byte {
	var bc []byte
	bc = append(bc, vm.EncodeInstr(vm.OpPush, 0)...) // arity=0
	bc = append(bc, vm.EncodeInstr(vm.OpCall, 0)...) // get param
	bc = append(bc, vm.EncodeInstr(vm.OpPush, n)...) // constant
	switch op {
	case "+":
		bc = append(bc, vm.EncodeInstr(vm.OpAdd, 0)...)
	case "-":
		bc = append(bc, vm.EncodeInstr(vm.OpSub, 0)...)
	case "*":
		bc = append(bc, vm.EncodeInstr(vm.OpMul, 0)...)
	case "/":
		bc = append(bc, vm.EncodeInstr(vm.OpDiv, 0)...)
	case "%":
		bc = append(bc, vm.EncodeInstr(vm.OpMod, 0)...)
	case "^":
		bc = append(bc, vm.EncodeInstr(vm.OpXor, 0)...)
	case "&":
		bc = append(bc, vm.EncodeInstr(vm.OpAnd, 0)...)
	case "|":
		bc = append(bc, vm.EncodeInstr(vm.OpOr, 0)...)
	}
	bc = append(bc, vm.EncodeInstr(vm.OpHalt, 0)...)
	return bc
}
