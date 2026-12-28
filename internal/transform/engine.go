// Package transform obfuscates Go source. Every pass finds its targets on the
// typed AST, and the result is type-checked before the next pass runs.
package transform

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"go/ast"
	"go/build"
	"go/importer"
	"go/parser"
	"go/token"
	"go/types"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"sort"
	"strconv"
	"strings"
)

const (
	strencPath = "github.com/lukaszraczylo/go-obfuscation/pkg/strenc"
	vmPath     = "github.com/lukaszraczylo/go-obfuscation/pkg/vm"
)

// unit is one transformable source file.
type unit struct {
	name  string
	src   []byte
	file  *ast.File
	edits []edit
	tail  []string
}

// edit replaces src[start:end] with the text that gen returns. gen may call
// render on sub-ranges, so edits nest.
type edit struct {
	gen        func() string
	start, end int
}

// pkg is one directory's package in its current, type-checked state.
type pkg struct {
	imp       types.Importer
	fset      *token.FileSet
	types     *types.Package
	info      *types.Info
	generated map[string]bool
	dir       string
	goVersion string
	units     []*unit
	// cgo packages are checked without the C side, so anything that comes from C
	// has an invalid type here.
	cgo bool
}

func loadPackage(dir string, names []string) (*pkg, error) {
	p := &pkg{dir: dir, fset: token.NewFileSet()}
	imports := map[string]bool{strencPath: true, vmPath: true, "sync": true}
	for _, name := range names {
		src, err := os.ReadFile(filepath.Join(dir, name))
		if err != nil {
			return nil, fmt.Errorf("read %s: %w", name, err)
		}
		f, err := parser.ParseFile(token.NewFileSet(), filepath.Join(dir, name), src, parser.ImportsOnly)
		if err != nil {
			return nil, fmt.Errorf("parse %s: %w", name, err)
		}
		for _, spec := range f.Imports {
			path, err := strconv.Unquote(spec.Path.Value)
			if err != nil {
				return nil, fmt.Errorf("parse import in %s: %w", name, err)
			}
			if path == "C" {
				p.cgo = true
				continue
			}
			imports[path] = true
		}
		p.units = append(p.units, &unit{name: name, src: src})
	}
	var err error
	if p.imp, err = exportImporter(p.fset, dir, imports); err != nil {
		return nil, err
	}
	p.goVersion = moduleGoVersion(dir)
	if err := p.check(); err != nil {
		return nil, fmt.Errorf("source does not type-check: %w", err)
	}
	return p, nil
}

// exportImporter resolves imports through the export data that "go list" builds
// in the context of the source directory, so module imports work.
func exportImporter(fset *token.FileSet, dir string, imports map[string]bool) (types.Importer, error) {
	paths := make([]string, 0, len(imports))
	for p := range imports {
		if p != "unsafe" {
			paths = append(paths, p)
		}
	}
	sort.Strings(paths)

	cmd := exec.Command("go", append([]string{"list", "-e", "-export", "-deps", "-buildvcs=false", "-json=ImportPath,Export,Error", "--"}, paths...)...) //nolint:gosec // fixed program, and the paths follow "--"
	cmd.Dir = dir
	var stderr bytes.Buffer
	cmd.Stderr = &stderr
	out, err := cmd.Output()
	if err != nil {
		return nil, fmt.Errorf("go list in %s: %w: %s", dir, err, stderr.String())
	}

	exports := map[string]string{}
	problems := map[string]string{}
	dec := json.NewDecoder(bytes.NewReader(out))
	for {
		var entry struct {
			Error              *struct{ Err string }
			ImportPath, Export string
		}
		if err := dec.Decode(&entry); errors.Is(err, io.EOF) {
			break
		} else if err != nil {
			return nil, fmt.Errorf("decode go list output: %w", err)
		}
		exports[entry.ImportPath] = entry.Export
		if entry.Error != nil {
			problems[entry.ImportPath] = entry.Error.Err
		}
	}

	return importer.ForCompiler(fset, "gc", func(path string) (io.ReadCloser, error) {
		file := exports[path]
		if file == "" {
			return nil, fmt.Errorf("cannot resolve import %q from %s (the module must require it): %s", path, dir, problems[path])
		}
		return os.Open(file)
	}), nil
}

// moduleGoVersion returns "" outside a module, which selects the toolchain default.
func moduleGoVersion(dir string) string {
	cmd := exec.Command("go", "list", "-m", "-f", "{{.GoVersion}}")
	cmd.Dir = dir
	out, err := cmd.Output()
	if err != nil {
		return ""
	}
	v, _, _ := strings.Cut(strings.TrimSpace(string(out)), "\n")
	if v == "" {
		return ""
	}
	return "go" + v
}

func (p *pkg) check() error {
	files := make([]*ast.File, 0, len(p.units))
	for _, u := range p.units {
		f, err := parser.ParseFile(p.fset, filepath.Join(p.dir, u.name), u.src, parser.ParseComments|parser.SkipObjectResolution)
		if err != nil {
			return err
		}
		u.file = f
		files = append(files, f)
	}

	p.info = &types.Info{
		Types:     map[ast.Expr]types.TypeAndValue{},
		Defs:      map[*ast.Ident]types.Object{},
		Uses:      map[*ast.Ident]types.Object{},
		Scopes:    map[ast.Node]*types.Scope{},
		Implicits: map[ast.Node]types.Object{},
	}
	var first []error
	conf := types.Config{
		FakeImportC: p.cgo,
		Importer:    p.imp,
		GoVersion:   p.goVersion,
		Sizes:       types.SizesFor("gc", build.Default.GOARCH),
		Error: func(err error) {
			if len(first) < 10 {
				first = append(first, err)
			}
		},
	}
	if conf.Sizes == nil {
		conf.Sizes = types.SizesFor("gc", runtime.GOARCH)
	}
	tp, err := conf.Check("p", p.fset, files, p.info)
	if len(first) > 0 {
		return errors.Join(first...)
	}
	if err != nil {
		return err
	}
	p.types = tp
	return nil
}

// apply renders all pending edits and type-checks the result.
func (p *pkg) apply() error {
	changed := false
	for _, u := range p.units {
		if len(u.edits) == 0 && len(u.tail) == 0 {
			continue
		}
		changed = true
		sort.SliceStable(u.edits, func(i, j int) bool {
			a, b := u.edits[i], u.edits[j]
			if a.start != b.start {
				return a.start < b.start
			}
			if (a.start == a.end) != (b.start == b.end) {
				return a.start == a.end
			}
			return a.end > b.end
		})
		out := u.render(0, len(u.src))
		if len(u.tail) > 0 {
			out += "\n" + strings.Join(u.tail, "\n") + "\n"
		}
		u.src = []byte(out)
		u.edits, u.tail = nil, nil
	}
	if !changed {
		return nil
	}
	return p.check()
}

func (u *unit) render(lo, hi int) string {
	var b strings.Builder
	cursor := lo
	first := sort.Search(len(u.edits), func(i int) bool { return u.edits[i].start >= lo })
	for _, e := range u.edits[first:] {
		if e.start > hi || (e.start == hi && hi != len(u.src)) {
			break
		}
		if e.start < cursor || e.end > hi {
			continue
		}
		b.Write(u.src[cursor:e.start])
		b.WriteString(e.gen())
		cursor = e.end
	}
	b.Write(u.src[cursor:hi])
	return b.String()
}

func (p *pkg) off(pos token.Pos) int { return p.fset.File(pos).Offset(pos) }

// text renders a node with the pending edits inside it applied.
func (p *pkg) text(u *unit, n ast.Node) string { return u.render(p.off(n.Pos()), p.off(n.End())) }

func (p *pkg) replace(u *unit, from, to token.Pos, gen func() string) {
	u.edits = append(u.edits, edit{start: p.off(from), end: p.off(to), gen: gen})
}

func (p *pkg) replaceText(u *unit, from, to token.Pos, s string) {
	p.replace(u, from, to, func() string { return s })
}

func (p *pkg) insert(u *unit, at token.Pos, s string) { p.replaceText(u, at, at, s) }

// addImport adds an aliased import on the package clause line, so it precedes
// every other declaration whatever the file's import layout is.
func (p *pkg) addImport(u *unit, alias, path string) {
	p.insert(u, u.file.Name.End(), "; import "+alias+" "+strconv.Quote(path))
}

// host is the file that receives package-wide helpers: one without a build
// constraint if there is one, so other platforms keep the helpers.
func (p *pkg) host() *unit {
	for _, u := range p.units {
		if !hasConstraint(u) {
			return u
		}
	}
	return p.units[0]
}

func hasConstraint(u *unit) bool {
	for _, cg := range u.file.Comments {
		if cg.Pos() > u.file.Package {
			break
		}
		for _, c := range cg.List {
			if strings.HasPrefix(c.Text, "//go:build ") || strings.HasPrefix(c.Text, "// +build ") {
				return true
			}
		}
	}
	parts := strings.Split(strings.TrimSuffix(u.name, ".go"), "_")
	if len(parts) < 2 {
		return false
	}
	switch parts[len(parts)-1] {
	case "linux", "darwin", "windows", "freebsd", "netbsd", "openbsd", "js", "wasip1", "android", "ios", "aix", "illumos", "solaris", "plan9",
		"amd64", "arm64", "386", "arm", "riscv64", "wasm", "ppc64", "ppc64le", "s390x", "mips", "mipsle", "mips64", "mips64le", "loong64":
		return true
	}
	return false
}

func (p *pkg) scopeAt(u *unit, pos token.Pos) *types.Scope {
	fs := p.info.Scopes[u.file]
	if s := fs.Innermost(pos); s != nil {
		return s
	}
	return fs
}

// builtin reports whether every name still means the predeclared identifier at pos.
func (p *pkg) builtin(u *unit, pos token.Pos, names ...string) bool {
	s := p.scopeAt(u, pos)
	for _, n := range names {
		_, obj := s.LookupParent(n, pos)
		if obj == nil || obj.Parent() != types.Universe {
			return false
		}
	}
	return true
}

// typeString spells t as source text valid at pos in u. It reports false when
// the type cannot be named there.
func (p *pkg) typeString(u *unit, pos token.Pos, t types.Type) (string, bool) {
	scope := p.scopeAt(u, pos)
	visible := func(name string, want types.Object) bool {
		_, obj := scope.LookupParent(name, pos)
		return obj == want
	}
	qualifiers := map[string]string{}
	imported := func(tp *types.Package) bool {
		for _, spec := range u.file.Imports {
			var obj types.Object
			if spec.Name != nil {
				obj = p.info.Defs[spec.Name]
			} else {
				obj = p.info.Implicits[spec]
			}
			pn, ok := obj.(*types.PkgName)
			// A leading underscore covers blank imports and the generated aliases, whose
			// use here would leave the source import unused.
			if !ok || pn.Imported().Path() != tp.Path() || strings.HasPrefix(pn.Name(), "_") {
				continue
			}
			if visible(pn.Name(), pn) {
				qualifiers[tp.Path()] = pn.Name()
				return true
			}
		}
		return false
	}

	var ok func(types.Type) bool
	named := func(obj *types.TypeName, args *types.TypeList) bool {
		for i := range args.Len() {
			if !ok(args.At(i)) {
				return false
			}
		}
		switch obj.Pkg() {
		case nil, p.types:
			return visible(obj.Name(), obj)
		default:
			return obj.Exported() && imported(obj.Pkg())
		}
	}
	tuple := func(tu *types.Tuple) bool {
		for i := range tu.Len() {
			if !ok(tu.At(i).Type()) {
				return false
			}
		}
		return true
	}
	ok = func(t types.Type) bool {
		switch t := t.(type) {
		case *types.Basic:
			if t.Kind() == types.Invalid || t.Kind() == types.UnsafePointer || t.Info()&types.IsUntyped != 0 {
				return false
			}
			_, obj := scope.LookupParent(t.Name(), pos)
			return obj != nil && obj.Parent() == types.Universe
		case *types.Named:
			return named(t.Obj(), t.TypeArgs())
		case *types.Alias:
			return named(t.Obj(), t.TypeArgs())
		case *types.TypeParam:
			return visible(t.Obj().Name(), t.Obj())
		case *types.Pointer:
			return ok(t.Elem())
		case *types.Slice:
			return ok(t.Elem())
		case *types.Array:
			return ok(t.Elem())
		case *types.Chan:
			return ok(t.Elem())
		case *types.Map:
			return ok(t.Key()) && ok(t.Elem())
		case *types.Signature:
			return tuple(t.Params()) && tuple(t.Results())
		case *types.Struct:
			for i := range t.NumFields() {
				f := t.Field(i)
				if !f.Exported() && f.Pkg() != p.types {
					return false
				}
				if !ok(f.Type()) {
					return false
				}
			}
			return true
		case *types.Interface:
			return t.NumExplicitMethods() == 0 && t.NumEmbeddeds() == 0
		}
		return false
	}

	t = types.Default(t)
	if !ok(t) {
		return "", false
	}
	return types.TypeString(t, func(tp *types.Package) string {
		if tp == p.types {
			return ""
		}
		return qualifiers[tp.Path()]
	}), true
}
