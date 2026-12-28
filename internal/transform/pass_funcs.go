// Passes that work on function declarations, calls and package-level additions.

package transform

import (
	"fmt"
	"go/ast"
	"go/constant"
	"go/token"
	"go/types"
	"math/rand"
	"strconv"
	"strings"
)

// inspectsStack reports whether the package reads call frames, which an extra
// wrapper frame would change.
func (p *pkg) inspectsStack() bool {
	for _, obj := range p.info.Uses {
		fn, ok := obj.(*types.Func)
		if !ok || fn.Pkg() == nil {
			continue
		}
		switch fn.Pkg().Path() + "." + fn.Name() {
		case "runtime.Caller", "runtime.Callers", "runtime.Stack", "runtime/debug.Stack", "runtime/debug.PrintStack":
			return true
		}
	}
	return false
}

// callsRecover reports whether fd calls recover in its own frame, which only
// works when the function itself is the deferred call.
func (p *pkg) callsRecover(fd *ast.FuncDecl) bool {
	found := false
	ast.Inspect(fd.Body, func(n ast.Node) bool {
		if _, ok := n.(*ast.FuncLit); ok {
			return false
		}
		if id, ok := n.(*ast.Ident); ok {
			if b, ok := p.info.Uses[id].(*types.Builtin); ok && b.Name() == "recover" {
				found = true
			}
		}
		return !found
	})
	return found
}

// passIndirect routes direct calls of unexported functions through a wrapper
// that calls a function value. The original function keeps its name and body.
func (t *Transformer) passIndirect(p *pkg) error {
	if p.inspectsStack() {
		t.warn(p.dir + ": indirect dispatch skipped: the package reads stack frames")
		return nil
	}

	wrappers := map[types.Object]string{}
	p.forEachBody(func(u *unit, fd *ast.FuncDecl) {
		name := fd.Name.Name
		if fd.Recv != nil || fd.Type.TypeParams != nil || fd.Name.IsExported() ||
			name == "main" || name == "init" || name == "_" || p.callsRecover(fd) {
			return
		}

		var params, args []string
		variadic := ""
		for _, field := range fd.Type.Params.List {
			typ := p.text(u, field.Type)
			if _, ok := field.Type.(*ast.Ellipsis); ok {
				variadic = "..."
			}
			for range max(1, len(field.Names)) {
				arg := fmt.Sprintf("_a%d", len(args))
				args = append(args, arg)
				params = append(params, arg+" "+typ)
			}
		}
		results, ret := "", ""
		if r := fd.Type.Results; r != nil && len(r.List) > 0 {
			var list []string
			for _, field := range r.List {
				for range max(1, len(field.Names)) {
					list = append(list, p.text(u, field.Type))
				}
			}
			results, ret = " ("+strings.Join(list, ", ")+")", "return "
		}

		wrapper := t.name("call")
		wrappers[p.info.Defs[fd.Name]] = wrapper
		u.tail = append(u.tail, fmt.Sprintf("//go:noinline\nfunc %s(%s)%s {\n\t%s_f := %s\n\t%s%s_f(%s%s)\n}",
			wrapper, strings.Join(params, ", "), results, wrapper, name, ret, wrapper, strings.Join(args, ", "), variadic))
	})

	for _, u := range p.units {
		ast.Inspect(u.file, func(n ast.Node) bool {
			call, ok := n.(*ast.CallExpr)
			if !ok {
				return true
			}
			if id, ok := call.Fun.(*ast.Ident); ok {
				if wrapper, ok := wrappers[p.info.Uses[id]]; ok {
					p.replaceText(u, id.Pos(), id.End(), wrapper)
				}
			}
			return true
		})
	}
	return nil
}

var vmOps = map[token.Token]string{
	token.ADD: "+", token.SUB: "-", token.MUL: "*", token.QUO: "/", token.REM: "%",
	token.XOR: "^", token.AND: "&", token.OR: "|",
}

var vmLenOps = map[token.Token]string{
	token.GTR: "gt", token.EQL: "eq", token.LSS: "lt", token.GEQ: "ge",
}

// passVM replaces functions of the form "return len(s) OP n" and
// "return a OP b" with bytecode for pkg/vm.
func (t *Transformer) passVM(p *pkg) error {
	alias := t.name("vm")
	used := map[*unit]bool{}
	p.forEachBody(func(u *unit, fd *ast.FuncDecl) {
		body, ok := p.compileVM(u, fd, alias)
		if !ok {
			return
		}
		used[u] = true
		p.replaceText(u, fd.Body.Pos(), fd.Body.End(), body)
	})
	for _, u := range p.units {
		if used[u] {
			p.addImport(u, alias, vmPath)
		}
	}
	return nil
}

func vmBody(alias string, callouts []string, bc []byte, result string) string {
	var b strings.Builder
	b.WriteString("{\n_co := map[int]func([]int64) int64{\n")
	for i, expr := range callouts {
		fmt.Fprintf(&b, "%d: func(_ []int64) int64 { return %s },\n", i, expr)
	}
	fmt.Fprintf(&b, "}\n_bc := []byte{%s}\n", byteList(bc))
	fmt.Fprintf(&b, result, alias+".NewVM(_bc, _co).Run()")
	b.WriteString("\n}")
	return b.String()
}

func (p *pkg) compileVM(u *unit, fd *ast.FuncDecl, alias string) (string, bool) {
	obj, ok := p.info.Defs[fd.Name].(*types.Func)
	if !ok || fd.Recv != nil || fd.Type.TypeParams != nil || len(fd.Body.List) != 1 {
		return "", false
	}
	ret, ok := fd.Body.List[0].(*ast.ReturnStmt)
	if !ok || len(ret.Results) != 1 {
		return "", false
	}
	be, ok := ret.Results[0].(*ast.BinaryExpr)
	if !ok || p.info.Types[be].Value != nil || !p.builtin(u, ret.Pos(), "int", "int64", "byte", "len") {
		return "", false
	}
	sig, ok := obj.Type().(*types.Signature)
	if !ok || sig.Results().Len() != 1 {
		return "", false
	}

	params := map[types.Object]int{}
	for i := range sig.Params().Len() {
		if name := sig.Params().At(i).Name(); name == "_" || name == "" {
			return "", false
		}
		params[sig.Params().At(i)] = i
	}
	param := func(e ast.Expr) (int, bool) {
		id, isIdent := e.(*ast.Ident)
		if !isIdent {
			return 0, false
		}
		i, known := params[p.info.Uses[id]]
		return i, known
	}
	intConst := func(e ast.Expr) (int64, bool) {
		v := p.info.Types[e].Value
		if v == nil || v.Kind() != constant.Int {
			return 0, false
		}
		return constant.Int64Val(v)
	}

	resultType := sig.Results().At(0).Type()
	if types.Identical(resultType, types.Typ[types.Bool]) {
		op, isCmp := vmLenOps[be.Op]
		call, isCall := be.X.(*ast.CallExpr)
		if !isCmp || !isCall || len(call.Args) != 1 || sig.Params().Len() != 1 {
			return "", false
		}
		id, isIdent := call.Fun.(*ast.Ident)
		if !isIdent || p.info.Uses[id] != types.Universe.Lookup("len") {
			return "", false
		}
		i, isParam := param(call.Args[0])
		n, isConst := intConst(be.Y)
		if !isParam || !isConst || !types.Identical(sig.Params().At(i).Type(), types.Typ[types.String]) {
			return "", false
		}
		callouts := []string{"int64(len(" + sig.Params().At(i).Name() + "))"}
		return vmBody(alias, callouts, compileLenCmpBytecode(op, n), "return %s != 0"), true
	}

	op, ok := vmOps[be.Op]
	typ, isBasic := resultType.(*types.Basic)
	// The VM computes in 64 bits, so int qualifies only where it is 64 bits wide.
	if !ok || !isBasic || (typ.Kind() != types.Int64 && (typ.Kind() != types.Int || strconv.IntSize != 64)) {
		return "", false
	}
	var callouts []string
	for i := range sig.Params().Len() {
		if !types.Identical(sig.Params().At(i).Type(), typ) {
			return "", false
		}
		callouts = append(callouts, "int64("+sig.Params().At(i).Name()+")")
	}
	result := "return " + typ.Name() + "(%s)"
	divides := be.Op == token.QUO || be.Op == token.REM

	left, isParam := param(be.X)
	if !isParam {
		return "", false
	}
	// The VM panics with its own value on division by zero, so only non-zero
	// constant divisors are virtualised.
	if right, ok := param(be.Y); ok {
		if len(callouts) != 2 || divides {
			return "", false
		}
		return vmBody(alias, callouts, compileArith2Bytecode(op, int64(left), int64(right)), result), true
	}
	if n, ok := intConst(be.Y); ok && len(callouts) == 1 && (!divides || n != 0) {
		return vmBody(alias, callouts, compileArith1Bytecode(op, n), result), true
	}
	return "", false
}

// passRandomize permutes function declarations among their own positions.
// Other declarations and init functions stay, because their order has meaning.
func (t *Transformer) passRandomize(p *pkg) error {
	for _, u := range p.units {
		var spans [][2]int
		for _, d := range u.file.Decls {
			fd, ok := d.(*ast.FuncDecl)
			if !ok || (fd.Recv == nil && fd.Name.Name == "init") {
				continue
			}
			from := fd.Pos()
			if fd.Doc != nil {
				from = fd.Doc.Pos()
			}
			spans = append(spans, [2]int{p.off(from), p.off(fd.End())})
		}
		src := u.src
		for i, j := range t.rng.Perm(len(spans)) {
			other := spans[j]
			u.edits = append(u.edits, edit{start: spans[i][0], end: spans[i][1], gen: func() string { return string(src[other[0]:other[1]]) }})
		}
	}
	return nil
}

// passFakeSigs appends dead functions with plausible names to each file.
func (t *Transformer) passFakeSigs(p *pkg) error {
	first := p.units[0]
	if !p.builtin(first, first.file.Name.End(), "bool", "int", "byte", "string", "len", "make") {
		t.warn(p.dir + ": fake signatures skipped: the package redeclares a built-in name")
		return nil
	}
	rng := rand.New(rand.NewSource(t.rng.Int63())) //nolint:gosec // seeded choice of code layout, not a secret
	for _, u := range p.units {
		for _, i := range rng.Perm(len(fakeFuncTemplates))[:rng.Intn(4)+2] {
			tmpl := fakeFuncTemplates[i]
			u.tail = append(u.tail, fmt.Sprintf("//go:noinline\nfunc %s(%s) %s {\n%s\n}",
				t.name(tmpl.namePattern), tmpl.params, tmpl.returnType, tmpl.bodyGen(rng, extractFirstArgName(tmpl.params))))
		}
	}
	return nil
}

func (t *Transformer) passBuildID(p *pkg) error {
	for _, u := range p.units {
		if strings.HasSuffix(u.name, "main.go") {
			id := fmt.Sprintf("BUILD_%d_%08X", t.config.BuildSeed, t.rng.Int31())
			u.tail = append(u.tail, fmt.Sprintf("var %s = %q\n\nvar _ = %[1]s", t.name("buildID"), id))
		}
	}
	return nil
}

var junkPool = []string{
	"ABCDEFGHIJKLMNOPQRSTUVWXYZ",
	"0123456789abcdef0123456789abcdef",
	"/usr/lib/libSystem.B.dylib",
	"/proc/self/maps",
	`\x00\x00\x00\x00`,
	`HKEY_LOCAL_MACHINE\SOFTWARE`,
	`C:\Windows\System32\ntdll.dll`,
	"SELECT * FROM users WHERE id=?",
	"Content-Type: application/json",
	"Mozilla/5.0 (Windows NT 10.0)",
	"-----BEGIN RSA PRIVATE KEY-----",
	"192.168.1.1:8080",
	"admin@localhost",
	"Bearer eyJhbGciOiJIUzI1NiJ9",
	"application/x-www-form-urlencoded",
}

func (t *Transformer) passJunkStrings(p *pkg) error {
	for _, u := range p.units {
		name := t.name("junk")
		var b strings.Builder
		b.WriteString("var " + name + " = [...]string{\n")
		for range t.rng.Intn(6) + 4 {
			fmt.Fprintf(&b, "%q,\n", junkPool[t.rng.Intn(len(junkPool))])
		}
		b.WriteString("}\n\nvar _ = " + name)
		u.tail = append(u.tail, b.String())
	}
	return nil
}
