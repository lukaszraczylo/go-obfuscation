// Passes that rewrite values: string encryption, constant blinding and MBA.

package transform

import (
	"crypto/hmac"
	cryptoRand "crypto/rand"
	"crypto/sha256"
	"encoding/binary"
	"fmt"
	"go/ast"
	"go/constant"
	"go/token"
	"go/types"
	"maps"
	"slices"
	"strconv"
	"strings"

	"github.com/lukaszraczylo/go-obfuscation/pkg/strenc"
)

const (
	encLenPrefix = 4
	encPadBlock  = 64
	// Integer constants below this stay as they are.
	minBlindValue = 10
)

// constantSites calls visit for every maximal constant expression in root that
// is not in a position where the language requires a constant. Array lengths,
// constant declarations, struct tags, import paths and array keys are skipped.
func (p *pkg) constantSites(root ast.Node, visit func(ast.Expr, types.TypeAndValue)) {
	var walk func(ast.Node) bool
	walk = func(n ast.Node) bool {
		switch n := n.(type) {
		case *ast.GenDecl:
			return n.Tok != token.CONST && n.Tok != token.IMPORT
		case *ast.ArrayType:
			ast.Inspect(n.Elt, walk)
			return false
		case *ast.Field:
			if n.Type != nil {
				ast.Inspect(n.Type, walk)
			}
			return false
		case *ast.CompositeLit:
			t := p.info.Types[n].Type
			if t == nil {
				return true
			}
			if ptr, ok := t.Underlying().(*types.Pointer); ok {
				t = ptr.Elem()
			}
			switch t.Underlying().(type) {
			case *types.Array, *types.Slice:
				if n.Type != nil {
					ast.Inspect(n.Type, walk)
				}
				for _, e := range n.Elts {
					if kv, ok := e.(*ast.KeyValueExpr); ok {
						e = kv.Value
					}
					ast.Inspect(e, walk)
				}
				return false
			}
		}
		if e, ok := n.(ast.Expr); ok {
			if tv, ok := p.info.Types[e]; ok && tv.Value != nil {
				visit(e, tv)
				return false
			}
		}
		return true
	}
	ast.Inspect(root, walk)
}

// selfContained reports whether replacing e by its value leaves every variable
// and import used. It accepts literals, constants of this package and
// conversions of them.
func (p *pkg) selfContained(e ast.Expr) bool {
	switch e := e.(type) {
	case *ast.BasicLit:
		return true
	case *ast.Ident:
		_, ok := p.info.Uses[e].(*types.Const)
		return ok
	case *ast.ParenExpr:
		return p.selfContained(e.X)
	case *ast.UnaryExpr:
		return p.selfContained(e.X)
	case *ast.BinaryExpr:
		return p.selfContained(e.X) && p.selfContained(e.Y)
	case *ast.CallExpr:
		fun := p.info.Types[e.Fun]
		id, local := ast.Unparen(e.Fun).(*ast.Ident)
		return fun.IsType() && local && p.info.Uses[id] != nil && len(e.Args) == 1 && p.selfContained(e.Args[0])
	}
	return false
}

func hasLiteral(e ast.Expr, kind token.Token) bool {
	found := false
	ast.Inspect(e, func(n ast.Node) bool {
		if lit, ok := n.(*ast.BasicLit); ok && lit.Kind == kind {
			found = true
		}
		return !found
	})
	return found
}

// usesStringData reports whether e holds a string literal or names a string
// constant, so that keeping it leaves text in the binary.
func (p *pkg) usesStringData(e ast.Expr) bool {
	found := false
	ast.Inspect(e, func(n ast.Node) bool {
		switch n := n.(type) {
		case *ast.BasicLit:
			found = found || (n.Kind == token.STRING && len(n.Value) >= 4)
		case *ast.Ident:
			if c, ok := p.info.Uses[n].(*types.Const); ok && c.Val().Kind() == constant.String {
				found = found || len(constant.StringVal(c.Val())) >= 2
			}
		}
		return !found
	})
	return found
}

func (p *pkg) warnAt(warn func(string), pos token.Pos, msg string) {
	pp := p.fset.Position(pos)
	warn(fmt.Sprintf("%s:%d: %s", pp.Filename, pp.Line, msg))
}

func (t *Transformer) passStrings(p *pkg) error {
	var plaintexts []string
	index := map[string]int{}
	fn := t.name("decStr")

	for _, u := range p.units {
		p.constantSites(u.file, func(e ast.Expr, tv types.TypeAndValue) {
			if tv.Value.Kind() != constant.String {
				if p.usesStringData(e) {
					p.warnAt(t.warn, e.Pos(), "string left in plaintext: it is part of a non-string constant expression")
				}
				return
			}
			value := constant.StringVal(tv.Value)
			if len(value) < 2 {
				return
			}
			if !p.selfContained(e) {
				p.warnAt(t.warn, e.Pos(), "string left in plaintext: the expression refers to another package or a built-in")
				return
			}

			prefix, suffix := "", ""
			if !types.Identical(tv.Type, types.Typ[types.String]) && !types.Identical(tv.Type, types.Typ[types.UntypedString]) {
				typ, ok := p.typeString(u, e.Pos(), tv.Type)
				if !ok {
					p.warnAt(t.warn, e.Pos(), "string left in plaintext: its type cannot be named here")
					return
				}
				prefix, suffix = typ+"(", ")"
			}

			i, ok := index[value]
			if !ok {
				i = len(plaintexts)
				index[value] = i
				plaintexts = append(plaintexts, value)
			}
			p.replaceText(u, e.Pos(), e.End(), prefix+fn+"("+strconv.Itoa(i)+")"+suffix)
		})
	}

	if len(plaintexts) == 0 {
		return nil
	}
	code, err := t.stringPool(fn, plaintexts)
	if err != nil {
		return err
	}
	h := p.host()
	p.addImport(h, fn+"_sync", "sync")
	p.addImport(h, fn+"_strenc", strencPath)
	h.tail = append(h.tail, code)
	return nil
}

// stringPool emits the encrypted pool. The pool is built on first use, so
// package variable initialisers cannot observe it unset.
func (t *Transformer) stringPool(fn string, plaintexts []string) (string, error) {
	var seed [32]byte
	if _, err := cryptoRand.Read(seed[:]); err != nil {
		return "", fmt.Errorf("strenc: generate seed: %w", err)
	}
	masterKey := strenc.DeriveMasterKey(seed)

	var b strings.Builder
	fmt.Fprintf(&b, "var (\n\t%[1]s_once %[1]s_sync.Once\n\t%[1]s_pool *%[1]s_strenc.Pool\n)\n\n", fn)
	fmt.Fprintf(&b, "//go:noinline\nfunc %[1]s(i int) string {\n\t%[1]s_once.Do(func() {\n\t\t%[1]s_pool = %[1]s_strenc.NewPool([32]byte{%[2]s}, []%[1]s_strenc.Entry{\n",
		fn, byteList(seed[:]))
	for _, pt := range plaintexts {
		padded := make([]byte, (encLenPrefix+len(pt)+encPadBlock-1)/encPadBlock*encPadBlock)
		binary.LittleEndian.PutUint32(padded, uint32(len(pt))) //nolint:gosec // a source literal is far below 4 GiB
		n := encLenPrefix + copy(padded[encLenPrefix:], pt)
		if _, err := cryptoRand.Read(padded[n:]); err != nil {
			return "", fmt.Errorf("strenc: generate padding: %w", err)
		}

		var iv [16]byte
		if _, err := cryptoRand.Read(iv[:]); err != nil {
			return "", fmt.Errorf("strenc: generate iv: %w", err)
		}
		mac := hmac.New(sha256.New, masterKey[:])
		mac.Write(iv[:])
		var subkey [32]byte
		copy(subkey[:], mac.Sum(nil))

		entry := encryptEntryGCM(string(padded), subkey, iv)
		fmt.Fprintf(&b, "\t\t\t{Ciphertext: []byte{%s}, IV: [16]byte{%s}},\n", byteList(entry.Ciphertext), byteList(entry.IV[:]))
	}
	fmt.Fprintf(&b, "\t\t})\n\t})\n\tb := %[1]s_pool.GetString(i)\n\tif len(b) < %[2]d {\n\t\tpanic(\"string pool: decryption failed\")\n\t}\n\tn := int(b[0]) | int(b[1])<<8 | int(b[2])<<16 | int(b[3])<<24\n\treturn b[%[2]d : %[2]d+n]\n}\n",
		fn, encLenPrefix)
	return b.String(), nil
}

func byteList(data []byte) string {
	parts := make([]string, len(data))
	for i, c := range data {
		parts[i] = fmt.Sprintf("0x%02X", c)
	}
	return strings.Join(parts, ", ")
}

// forEachBody calls fn for every function body of the source, leaving out
// generated helpers and declarations with a compiler directive other than
// noinline.
func (p *pkg) forEachBody(fn func(*unit, *ast.FuncDecl)) {
	for _, u := range p.units {
		for _, d := range u.file.Decls {
			fd, ok := d.(*ast.FuncDecl)
			if !ok || fd.Body == nil || hasDirective(fd) || p.generated[fd.Name.Name] || (p.cgo && p.usesC(fd)) {
				continue
			}
			fn(u, fd)
		}
	}
}

// usesC reports whether fd names C or holds a value whose type comes from C.
// The passes cannot reason about such a function, so they leave its body alone.
func (p *pkg) usesC(fd *ast.FuncDecl) bool {
	found := false
	ast.Inspect(fd, func(n ast.Node) bool {
		var t types.Type
		switch n := n.(type) {
		case *ast.SelectorExpr:
			if id, ok := n.X.(*ast.Ident); ok && id.Name == "C" {
				_, isPkg := p.info.Uses[id].(*types.PkgName)
				found = found || isPkg || p.info.Uses[id] == nil
			}
		case *ast.Ident:
			switch obj := p.info.ObjectOf(n).(type) {
			case *types.Var, *types.Const, *types.TypeName, *types.Func:
				t = obj.Type()
			}
		}
		if e, ok := n.(ast.Expr); ok && t == nil {
			t = p.info.Types[e].Type
		}
		if t != nil && strings.Contains(types.TypeString(t, nil), "invalid type") {
			found = true
		}
		return !found
	})
	return found
}

func hasDirective(fd *ast.FuncDecl) bool {
	if fd.Doc == nil {
		return false
	}
	for _, c := range fd.Doc.List {
		if strings.HasPrefix(c.Text, "//go:") && c.Text != "//go:noinline" {
			return true
		}
	}
	return false
}

func (t *Transformer) passConstBlind(p *pkg) error {
	fn := t.name("blind")
	used := false
	p.forEachBody(func(u *unit, fd *ast.FuncDecl) {
		p.constantSites(fd.Body, func(e ast.Expr, tv types.TypeAndValue) {
			basic, isBasic := tv.Type.Underlying().(*types.Basic)
			_, isParam := types.Unalias(tv.Type).(*types.TypeParam)
			if tv.Value.Kind() != constant.Int || (!isParam && (!isBasic || basic.Info()&types.IsInteger == 0)) {
				return
			}
			if !hasLiteral(e, token.INT) || !p.selfContained(e) || !p.builtin(u, e.Pos(), "int64", "uint64") {
				return
			}

			var value uint64
			wrapper := "uint64"
			if i, exact := constant.Int64Val(tv.Value); exact {
				if i > -minBlindValue && i < minBlindValue {
					return
				}
				value, wrapper = uint64(i), "int64" //nolint:gosec // two's complement, converted back at run time
			} else if v, exact := constant.Uint64Val(tv.Value); exact {
				value = v
			} else {
				return
			}

			typ, ok := p.typeString(u, e.Pos(), tv.Type)
			if !ok {
				return
			}
			key := t.rng.Uint64()
			used = true
			p.replaceText(u, e.Pos(), e.End(), fmt.Sprintf("%s(%s(%s(0x%X, 0x%X)))", typ, wrapper, fn, key, key^value))
		})
	})
	if used {
		h := p.host()
		h.tail = append(h.tail, fmt.Sprintf("//go:noinline\nfunc %s(a, b uint64) uint64 { return a ^ b }", fn))
	}
	return nil
}

// Each identity equals the operator for every two's complement integer pair.
var mbaIdentities = map[token.Token][]string{
	token.ADD: {"(a ^ b) + 2*(a&b)", "(a | b) + (a & b)"},
	token.SUB: {"(a ^ b) - 2*((^a)&b)", "a + (^b) + 1"},
	token.XOR: {"(a | b) - (a & b)", "(a & (^b)) | ((^a) & b)"},
	token.AND: {"(a | b) - (a ^ b)", "(a + b) - (a | b)"},
	token.OR:  {"(a ^ b) + (a & b)", "(a & (^b)) + b"},
}

const mbaConstraint = "~int | ~int8 | ~int16 | ~int32 | ~int64 | ~uint | ~uint8 | ~uint16 | ~uint32 | ~uint64 | ~uintptr"

// pureOperand reports whether e has no call or receive, so evaluating it as a
// function argument keeps the order of side effects.
func (p *pkg) pureOperand(e ast.Expr) bool {
	pure := true
	ast.Inspect(e, func(n ast.Node) bool {
		switch n := n.(type) {
		case *ast.CallExpr:
			id, ok := ast.Unparen(n.Fun).(*ast.Ident)
			builtin, isBuiltin := p.info.Uses[id].(*types.Builtin)
			isLen := ok && isBuiltin && (builtin.Name() == "len" || builtin.Name() == "cap")
			if !p.info.Types[n.Fun].IsType() && !isLen {
				pure = false
			}
		case *ast.UnaryExpr:
			if n.Op == token.ARROW {
				pure = false
			}
		case *ast.FuncLit:
			pure = false
		}
		return pure
	})
	return pure
}

// callFollows reports whether a call or receive comes after e in the same
// statement. The compiler runs it before it reads the operands of a plain
// operator, but not before it reads the arguments of an earlier helper call.
func (p *pkg) callFollows(e ast.Expr, stack []ast.Node) bool {
	for i := len(stack) - 1; i >= 0; i-- {
		stmt, ok := stack[i].(ast.Stmt)
		if !ok {
			continue
		}
		var scope ast.Node = stmt
		switch stmt.(type) {
		// Only the header expression, not the statements in the body.
		case *ast.IfStmt, *ast.ForStmt, *ast.SwitchStmt, *ast.RangeStmt, *ast.CaseClause:
			if i+1 < len(stack) {
				scope = stack[i+1]
			} else {
				scope = e
			}
		}
		found := false
		ast.Inspect(scope, func(n ast.Node) bool {
			if expr, ok := n.(ast.Expr); ok && expr.Pos() >= e.End() && !p.pureOperand(expr) {
				found = true
			}
			return !found
		})
		return found
	}
	return false
}

func (t *Transformer) passMBA(p *pkg) error {
	prefix := t.name("mba")
	used := map[string]string{}
	p.forEachBody(func(u *unit, fd *ast.FuncDecl) {
		ast.PreorderStack(fd.Body, nil, func(n ast.Node, stack []ast.Node) bool {
			be, ok := n.(*ast.BinaryExpr)
			if !ok {
				return true
			}
			identities := mbaIdentities[be.Op]
			tv := p.info.Types[be]
			if identities == nil || tv.Value != nil || tv.Type == nil {
				return true
			}
			basic, ok := tv.Type.Underlying().(*types.Basic)
			if !ok || basic.Info()&types.IsInteger == 0 || basic.Info()&types.IsUntyped != 0 {
				return true
			}
			if _, isParam := types.Unalias(tv.Type).(*types.TypeParam); isParam {
				return true
			}
			typ, ok := p.typeString(u, be.Pos(), tv.Type)
			if !ok || !p.pureOperand(be.X) || !p.pureOperand(be.Y) || p.callFollows(be, stack) {
				return true
			}
			i := t.rng.Intn(len(identities))
			name := fmt.Sprintf("%s_%d_%d", prefix, be.Op, i)
			used[name] = identities[i]
			p.replace(u, be.Pos(), be.End(), func() string {
				return name + "[" + typ + "](" + p.text(u, be.X) + ", " + p.text(u, be.Y) + ")"
			})
			return true
		})
	})
	if len(used) == 0 {
		return nil
	}
	h := p.host()
	for _, name := range slices.Sorted(maps.Keys(used)) {
		h.tail = append(h.tail, fmt.Sprintf("//go:noinline\nfunc %s[T %s](a, b T) T { return %s }", name, mbaConstraint, used[name]))
	}
	return nil
}
