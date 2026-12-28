// Passes that change statements and control flow.

package transform

import (
	"fmt"
	"go/ast"
	"go/constant"
	"go/token"
	"go/types"
	"slices"
	"strconv"
	"strings"
	"unicode"

	"github.com/lukaszraczylo/go-obfuscation/pkg/stringcrypt"
)

// insertStatements adds a snippet in front of top-level statements. A snippet
// declares nothing in the enclosing scope, so later statements and gotos keep
// their meaning.
func (t *Transformer) insertStatements(p *pkg, skip int, chance float64, needs []string, snippet func() string) {
	p.forEachBody(func(u *unit, fd *ast.FuncDecl) {
		for i, stmt := range fd.Body.List {
			if i < skip || t.rng.Float64() >= chance || !p.builtin(u, stmt.Pos(), needs...) {
				continue
			}
			p.insert(u, stmt.Pos(), "\n"+strings.TrimSpace(snippet())+"\n")
		}
	})
}

func (t *Transformer) passOpaque(p *pkg) error {
	t.insertStatements(p, 2, 0.4, []string{"byte", "len"}, func() string {
		return "if " + t.generateTrueExpression() + " { _ = struct{}{} }"
	})
	return nil
}

func (t *Transformer) passDeadCode(p *pkg) error {
	t.insertStatements(p, 2, 0.3, []string{"println", "len", "byte", "int", "bool"}, func() string {
		return "if " + t.generateFalseExpression() + " { println(\"unreachable\") }"
	})
	return nil
}

func (t *Transformer) passBogus(p *pkg) error {
	t.insertStatements(p, 1, 0.25, []string{"len", "byte", "int", "int64", "bool"}, t.generateBogusBranch)
	return nil
}

func (t *Transformer) passAntiDisasm(p *pkg) error {
	t.insertStatements(p, 0, 0.15, []string{"byte"}, func() string {
		v := stringcrypt.RandomIdent("_ad", 6)
		return fmt.Sprintf("{ var %s [%d]byte; _ = %s }", v, t.rng.Intn(32)+8, v)
	})
	return nil
}

// stateMachine moves the top-level statements of eligible functions into the
// cases of a switch inside a loop. Only top-level declarations move to the
// function scope; nested blocks and their shadowing stay as written.
func (t *Transformer) stateMachine(p *pkg, minStmts int, chance float64, groups func(stmts int) int) {
	p.forEachBody(func(u *unit, fd *ast.FuncDecl) {
		stmts := fd.Body.List
		if fd.Name.Name == "main" || fd.Name.Name == "init" || len(stmts) < minStmts || t.rng.Float64() >= chance {
			return
		}
		decls, ok := p.hoist(u, fd)
		if !ok {
			return
		}

		for _, s := range stmts {
			switch s := s.(type) {
			case *ast.AssignStmt:
				if s.Tok == token.DEFINE {
					p.replaceText(u, s.TokPos, s.TokPos+token.Pos(len(token.DEFINE.String())), "=")
				}
			case *ast.DeclStmt:
				p.replace(u, s.Pos(), s.End(), func() string { return p.assignments(u, s) })
			}
		}

		n := min(groups(len(stmts)), len(stmts))
		state := t.name("state")
		results := fd.Type.Results != nil && len(fd.Type.Results.List) > 0
		order := t.rng.Perm(n)
		p.replace(u, fd.Body.Pos(), fd.Body.End(), func() string {
			var b strings.Builder
			b.WriteString("{\n")
			for _, d := range decls {
				b.WriteString(d + "\n")
			}
			fmt.Fprintf(&b, "%[1]s := 0\nfor {\nswitch %[1]s {\n", state)
			for _, g := range order {
				fmt.Fprintf(&b, "case %d:\n", g)
				for _, s := range stmts[g*len(stmts)/n : (g+1)*len(stmts)/n] {
					b.WriteString(p.text(u, s) + "\n")
				}
				switch {
				case g < n-1:
					fmt.Fprintf(&b, "%s = %d\n", state, g+1)
				case !results:
					b.WriteString("return\n")
				}
			}
			b.WriteString("}\n}\n}")
			return b.String()
		})
	})
}

// hoist returns the var lines for the function's top-level declarations. It
// reports false when moving them would change what an identifier refers to.
func (p *pkg) hoist(u *unit, fd *ast.FuncDecl) ([]string, bool) {
	ok := true
	ast.Inspect(fd.Body, func(n ast.Node) bool {
		switch n := n.(type) {
		case *ast.LabeledStmt:
			ok = false
		case *ast.BranchStmt:
			ok = ok && n.Tok != token.GOTO
		}
		return ok
	})
	if !ok {
		return nil, false
	}

	var objs []types.Object
	add := func(id *ast.Ident) {
		if obj := p.info.Defs[id]; obj != nil && id.Name != "_" {
			objs = append(objs, obj)
		}
	}
	for _, s := range fd.Body.List {
		switch s := s.(type) {
		case *ast.AssignStmt:
			if s.Tok != token.DEFINE {
				continue
			}
			for _, l := range s.Lhs {
				if id, isIdent := l.(*ast.Ident); isIdent {
					add(id)
				}
			}
		case *ast.DeclStmt:
			gd, isGen := s.Decl.(*ast.GenDecl)
			if !isGen || gd.Tok != token.VAR {
				return nil, false
			}
			for _, spec := range gd.Specs {
				vs, isValue := spec.(*ast.ValueSpec)
				if !isValue {
					return nil, false
				}
				blank := true
				for _, id := range vs.Names {
					blank = blank && id.Name == "_"
					add(id)
				}
				// "var _ T = x" checks a type that "_ = x" would not.
				if blank && vs.Type != nil {
					return nil, false
				}
			}
		}
	}

	names := map[string]bool{}
	for _, obj := range objs {
		names[obj.Name()] = true
	}
	ast.Inspect(fd.Body, func(n ast.Node) bool {
		id, isIdent := n.(*ast.Ident)
		if !isIdent || !names[id.Name] {
			return ok
		}
		obj := p.info.Uses[id]
		// Fields and methods have no parent scope; their names cannot clash.
		if obj != nil && obj.Parent() != nil && (obj.Pos() < fd.Body.Pos() || obj.Pos() > fd.Body.End()) {
			ok = false
		}
		return ok
	})
	if !ok {
		return nil, false
	}

	decls := make([]string, 0, len(objs))
	for _, obj := range objs {
		typ, fine := p.typeString(u, fd.Body.Pos()+1, obj.Type())
		if !fine || mentions(typ, names) {
			return nil, false
		}
		decls = append(decls, "var "+obj.Name()+" "+typ)
	}
	return decls, true
}

// mentions reports whether the type text uses one of the names.
func mentions(typ string, names map[string]bool) bool {
	words := strings.FieldsFunc(typ, func(r rune) bool {
		return r != '_' && !unicode.IsLetter(r) && !unicode.IsDigit(r)
	})
	return slices.ContainsFunc(words, func(w string) bool { return names[w] })
}

// assignments renders a local var declaration as plain assignments.
func (p *pkg) assignments(u *unit, s *ast.DeclStmt) string {
	gd, ok := s.Decl.(*ast.GenDecl)
	if !ok {
		return p.text(u, s.Decl)
	}
	var out []string
	for _, spec := range gd.Specs {
		vs, ok := spec.(*ast.ValueSpec)
		if !ok || len(vs.Values) == 0 {
			continue
		}
		lhs := make([]string, len(vs.Names))
		for i, id := range vs.Names {
			lhs[i] = id.Name
		}
		rhs := make([]string, len(vs.Values))
		for i, v := range vs.Values {
			rhs[i] = p.text(u, v)
		}
		out = append(out, strings.Join(lhs, ", ")+" = "+strings.Join(rhs, ", "))
	}
	return strings.Join(out, "\n")
}

func (t *Transformer) passSplice(p *pkg) error {
	t.stateMachine(p, 5, 0.5, func(n int) int {
		if n > 7 {
			return 3
		}
		return 2
	})
	return nil
}

func (t *Transformer) passFlatten(p *pkg) error {
	t.stateMachine(p, 3, 0.4, func(n int) int { return n })
	return nil
}

func (t *Transformer) passFuncSplit(p *pkg) error {
	t.stateMachine(p, 8, 0.5, func(n int) int { return min(4, n/4) })
	return nil
}

// passReorder swaps if/else bodies under a negated condition and shuffles the
// clauses of switches whose cases are distinct constants.
func (t *Transformer) passReorder(p *pkg) error {
	p.forEachBody(func(u *unit, fd *ast.FuncDecl) {
		ast.Inspect(fd.Body, func(n ast.Node) bool {
			switch s := n.(type) {
			case *ast.IfStmt:
				other, ok := s.Else.(*ast.BlockStmt)
				if ok && t.rng.Float64() < 0.4 {
					p.replace(u, s.Cond.Pos(), other.End(), func() string {
						return "!(" + p.text(u, s.Cond) + ") " + p.text(u, other) + " else " + p.text(u, s.Body)
					})
				}
			case *ast.SwitchStmt:
				if len(s.Body.List) > 1 && p.disjointCases(s) && t.rng.Float64() < 0.4 {
					order := t.rng.Perm(len(s.Body.List))
					p.replace(u, s.Body.Lbrace+1, s.Body.Rbrace, func() string {
						var b strings.Builder
						for _, i := range order {
							b.WriteString("\n" + p.text(u, s.Body.List[i]))
						}
						return b.String() + "\n"
					})
				}
			}
			return true
		})
	})
	return nil
}

// disjointCases reports whether no value can match two clauses, which makes
// clause order irrelevant.
func (p *pkg) disjointCases(s *ast.SwitchStmt) bool {
	if s.Tag == nil {
		return false
	}
	basic, ok := p.info.Types[s.Tag].Type.Underlying().(*types.Basic)
	if !ok || basic.Info()&(types.IsInteger|types.IsString) == 0 {
		return false
	}
	seen := map[string]bool{}
	for _, c := range s.Body.List {
		clause, ok := c.(*ast.CaseClause)
		if !ok {
			return false
		}
		for _, e := range clause.List {
			v := p.info.Types[e].Value
			if v == nil || v.Kind() == constant.Unknown {
				return false
			}
			key := v.ExactString()
			if v.Kind() == constant.String {
				key = strconv.Quote(constant.StringVal(v))
			}
			if seen[key] {
				return false
			}
			seen[key] = true
		}
		for _, st := range clause.Body {
			if b, ok := st.(*ast.BranchStmt); ok && b.Tok == token.FALLTHROUGH {
				return false
			}
		}
	}
	return true
}
