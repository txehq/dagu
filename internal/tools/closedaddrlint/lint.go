// Copyright (C) 2026 TXE
// SPDX-License-Identifier: GPL-3.0-or-later

package main

import (
	"bytes"
	"fmt"
	"go/ast"
	"go/parser"
	"go/token"
	"go/types"
	"maps"
	"os"
	"os/exec"
	"path"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
)

const (
	ruleUse       = "closed-address-use"
	ruleReturn    = "released-port-return"
	ruleDirective = "directive"
)

// Finding is one reported line.
type Finding struct {
	Path    string
	Line    int
	Rule    string
	Message string
	// Reason is the directive's reason, for an allowed finding.
	Reason string
}

func (f Finding) String() string {
	return fmt.Sprintf("%s:%d: %s: %s", f.Path, f.Line, f.Rule, f.Message)
}

// Result is the outcome of one lint run.
type Result struct {
	Files    int
	Findings []Finding
	Allowed  []Finding
}

type source struct {
	rel  string
	data []byte
}

func listFiles(root string) ([]string, error) {
	cmd := exec.Command("git", "-C", root, "ls-files", "-z", "--cached", "--others", "--exclude-standard") //nolint:gosec // root is the repository this lint was asked to read
	var stderr bytes.Buffer
	cmd.Stderr = &stderr
	out, err := cmd.Output()
	if err != nil {
		return nil, fmt.Errorf("git ls-files in %s: %w: %s", root, err, strings.TrimSpace(stderr.String()))
	}
	seen := map[string]bool{}
	var files []string
	for name := range strings.SplitSeq(string(out), "\x00") {
		if name == "" || seen[name] {
			continue
		}
		seen[name] = true
		files = append(files, name)
	}
	sort.Strings(files)
	return files, nil
}

// linted reports whether a repository path is Go source the lint reads.
// Fixtures under testdata are not: they plant the hazards on purpose.
func linted(rel string) bool {
	if !strings.HasSuffix(rel, ".go") {
		return false
	}
	for part := range strings.SplitSeq(filepath.ToSlash(rel), "/") {
		switch part {
		case "node_modules", "vendor", ".git", "testdata":
			return false
		}
	}
	return true
}

func lintFiles(root string, files []string) (Result, error) {
	var srcs []source
	for _, rel := range files {
		if !linted(rel) {
			continue
		}
		data, err := os.ReadFile(filepath.Join(root, rel)) //nolint:gosec // the path comes from git's own file list
		if err != nil {
			if os.IsNotExist(err) {
				// Listed by git but deleted in the worktree.
				continue
			}
			return Result{}, err
		}
		srcs = append(srcs, source{rel: filepath.ToSlash(rel), data: data})
	}
	return lintSources(srcs), nil
}

type parsedFile struct {
	rel  string
	fset *token.FileSet
	file *ast.File
	data []byte
	// info resolves the identifiers of the file's package to the
	// declarations they name.
	info *types.Info
}

// lintSources lints Go sources. Files that do not parse are skipped: the
// compiler reports them.
func lintSources(srcs []source) Result {
	var files []*parsedFile
	// One file set for every file, so a declaration's position names it.
	fset := token.NewFileSet()
	// serverFuncs holds, per package (directory and package name), the
	// functions declared to return a server.
	serverFuncs := map[string]map[string]bool{}
	packages := map[string][]*parsedFile{}
	for _, s := range srcs {
		f, err := parser.ParseFile(fset, s.rel, s.data, parser.ParseComments|parser.SkipObjectResolution)
		if err != nil {
			continue
		}
		pf := &parsedFile{rel: s.rel, fset: fset, file: f, data: s.data}
		files = append(files, pf)
		key := pkgKey(*pf)
		packages[key] = append(packages[key], pf)
		for _, decl := range f.Decls {
			fn, ok := decl.(*ast.FuncDecl)
			if !ok || fn.Recv != nil || fn.Type.Results == nil {
				continue
			}
			if res := fn.Type.Results.List; len(res) >= 1 && isServerType(res[0].Type) {
				if serverFuncs[key] == nil {
					serverFuncs[key] = map[string]bool{}
				}
				serverFuncs[key][fn.Name.Name] = true
			}
		}
	}

	for key, pfs := range packages {
		info := resolve(fset, key, pfs)
		for _, pf := range pfs {
			pf.info = info
		}
	}

	res := Result{Files: len(files)}
	for _, p := range files {
		pf := *p
		var raw []Finding
		ast.Inspect(pf.file, func(n ast.Node) bool {
			switch fn := n.(type) {
			case *ast.FuncDecl:
				if fn.Body != nil {
					raw = append(raw, lintBody(pf, serverFuncs[pkgKey(pf)], fn.Body)...)
				}
			case *ast.FuncLit:
				raw = append(raw, lintBody(pf, serverFuncs[pkgKey(pf)], fn.Body)...)
			}
			return true
		})
		findings, allowed := applyDirectives(pf, raw)
		res.Findings = append(res.Findings, findings...)
		res.Allowed = append(res.Allowed, allowed...)
	}
	sortFindings(res.Findings)
	sortFindings(res.Allowed)
	return res
}

func pkgKey(pf parsedFile) string {
	return path.Dir(pf.rel) + "#" + pf.file.Name.Name
}

func isServerType(e ast.Expr) bool {
	switch t := e.(type) {
	case *ast.StarExpr:
		return selectorIs(t.X, "httptest", "Server") || selectorIs(t.X, "net", "TCPListener")
	default:
		return selectorIs(t, "net", "Listener")
	}
}

func selectorIs(e ast.Expr, pkg, name string) bool {
	sel, ok := e.(*ast.SelectorExpr)
	if !ok || sel.Sel.Name != name {
		return false
	}
	id, ok := sel.X.(*ast.Ident)
	return ok && id.Name == pkg
}

// isServerSource reports whether e makes a server.
func isServerSource(e ast.Expr, funcs map[string]bool) bool {
	call, ok := e.(*ast.CallExpr)
	if !ok {
		return false
	}
	switch fun := call.Fun.(type) {
	case *ast.SelectorExpr:
		for _, c := range [][2]string{
			{"httptest", "NewServer"}, {"httptest", "NewTLSServer"}, {"httptest", "NewUnstartedServer"},
			{"net", "Listen"}, {"net", "ListenTCP"},
		} {
			if selectorIs(fun, c[0], c[1]) {
				return true
			}
		}
	case *ast.Ident:
		return funcs[fun.Name]
	}
	return false
}

// addressMembers are the members of a server that carry its address.
var addressMembers = map[string]bool{"URL": true, "Listener": true, "Addr": true, "Client": true, "Certificate": true}

// resolve type-checks one package's files to learn which declaration each
// identifier names. Every import is refused, so nothing is built or loaded:
// go/types gives a refused import a fake package and reports no follow-on
// errors for its members, and still resolves every local name, parameter,
// range and type-switch variable. Type errors are ignored; an identifier it
// cannot resolve is keyed by its name, as if it were not type-checked.
func resolve(fset *token.FileSet, key string, pfs []*parsedFile) *types.Info {
	info := &types.Info{Defs: map[*ast.Ident]types.Object{}, Uses: map[*ast.Ident]types.Object{}}
	files := make([]*ast.File, 0, len(pfs))
	for _, pf := range pfs {
		files = append(files, pf.file)
	}
	conf := types.Config{Importer: refuseImports{}, Error: func(error) {}}
	_, _ = conf.Check(key, fset, files, info) // errors are expected: no import resolves
	return info
}

type refuseImports struct{}

func (refuseImports) Import(path string) (*types.Package, error) {
	return nil, fmt.Errorf("closedaddrlint reads source only and does not load %s", path)
}

// keyMark separates a name from the position of its declaration in a key.
const keyMark = "@"

// chain keys an identifier, or a selector chain of identifiers (hub.http),
// by the declaration its first identifier names, so a nested block's own
// srv is another key than the srv it shadows. It returns "" for anything
// else.
func (st *bodyState) chain(e ast.Expr) string {
	switch x := e.(type) {
	case *ast.Ident:
		return st.ident(x)
	case *ast.SelectorExpr:
		if p := st.chain(x.X); p != "" {
			return p + "." + x.Sel.Name
		}
	}
	return ""
}

func (st *bodyState) ident(id *ast.Ident) string {
	if id.Name == "_" {
		return "_"
	}
	if st.pf.info != nil {
		obj := st.pf.info.Defs[id]
		if obj == nil {
			obj = st.pf.info.Uses[id]
		}
		if obj != nil && obj.Pos().IsValid() {
			return fmt.Sprintf("%s%s%d", id.Name, keyMark, obj.Pos())
		}
	}
	return id.Name
}

var keyMarkRe = regexp.MustCompile(keyMark + `[0-9]+`)

// display prints a key as the source spells it.
func display(k string) string {
	return keyMarkRe.ReplaceAllString(k, "")
}

// flow is what one path through a body knows at a statement.
type flow struct {
	// closed is where a server was closed by a call that is not deferred.
	closed map[string]int
	// derived maps a variable to every server whose address it may hold,
	// and each server to the line where it was closed on a path on which
	// the variable still holds its address, or 0 when it is open on every
	// such path. A server closed on a path that also replaces the address
	// is not closed for the variable, whatever other paths keep.
	derived map[string]sources
}

// sources maps a server to the line where it was closed, or 0.
type sources map[string]int

func newFlow() flow {
	return flow{closed: map[string]int{}, derived: map[string]sources{}}
}

// closeServer records that k closes at line, for the server and for every
// variable that holds its address on this path.
func (f flow) closeServer(k string, line int) {
	if _, done := f.closed[k]; !done {
		f.closed[k] = line
	}
	for _, srcs := range f.derived {
		if old, ok := srcs[k]; ok && old == 0 {
			srcs[k] = line
		}
	}
}

// joinLine combines two closed lines: the earliest that is not 0.
func joinLine(a, b int) int {
	if a == 0 || (b != 0 && b < a) {
		return b
	}
	return a
}

func (f flow) clone() flow {
	out := flow{closed: maps.Clone(f.closed), derived: make(map[string]sources, len(f.derived))}
	for k, srcs := range f.derived {
		out.derived[k] = maps.Clone(srcs)
	}
	return out
}

// bodyState follows one function body in source order.
type bodyState struct {
	pf      parsedFile
	funcs   map[string]bool
	servers map[string]bool
	cur     flow
	// deferred records servers closed by a deferred call.
	deferred map[string]bool
	findings []Finding
	reported map[string]bool
}

func lintBody(pf parsedFile, funcs map[string]bool, body *ast.BlockStmt) []Finding {
	st := &bodyState{
		pf: pf, funcs: funcs,
		servers: map[string]bool{}, cur: newFlow(),
		deferred: map[string]bool{}, reported: map[string]bool{},
	}
	// Deferred closes count for the whole body, wherever the defer is.
	ast.Inspect(body, func(n ast.Node) bool {
		if d, ok := n.(*ast.DeferStmt); ok {
			ast.Inspect(d, func(m ast.Node) bool {
				if k := st.closeTarget(m); k != "" {
					st.deferred[k] = true
				}
				return true
			})
			return false
		}
		if _, ok := n.(*ast.FuncLit); ok {
			return false
		}
		return true
	})
	for _, stmt := range body.List {
		st.walk(stmt)
	}
	return st.findings
}

// closeTarget returns the server key of a call X.Close(), or "".
func (st *bodyState) closeTarget(n ast.Node) string {
	call, ok := n.(*ast.CallExpr)
	if !ok || len(call.Args) != 0 {
		return ""
	}
	sel, ok := call.Fun.(*ast.SelectorExpr)
	if !ok || sel.Sel.Name != "Close" {
		return ""
	}
	return st.chain(sel.X)
}

func (st *bodyState) walk(n ast.Node) {
	ast.Inspect(n, func(n ast.Node) bool {
		switch x := n.(type) {
		case *ast.FuncLit:
			// A body of its own.
			return false
		case *ast.DeferStmt:
			return false
		case *ast.IfStmt:
			if x.Init != nil {
				st.walk(x.Init)
			}
			st.walk(x.Cond)
			pre := st.cur.clone()
			exits := []*flow{st.alternative(pre, x.Body.List)}
			switch e := x.Else.(type) {
			case nil:
				exits = append(exits, &pre)
			case *ast.BlockStmt:
				exits = append(exits, st.alternative(pre, e.List))
			default:
				// else if: its own alternatives, from the same state.
				st.cur = pre.clone()
				st.walk(e)
				exit := st.cur
				exits = append(exits, &exit)
			}
			st.cur = merge(pre, exits)
			return false
		case *ast.SwitchStmt:
			if x.Init != nil {
				st.walk(x.Init)
			}
			if x.Tag != nil {
				st.walk(x.Tag)
			}
			st.clauses(x.Body)
			return false
		case *ast.TypeSwitchStmt:
			if x.Init != nil {
				st.walk(x.Init)
			}
			st.walk(x.Assign)
			st.clauses(x.Body)
			return false
		case *ast.SelectStmt:
			st.clauses(x.Body)
			return false
		case *ast.ReturnStmt:
			for _, r := range x.Results {
				// A returned value that is itself the address of a server
				// this function closes is a released port. Anything else
				// returned is checked like any other expression.
				if k := st.closedSource(r); k != "" {
					st.report(st.line(r.Pos()), ruleReturn, fmt.Sprintf("returns the address of %s, which this function closes: whoever binds that port later races every other test for it", display(k)))
					continue
				}
				st.walk(r)
			}
			return false
		case *ast.AssignStmt:
			for _, r := range x.Rhs {
				st.walk(r)
			}
			for i, l := range x.Lhs {
				var rhs ast.Expr
				if len(x.Rhs) == len(x.Lhs) {
					rhs = x.Rhs[i]
				} else if len(x.Rhs) == 1 {
					rhs = x.Rhs[0]
					if i > 0 && isServerSource(rhs, st.funcs) {
						// ln, err := net.Listen(...): only the first is the server.
						rhs = nil
					}
				}
				st.assign(l, rhs)
			}
			return false
		case *ast.ValueSpec:
			for _, v := range x.Values {
				st.walk(v)
			}
			for i, name := range x.Names {
				var rhs ast.Expr
				if len(x.Values) == len(x.Names) {
					rhs = x.Values[i]
				} else if len(x.Values) == 1 && i == 0 {
					rhs = x.Values[0]
				}
				st.assign(name, rhs)
			}
			return false
		case *ast.CallExpr:
			if k := st.closeTarget(x); k != "" && st.servers[k] {
				st.cur.closeServer(k, st.line(x.Pos()))
				return false
			}
		case *ast.SelectorExpr:
			if addressMembers[x.Sel.Name] {
				if k := st.chain(x.X); k != "" && st.servers[k] {
					st.use(k, st.cur.closed[k], x.Pos())
					return false
				}
			}
		case *ast.Ident:
			srcs := st.cur.derived[st.ident(x)]
			for _, k := range sortedKeys(srcs) {
				st.use(k, srcs[k], x.Pos())
			}
		}
		return true
	})
}

// assign records what an assignment makes of its left-hand side.
func (st *bodyState) assign(l ast.Expr, rhs ast.Expr) {
	k := st.chain(l)
	if k == "" || k == "_" {
		return
	}
	if rhs != nil && isServerSource(rhs, st.funcs) {
		st.servers[k] = true
		delete(st.cur.closed, k)
		delete(st.cur.derived, k)
		delete(st.reported, "use:"+k)
		return
	}
	if id, ok := l.(*ast.Ident); ok {
		if srcs := st.addressSource(rhs); len(srcs) > 0 && id.Name != "err" && id.Name != "ok" {
			st.cur.derived[k] = srcs
		} else {
			delete(st.cur.derived, k)
		}
	}
}

// closedSource returns a server whose address the value of e may be and
// which this function closes, or "".
func (st *bodyState) closedSource(e ast.Expr) string {
	srcs := st.addressSource(e)
	for _, k := range sortedKeys(srcs) {
		if srcs[k] != 0 || st.deferred[k] {
			return k
		}
	}
	return ""
}

// addressSource returns every server whose address the value of e may be,
// each with the line where it was closed on a path that gives e its
// address, or 0. Only an expression that evaluates to the address counts:
// the address itself (srv.URL, ln.Addr().(*net.TCPAddr).Port), a variable
// derived from it, text joined to it, or a formatter or parser of it. A
// value merely computed by a call that was given the address, such as the
// result of a run against it, is not the address.
func (st *bodyState) addressSource(e ast.Expr) sources {
	out := sources{}
	put := func(k string, line int) {
		if old, ok := out[k]; ok {
			line = joinLine(old, line)
		}
		out[k] = line
	}
	var add func(e ast.Expr)
	add = func(e ast.Expr) {
		switch x := e.(type) {
		case nil:
		case *ast.ParenExpr:
			add(x.X)
		case *ast.Ident:
			for k, line := range st.cur.derived[st.ident(x)] {
				put(k, line)
			}
		case *ast.BinaryExpr:
			add(x.X)
			add(x.Y)
		case *ast.CallExpr:
			if isAddressFormatter(x.Fun) {
				for _, a := range x.Args {
					add(a)
				}
				return
			}
			if k := st.addressChain(x); k != "" {
				put(k, st.cur.closed[k])
			}
		default:
			if k := st.addressChain(e); k != "" {
				put(k, st.cur.closed[k])
			}
		}
	}
	add(e)
	return out
}

func sortedKeys[V any](set map[string]V) []string {
	out := make([]string, 0, len(set))
	for k := range set {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}

// addressChain follows a chain of selectors, calls, type assertions and
// index expressions down to a server's address member.
func (st *bodyState) addressChain(e ast.Expr) string {
	for {
		switch x := e.(type) {
		case *ast.SelectorExpr:
			if addressMembers[x.Sel.Name] {
				if k := st.chain(x.X); k != "" && st.servers[k] {
					return k
				}
			}
			e = x.X
		case *ast.CallExpr:
			e = x.Fun
		case *ast.TypeAssertExpr:
			e = x.X
		case *ast.IndexExpr:
			e = x.X
		case *ast.ParenExpr:
			e = x.X
		case *ast.StarExpr:
			e = x.X
		default:
			return ""
		}
	}
}

// addressFormatters turn an address into another form of the same address.
var addressFormatters = [][2]string{
	{"fmt", "Sprintf"}, {"fmt", "Sprint"}, {"strconv", "Itoa"}, {"strconv", "FormatInt"},
	{"net", "JoinHostPort"}, {"net", "SplitHostPort"}, {"url", "Parse"},
	{"strings", "TrimPrefix"}, {"strings", "TrimSuffix"},
}

func isAddressFormatter(fun ast.Expr) bool {
	for _, f := range addressFormatters {
		if selectorIs(fun, f[0], f[1]) {
			return true
		}
	}
	return false
}

// alternative walks one of several mutually exclusive paths (a branch of an
// if, a case of a switch or select) from the state before them, and returns
// the state it leaves for the statements after them, or nil when it cannot
// reach them: its last statement returns, panics or fails the test. A break,
// continue or goto only moves within the function, so a server closed before
// one stays closed.
func (st *bodyState) alternative(pre flow, list []ast.Stmt) *flow {
	st.cur = pre.clone()
	for _, stmt := range list {
		st.walk(stmt)
	}
	if terminates(list) {
		return nil
	}
	exit := st.cur
	return &exit
}

// clauses walks the cases of a switch or select as alternatives. Without a
// default case, no case may run, so the state before them also reaches the
// statements after them.
func (st *bodyState) clauses(body *ast.BlockStmt) {
	pre := st.cur.clone()
	var exits []*flow
	hasDefault := false
	for _, c := range body.List {
		switch cl := c.(type) {
		case *ast.CaseClause:
			st.cur = pre.clone()
			for _, e := range cl.List {
				st.walk(e)
			}
			if cl.List == nil {
				hasDefault = true
			}
			exits = append(exits, st.alternative(st.cur, cl.Body))
		case *ast.CommClause:
			st.cur = pre.clone()
			if cl.Comm != nil {
				st.walk(cl.Comm)
			} else {
				hasDefault = true
			}
			exits = append(exits, st.alternative(st.cur, cl.Body))
		}
	}
	if !hasDefault {
		exits = append(exits, &pre)
	}
	st.cur = merge(pre, exits)
}

// merge is the state after a set of alternatives that reach the next
// statement: a server is closed if any of them leaves it closed, and a
// variable may hold the address of every server any of them leaves it
// holding, so a variable reassigned on one path only keeps its server from
// the others. When none reaches, the statements after are unreachable and
// the state before is kept.
func merge(pre flow, exits []*flow) flow {
	out := newFlow()
	reached := false
	for _, e := range exits {
		if e == nil {
			continue
		}
		reached = true
		for k, line := range e.closed {
			if old, ok := out.closed[k]; !ok || line < old {
				out.closed[k] = line
			}
		}
		for k, srcs := range e.derived {
			if out.derived[k] == nil {
				out.derived[k] = sources{}
			}
			for s, line := range srcs {
				if old, ok := out.derived[k][s]; ok {
					line = joinLine(old, line)
				}
				out.derived[k][s] = line
			}
		}
	}
	if !reached {
		return pre.clone()
	}
	return out
}

func terminates(list []ast.Stmt) bool {
	if len(list) == 0 {
		return false
	}
	switch s := list[len(list)-1].(type) {
	case *ast.ReturnStmt:
		return true
	case *ast.ExprStmt:
		call, ok := s.X.(*ast.CallExpr)
		if !ok {
			return false
		}
		switch fun := call.Fun.(type) {
		case *ast.Ident:
			return fun.Name == "panic"
		case *ast.SelectorExpr:
			switch fun.Sel.Name {
			case "Fatal", "Fatalf", "FailNow", "Skip", "Skipf", "SkipNow", "Exit", "Goexit":
				return true
			}
		}
	}
	return false
}

// use reports a use of server's address at pos when closed, the line where
// the server was closed on a path that reaches the use, is not 0.
func (st *bodyState) use(server string, closed int, pos token.Pos) {
	line := st.line(pos)
	if closed == 0 || st.reported["use:"+server] {
		return
	}
	st.reported["use:"+server] = true
	st.report(line, ruleUse, fmt.Sprintf("%s was closed on line %d and its address is used here: its port can already belong to another test's server; use internal/test/unreachable", display(server), closed))
}

func (st *bodyState) report(line int, rule, msg string) {
	key := fmt.Sprintf("%d:%s", line, rule)
	if st.reported[key] {
		return
	}
	st.reported[key] = true
	st.findings = append(st.findings, Finding{Path: st.pf.rel, Line: line, Rule: rule, Message: msg})
}

func (st *bodyState) line(pos token.Pos) int {
	return st.pf.fset.Position(pos).Line
}

var directiveRe = regexp.MustCompile(`^//\s*closedaddrlint:allow\b(.*)$`)

// applyDirectives splits findings into those reported and those a directive
// on the same line or the line above keeps, and reports directives that are
// malformed or keep nothing.
func applyDirectives(pf parsedFile, raw []Finding) (findings, allowed []Finding) {
	type directive struct {
		line   int
		reason string
		used   bool
	}
	var dirs []*directive
	for _, group := range pf.file.Comments {
		for _, c := range group.List {
			m := directiveRe.FindStringSubmatch(c.Text)
			if m == nil {
				continue
			}
			dirs = append(dirs, &directive{line: pf.fset.Position(c.Pos()).Line, reason: strings.TrimSpace(m[1])})
		}
	}
	// Deduplicate across nested bodies: a function literal's body is linted
	// as its own body and never as part of its parent's, but keep this safe.
	seen := map[string]bool{}
	for _, f := range raw {
		key := fmt.Sprintf("%d:%s", f.Line, f.Rule)
		if seen[key] {
			continue
		}
		seen[key] = true
		var keep *directive
		for _, d := range dirs {
			if d.line == f.Line || d.line == f.Line-1 {
				keep = d
				break
			}
		}
		if keep != nil && len(strings.Fields(keep.reason)) >= 3 {
			keep.used = true
			f.Reason = keep.reason
			allowed = append(allowed, f)
			continue
		}
		if keep != nil {
			keep.used = true
		}
		findings = append(findings, f)
	}
	for _, d := range dirs {
		switch {
		case len(strings.Fields(d.reason)) < 3:
			findings = append(findings, Finding{Path: pf.rel, Line: d.line, Rule: ruleDirective, Message: "a closedaddrlint:allow directive needs a reason of at least three words"})
		case !d.used:
			findings = append(findings, Finding{Path: pf.rel, Line: d.line, Rule: ruleDirective, Message: "this closedaddrlint:allow directive allows nothing"})
		}
	}
	return findings, allowed
}

func sortFindings(fs []Finding) {
	sort.Slice(fs, func(i, j int) bool {
		if fs[i].Path != fs[j].Path {
			return fs[i].Path < fs[j].Path
		}
		if fs[i].Line != fs[j].Line {
			return fs[i].Line < fs[j].Line
		}
		return fs[i].Rule < fs[j].Rule
	})
}
