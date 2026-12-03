// Copyright (C) 2026 TXE
// SPDX-License-Identifier: GPL-3.0-or-later

// Package unixnanoid holds the repository check that no new identifier is
// built from time.Now().UnixNano() (TXE-9650).
//
// On Windows, two calls to time.Now() in quick succession can return the same
// instant, so an id made from UnixNano is not unique within one process. In
// TXE-9650 two test sub-runs got the same id that way: the second was stored
// as an attempt of the first, a sub-run path looped, and an owner check
// answered 503 on 3 of 500 loaded Windows runs. Ids come from a generator
// that is unique within the process instead, such as ir.NewDAGRunID,
// uuid.NewV7 or crypto/rand.Text.
//
// A time.Now().UnixNano() counts as an id when its value is formatted into
// text: an argument, however nested, of a fmt Sprint or Append call or of a
// strconv Format, Append or Itoa call, or an operand of a string
// concatenation. A timestamp kept as a number, a seed or a modulus is not an
// id and passes.
package unixnanoid

import (
	"fmt"
	"go/ast"
	"go/parser"
	"go/token"
	"io/fs"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// allowed names a site, by file and enclosing function, that is left with a
// reason. TXE-9665 replaced every site and emptied it; it stays empty. A site
// not listed fails the check, and so does a listed one that is gone.
var allowed = map[string]string{}

// site is one time.Now().UnixNano() formatted into text.
type site struct {
	key string // file:function
	pos string // file:line, for the message
}

// textCalls are the calls that turn a number argument into text.
var textCalls = map[string]map[string]bool{
	"fmt": {
		"Sprint": true, "Sprintf": true, "Sprintln": true,
		"Append": true, "Appendf": true, "Appendln": true,
	},
	"strconv": {
		"FormatInt": true, "FormatUint": true, "Itoa": true,
		"AppendInt": true, "AppendUint": true,
	},
}

// findSites returns every time.Now().UnixNano() in file that is formatted
// into text: inside an argument of a textCalls call, or inside an operand of
// a string concatenation. rel is the file's path from the module root, with
// forward slashes.
func findSites(fset *token.FileSet, file *ast.File, rel string) []site {
	var sites []site
	for _, decl := range file.Decls {
		fn, ok := decl.(*ast.FuncDecl)
		if !ok || fn.Body == nil {
			continue
		}
		seen := map[token.Pos]bool{}
		collect := func(e ast.Node) {
			ast.Inspect(e, func(m ast.Node) bool {
				if isUnixNanoOfNow(m) && !seen[m.Pos()] {
					seen[m.Pos()] = true
					p := fset.Position(m.Pos())
					sites = append(sites, site{key: rel + ":" + fn.Name.Name, pos: fmt.Sprintf("%s:%d", rel, p.Line)})
				}
				return true
			})
		}
		ast.Inspect(fn.Body, func(n ast.Node) bool {
			switch n := n.(type) {
			case *ast.CallExpr:
				if isTextCall(n.Fun) {
					for _, arg := range n.Args {
						collect(arg)
					}
				}
			case *ast.BinaryExpr:
				if isStringConcat(n) {
					collect(n)
				}
			}
			return true
		})
	}
	return sites
}

// isTextCall reports whether e names one of textCalls.
func isTextCall(e ast.Expr) bool {
	sel, ok := e.(*ast.SelectorExpr)
	if !ok {
		return false
	}
	id, ok := sel.X.(*ast.Ident)
	return ok && textCalls[id.Name][sel.Sel.Name]
}

// isStringConcat reports whether b is a + chain with a string literal in it.
// Without types this is how a concatenation is told from a sum; a number has
// to pass through a call to join one, and that call need not be in
// textCalls.
func isStringConcat(b *ast.BinaryExpr) bool {
	if b.Op != token.ADD {
		return false
	}
	for _, side := range []ast.Expr{b.X, b.Y} {
		switch s := ast.Unparen(side).(type) {
		case *ast.BasicLit:
			if s.Kind == token.STRING {
				return true
			}
		case *ast.BinaryExpr:
			if isStringConcat(s) {
				return true
			}
		}
	}
	return false
}

// isSelector reports whether e is pkg.name.
func isSelector(e ast.Expr, pkg, name string) bool {
	sel, ok := e.(*ast.SelectorExpr)
	if !ok || sel.Sel.Name != name {
		return false
	}
	id, ok := sel.X.(*ast.Ident)
	return ok && id.Name == pkg
}

// isUnixNanoOfNow reports whether n is time.Now().UnixNano().
func isUnixNanoOfNow(n ast.Node) bool {
	call, ok := n.(*ast.CallExpr)
	if !ok || len(call.Args) != 0 {
		return false
	}
	sel, ok := call.Fun.(*ast.SelectorExpr)
	if !ok || sel.Sel.Name != "UnixNano" {
		return false
	}
	now, ok := sel.X.(*ast.CallExpr)
	return ok && len(now.Args) == 0 && isSelector(now.Fun, "time", "Now")
}

// moduleRoot walks up from the test's directory to the go.mod.
func moduleRoot(t *testing.T) string {
	t.Helper()
	dir, err := os.Getwd()
	require.NoError(t, err)
	for {
		if _, err := os.Stat(filepath.Join(dir, "go.mod")); err == nil {
			return dir
		}
		parent := filepath.Dir(dir)
		require.NotEqual(t, dir, parent, "no go.mod above the test")
		dir = parent
	}
}

// skippedDirs are trees that hold no Go source of the module's own.
var skippedDirs = map[string]bool{".git": true, "node_modules": true, "testdata": true, "vendor": true, ".local": true}

// repoSites parses every Go file under root and returns its sites.
func repoSites(t *testing.T, root string) []site {
	t.Helper()
	fset := token.NewFileSet()
	var sites []site
	parsed := 0
	err := filepath.WalkDir(root, func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if d.IsDir() {
			if path != root && (skippedDirs[d.Name()] || strings.HasPrefix(d.Name(), ".")) {
				return filepath.SkipDir
			}
			return nil
		}
		if !strings.HasSuffix(path, ".go") {
			return nil
		}
		file, err := parser.ParseFile(fset, path, nil, parser.SkipObjectResolution)
		if err != nil {
			return err
		}
		parsed++
		rel, err := filepath.Rel(root, path)
		if err != nil {
			return err
		}
		sites = append(sites, findSites(fset, file, filepath.ToSlash(rel))...)
		return nil
	})
	require.NoError(t, err)
	require.Greater(t, parsed, 100, "the walk found the module's Go files")
	return sites
}

// check returns one line per site that is not allowed, and per allowed entry
// that no longer has a site.
func check(sites []site, allowed map[string]string) []string {
	var out []string
	seen := map[string]bool{}
	for _, s := range sites {
		seen[s.key] = true
		if _, ok := allowed[s.key]; !ok {
			out = append(out, fmt.Sprintf("%s: an id built from time.Now().UnixNano() is not unique on Windows; use ir.NewDAGRunID, uuid.NewV7 or crypto/rand.Text (in %s)", s.pos, s.key))
		}
	}
	for key := range allowed {
		if !seen[key] {
			out = append(out, fmt.Sprintf("%s: allowed, but no such site is left; remove it from the list", key))
		}
	}
	sort.Strings(out)
	return out
}

func TestNoNewUnixNanoIDs(t *testing.T) {
	t.Parallel()
	assert.Empty(t, check(repoSites(t, moduleRoot(t)), allowed))
}

// The check finds time.Now().UnixNano() in a fmt.Sprintf argument, however
// nested, and not as a bare value or from another clock; an allowed site
// passes; a stale entry fails.
func TestUnixNanoIDCheck(t *testing.T) {
	t.Parallel()
	const src = `package p

func id() string { return fmt.Sprintf("sub-%d", time.Now().UnixNano()) }

func nested() string { return fmt.Sprintf("%s", strconv.FormatInt(time.Now().UnixNano(), 10)) }

func kept() string { return fmt.Sprintf("x-%d", time.Now().UnixNano()) }

func notAnID() int64 { return time.Now().UnixNano() }

func otherClock(c clock) string { return fmt.Sprintf("%d", c.Now().UnixNano()) }
`
	fset := token.NewFileSet()
	file, err := parser.ParseFile(fset, "p.go", src, parser.SkipObjectResolution)
	require.NoError(t, err)
	sites := findSites(fset, file, "p.go")
	keys := make([]string, 0, len(sites))
	for _, s := range sites {
		keys = append(keys, s.key)
	}
	assert.Equal(t, []string{"p.go:id", "p.go:nested", "p.go:kept"}, keys)

	got := check(sites, map[string]string{"p.go:kept": "reason", "p.go:gone": "reason"})
	require.Len(t, got, 3, "%v", got)
	assert.True(t, strings.HasPrefix(got[0], "p.go:3: "), got[0])
	assert.True(t, strings.HasPrefix(got[1], "p.go:5: "), got[1])
	assert.True(t, strings.HasPrefix(got[2], "p.go:gone: allowed, but no such site"), got[2])
}

// TXE-9665 widened the check from fmt.Sprintf to every way the value is
// turned into text. Each want* function is a site the Sprintf-only check
// missed or would miss; each keep* function is a timestamp, a seed or a
// number, as the repository uses them, and must pass.
func TestUnixNanoIDCheckFindsEveryTextForm(t *testing.T) {
	t.Parallel()
	const src = `package p

func wantSprint() string { return fmt.Sprint(time.Now().UnixNano()) }
func wantSprintln() string { return fmt.Sprintln(time.Now().UnixNano()) }
func wantAppendf() []byte { return fmt.Appendf(nil, "%d", time.Now().UnixNano()) }
func wantAppend() []byte { return fmt.Append(nil, time.Now().UnixNano()) }
func wantFormatInt() string { return strconv.FormatInt(time.Now().UnixNano(), 36) }
func wantItoa() string { return strconv.Itoa(int(time.Now().UnixNano())) }
func wantAppendInt() []byte { return strconv.AppendInt(nil, time.Now().UnixNano(), 10) }
func wantConcat(pid int) string {
	return "dagu-" + strconv.Itoa(pid) + "-" + strconv.FormatInt(time.Now().UnixNano(), 36)
}
func wantConcatOtherCall() string { return "probe_" + encode(time.Now().UnixNano()) }
func wantConcatTailLiteral() string { return encode(time.Now().UnixNano()) + ".tmp" }

func keepAtomicStore(v *atomic.Int64) { v.Store(time.Now().UnixNano()) }
func keepSeed() *rand.Rand { return rand.New(rand.NewSource(time.Now().UnixNano())) }
func keepStatAt() int64 { statAt := time.Now().UnixNano(); return statAt }
func keepModulus(max int64) int64 { return time.Now().UnixNano() % max }
func keepSum(d int64) int64 { return time.Now().UnixNano() + d }
func keepOtherCall() string { return encode(time.Now().UnixNano()) }
`
	fset := token.NewFileSet()
	file, err := parser.ParseFile(fset, "p.go", src, parser.SkipObjectResolution)
	require.NoError(t, err)
	found := map[string]int{}
	for _, s := range findSites(fset, file, "p.go") {
		found[strings.TrimPrefix(s.key, "p.go:")]++
	}
	for _, decl := range file.Decls {
		name := decl.(*ast.FuncDecl).Name.Name
		switch {
		case strings.HasPrefix(name, "want"):
			assert.Equal(t, 1, found[name], "%s: want exactly one site", name)
		case strings.HasPrefix(name, "keep"):
			assert.Zero(t, found[name], "%s: a number, not an id", name)
		}
	}
}
