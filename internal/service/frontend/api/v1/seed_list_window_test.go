// Copyright (C) 2026 TXE
// SPDX-License-Identifier: GPL-3.0-or-later

package api_test

import (
	"go/ast"
	"go/parser"
	"go/token"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// A list of DAG runs with neither fromDate nor toDate shows only today's
// runs (persis.DAGRunRepository.statusQuery). seedLatestDAGRunStatus stamps
// its runs two minutes in the past, so a test that seeds in the first two
// minutes after midnight files them under yesterday, and a default list
// never shows them. TestListDAGRunsFilterByPartialName failed that way on
// CI twice, each time seeded just after 00:00 UTC (TXE-9660).
//
// This check fails when a test function in this package calls
// seedLatestDAGRunStatus and also requests GET /api/v1/dag-runs or
// GET /api/v1/dag-runs/{name} through a path with no fromDate. Its limit:
// it reads the path written in the Get call, from its string literals; a
// path built elsewhere (a variable, a helper, fmt.Sprintf) is not seen, and
// neither is a seed made inside another helper.

const seedHelper = "seedLatestDAGRunStatus"

// defaultWindowFinding is one list request after a seed with no fromDate.
type defaultWindowFinding struct {
	fn   string
	line int
	path string
}

// listPathOf renders a Get argument from its string literals, with "{}"
// for each part that is not one, and reports whether the expression held
// any literal at all.
func listPathOf(expr ast.Expr) (string, bool) {
	var b strings.Builder
	literal := false
	var walk func(ast.Expr)
	walk = func(e ast.Expr) {
		switch v := e.(type) {
		case *ast.BasicLit:
			if v.Kind == token.STRING {
				if s, err := strconv.Unquote(v.Value); err == nil {
					b.WriteString(s)
					literal = true
					return
				}
			}
			b.WriteString("{}")
		case *ast.BinaryExpr:
			if v.Op == token.ADD {
				walk(v.X)
				walk(v.Y)
				return
			}
			b.WriteString("{}")
		case *ast.ParenExpr:
			walk(v.X)
		default:
			b.WriteString("{}")
		}
	}
	walk(expr)
	return b.String(), literal
}

// isDefaultWindowList reports whether path is the run list or a by-name
// list, the two routes the repository limits to today by default.
func isDefaultWindowList(path string) bool {
	route, query, _ := strings.Cut(path, "?")
	if strings.Contains(query, "fromDate=") || strings.Contains(query, "toDate=") {
		return false
	}
	if route == "/api/v1/dag-runs" {
		return true
	}
	name, ok := strings.CutPrefix(route, "/api/v1/dag-runs/")
	return ok && name != "" && !strings.Contains(name, "/")
}

// findDefaultWindowLists returns, for each function in file that seeds,
// every Get whose path lists runs through the default window.
func findDefaultWindowLists(fset *token.FileSet, file *ast.File) []defaultWindowFinding {
	var out []defaultWindowFinding
	for _, decl := range file.Decls {
		fn, ok := decl.(*ast.FuncDecl)
		if !ok || fn.Body == nil || fn.Name.Name == seedHelper {
			continue
		}
		seeds := false
		var gets []*ast.CallExpr
		ast.Inspect(fn.Body, func(n ast.Node) bool {
			call, ok := n.(*ast.CallExpr)
			if !ok {
				return true
			}
			switch f := call.Fun.(type) {
			case *ast.Ident:
				if f.Name == seedHelper {
					seeds = true
				}
			case *ast.SelectorExpr:
				if f.Sel.Name == "Get" && len(call.Args) == 1 {
					gets = append(gets, call)
				}
			}
			return true
		})
		if !seeds {
			continue
		}
		for _, get := range gets {
			path, literal := listPathOf(get.Args[0])
			if literal && isDefaultWindowList(path) {
				out = append(out, defaultWindowFinding{fn: fn.Name.Name, line: fset.Position(get.Pos()).Line, path: path})
			}
		}
	}
	return out
}

func TestSeededRunsAreListedWithAWindow(t *testing.T) {
	t.Parallel()
	files, err := filepath.Glob("*_test.go")
	require.NoError(t, err)
	require.NotEmpty(t, files)
	fset := token.NewFileSet()
	var found []string
	seeders := 0
	for _, name := range files {
		src, err := os.ReadFile(name)
		require.NoError(t, err)
		file, err := parser.ParseFile(fset, name, src, parser.SkipObjectResolution)
		require.NoError(t, err)
		if strings.Contains(string(src), seedHelper+"(") {
			seeders++
		}
		for _, f := range findDefaultWindowLists(fset, file) {
			found = append(found, name+":"+strconv.Itoa(f.line)+" "+f.fn+" lists "+f.path+
				" after seeding: a seeded run is stamped in the past, so pass fromDate")
		}
	}
	require.Positive(t, seeders, "the check found the package's seeding tests")
	sort.Strings(found)
	assert.Empty(t, found)
}

// The check flags a default-window list after a seed, a by-name list, and a
// concatenated path; it passes a path with fromDate, other routes, and a
// function that seeds nothing.
func TestSeededRunsAreListedWithAWindowCheck(t *testing.T) {
	t.Parallel()
	const src = `package p

func TestListAll(t *testing.T) {
	seedLatestDAGRunStatus(t, s, d, "r", ir.Succeeded, o)
	s.Client().Get("/api/v1/dag-runs?name=test")
}

func TestByName(t *testing.T) {
	seedLatestDAGRunStatus(t, s, d, "r", ir.Succeeded, o)
	s.Client().Get("/api/v1/dag-runs/" + name)
}

func TestConcatenated(t *testing.T) {
	seedLatestDAGRunStatus(t, s, d, "r", ir.Succeeded, o)
	s.Client().Get("/api/v1/dag-runs?labels=" + labels)
}

func TestWindowed(t *testing.T) {
	seedLatestDAGRunStatus(t, s, d, "r", ir.Succeeded, o)
	s.Client().Get("/api/v1/dag-runs?name=test&fromDate=" + since)
	s.Client().Get("/api/v1/dag-runs/name?fromDate=1")
	s.Client().Get("/api/v1/dag-runs/name/run-id")
	s.Client().Get("/api/v1/dags")
}

func TestNoSeed(t *testing.T) {
	s.Client().Get("/api/v1/dag-runs")
}
`
	fset := token.NewFileSet()
	file, err := parser.ParseFile(fset, "p_test.go", src, parser.SkipObjectResolution)
	require.NoError(t, err)
	var got []string
	for _, f := range findDefaultWindowLists(fset, file) {
		got = append(got, f.fn+" "+f.path)
	}
	assert.Equal(t, []string{
		"TestListAll /api/v1/dag-runs?name=test",
		"TestByName /api/v1/dag-runs/{}",
		"TestConcatenated /api/v1/dag-runs?labels={}",
	}, got)
}
