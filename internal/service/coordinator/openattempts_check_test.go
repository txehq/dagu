// Copyright (C) 2026 Yota Hamada
// SPDX-License-Identifier: GPL-3.0-or-later

package coordinator

import (
	"fmt"
	"go/ast"
	"go/parser"
	"go/token"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// openAttemptsWriter is the one function allowed to store an openAttempts
// entry. It returns the attempt the store replaces, so that its callers close
// it (TXE-9701).
const openAttemptsWriter = "cacheOpenAttemptLocked"

// TestOpenAttemptsHasOneWriter refuses an assignment to an openAttempts entry
// outside cacheOpenAttemptLocked, in the package's non-test files. An entry
// stored any other way can replace an open attempt without closing it, and
// Handler.Close closes only cached attempts. Tests may still seed the cache
// directly.
//
// It sees only an assignment written as x.openAttempts[k] = v, or in a
// multiple assignment. A copy of the map in another variable, or a write
// through a method of another type, is not seen.
func TestOpenAttemptsHasOneWriter(t *testing.T) {
	files, err := filepath.Glob("*.go")
	require.NoError(t, err)
	fset := token.NewFileSet()
	var found []string
	for _, name := range files {
		if strings.HasSuffix(name, "_test.go") {
			continue
		}
		src, err := os.ReadFile(name)
		require.NoError(t, err)
		file, err := parser.ParseFile(fset, name, src, 0)
		require.NoError(t, err)
		found = append(found, openAttemptsWrites(fset, file)...)
	}
	var refused []string
	writers := 0
	for _, site := range found {
		if strings.HasSuffix(site, " "+openAttemptsWriter) {
			writers++
			continue
		}
		refused = append(refused, site)
	}
	assert.Empty(t, refused, "store openAttempts entries only through cacheOpenAttempt, which closes the attempt it replaces")
	assert.Equal(t, 1, writers, "%s must store the entry exactly once", openAttemptsWriter)
}

func TestOpenAttemptsWritesFindsTheShapes(t *testing.T) {
	const src = `package p

func (h *Handler) direct(k string, a Attempt) { h.openAttempts[k] = a }

func multiple(h *Handler, k string, a Attempt) {
	var n int
	h.openAttempts[k], n = a, 1
	_ = n
}

func inClosure(h *Handler, k string, a Attempt) {
	func() { h.openAttempts[k] = a }()
}

func allowed(h *Handler, k string, a Attempt) {
	_ = h.openAttempts[k]
	delete(h.openAttempts, k)
	h.other[k] = a
	other := h.openAttempts
	_ = other
}
`
	fset := token.NewFileSet()
	file, err := parser.ParseFile(fset, "fixture.go", src, 0)
	require.NoError(t, err)
	assert.Equal(t, []string{
		"fixture.go:3 direct",
		"fixture.go:7 multiple",
		"fixture.go:12 inClosure",
	}, openAttemptsWrites(fset, file))
}

// openAttemptsWrites returns "file:line func" for every assignment to an
// openAttempts entry in file.
func openAttemptsWrites(fset *token.FileSet, file *ast.File) []string {
	var sites []string
	for _, decl := range file.Decls {
		fn, ok := decl.(*ast.FuncDecl)
		if !ok || fn.Body == nil {
			continue
		}
		ast.Inspect(fn.Body, func(n ast.Node) bool {
			assign, ok := n.(*ast.AssignStmt)
			if !ok {
				return true
			}
			for _, lhs := range assign.Lhs {
				index, ok := lhs.(*ast.IndexExpr)
				if !ok {
					continue
				}
				if sel, ok := index.X.(*ast.SelectorExpr); ok && sel.Sel.Name == "openAttempts" {
					pos := fset.Position(assign.Pos())
					sites = append(sites, fmt.Sprintf("%s:%d %s", pos.Filename, pos.Line, fn.Name.Name))
				}
			}
			return true
		})
	}
	return sites
}
