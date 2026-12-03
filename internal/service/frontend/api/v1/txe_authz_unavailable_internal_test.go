// Copyright (C) 2026 TXE
// SPDX-License-Identifier: GPL-3.0-or-later

package api

import (
	"bytes"
	"context"
	"errors"
	"go/ast"
	"go/parser"
	gotoken "go/token"
	"net/http"
	"os"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/dagucloud/dagu/v2/internal/cmn/logger"
	"github.com/dagucloud/dagu/v2/internal/dagrun"
	"github.com/dagucloud/dagu/v2/internal/ir"
	"github.com/dagucloud/dagu/v2/internal/txe/authz"
)

// txeAuthzUnavailableFindings lists every use of errTxeAuthzUnavailable in
// files that is not one of: its declaration, the helper
// txeAuthzUnavailable that returns it, or a comparison with it (==, !=, a
// case of a switch, errors.Is). Any other use, such as a bare return, is a
// 503 whose cause no log line names (TXE-9650).
func txeAuthzUnavailableFindings(fset *gotoken.FileSet, files []*ast.File) []string {
	var findings []string
	for _, file := range files {
		allowed := map[*ast.Ident]bool{}
		ast.Inspect(file, func(n ast.Node) bool {
			switch n := n.(type) {
			case *ast.FuncDecl:
				if n.Name.Name == "txeAuthzUnavailable" && n.Recv == nil {
					ast.Inspect(n, func(m ast.Node) bool {
						if id, ok := m.(*ast.Ident); ok {
							allowed[id] = true
						}
						return true
					})
				}
			case *ast.ValueSpec:
				for _, name := range n.Names {
					allowed[name] = true
				}
			case *ast.BinaryExpr:
				if n.Op == gotoken.EQL || n.Op == gotoken.NEQ {
					markIdent(allowed, n.X)
					markIdent(allowed, n.Y)
				}
			case *ast.CaseClause:
				for _, e := range n.List {
					markIdent(allowed, e)
				}
			case *ast.CallExpr:
				if sel, ok := n.Fun.(*ast.SelectorExpr); ok && sel.Sel.Name == "Is" {
					if pkg, ok := sel.X.(*ast.Ident); ok && pkg.Name == "errors" {
						for _, arg := range n.Args {
							markIdent(allowed, arg)
						}
					}
				}
			}
			return true
		})
		ast.Inspect(file, func(n ast.Node) bool {
			if id, ok := n.(*ast.Ident); ok && id.Name == "errTxeAuthzUnavailable" && !allowed[id] {
				findings = append(findings, fset.Position(id.Pos()).String())
			}
			return true
		})
	}
	return findings
}

func markIdent(allowed map[*ast.Ident]bool, e ast.Expr) {
	if id, ok := e.(*ast.Ident); ok {
		allowed[id] = true
	}
}

func parseNonTestGo(t *testing.T, fset *gotoken.FileSet) []*ast.File {
	t.Helper()
	entries, err := os.ReadDir(".")
	require.NoError(t, err)
	var files []*ast.File
	for _, e := range entries {
		name := e.Name()
		if e.IsDir() || !strings.HasSuffix(name, ".go") || strings.HasSuffix(name, "_test.go") {
			continue
		}
		f, err := parser.ParseFile(fset, name, nil, parser.SkipObjectResolution)
		require.NoError(t, err)
		files = append(files, f)
	}
	require.NotEmpty(t, files)
	return files
}

// Every 503 an owner check answers because it could not read what it
// decides on goes through txeAuthzUnavailable, which logs the read that
// failed. A new return of errTxeAuthzUnavailable that bypasses it fails here.
func TestTxeAuthzUnavailableGoesThroughTheHelper(t *testing.T) {
	fset := gotoken.NewFileSet()
	findings := txeAuthzUnavailableFindings(fset, parseNonTestGo(t, fset))
	assert.Empty(t, findings, "return txeAuthzUnavailable(ctx, check, err, ...) instead of errTxeAuthzUnavailable, so the log names the read that failed")
}

// The guard sees a bare return, an assignment and a wrapped use, and passes
// the helper, the declaration and the comparisons.
func TestTxeAuthzUnavailableGuardFindsABareReturn(t *testing.T) {
	const src = `package api

var errTxeAuthzUnavailable = &Error{}

func txeAuthzUnavailable() error { return errTxeAuthzUnavailable }

func bare() error { return errTxeAuthzUnavailable }

func assigned() error { err := errTxeAuthzUnavailable; return err }

func wrapped() error { return fmt.Errorf("x: %w", errTxeAuthzUnavailable) }

func compared(err error) bool {
	switch err {
	case errTxeAuthzUnavailable:
	}
	return err == errTxeAuthzUnavailable || errors.Is(err, errTxeAuthzUnavailable)
}
`
	fset := gotoken.NewFileSet()
	f, err := parser.ParseFile(fset, "neg.go", src, parser.SkipObjectResolution)
	require.NoError(t, err)
	findings := txeAuthzUnavailableFindings(fset, []*ast.File{f})
	require.Len(t, findings, 3, "%v", findings)
	for i, line := range []string{"neg.go:7:", "neg.go:9:", "neg.go:11:"} {
		assert.True(t, strings.HasPrefix(findings[i], line), "%s at %s", findings[i], line)
	}
}

// unreadableDAGAttempt is a run's attempt whose DAG cannot be read, as a
// transient file error on the store would leave it.
type unreadableDAGAttempt struct {
	dagrun.Attempt
	err error
}

func (a unreadableDAGAttempt) ID() string { return "att-1" }

func (a unreadableDAGAttempt) ReadDAG(context.Context) (*ir.DAG, error) { return nil, a.err }

// A run whose DAG cannot be read is refused 503 in enforce, and the log
// names the step and the error beside it, so a CI or production 503 says
// which read failed.
func TestTxeAuthzUnavailableLogsTheReadThatFailed(t *testing.T) {
	w := newTwoOwners(t, "enforce")
	var buf bytes.Buffer
	ctx := logger.WithLogger(w.admin, logger.NewLogger(logger.WithQuiet(), logger.WithWriter(&buf), logger.WithFormat("json")))
	readErr := errors.New("failed to access DAG definition file: The process cannot access the file")

	err := w.api.txeRunRoute(ctx, "plain", unreadableDAGAttempt{err: readErr}, authz.PermissionExecute)
	require.Equal(t, http.StatusServiceUnavailable, statusOf(err))
	require.Equal(t, "authz_unavailable", detailOf(err))

	out := buf.String()
	assert.Equal(t, 1, strings.Count(out, "TXE owner check could not read what it decides on"), "logged once: %s", out)
	assert.Contains(t, out, `"check":"run DAG"`, "the step")
	assert.Contains(t, out, readErr.Error(), "the error")
	assert.Contains(t, out, `"attempt":"att-1"`, "the attempt")
	assert.Contains(t, out, `"level":"WARN"`)
}
