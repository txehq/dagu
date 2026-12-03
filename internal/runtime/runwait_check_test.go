// Copyright (C) 2026 TXE
// SPDX-License-Identifier: GPL-3.0-or-later

package runtime_test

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

// TestRunWaitHasNoWindow refuses a test in this package that waits for
// Runner.Run in a select with a time.After or time.Tick case (TXE-9670).
//
// Such a window asserts a latency the runner does not promise. In TXE-9670 a
// loaded CI runner took 4.9 s to return from a cancelled attempt that takes
// 10 ms on an idle one, and the 2 s window failed the test on 1 of 909 Linux
// runs. Wait with waitRunDone instead; go test -timeout still catches a Run
// that never returns.
//
// The check reads source, so it has limits. A done channel is a channel that
// a statement sends the result of X.Run(...) on, where X's last name contains
// "runner". A window is a time.After or time.Tick call in another case of
// the same select. It does not follow a channel passed to another function,
// a timer made with time.NewTimer, or a Runner driven from another package.
func TestRunWaitHasNoWindow(t *testing.T) {
	files, err := filepath.Glob("*_test.go")
	require.NoError(t, err)
	require.NotEmpty(t, files)

	var found []string
	fset := token.NewFileSet()
	for _, name := range files {
		src, err := os.ReadFile(name)
		require.NoError(t, err)
		file, err := parser.ParseFile(fset, name, src, parser.SkipObjectResolution)
		require.NoError(t, err)
		found = append(found, runWaitWindows(fset, file)...)
	}
	sort.Strings(found)
	assert.Empty(t, found, "a time.After or time.Tick window on a Runner.Run done channel; use waitRunDone (TXE-9670)")
}

// TestRunWaitWindowsFindsTheShape keeps the check honest: it must find the
// shape TXE-9670 removed and pass the shape that replaced it.
func TestRunWaitWindowsFindsTheShape(t *testing.T) {
	const src = `package p

func bad(t *testing.T) {
	done := make(chan error, 1)
	go func() { done <- r.runner.Run(ctx, plan, nil) }()
	select {
	case err := <-done:
		_ = err
	case <-time.After(2 * time.Second):
		t.Fatal("runner did not finish")
	}
}

func badTick(t *testing.T) {
	finished := make(chan error, 1)
	go func() { finished <- runner.Run(ctx, plan, nil) }()
	select {
	case <-finished:
	case <-time.Tick(time.Second):
	}
}

func good(t *testing.T) {
	done := make(chan error, 1)
	go func() { done <- r.runner.Run(ctx, plan, nil) }()
	_ = waitRunDone(t, done)
}

func otherChannel(t *testing.T) {
	done := make(chan error, 1)
	go func() { done <- r.runner.Run(ctx, plan, nil) }()
	ready := make(chan struct{})
	select {
	case <-ready:
	case <-time.After(time.Second):
	}
}

func notARunner(t *testing.T) {
	done := make(chan error, 1)
	go func() { done <- server.Run(ctx) }()
	select {
	case <-done:
	case <-time.After(time.Second):
	}
}
`
	fset := token.NewFileSet()
	file, err := parser.ParseFile(fset, "fixture_test.go", src, parser.SkipObjectResolution)
	require.NoError(t, err)
	assert.Equal(t, []string{
		"fixture_test.go:6 bad",
		"fixture_test.go:17 badTick",
	}, runWaitWindows(fset, file))
}

// runWaitWindows returns "file:line function" for each select in file that
// receives from a Runner.Run done channel in one case and from time.After or
// time.Tick in another. The line is the select's.
func runWaitWindows(fset *token.FileSet, file *ast.File) []string {
	var found []string
	for _, decl := range file.Decls {
		fn, ok := decl.(*ast.FuncDecl)
		if !ok || fn.Body == nil {
			continue
		}
		doneChans := runDoneChannels(fn.Body)
		if len(doneChans) == 0 {
			continue
		}
		ast.Inspect(fn.Body, func(n ast.Node) bool {
			sel, ok := n.(*ast.SelectStmt)
			if !ok {
				return true
			}
			var waitsForRun, hasWindow bool
			for _, stmt := range sel.Body.List {
				clause, ok := stmt.(*ast.CommClause)
				if !ok || clause.Comm == nil {
					continue
				}
				recv := receivedFrom(clause.Comm)
				if recv == nil {
					continue
				}
				if id, ok := recv.(*ast.Ident); ok && doneChans[id.Name] {
					waitsForRun = true
				}
				if isTimeWindow(recv) {
					hasWindow = true
				}
			}
			if waitsForRun && hasWindow {
				pos := fset.Position(sel.Pos())
				found = append(found, filepath.ToSlash(pos.Filename)+":"+strconv.Itoa(pos.Line)+" "+fn.Name.Name)
			}
			return true
		})
	}
	return found
}

// runDoneChannels returns the names of the channels that body sends the
// result of a runner's Run method on.
func runDoneChannels(body *ast.BlockStmt) map[string]bool {
	chans := map[string]bool{}
	ast.Inspect(body, func(n ast.Node) bool {
		send, ok := n.(*ast.SendStmt)
		if !ok {
			return true
		}
		id, ok := send.Chan.(*ast.Ident)
		if !ok {
			return true
		}
		call, ok := send.Value.(*ast.CallExpr)
		if !ok {
			return true
		}
		fun, ok := call.Fun.(*ast.SelectorExpr)
		if !ok || fun.Sel.Name != "Run" {
			return true
		}
		if strings.Contains(strings.ToLower(lastName(fun.X)), "runner") {
			chans[id.Name] = true
		}
		return true
	})
	return chans
}

// receivedFrom returns the channel expression a select case receives from,
// or nil when the case sends.
func receivedFrom(comm ast.Stmt) ast.Expr {
	var expr ast.Expr
	switch s := comm.(type) {
	case *ast.ExprStmt:
		expr = s.X
	case *ast.AssignStmt:
		if len(s.Rhs) == 1 {
			expr = s.Rhs[0]
		}
	}
	unary, ok := expr.(*ast.UnaryExpr)
	if !ok || unary.Op != token.ARROW {
		return nil
	}
	return unary.X
}

// isTimeWindow reports whether expr is a call of time.After or time.Tick.
func isTimeWindow(expr ast.Expr) bool {
	call, ok := expr.(*ast.CallExpr)
	if !ok {
		return false
	}
	fun, ok := call.Fun.(*ast.SelectorExpr)
	if !ok {
		return false
	}
	pkg, ok := fun.X.(*ast.Ident)
	return ok && pkg.Name == "time" && (fun.Sel.Name == "After" || fun.Sel.Name == "Tick")
}

// lastName returns the last identifier of a name such as r.runner or runner.
func lastName(expr ast.Expr) string {
	switch e := expr.(type) {
	case *ast.Ident:
		return e.Name
	case *ast.SelectorExpr:
		return e.Sel.Name
	}
	return ""
}
