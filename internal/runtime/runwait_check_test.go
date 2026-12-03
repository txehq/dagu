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

// selectWindowAllowed names the select windows TestSelectHasNoWindow lets
// stay, keyed by "file function", with how many selects in that function
// carry one and why. The count must match exactly: a new window in an allowed
// function fails, and so does an entry whose windows are gone, so that the
// entry is deleted with them.
var selectWindowAllowed = map[string]struct {
	count  int
	reason string
}{
	"runner_internal_test.go TestReportWaitsForAck": {1, "asserts that report has NOT returned before the ack. A starved runner can only make this pass weakly, never fail it, and absence cannot be shown without time"},
}

// TestSelectHasNoWindow refuses a select in this package's tests that waits
// on a wall-clock window: a case that receives from time.After or time.Tick,
// or from a variable assigned one (TXE-9674), or from the C of a timer made
// with time.NewTimer (TXE-9684). TestRunWaitHasNoWindow covers the
// Runner.Run case; this check covers every other wait.
//
// A window after a synchronization point asserts a latency the code does not
// promise, and a starved CI runner breaks it (TXE-9670). Wait without one:
// receive plainly and let go test -timeout catch a hang, with every
// goroutine's stack. Where the value is already sent when a synchronous call
// returns, check it at once with a non-blocking receive or len.
//
// The check reads source, so it has limits. It reads only this directory's
// *_test.go files, not its subpackages. A variable counts only when it is
// assigned in the same top-level function. It does not see time.NewTicker,
// which these tests use as a poll interval beside another exit; a loop bound
// by time.Now().Add; a time.Sleep that stands in for waiting on an event; or a
// channel passed to another function. TestNoEventuallyWindow covers
// require.Eventually.
func TestSelectHasNoWindow(t *testing.T) {
	perFunc := map[string][]string{}
	for fset, file := range packageTestFiles(t) {
		for _, w := range selectWindows(fset, file) {
			perFunc[w.key] = append(perFunc[w.key], w.site)
		}
	}
	assert.Empty(t, unallowedWindows(perFunc, selectWindowAllowed),
		"a wall-clock window in a select; wait without one (TXE-9674), or allowlist it with a reason")
}

// eventuallyWindowAllowed names the Eventually calls TestNoEventuallyWindow
// lets stay, with the same rules as selectWindowAllowed.
var eventuallyWindowAllowed = map[string]struct {
	count  int
	reason string
}{}

// TestNoEventuallyWindow refuses require.Eventually, EventuallyWithT and
// their f forms in this package's tests, from require, assert or an
// Assertions value (TXE-9684). Each one fails the test when its condition is
// not met within a wall-clock window, which is the latency TestSelectHasNoWindow
// refuses in a select. A short window also misses a state that lasts less
// than it, and a starved runner stretches every step.
//
// Wait with waitUntil instead: it polls with no deadline, fails once the plan
// finishes without the condition, and leaves a hang to go test -timeout. Hold
// a short state open with gatedCommand so that the poll cannot miss it.
// Never is not refused: it asserts that something does NOT happen, so a
// starved runner can only make it pass weakly, never fail it.
//
// The check reads source and matches by method name, so it has limits. It
// reads only this directory's *_test.go files, and it does not see a helper
// of another package that calls Eventually for the test.
func TestNoEventuallyWindow(t *testing.T) {
	perFunc := map[string][]string{}
	for fset, file := range packageTestFiles(t) {
		for _, w := range eventuallyWindows(fset, file) {
			perFunc[w.key] = append(perFunc[w.key], w.site)
		}
	}
	assert.Empty(t, unallowedWindows(perFunc, eventuallyWindowAllowed),
		"an Eventually window; wait with waitUntil (TXE-9684), or allowlist it with a reason")
}

// packageTestFiles parses this directory's *_test.go files, each with its
// own file set.
func packageTestFiles(t *testing.T) map[*token.FileSet]*ast.File {
	t.Helper()
	files, err := filepath.Glob("*_test.go")
	require.NoError(t, err)
	require.NotEmpty(t, files)

	parsed := map[*token.FileSet]*ast.File{}
	for _, name := range files {
		src, err := os.ReadFile(name)
		require.NoError(t, err)
		fset := token.NewFileSet()
		file, err := parser.ParseFile(fset, name, src, parser.SkipObjectResolution)
		require.NoError(t, err)
		parsed[fset] = file
	}
	return parsed
}

// unallowedWindows returns the sites in perFunc that allowed does not cover,
// and a line for each allowlist entry that no longer matches, sorted. An
// entry covers a function only when its count matches exactly.
func unallowedWindows(perFunc map[string][]string, allowed map[string]struct {
	count  int
	reason string
}) []string {
	var found []string
	for key, sites := range perFunc {
		if entry, ok := allowed[key]; ok && entry.count == len(sites) {
			continue
		}
		found = append(found, sites...)
	}
	for key, entry := range allowed {
		if _, ok := perFunc[key]; !ok {
			found = append(found, "stale allowlist entry "+key+" ("+entry.reason+")")
		}
	}
	sort.Strings(found)
	return found
}

// eventuallyMethods are the testify calls TestNoEventuallyWindow refuses.
var eventuallyMethods = map[string]bool{
	"Eventually": true, "Eventuallyf": true,
	"EventuallyWithT": true, "EventuallyWithTf": true,
}

// eventuallyWindows returns each call in file of a method in
// eventuallyMethods.
func eventuallyWindows(fset *token.FileSet, file *ast.File) []selectWindow {
	var found []selectWindow
	for _, decl := range file.Decls {
		fn, ok := decl.(*ast.FuncDecl)
		if !ok || fn.Body == nil {
			continue
		}
		ast.Inspect(fn.Body, func(n ast.Node) bool {
			call, ok := n.(*ast.CallExpr)
			if !ok {
				return true
			}
			if fun, ok := call.Fun.(*ast.SelectorExpr); ok && eventuallyMethods[fun.Sel.Name] {
				pos := fset.Position(call.Pos())
				name := filepath.ToSlash(pos.Filename)
				found = append(found, selectWindow{
					key:  name + " " + fn.Name.Name,
					site: name + ":" + strconv.Itoa(pos.Line) + " " + fn.Name.Name,
				})
			}
			return true
		})
	}
	return found
}

// TestEventuallyWindowsFindsTheShapes keeps TestNoEventuallyWindow honest.
func TestEventuallyWindowsFindsTheShapes(t *testing.T) {
	const src = `package p

func viaRequire(t *testing.T) {
	require.Eventually(t, cond, time.Second, time.Millisecond)
}

func viaAssert(t *testing.T) {
	assert.EventuallyWithT(t, func(c *assert.CollectT) {}, time.Second, time.Millisecond)
}

func viaAssertions(t *testing.T) {
	a := assert.New(t)
	a.Eventuallyf(cond, time.Second, time.Millisecond, "msg")
}

func never(t *testing.T) {
	require.Never(t, cond, time.Second, time.Millisecond)
}

func polls(t *testing.T) {
	require.NoError(t, waitUntil(plan, "ready", cond))
}
`
	fset := token.NewFileSet()
	file, err := parser.ParseFile(fset, "fixture_test.go", src, parser.SkipObjectResolution)
	require.NoError(t, err)
	var got []string
	for _, w := range eventuallyWindows(fset, file) {
		got = append(got, w.key+" @ "+w.site)
	}
	assert.Equal(t, []string{
		"fixture_test.go viaRequire @ fixture_test.go:4 viaRequire",
		"fixture_test.go viaAssert @ fixture_test.go:8 viaAssert",
		"fixture_test.go viaAssertions @ fixture_test.go:13 viaAssertions",
	}, got)
}

// TestSelectWindowsFindsTheShapes keeps the check honest: it must find each
// window shape and pass the waits that replace them.
func TestSelectWindowsFindsTheShapes(t *testing.T) {
	const src = `package p

func direct(t *testing.T) {
	select {
	case <-ready:
	case <-time.After(time.Second):
		t.Fatal("not ready")
	}
}

func tick(t *testing.T) {
	select {
	case v := <-values:
		_ = v
	case <-time.Tick(time.Second):
	}
}

func deadlineVar(t *testing.T) {
	deadline := time.After(time.Second)
	for {
		select {
		case <-deadline:
			return
		default:
		}
	}
}

func inClosure(t *testing.T) {
	go func() {
		select {
		case <-ready:
		case <-time.After(time.Second):
		}
	}()
}

func plainReceive(t *testing.T) {
	<-ready
}

func nonBlocking(t *testing.T) {
	select {
	case <-ready:
	default:
		t.Fatal("not sent yet")
	}
}

func sends(t *testing.T) {
	select {
	case out <- 1:
	case <-ready:
	}
}

func newTimer(t *testing.T) {
	timer := time.NewTimer(time.Second)
	defer timer.Stop()
	for {
		select {
		case <-changed:
		case <-timer.C:
			return
		}
	}
}

func newTimerInline(t *testing.T) {
	select {
	case <-ready:
	case <-time.NewTimer(time.Second).C:
	}
}

func tickerPoll(t *testing.T) {
	ticker := time.NewTicker(time.Millisecond)
	defer ticker.Stop()
	select {
	case <-ctx.Done():
	case <-ticker.C:
	}
}
`
	fset := token.NewFileSet()
	file, err := parser.ParseFile(fset, "fixture_test.go", src, parser.SkipObjectResolution)
	require.NoError(t, err)
	var got []string
	for _, w := range selectWindows(fset, file) {
		got = append(got, w.key+" @ "+w.site)
	}
	assert.Equal(t, []string{
		"fixture_test.go direct @ fixture_test.go:4 direct",
		"fixture_test.go tick @ fixture_test.go:12 tick",
		"fixture_test.go deadlineVar @ fixture_test.go:22 deadlineVar",
		"fixture_test.go inClosure @ fixture_test.go:32 inClosure",
		"fixture_test.go newTimer @ fixture_test.go:62 newTimer",
		"fixture_test.go newTimerInline @ fixture_test.go:71 newTimerInline",
	}, got)
}

type selectWindow struct {
	key  string // "file function", the allowlist key
	site string // "file:line function", the line of the select
}

// selectWindows returns each select in file with a case that receives from
// time.After or time.Tick, or from a variable the same top-level function
// assigns one to.
func selectWindows(fset *token.FileSet, file *ast.File) []selectWindow {
	var found []selectWindow
	for _, decl := range file.Decls {
		fn, ok := decl.(*ast.FuncDecl)
		if !ok || fn.Body == nil {
			continue
		}
		timerVars := timeWindowVars(fn.Body)
		newTimers := newTimerVars(fn.Body)
		ast.Inspect(fn.Body, func(n ast.Node) bool {
			sel, ok := n.(*ast.SelectStmt)
			if !ok {
				return true
			}
			for _, stmt := range sel.Body.List {
				clause, ok := stmt.(*ast.CommClause)
				if !ok || clause.Comm == nil {
					continue
				}
				recv := receivedFrom(clause.Comm)
				if recv == nil {
					continue
				}
				id, isIdent := recv.(*ast.Ident)
				if isTimeWindow(recv) || (isIdent && timerVars[id.Name]) || isTimerChannel(recv, newTimers) {
					pos := fset.Position(sel.Pos())
					name := filepath.ToSlash(pos.Filename)
					found = append(found, selectWindow{
						key:  name + " " + fn.Name.Name,
						site: name + ":" + strconv.Itoa(pos.Line) + " " + fn.Name.Name,
					})
					break
				}
			}
			return true
		})
	}
	return found
}

// timeWindowVars returns the names body assigns a time.After or time.Tick
// call to, with := , = or var.
func timeWindowVars(body *ast.BlockStmt) map[string]bool {
	vars := map[string]bool{}
	ast.Inspect(body, func(n ast.Node) bool {
		switch s := n.(type) {
		case *ast.AssignStmt:
			if len(s.Lhs) != len(s.Rhs) {
				return true
			}
			for i, rhs := range s.Rhs {
				if id, ok := s.Lhs[i].(*ast.Ident); ok && isTimeWindow(rhs) {
					vars[id.Name] = true
				}
			}
		case *ast.ValueSpec:
			if len(s.Names) != len(s.Values) {
				return true
			}
			for i, v := range s.Values {
				if isTimeWindow(v) {
					vars[s.Names[i].Name] = true
				}
			}
		}
		return true
	})
	return vars
}

// isNewTimer reports whether expr is a call of time.NewTimer.
func isNewTimer(expr ast.Expr) bool {
	call, ok := expr.(*ast.CallExpr)
	if !ok {
		return false
	}
	fun, ok := call.Fun.(*ast.SelectorExpr)
	if !ok {
		return false
	}
	pkg, ok := fun.X.(*ast.Ident)
	return ok && pkg.Name == "time" && fun.Sel.Name == "NewTimer"
}

// newTimerVars returns the names body assigns a time.NewTimer call to, with
// := , = or var.
func newTimerVars(body *ast.BlockStmt) map[string]bool {
	vars := map[string]bool{}
	ast.Inspect(body, func(n ast.Node) bool {
		switch s := n.(type) {
		case *ast.AssignStmt:
			if len(s.Lhs) != len(s.Rhs) {
				return true
			}
			for i, rhs := range s.Rhs {
				if id, ok := s.Lhs[i].(*ast.Ident); ok && isNewTimer(rhs) {
					vars[id.Name] = true
				}
			}
		case *ast.ValueSpec:
			if len(s.Names) != len(s.Values) {
				return true
			}
			for i, v := range s.Values {
				if isNewTimer(v) {
					vars[s.Names[i].Name] = true
				}
			}
		}
		return true
	})
	return vars
}

// isTimerChannel reports whether expr is the C of a timer: a time.NewTimer
// call, or a variable in timers.
func isTimerChannel(expr ast.Expr, timers map[string]bool) bool {
	sel, ok := expr.(*ast.SelectorExpr)
	if !ok || sel.Sel.Name != "C" {
		return false
	}
	if id, ok := sel.X.(*ast.Ident); ok {
		return timers[id.Name]
	}
	return isNewTimer(sel.X)
}

// elapsedTimeAllowed names the elapsed-time measurements
// TestNoElapsedTimeAssertion lets stay, with the same rules as
// selectWindowAllowed.
var elapsedTimeAllowed = map[string]struct {
	count  int
	reason string
}{}

// TestNoElapsedTimeAssertion refuses calls of time.Since and time.Until in
// this package's tests (TXE-9686). A test measures elapsed time to assert
// that something happened within a bound, and the runner promises no such
// bound: in TXE-9670 a loaded CI runner took 4.9 s for an attempt that takes
// 10 ms on an idle one.
//
// Assert the outcome that the bound stood for instead: a status, an error, or
// a count that no host can reach in the time allowed. Where the bound showed
// that a wait was interrupted, make the thing waited on never end by itself,
// with a gate that the test does not release (newGate), so that a missed
// interrupt hangs into go test -timeout, which prints every goroutine's stack.
//
// The check reads source, so it has limits. It reads only this directory's
// *_test.go files. It does not see t2.Sub(t1) on stored times, which would
// also catch unrelated arithmetic, or a time.Sleep that stands in for waiting
// on an event. time.Sleep is not refused, because polls use it as an interval.
func TestNoElapsedTimeAssertion(t *testing.T) {
	perFunc := map[string][]string{}
	for fset, file := range packageTestFiles(t) {
		for _, w := range elapsedTimeCalls(fset, file) {
			perFunc[w.key] = append(perFunc[w.key], w.site)
		}
	}
	assert.Empty(t, unallowedWindows(perFunc, elapsedTimeAllowed),
		"an elapsed-time measurement; assert the outcome instead (TXE-9686), or allowlist it with a reason")
}

// elapsedTimeCalls returns each call in file of time.Since or time.Until.
func elapsedTimeCalls(fset *token.FileSet, file *ast.File) []selectWindow {
	var found []selectWindow
	for _, decl := range file.Decls {
		fn, ok := decl.(*ast.FuncDecl)
		if !ok || fn.Body == nil {
			continue
		}
		ast.Inspect(fn.Body, func(n ast.Node) bool {
			call, ok := n.(*ast.CallExpr)
			if !ok {
				return true
			}
			fun, ok := call.Fun.(*ast.SelectorExpr)
			if !ok || (fun.Sel.Name != "Since" && fun.Sel.Name != "Until") {
				return true
			}
			if pkg, ok := fun.X.(*ast.Ident); ok && pkg.Name == "time" {
				pos := fset.Position(call.Pos())
				name := filepath.ToSlash(pos.Filename)
				found = append(found, selectWindow{
					key:  name + " " + fn.Name.Name,
					site: name + ":" + strconv.Itoa(pos.Line) + " " + fn.Name.Name,
				})
			}
			return true
		})
	}
	return found
}

// TestElapsedTimeCallsFindsTheShapes keeps TestNoElapsedTimeAssertion honest.
func TestElapsedTimeCallsFindsTheShapes(t *testing.T) {
	const src = `package p

func since(t *testing.T) {
	start := time.Now()
	run()
	assert.Less(t, time.Since(start), time.Second)
}

func until(t *testing.T) {
	_ = time.Until(deadline)
}

func nowAndSleep(t *testing.T) {
	_ = time.Now()
	time.Sleep(time.Millisecond)
}

func otherSince(t *testing.T) {
	_ = clock.Since(start)
}
`
	fset := token.NewFileSet()
	file, err := parser.ParseFile(fset, "fixture_test.go", src, parser.SkipObjectResolution)
	require.NoError(t, err)
	var got []string
	for _, w := range elapsedTimeCalls(fset, file) {
		got = append(got, w.key+" @ "+w.site)
	}
	assert.Equal(t, []string{
		"fixture_test.go since @ fixture_test.go:6 since",
		"fixture_test.go until @ fixture_test.go:10 until",
	}, got)
}
