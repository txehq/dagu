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
// that is unique within the process instead, such as ir.NewDAGRunID or
// uuid.NewV7.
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

// allowed names each existing site, by file and enclosing function, with
// why it is left for now. TXE-9665 replaces them and empties this list. A
// site not listed fails the check, and so does a listed one that is gone.
var allowed = map[string]string{
	// Product code. Each change is a behaviour change with its own red.
	"internal/browserhost/open.go:trySlot":                                   "product: the slot record path; pid plus UnixNano, so two slots of one process can collide",
	"internal/cmn/dirlock/dirlock.go:releasedLockPath":                       "product: the lock directory's releasing path",
	"internal/cmn/dirlock/dirlock.go:newUniqueID":                            "product: the lock owner id",
	"internal/cmn/dirlock/dirlock.go:newFenceToken":                          "product: the lock fence token",
	"internal/cmn/mailer/mailer.go:newMessageID":                             "product: the Message-ID",
	"internal/tools/aqua/shim.go:createCommandShim":                          "product: a temporary shim path; pid plus UnixNano",
	"internal/persis/file/dag/changemarker.go:newChangeToken":                "product: already unique by its 8 random bytes; the time part can go",
	"internal/persis/file/serviceregistry/cleaner.go:generateQuarantinePath": "product: already unique by its atomic sequence; the time part can go",
	// Tests: a name made once per test.
	"internal/intg/clickhouse_test.go:TestClickHouseExecutor_Live":                                                     "test: a database name",
	"internal/intg/ct_test.go:TestDockerExecutor_ExecInExistingContainer":                                              "test: a container name",
	"internal/intg/ct_test.go:TestContainerExecMode":                                                                   "test: a container name",
	"internal/intg/ct_test.go:TestContainerExecNotFound":                                                               "test: a container name",
	"internal/intg/ct_test.go:TestContainerExecNotRunning":                                                             "test: a container name",
	"internal/intg/ct_test.go:TestContainerExecVariableExpansion":                                                      "test: a container name",
	"internal/intg/ssh_test.go:startSSHServer":                                                                         "test: a container name",
	"internal/runtime/builtin/clickhouse/live_test.go:scratchDatabase":                                                 "test: a database name",
	"internal/runtime/builtin/docker/cancel_test.go:TestClientRun_StopsContainer_WhenContextCanceled":                  "test: a container name",
	"internal/runtime/builtin/docker/cancel_test.go:TestClientRun_LeavesStoppedContainer_WhenKeepContainerAndCanceled": "test: a container name",
	"internal/runtime/builtin/docker/cancel_test.go:TestClientExec_StopsStepProcessAndDescendants_WhenContextCanceled": "test: a container name",
	"internal/runtime/builtin/docker/cancel_test.go:TestClientExec_StopsNonRootStepWithoutContainerShell":              "test: a container name",
	"internal/runtime/builtin/docker/cancel_test.go:TestClientExec_StopsNonRootStepWithCopiedHelper":                   "test: a container name",
	"internal/runtime/builtin/docker/cancel_test.go:TestStartNewContainer_RemovesReadOnlyContainerWhenHelperCopyFails": "test: a container name",
	"internal/runtime/builtin/docker/cancel_test.go:TestClientExec_StopsNonRootStepInExternalContainer":                "test: a container name",
	"internal/runtime/builtin/docker/cancel_test.go:TestClientExec_ReturnsCleanupErrorForShelllessExternalContainer":   "test: a container name",
	"internal/runtime/builtin/sql/sql_test.go:TestSQLiteExecutor_SharedMemory":                                         "test: a table name",
}

// site is one time.Now().UnixNano() inside a fmt.Sprintf call.
type site struct {
	key string // file:function
	pos string // file:line, for the message
}

// findSites returns every time.Now().UnixNano() that is an argument of a
// fmt.Sprintf call, or inside one, in file. rel is the file's path from the
// module root, with forward slashes.
func findSites(fset *token.FileSet, file *ast.File, rel string) []site {
	var sites []site
	for _, decl := range file.Decls {
		fn, ok := decl.(*ast.FuncDecl)
		if !ok || fn.Body == nil {
			continue
		}
		ast.Inspect(fn.Body, func(n ast.Node) bool {
			call, ok := n.(*ast.CallExpr)
			if !ok || !isSelector(call.Fun, "fmt", "Sprintf") {
				return true
			}
			for _, arg := range call.Args {
				ast.Inspect(arg, func(m ast.Node) bool {
					if isUnixNanoOfNow(m) {
						p := fset.Position(m.Pos())
						sites = append(sites, site{key: rel + ":" + fn.Name.Name, pos: fmt.Sprintf("%s:%d", rel, p.Line)})
					}
					return true
				})
			}
			return true
		})
	}
	return sites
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
			out = append(out, fmt.Sprintf("%s: an id built from time.Now().UnixNano() is not unique on Windows; use ir.NewDAGRunID or uuid.NewV7 (in %s)", s.pos, s.key))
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
// nested, and nowhere else; an allowed site passes; a stale entry fails.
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
