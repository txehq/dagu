// Copyright (C) 2026 TXE
// SPDX-License-Identifier: GPL-3.0-or-later

package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

const (
	pkgA = "github.com/dagucloud/dagu/v2/txe/mutate"
	pkgB = "github.com/dagucloud/dagu/v2/internal/cmd"
)

// events is a go test -json stream: one test2json event per line.
func events(lines ...string) string { return strings.Join(lines, "\n") + "\n" }

func started(pkg string) string { return `{"Action":"start","Package":"` + pkg + `"}` }

func testEvent(action, pkg, test string) string {
	return `{"Action":"` + action + `","Package":"` + pkg + `","Test":"` + test + `","Elapsed":0.01}`
}

func pkgEvent(action, pkg string) string {
	return `{"Action":"` + action + `","Package":"` + pkg + `","Elapsed":1.5}`
}

// fixture writes a plan and the group files named in files (group number -> contents; a group
// absent from files has no file), then runs the checker on them.
func fixture(t *testing.T, plan string, files map[int]string) (string, error) {
	t.Helper()
	root := t.TempDir()
	dir := filepath.Join(root, "go-test-json")
	require.NoError(t, os.Mkdir(dir, 0o755))
	planPath := filepath.Join(root, "go-test-plan.tsv")
	require.NoError(t, os.WriteFile(planPath, []byte(plan), 0o644))
	for group, body := range files {
		name := filepath.Join(dir, "group-"+string(rune('0'+group))+".json")
		require.NoError(t, os.WriteFile(name, []byte(body), 0o644))
	}
	var out strings.Builder
	err := run([]string{"-plan", planPath, "-dir", dir}, &out)
	return out.String(), err
}

func complete(pkg string) string {
	return events(started(pkg),
		testEvent("run", pkg, "TestX"),
		testEvent("run", pkg, "TestX/sub"),
		testEvent("pass", pkg, "TestX/sub"),
		testEvent("pass", pkg, "TestX"),
		testEvent("skip", pkg, "TestY"),
		pkgEvent("pass", pkg))
}

func TestCompleteResultsPass(t *testing.T) {
	out, err := fixture(t, pkgA+" "+pkgB+"\t\n", map[int]string{1: complete(pkgA) + complete(pkgB)})
	require.NoError(t, err)
	assert.Contains(t, out, pkgA+": pass (tests: 2 passed, 0 failed, 1 skipped)")
	assert.Contains(t, out, pkgB+": pass (tests: 2 passed, 0 failed, 1 skipped)")
}

// A split row runs one package under a -run regexp; its package event still proves it ran.
func TestSplitRowPasses(t *testing.T) {
	plan := pkgA + "\t\n" + pkgB + "\t^(TestX|TestY)$\n"
	_, err := fixture(t, plan, map[int]string{1: complete(pkgA), 2: complete(pkgB)})
	require.NoError(t, err)
}

// A failing package is a result: the Test step judges it, not this check.
func TestFailedPackageIsAResult(t *testing.T) {
	body := events(started(pkgA), testEvent("fail", pkgA, "TestX"), pkgEvent("fail", pkgA))
	out, err := fixture(t, pkgA+"\t\n", map[int]string{1: body})
	require.NoError(t, err)
	assert.Contains(t, out, pkgA+": fail (tests: 0 passed, 1 failed, 0 skipped)")
}

func TestMissingFileFails(t *testing.T) {
	_, err := fixture(t, pkgA+"\t\n"+pkgB+"\t\n", map[int]string{1: complete(pkgA)})
	require.Error(t, err)
	assert.Contains(t, err.Error(), "group 2")
	assert.Contains(t, err.Error(), "group-2.json")
}

func TestEmptyFileFails(t *testing.T) {
	_, err := fixture(t, pkgA+"\t\n", map[int]string{1: ""})
	require.Error(t, err)
	assert.Contains(t, err.Error(), "empty")
}

func TestNonJSONLineFails(t *testing.T) {
	body := complete(pkgA) + "panic: something wrote to the json file\n"
	_, err := fixture(t, pkgA+"\t\n", map[int]string{1: body})
	require.Error(t, err)
	assert.Contains(t, err.Error(), "line 8")
}

// A line that parses but is not a test2json event (no Action or no Package) is refused too.
func TestNonEventLineFails(t *testing.T) {
	body := complete(pkgA) + `{"hello":"world"}` + "\n"
	_, err := fixture(t, pkgA+"\t\n", map[int]string{1: body})
	require.Error(t, err)
	assert.Contains(t, err.Error(), "not a test2json event")
}

// A planned package that never reported a terminal package event did not (fully) run.
func TestPlannedPackageWithoutResultFails(t *testing.T) {
	body := events(started(pkgA), testEvent("run", pkgA, "TestX"), testEvent("pass", pkgA, "TestX"))
	_, err := fixture(t, pkgA+"\t\n", map[int]string{1: body})
	require.Error(t, err)
	assert.Contains(t, err.Error(), pkgA)
	assert.Contains(t, err.Error(), "no package result")
}

func TestOneOfTwoPackagesMissingFails(t *testing.T) {
	_, err := fixture(t, pkgA+" "+pkgB+"\t\n", map[int]string{1: complete(pkgA)})
	require.Error(t, err)
	assert.Contains(t, err.Error(), pkgB)
	assert.NotContains(t, err.Error(), pkgA+":")
}

// A test event is not a package result, even with a terminal action.
func TestTestEventIsNotAPackageResult(t *testing.T) {
	body := events(started(pkgA), testEvent("pass", pkgA, "TestX"))
	_, err := fixture(t, pkgA+"\t\n", map[int]string{1: body})
	require.Error(t, err)
}

func TestEmptyPlanFails(t *testing.T) {
	_, err := fixture(t, "", nil)
	require.Error(t, err)
	assert.Contains(t, err.Error(), "plan")
}

func TestFlagsRequired(t *testing.T) {
	var out strings.Builder
	require.Error(t, run(nil, &out))
}
