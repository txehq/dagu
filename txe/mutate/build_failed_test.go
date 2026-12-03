//go:build !windows

// Copyright (C) 2026 TXE
// SPDX-License-Identifier: GPL-3.0-or-later

package mutate_test

// TXE-9708: a mutant that does not compile is BUILD-FAILED, a finding, never a kill. `go test`
// exits 1 for a build failure, the same status as a failing test, so the exit status alone counted
// TXE-9698's M02 ("declared and not used ... [build failed]") as KILLED, twice.
//
// These tests run the real, unmodified runner against the fake docker of mutate_test.go, as
// kill_classes_test.go does: no container starts, and the "mutants" edit only the fixture's
// check.sh (or a fixture module) under t.TempDir(). No runner or operational code is mutated.

import (
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// goOut is shell that prints each line verbatim, as the go tool would.
func goOut(lines ...string) string {
	q := make([]string, len(lines))
	for i, l := range lines {
		q[i] = "'" + l + "'"
	}
	return "printf '%s\\n' " + strings.Join(q, " ")
}

const (
	buildMarker   = "FAIL\tex.com/p [build failed]"
	compileError  = "p.go:156:2: declared and not used: hash"
	buildFailedRe = "build failed: "
)

// The ticket's three: a mutant that compiles and fails a test is KILLED; one that does not
// compile is BUILD-FAILED (a finding, exit 5, not counted as killed, never re-run); one that
// survives is SURVIVED.
func TestBuildFailedIsNotKill(t *testing.T) {
	f := newFixture(t, passingCheck)
	o := f.run(t, f.mutants(t, []map[string]any{
		guardMutant("fails a test", goOut("--- FAIL: TestGuard (0.00s)", "FAIL", "FAIL\tex.com/p\t0.012s", "FAIL")+"; exit 1"),
		guardMutant("does not compile", goOut("# ex.com/p", compileError, buildMarker, "FAIL")+"; exit 1"),
		guardMutant("survives", ": nothing"),
	}))
	require.Equal(t, 5, o.code, o.stdout+o.stderr)
	assert.Equal(t, "KILLED", o.outcomes()["fails a test"])
	assert.Equal(t, "BUILD-FAILED", o.outcomes()["does not compile"])
	assert.Equal(t, "SURVIVED", o.outcomes()["survives"])

	r := o.result(t, "does not compile")
	assert.Equal(t, buildFailedRe+`FAIL\tex.com/p [build failed]`, r["class_reason"])
	assert.Equal(t, []string{compileError, `FAIL\tex.com/p [build failed]`}, ids(r["build_failures"]))
	assert.EqualValues(t, 2, r["build_failures_count"])
	assert.Equal(t, compileError, r["compile_error"])
	assert.NotContains(t, r, "confirm", "a build failure is never re-run")

	assert.Contains(t, o.stdout, "mutants: 1/3 killed; build-failed: 1; non-discriminating: 0; harness errors: 0; findings: 1")
	assert.Contains(t, o.stdout, "does not compile: BUILD-FAILED")
	assert.Contains(t, o.stderr, `FINDING: does not compile: BUILD-FAILED: build failed: FAIL\tex.com/p [build failed]`)
	// baseline, the kill and its confirmation, the build failure once, the survivor, baseline after
	assert.Len(t, dockerRuns(t, f.log), 6)
}

// Every signal of the design (TXE-9708 first report, D1) makes a run BUILD-FAILED, whatever its
// exit; a look-alike that is not one of them leaves a kill a kill.
func TestBuildFailedSignals(t *testing.T) {
	filler := "head -c 20000 /dev/zero | tr '\\000' x; echo"
	cases := []struct {
		name, body, want, compile string
	}{
		{"setup failed", goOut("FAIL\tex.com/p [setup failed]") + "; exit 1", "BUILD-FAILED", ""},
		{"json output marker", goOut(`{"Action":"output","Package":"ex.com/p","Output":"FAIL\tex.com/p [build failed]\n"}`,
			`{"Action":"fail","Package":"ex.com/p","Elapsed":0}`) + "; exit 1", "BUILD-FAILED", ""},
		{"json FailedBuild", goOut(`{"Action":"fail","Package":"ex.com/p","Elapsed":0,"FailedBuild":"ex.com/p"}`) + "; exit 1",
			"BUILD-FAILED", ""},
		{"compile error, no marker", goOut("# ex.com/p", "./p.go:3:2: undefined: x") + "; exit 1", "BUILD-FAILED",
			"./p.go:3:2: undefined: x"},
		{"compile error, line only", goOut("# ex.com/p", "p.go:3: syntax error") + "; exit 1", "BUILD-FAILED", "p.go:3: syntax error"},
		{"compile error in a test build", goOut("# ex.com/p [ex.com/p.test]", "./p_test.go:9:1: missing return") + "; exit 1",
			"BUILD-FAILED", "./p_test.go:9:1: missing return"},
		{"beside a test failure", goOut("--- FAIL: TestQ (0.00s)", "FAIL\tex.com/q\t0.01s", buildMarker, "FAIL") + "; exit 1",
			"BUILD-FAILED", ""},
		{"exit 0 with a marker", goOut(buildMarker), "BUILD-FAILED", ""},
		{"undeclared exit with a marker", goOut(buildMarker) + "; exit 2", "BUILD-FAILED", ""},
		{"past the tail", goOut(buildMarker) + "; " + filler + "; " + filler + "; exit 1", "BUILD-FAILED", ""},
		{"CRLF marker", "printf 'FAIL\\tex.com/p [build failed]\\r\\n'; exit 1", "BUILD-FAILED", ""},

		{"marker with more text", goOut(buildMarker+" extra") + "; exit 1", "KILLED", ""},
		{"indented marker", goOut("    "+buildMarker) + "; exit 1", "KILLED", ""},
		{"marker inside a line", goOut("--- FAIL: TestX: "+buildMarker) + "; exit 1", "KILLED", ""},
		{"json marker with more text", goOut(`{"Action":"output","Package":"ex.com/p","Output":"x FAIL\tex.com/p [build failed]\n"}`) + "; exit 1",
			"KILLED", ""},
		{"json empty FailedBuild", goOut(`{"Action":"fail","Package":"ex.com/p","FailedBuild":""}`) + "; exit 1", "KILLED", ""},
		{"json not an object", goOut(`["FailedBuild","ex.com/p"]`) + "; exit 1", "KILLED", ""},
		{"header then indented test output", goOut("# ex.com/p", "    p_test.go:12: got 2") + "; exit 1", "KILLED", ""},
		{"header not directly before", goOut("# ex.com/p", "", "p.go:3:2: x") + "; exit 1", "KILLED", ""},
		{"not a go file", goOut("# ex.com/p", "p.txt:3:2: x") + "; exit 1", "KILLED", ""},
		{"header with more text", goOut("# ex.com/p is fine", "p.go:3:2: x") + "; exit 1", "KILLED", ""},
	}
	list := make([]map[string]any, len(cases))
	for i, c := range cases {
		list[i] = guardMutant(c.name, c.body)
	}
	f := newFixture(t, passingCheck)
	o := f.run(t, f.mutants(t, list), "--no-confirm-kills", "--max-retained-runs", "64")
	require.Equal(t, 5, o.code, o.stdout+o.stderr)
	built := 0
	for _, c := range cases {
		assert.Equal(t, c.want, o.outcomes()[c.name], c.name)
		r := o.result(t, c.name)
		if c.want != "BUILD-FAILED" {
			assert.NotContains(t, r, "build_failures", c.name)
			continue
		}
		built++
		assert.True(t, strings.HasPrefix(fmt.Sprint(r["class_reason"]), buildFailedRe), "%s: %v", c.name, r["class_reason"])
		assert.GreaterOrEqual(t, r["build_failures_count"], float64(1), c.name)
		if c.compile != "" {
			assert.Equal(t, c.compile, r["compile_error"], c.name)
		}
	}
	assert.Contains(t, o.stdout, fmt.Sprintf("build-failed: %d;", built))
	assert.Contains(t, o.stdout, fmt.Sprintf("mutants: %d/%d killed;", len(cases)-built, len(cases)))
}

// A build failure beside a test failure records the test failure as context, never as a kill.
func TestBuildFailedRecordsTestFailuresAsContext(t *testing.T) {
	f := newFixture(t, passingCheck)
	o := f.run(t, f.mutants(t, []map[string]any{
		guardMutant("mixed", goOut("--- FAIL: TestQ (0.00s)", "--- FAIL: TestR (0.00s)", "FAIL\tex.com/q\t0.01s", buildMarker)+"; exit 1"),
	}))
	require.Equal(t, 5, o.code, o.stdout+o.stderr)
	r := o.result(t, "mixed")
	assert.Equal(t, "BUILD-FAILED", r["outcome"])
	assert.Equal(t, buildFailedRe+`FAIL\tex.com/p [build failed]; 2 failing test lines also seen, not counted as a kill`,
		r["class_reason"])
}

// A kill whose confirmation does not compile takes the confirmation's class, as every class does.
func TestBuildFailedConfirmation(t *testing.T) {
	f := newFixture(t, passingCheck)
	flag := filepath.Join(f.root, "second-run")
	o := f.run(t, f.mutants(t, []map[string]any{
		guardMutant("breaks on the second run",
			fmt.Sprintf("if [ -e %q ]; then %s; else touch %q; fi; exit 1", flag, goOut(buildMarker), flag)),
	}))
	require.Equal(t, 5, o.code, o.stdout+o.stderr)
	r := o.result(t, "breaks on the second run")
	assert.Equal(t, "BUILD-FAILED", r["outcome"])
	assert.Contains(t, fmt.Sprint(r["class_reason"]), "the confirmation was BUILD-FAILED: build failed: ")
	assert.Contains(t, o.stdout, "breaks on the second run: BUILD-FAILED (")
	assert.Contains(t, o.stdout, "mutants: 0/1 killed; build-failed: 1;")
}

// D3: BUILD-FAILED is a finding, but its run directory is not retained by default (the report
// holds the matched lines, the compile error and the tail); --retain-runs all keeps it.
func TestBuildFailedRetention(t *testing.T) {
	m := []map[string]any{guardMutant("does not compile", goOut("# ex.com/p", compileError, buildMarker)+"; exit 1")}

	f := newFixture(t, passingCheck)
	o := f.run(t, f.mutants(t, m))
	require.Equal(t, 5, o.code, o.stdout+o.stderr)
	assert.Empty(t, o.retained(t))
	assert.Contains(t, fmt.Sprint(o.result(t, "does not compile")["output_tail"]), "declared and not used: hash")

	f = newFixture(t, passingCheck)
	o = f.run(t, f.mutants(t, m), "--retain-runs", "all")
	require.Equal(t, 5, o.code, o.stdout+o.stderr)
	assert.Contains(t, o.retained(t), "does not compile")
}

// The real go tool's output, not a copy of it: a module whose mutants leave a variable unused
// (BUILD-FAILED), break the property a test pins (KILLED) and change nothing observable (SURVIVED).
func TestBuildFailedRealGo(t *testing.T) {
	if _, err := exec.LookPath("go"); err != nil {
		t.Skip("no go on PATH")
	}
	f := newFixture(t, "#!/bin/sh\ncd mod && go test ./...\n")
	mod := filepath.Join(f.tree, "mod")
	require.NoError(t, os.MkdirAll(mod, 0o755))
	for name, body := range map[string]string{
		"go.mod":    "module ex.com/p\n\ngo 1.21\n",
		"p.go":      "package p\n\nfunc F() int {\n\tx := 1\n\treturn x\n}\n",
		"p_test.go": "package p\n\nimport \"testing\"\n\nfunc TestF(t *testing.T) {\n\tif F() != 1 {\n\t\tt.Fatal(F())\n\t}\n}\n",
	} {
		require.NoError(t, os.WriteFile(filepath.Join(mod, name), []byte(body), 0o644))
	}
	o := f.run(t, f.mutants(t, []map[string]any{
		{"name": "unused", "file": "mod/p.go", "old": "return x", "new": "return 1"},
		{"name": "wrong", "file": "mod/p.go", "old": "x := 1", "new": "x := 2"},
		{"name": "same", "file": "mod/p.go", "old": "x := 1", "new": "x := 0 + 1"},
	}))
	require.Equal(t, 5, o.code, o.stdout+o.stderr)
	assert.Equal(t, "BUILD-FAILED", o.outcomes()["unused"])
	assert.Equal(t, "KILLED", o.outcomes()["wrong"])
	assert.Equal(t, "SURVIVED", o.outcomes()["same"])
	r := o.result(t, "unused")
	assert.Equal(t, buildFailedRe+`FAIL\tex.com/p [build failed]`, r["class_reason"])
	assert.Regexp(t, `^(\./)?p\.go:4:2: declared and not used: x$`, r["compile_error"])
}
