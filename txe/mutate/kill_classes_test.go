//go:build !windows

// Copyright (C) 2026 TXE
// SPDX-License-Identifier: GPL-3.0-or-later

package mutate_test

// TXE-9581: a kill caused by the harness, not by a test of the mutated property, is
// NON-DISCRIMINATING, a finding, and its run's directory is retained, even when the campaign
// exits 0. The design is TXE-9581-DESIGN.md beside this file. These tests use the fixture and
// fake docker of mutate_test.go: no container, no real mutant.

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// writeOutcomes is shell that writes the structured outcomes file the runner names in
// MUTATE_OUTCOMES (design step 4).
func writeOutcomes(tests string) string {
	return `printf '%s' '{"version":1,"tests":[` + tests + `]}' > "$MUTATE_OUTCOMES"`
}

const (
	subjectPassed = `{"id":"subject.Guard.test_guard","outcome":"passed"}`
	subjectFailed = `{"id":"subject.Guard.test_guard","outcome":"failed"}`
	subjectError  = `{"id":"subject.Guard.test_guard","outcome":"error"}`
	reapPassed    = `{"id":"suite.HarnessReap.test_reap","outcome":"passed"}`
	reapError     = `{"id":"suite.HarnessReap.test_reap","outcome":"error"}`
)

// outcomesCheck passes and reports two passing tests: a subject test and a harness test.
var outcomesCheck = "#!/bin/sh\n" + writeOutcomes(subjectPassed+","+reapPassed) + "\n: GUARD\nexit 0\n"

// harnessList declares the campaign's harness tests (design step 4, --harness-tests).
func (f fixture) harnessList(t *testing.T, ids ...string) string {
	t.Helper()
	p := filepath.Join(f.root, "harness-tests.json")
	raw := `["` + strings.Join(ids, `","`) + `"]`
	require.NoError(t, os.WriteFile(p, []byte(raw), 0o644))
	return p
}

func guardMutant(name, body string) map[string]any {
	return map[string]any{"name": name, "file": "check.sh", "old": ": GUARD", "new": body}
}

func (o outcome) result(t *testing.T, name string) map[string]any {
	t.Helper()
	results, _ := o.report["results"].([]any)
	for _, r := range results {
		if m := r.(map[string]any); m["name"] == name {
			return m
		}
	}
	require.Failf(t, "no result", "%s in %v", name, o.report["results"])
	return nil
}

func (o outcome) retained(t *testing.T) []map[string]any {
	t.Helper()
	list, ok := o.report["retained"].([]any)
	require.Truef(t, ok, "report has no retained list: %v", o.report["retained"])
	var out []map[string]any
	for _, r := range list {
		out = append(out, r.(map[string]any))
	}
	return out
}

// requireKept asserts the work directory is still on disk and stderr names it.
func (o outcome) requireKept(t *testing.T) string {
	t.Helper()
	work, _ := o.report["workdir"].(string)
	require.NotEmpty(t, work)
	assert.DirExists(t, work)
	assert.Contains(t, o.stderr, "work directory kept: "+work)
	return work
}

func idList(v any) []string {
	list, _ := v.([]any)
	var out []string
	for _, x := range list {
		out = append(out, fmt.Sprint(x))
	}
	return out
}

// Lane D r6.8: a harness ended by SIGTERM (143) or SIGHUP (129), or aborted (2), is not a kill.
// No --outcomes is needed: only declared kill exits (default 1) can kill.
func TestAbortedHarnessExitIsNotKill(t *testing.T) {
	for _, code := range []int{143, 129, 2} {
		t.Run(fmt.Sprint(code), func(t *testing.T) {
			f := newFixture(t, passingCheck)
			o := f.run(t, f.mutants(t, []map[string]any{guardMutant("aborted", fmt.Sprintf("exit %d", code))}))
			require.Equal(t, 5, o.code, o.stdout+o.stderr)
			assert.Equal(t, "NON-DISCRIMINATING", o.outcomes()["aborted"])
			assert.Contains(t, fmt.Sprint(o.result(t, "aborted")["class_reason"]), fmt.Sprintf("exit %d", code))
			assert.NotContains(t, o.stdout, "findings: 0")
			assert.Contains(t, o.stdout, "non-discriminating: 1")
			assert.Len(t, dockerRuns(t, f.log), 3, "baseline, the mutant, baseline after: no confirmation run")
			o.requireKept(t)
			kept := o.retained(t)
			require.Len(t, kept, 1)
			assert.Equal(t, "aborted", kept[0]["name"])
			assert.DirExists(t, fmt.Sprint(kept[0]["dir"]))
		})
	}
}

// A campaign may declare another kill exit.
func TestDeclaredKillExit(t *testing.T) {
	f := newFixture(t, passingCheck)
	o := f.run(t, f.mutants(t, []map[string]any{guardMutant("two", "exit 2")}), "--kill-exit", "1", "--kill-exit", "2")
	require.Equal(t, 0, o.code, o.stdout+o.stderr)
	assert.Equal(t, "KILLED", o.outcomes()["two"])
}

// B26's shape: the only failing test is a declared harness test. The run's forensic state (a
// file the run left in its own directory) survives.
func TestHarnessErrorOnlyIsNonDiscriminating(t *testing.T) {
	f := newFixture(t, outcomesCheck)
	m := guardMutant("B26-like", writeOutcomes(subjectPassed+","+reapError)+"; echo state > ../barrier.left; exit 1")
	o := f.run(t, f.mutants(t, []map[string]any{m}),
		"--outcomes", "--harness-tests", f.harnessList(t, "suite.HarnessReap.*"))
	require.Equal(t, 5, o.code, o.stdout+o.stderr)
	assert.Equal(t, "NON-DISCRIMINATING", o.outcomes()["B26-like"])
	r := o.result(t, "B26-like")
	assert.Equal(t, "harness error only", r["class_reason"])
	assert.Equal(t, []string{"suite.HarnessReap.test_reap"}, idList(r["harness_errors"]))
	assert.Empty(t, idList(r["subject_failures"]))
	assert.FileExists(t, fmt.Sprint(r["outcomes"]), "the outcomes copy outlives the run directory")
	assert.Contains(t, o.stdout, "mutants: 0/1 killed; non-discriminating: 1; harness errors: 1; findings: 1")
	assert.Contains(t, o.stderr, "FINDING: B26-like: NON-DISCRIMINATING")
	o.requireKept(t)
	kept := o.retained(t)
	require.Len(t, kept, 1)
	assert.Equal(t, "B26-like", kept[0]["name"])
	assert.FileExists(t, filepath.Join(fmt.Sprint(kept[0]["dir"]), "barrier.left"))
}

// An exception from harness code, reported by the harness itself as a tagged entry, needs no
// declared list.
func TestHarnessTaggedExceptionIsNonDiscriminating(t *testing.T) {
	f := newFixture(t, outcomesCheck)
	m := guardMutant("tagged", writeOutcomes(subjectPassed+`,{"id":"injector","outcome":"error","harness":true}`)+"; exit 1")
	o := f.run(t, f.mutants(t, []map[string]any{m}), "--outcomes")
	require.Equal(t, 5, o.code, o.stdout+o.stderr)
	assert.Equal(t, "NON-DISCRIMINATING", o.outcomes()["tagged"])
	assert.Equal(t, []string{"injector"}, idList(o.result(t, "tagged")["harness_errors"]))
}

// Not a blanket "any ERROR is a failure": a mutant that makes its subject raise is a real kill.
func TestSubjectErrorIsKill(t *testing.T) {
	f := newFixture(t, outcomesCheck)
	m := guardMutant("raises", writeOutcomes(subjectError+","+reapPassed)+"; exit 1")
	o := f.run(t, f.mutants(t, []map[string]any{m}),
		"--outcomes", "--harness-tests", f.harnessList(t, "suite.HarnessReap.*"))
	require.Equal(t, 0, o.code, o.stdout+o.stderr)
	assert.Equal(t, "KILLED", o.outcomes()["raises"])
	assert.Equal(t, []string{"subject.Guard.test_guard"}, idList(o.result(t, "raises")["subject_failures"]))
	assert.Contains(t, o.stdout, "mutants: 1/1 killed; non-discriminating: 0; harness errors: 0; findings: 0")
	work, _ := o.report["workdir"].(string)
	require.NotEmpty(t, work)
	assert.NoDirExists(t, work, "a clean campaign still removes its work directory")
}

// A real kill beside a harness error is KILLED and no finding (exit 0), but its evidence is
// retained and the path reported.
func TestHarnessErrorBesideKillRetainedOnExitZero(t *testing.T) {
	f := newFixture(t, outcomesCheck)
	m := guardMutant("both", writeOutcomes(subjectFailed+","+reapError)+"; exit 1")
	o := f.run(t, f.mutants(t, []map[string]any{m}),
		"--outcomes", "--harness-tests", f.harnessList(t, "suite.HarnessReap.*"))
	require.Equal(t, 0, o.code, o.stdout+o.stderr)
	assert.Equal(t, "KILLED", o.outcomes()["both"])
	assert.Equal(t, []string{"suite.HarnessReap.test_reap"}, idList(o.result(t, "both")["harness_errors"]))
	assert.Contains(t, o.stdout, "harness errors: 1; findings: 0")
	o.requireKept(t)
	kept := o.retained(t)
	require.NotEmpty(t, kept)
	for _, k := range kept {
		assert.DirExists(t, fmt.Sprint(k["dir"]))
		assert.Contains(t, o.stderr, fmt.Sprintf("retained: %s: %s", k["name"], k["dir"]))
	}
}

// A declared kill exit with no outcomes, or a torn file, is not a kill.
func TestMissingOutcomesIsNonDiscriminating(t *testing.T) {
	cases := map[string]string{
		"missing": `rm -f "$MUTATE_OUTCOMES"; exit 1`,
		"torn":    `printf '{"version":1,"tests":[' > "$MUTATE_OUTCOMES"; exit 1`,
		"schema":  `printf '{"version":1,"tests":[{"id":"x","outcome":"crashed"}]}' > "$MUTATE_OUTCOMES"; exit 1`,
	}
	for name, body := range cases {
		t.Run(name, func(t *testing.T) {
			f := newFixture(t, outcomesCheck)
			o := f.run(t, f.mutants(t, []map[string]any{guardMutant(name, body)}), "--outcomes")
			require.Equal(t, 5, o.code, o.stdout+o.stderr)
			assert.Equal(t, "NON-DISCRIMINATING", o.outcomes()[name])
			assert.Equal(t, "no structured outcomes", o.result(t, name)["class_reason"])
		})
	}
}

// A kill exit whose outcomes show no failing test at all is not a kill either.
func TestKillExitWithNoFailingTest(t *testing.T) {
	f := newFixture(t, outcomesCheck)
	o := f.run(t, f.mutants(t, []map[string]any{guardMutant("quiet", "exit 1")}), "--outcomes")
	require.Equal(t, 5, o.code, o.stdout+o.stderr)
	assert.Equal(t, "NON-DISCRIMINATING", o.outcomes()["quiet"])
	assert.Equal(t, "no failing test", o.result(t, "quiet")["class_reason"])
}

// A confirmation run that is not a discriminating kill does not confirm one.
func TestConfirmationMustAlsoDiscriminate(t *testing.T) {
	f := newFixture(t, outcomesCheck)
	flag := filepath.Join(f.root, "first-run-done")
	body := fmt.Sprintf(`if [ -e %q ]; then %s; else touch %q; %s; fi; exit 1`,
		flag, writeOutcomes(subjectPassed+","+reapError), flag, writeOutcomes(subjectFailed+","+reapPassed))
	o := f.run(t, f.mutants(t, []map[string]any{guardMutant("second-is-harness", body)}),
		"--outcomes", "--harness-tests", f.harnessList(t, "suite.HarnessReap.*"))
	require.Equal(t, 5, o.code, o.stdout+o.stderr)
	assert.Equal(t, "NON-DISCRIMINATING", o.outcomes()["second-is-harness"])
}

// A campaign whose harness does not report is stopped at the baseline, before any mutant.
func TestBaselineWithoutOutcomesStops(t *testing.T) {
	f := newFixture(t, passingCheck)
	o := f.run(t, f.mutants(t, []map[string]any{guardMutant("m", "exit 1")}), "--outcomes")
	require.Equal(t, 4, o.code, o.stdout+o.stderr)
	assert.Contains(t, o.stderr, "the baseline wrote no structured outcomes")
	assert.NotContains(t, o.outcomes(), "m")
}

// Retention is bounded by count, and the bound stops the campaign instead of deleting evidence.
func TestRetentionIsBounded(t *testing.T) {
	f := newFixture(t, passingCheck)
	o := f.run(t, f.mutants(t, []map[string]any{guardMutant("m1", "exit 143"), guardMutant("m2", "exit 143")}),
		"--max-retained-runs", "1")
	require.Equal(t, 6, o.code, o.stdout+o.stderr)
	assert.Contains(t, fmt.Sprint(o.report["stopped"]), "--max-retained-runs")
	assert.NotContains(t, o.outcomes(), "m2", "no run starts once the bound is reached")
	kept := o.retained(t)
	require.Len(t, kept, 1)
	assert.DirExists(t, fmt.Sprint(kept[0]["dir"]))
}

// Retention is bounded by size too: the existing work-directory bound counts retained runs, and
// stops the campaign rather than trimming them.
func TestRetainedRunsCountAgainstWorkBound(t *testing.T) {
	f := newFixture(t, passingCheck)
	require.NoError(t, os.WriteFile(filepath.Join(f.tree, "pad.bin"), make([]byte, 2<<20), 0o644))
	// pristine 2 MiB + one live copy 2 MiB fits 6 MiB; pristine + one retained + one live does not.
	o := f.run(t, f.mutants(t, []map[string]any{guardMutant("m1", "exit 143"), guardMutant("m2", "exit 143")}),
		"--max-work-mib", "6", "--no-warm-gocache")
	require.Equal(t, 6, o.code, o.stdout+o.stderr)
	assert.NotContains(t, o.outcomes(), "m2")
	kept := o.retained(t)
	require.Len(t, kept, 1)
	assert.DirExists(t, fmt.Sprint(kept[0]["dir"]))
}

// The opt-in wider policy keeps every mutant run, under the same bounds.
func TestRetainAllKeepsEveryMutantRun(t *testing.T) {
	f := newFixture(t, passingCheck)
	o := f.run(t, f.mutants(t, []map[string]any{guardMutant("m1", "exit 1"), guardMutant("m2", "exit 1")}),
		"--retain-runs", "all")
	require.Equal(t, 0, o.code, o.stdout+o.stderr)
	o.requireKept(t)
	names := map[string]bool{}
	for _, k := range o.retained(t) {
		names[fmt.Sprint(k["name"])] = true
		assert.DirExists(t, fmt.Sprint(k["dir"]))
	}
	assert.True(t, names["m1"] && names["m2"], "%v", names)
}
