//go:build !windows

// Copyright (C) 2026 TXE
// SPDX-License-Identifier: GPL-3.0-or-later

package mutate_test

// TXE-9581: a kill caused by the harness, not by a test of the mutated property, is a finding,
// and the evidence of every flagged run is retained, even when the campaign exits 0. The design
// is TXE-9581-DESIGN.md beside this file.
//
// These tests run the real, unmodified runner against the fake docker of mutate_test.go: no
// container starts. The "mutants" edit only the fixture's check.sh under t.TempDir(), which the
// fake docker runs, uncontained, wherever the test runs, with the run's own directory standing in
// for /work. No runner or operational code is mutated. Fixture commands write only inside their
// t.TempDir(); they read host tools and /dev/zero. Root classifies the uncontained execution as
// executable fixture mutation: run this file only inside the sandbox launcher's --diagnostic mode
// (TXE-9581-DESIGN.md, Tests).
//
// Red before the implementation (red run 2, at 7bcab942): TestAbortedHarnessExitIsNotKill
// (classification: the runner said KILLED) and TestFlaggedRunDirectoryIsKept (retention: the run's
// directory was deleted) failed on behaviour. Every other test failed first on a flag or a report
// field the runner did not have (interface red): acceptance coverage, not evidence of the defect.

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// writeOutcomes is shell that writes a complete outcomes file where the runner names it.
func writeOutcomes(tests string) string {
	return `printf '%s' '{"version":1,"complete":true,"tests":[` + tests + `]}' > "$MUTATE_OUTCOMES"`
}

const (
	subjectID     = "subject.Guard.test_guard"
	reapID        = "suite.HarnessReap.test_reap"
	subjectPassed = `{"id":"subject.Guard.test_guard","outcome":"passed"}`
	subjectFailed = `{"id":"subject.Guard.test_guard","outcome":"failed"}`
	subjectError  = `{"id":"subject.Guard.test_guard","outcome":"error"}`
	reapPassed    = `{"id":"suite.HarnessReap.test_reap","outcome":"passed"}`
	reapError     = `{"id":"suite.HarnessReap.test_reap","outcome":"error"}`
)

// checkWith passes with the given outcome entries.
func checkWith(tests string) string {
	return "#!/bin/sh\n" + writeOutcomes(tests) + "\n: GUARD\nexit 0\n"
}

// outcomesCheck passes and reports the whole expected selection as passed.
var outcomesCheck = checkWith(subjectPassed + "," + reapPassed)

func (f fixture) idList(t *testing.T, name string, ids ...string) string {
	t.Helper()
	raw, err := json.Marshal(ids)
	require.NoError(t, err)
	p := filepath.Join(f.root, name)
	require.NoError(t, os.WriteFile(p, raw, 0o644))
	return p
}

// outcomesArgs turns on structured outcomes with the fixture's selection and harness list.
func (f fixture) outcomesArgs(t *testing.T) []string {
	t.Helper()
	return []string{"--outcomes", "--outcomes-adapter", "unittest",
		"--expect-tests", f.idList(t, "expect-tests.json", subjectID, reapID),
		"--harness-tests", f.idList(t, "harness-tests.json", reapID)}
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

// retained maps each retained run's name to its entry, after checking that the run's directory,
// its log and (when it has one) its outcomes copy are all still on disk.
func (o outcome) retained(t *testing.T) map[string]map[string]any {
	t.Helper()
	list, ok := o.report["retained"].([]any)
	require.Truef(t, ok, "report has no retained list: %v", o.report["retained"])
	out := map[string]map[string]any{}
	for _, r := range list {
		m := r.(map[string]any)
		name := fmt.Sprint(m["name"])
		assert.DirExists(t, fmt.Sprint(m["dir"]), name)
		assert.FileExists(t, fmt.Sprint(m["log"]), name)
		if p, _ := m["outcomes"].(string); p != "" {
			assert.FileExists(t, p, name)
		}
		assert.Contains(t, o.stderr, fmt.Sprintf("retained: %s: %s", name, m["dir"]))
		out[name] = m
	}
	return out
}

// requireKept asserts the work directory is still on disk and stderr names it.
func (o outcome) requireKept(t *testing.T) {
	t.Helper()
	work, _ := o.report["workdir"].(string)
	require.NotEmpty(t, work)
	assert.DirExists(t, work)
	assert.Contains(t, o.stderr, "work directory kept: "+work)
}

func ids(v any) []string {
	list, _ := v.([]any)
	var out []string
	for _, x := range list {
		out = append(out, fmt.Sprint(x))
	}
	return out
}

// noDockerCall asserts the runner called docker not at all, not even to inspect: the refusal came
// in argument validation, before any preflight or seed (Codex r5, P3). The fake docker logs every
// call, so its log is absent or empty, whatever --no-seed says.
func noDockerCall(t *testing.T, log string) {
	t.Helper()
	raw, err := os.ReadFile(log)
	if os.IsNotExist(err) {
		return
	}
	require.NoError(t, err)
	assert.Empty(t, strings.TrimSpace(string(raw)), "refused before any docker call")
}

func reason(t *testing.T, o outcome, name string) string {
	t.Helper()
	return fmt.Sprint(o.result(t, name)["class_reason"])
}

// invokeWithin runs the runner like fixture.invoke, under an external deadline: a run that would
// block (on a FIFO, say) fails the test instead of hanging the package.
func (f fixture) invokeWithin(t *testing.T, limit time.Duration, mutants string, extra ...string) outcome {
	t.Helper()
	report := filepath.Join(f.root, "report.json")
	_ = os.Remove(report)
	args := []string{"-I", "-B", script(t, "mutate-sandboxed.py"), "--mutants", mutants, "--tree", f.tree,
		"--shared-modcache", f.modcache, "--shared-gocache", f.gocache, "--workdir-root", f.workRoot,
		"--docker", f.docker, "--no-seed", "--report", report, "--timeout", "60", "--image", "fixture-image"}
	args = append(append(args, extra...), "--", "sh", "check.sh")
	ctx, cancel := context.WithTimeout(context.Background(), limit)
	defer cancel()
	cmd := exec.CommandContext(ctx, python(t), args...)
	var out, errb bytes.Buffer
	cmd.Stdout, cmd.Stderr = &out, &errb
	err := cmd.Run()
	require.NoErrorf(t, ctx.Err(), "the runner did not finish within %s: %s", limit, errb.String())
	o := outcome{stdout: out.String(), stderr: errb.String()}
	if ee, ok := err.(*exec.ExitError); ok {
		o.code = ee.ExitCode()
	} else {
		require.NoError(t, err)
	}
	if raw, err := os.ReadFile(report); err == nil {
		require.NoError(t, json.Unmarshal(raw, &o.report))
	}
	return o
}

// Lane D r6.8: a harness ended by SIGTERM (143) or SIGHUP (129), or aborted (2), is not a kill.
// No --outcomes is needed: only a declared kill exit (default 1) can kill. BEHAVIOURAL red.
func TestAbortedHarnessExitIsNotKill(t *testing.T) {
	for _, code := range []int{143, 129, 2} {
		t.Run(fmt.Sprint(code), func(t *testing.T) {
			f := newFixture(t, passingCheck)
			o := f.run(t, f.mutants(t, []map[string]any{guardMutant("aborted", fmt.Sprintf("exit %d", code))}))
			require.Equal(t, 5, o.code, o.stdout+o.stderr)
			assert.Equal(t, "NON-DISCRIMINATING", o.outcomes()["aborted"])
			assert.Contains(t, reason(t, o, "aborted"), fmt.Sprintf("exit %d", code))
			assert.NotContains(t, o.stdout, "findings: 0")
			assert.Contains(t, o.stdout, "mutants: 0/1 killed; build-failed: 0; non-discriminating: 1; harness errors: 0; findings: 1")
			assert.Len(t, dockerRuns(t, f.log), 3, "baseline, the mutant, baseline after: a finding is not re-run")
			o.requireKept(t)
			kept := o.retained(t)
			assert.Len(t, kept, 1)
			assert.Contains(t, kept, "aborted")
		})
	}
}

// The flagged run's own directory, with the state it left there, survives the campaign. It uses
// no new flag, and it asserts on the result's "dir" (a field results already carry) BEFORE the
// exit code. BEHAVIOURAL red on retention: today discard() deletes the directory and the work
// directory is removed on exit 0.
func TestFlaggedRunDirectoryIsKept(t *testing.T) {
	f := newFixture(t, passingCheck)
	o := f.run(t, f.mutants(t, []map[string]any{guardMutant("aborted", "echo state > ../barrier.left; exit 143")}))
	dir := fmt.Sprint(o.result(t, "aborted")["dir"])
	assert.FileExists(t, filepath.Join(dir, "barrier.left"), "the run's own directory and its state are kept")
	work, _ := o.report["workdir"].(string)
	assert.DirExists(t, work)
	assert.Equal(t, 5, o.code, o.stdout+o.stderr)
}

// Reserved codes can never be declared kills: 0, docker's 125 to 127, and 128 to 255.
func TestKillExitRefusesReservedCodes(t *testing.T) {
	for _, code := range []string{"0", "125", "126", "127", "128", "129", "137", "143", "255", "256", "-1"} {
		t.Run(code, func(t *testing.T) {
			f := newFixture(t, passingCheck)
			o := f.run(t, f.mutants(t, []map[string]any{guardMutant("m", "exit 1")}), "--kill-exit", code)
			require.Equal(t, 2, o.code, o.stdout+o.stderr)
			assert.Contains(t, o.stderr, "--kill-exit "+code+" is reserved")
			noDockerCall(t, f.log)
		})
	}
}

// A campaign may declare another kill exit; an undeclared one is still not a kill.
func TestDeclaredKillExit(t *testing.T) {
	f := newFixture(t, passingCheck)
	o := f.run(t, f.mutants(t, []map[string]any{guardMutant("two", "exit 2"), guardMutant("three", "exit 3")}),
		"--kill-exit", "1", "--kill-exit", "2")
	require.Equal(t, 5, o.code, o.stdout+o.stderr)
	assert.Equal(t, "KILLED", o.outcomes()["two"])
	assert.Equal(t, "NON-DISCRIMINATING", o.outcomes()["three"])
	assert.Contains(t, o.stdout, "kill exits: {1, 2}")
}

// B26's shape: the only failing test is a declared harness test. The run's forensic state (a
// file the run left in its own directory) and its outcomes copy survive.
func TestHarnessErrorOnlyIsNonDiscriminating(t *testing.T) {
	f := newFixture(t, outcomesCheck)
	m := guardMutant("B26-like", writeOutcomes(subjectPassed+","+reapError)+"; echo state > ../barrier.left; exit 1")
	o := f.run(t, f.mutants(t, []map[string]any{m}), f.outcomesArgs(t)...)
	require.Equal(t, 5, o.code, o.stdout+o.stderr)
	assert.Equal(t, "NON-DISCRIMINATING", o.outcomes()["B26-like"])
	r := o.result(t, "B26-like")
	assert.Equal(t, "harness error only", r["class_reason"])
	assert.Equal(t, []string{reapID}, ids(r["harness_errors"]))
	assert.Empty(t, ids(r["subject_failures"]))
	assert.Contains(t, o.stdout, "mutants: 0/1 killed; build-failed: 0; non-discriminating: 1; harness errors: 1; findings: 1")
	assert.Contains(t, o.stderr, "FINDING: B26-like: NON-DISCRIMINATING")
	assert.Len(t, dockerRuns(t, f.log), 3, "a finding is not re-run")
	o.requireKept(t)
	kept := o.retained(t)
	require.Contains(t, kept, "B26-like")
	assert.FileExists(t, filepath.Join(fmt.Sprint(kept["B26-like"]["dir"]), "barrier.left"))
	copied, err := os.ReadFile(fmt.Sprint(kept["B26-like"]["outcomes"]))
	require.NoError(t, err)
	assert.Contains(t, string(copied), reapError, "the copy holds the bytes the run wrote")
}

// An exception from harness code, reported by the harness itself as a tagged entry, needs no
// listed id.
func TestHarnessTaggedExceptionIsNonDiscriminating(t *testing.T) {
	f := newFixture(t, outcomesCheck)
	tagged := `{"id":"suite.HarnessReap.test_reap","outcome":"error","harness":true}`
	m := guardMutant("tagged", writeOutcomes(subjectPassed+","+tagged)+"; exit 1")
	args := []string{"--outcomes", "--outcomes-adapter", "unittest", "--expect-tests", f.idList(t, "expect-tests.json", subjectID, reapID)}
	o := f.run(t, f.mutants(t, []map[string]any{m}), args...)
	require.Equal(t, 5, o.code, o.stdout+o.stderr)
	assert.Equal(t, "NON-DISCRIMINATING", o.outcomes()["tagged"])
	assert.Equal(t, []string{reapID}, ids(o.result(t, "tagged")["harness_errors"]))
}

// Not a blanket "any ERROR is a failure": a mutant that makes its subject raise is a real kill,
// and a clean campaign still removes its work directory.
func TestSubjectErrorIsKill(t *testing.T) {
	f := newFixture(t, outcomesCheck)
	m := guardMutant("raises", writeOutcomes(subjectError+","+reapPassed)+"; exit 1")
	o := f.run(t, f.mutants(t, []map[string]any{m}), f.outcomesArgs(t)...)
	require.Equal(t, 0, o.code, o.stdout+o.stderr)
	assert.Equal(t, "KILLED", o.outcomes()["raises"])
	assert.Equal(t, []string{subjectID}, ids(o.result(t, "raises")["subject_failures"]))
	assert.Contains(t, o.stdout, "mutants: 1/1 killed; build-failed: 0; non-discriminating: 0; harness errors: 0; findings: 0")
	work, _ := o.report["workdir"].(string)
	require.NotEmpty(t, work)
	assert.NoDirExists(t, work)
}

// Root, condition 3: a real kill beside a harness error is a FINDING by default; the subject kill
// is recorded separately, and the evidence is retained.
func TestHarnessErrorBesideKillIsFinding(t *testing.T) {
	f := newFixture(t, outcomesCheck)
	m := guardMutant("both", writeOutcomes(subjectFailed+","+reapError)+"; exit 1")
	o := f.run(t, f.mutants(t, []map[string]any{m}), f.outcomesArgs(t)...)
	require.Equal(t, 5, o.code, o.stdout+o.stderr)
	assert.Equal(t, "HARNESS-ERROR", o.outcomes()["both"])
	r := o.result(t, "both")
	assert.Equal(t, true, r["subject_kill"])
	assert.Equal(t, []string{subjectID}, ids(r["subject_failures"]))
	assert.Equal(t, []string{reapID}, ids(r["harness_errors"]))
	assert.Contains(t, o.stdout, "mutants: 0/1 killed; build-failed: 0; non-discriminating: 0; harness errors: 1; findings: 1")
	assert.NotContains(t, o.stdout, "findings: 0")
	o.requireKept(t)
	assert.Contains(t, o.retained(t), "both")
}

// Outcomes are an untrusted self-report: anything malformed, missing, unfinished or over a bound
// fails closed, and is never taken as a kill.
func TestInvalidOutcomesFailClosed(t *testing.T) {
	many := `awk 'BEGIN { printf "{\"version\":1,\"complete\":true,\"tests\":["; ` +
		`for (i = 0; i <= 100000; i++) printf "%s{\"id\":\"t%d\",\"outcome\":\"failed\"}", (i ? "," : ""), i; ` +
		`printf "]}" }' > "$MUTATE_OUTCOMES"`
	cases := map[string]struct{ body, want string }{
		"missing":      {`rm -f "$MUTATE_OUTCOMES"`, "missing"},
		"torn":         {`printf '{"version":1,"complete":true,"tests":[' > "$MUTATE_OUTCOMES"`, "not JSON"},
		"unfinished":   {`printf '{"version":1,"complete":false,"tests":[` + subjectFailed + `]}' > "$MUTATE_OUTCOMES"`, "complete"},
		"bad outcome":  {writeOutcomes(`{"id":"subject.Guard.test_guard","outcome":"crashed"}`), "outcome"},
		"duplicate id": {writeOutcomes(subjectFailed + "," + subjectFailed), "duplicate id"},
		"extra key":    {writeOutcomes(`{"id":"subject.Guard.test_guard","outcome":"failed","by":"me"}`), "unexpected key"},
		"dup json key": {writeOutcomes(`{"id":"subject.Guard.test_guard","outcome":"passed","outcome":"failed"}`), "duplicate key"},
		"unknown id":   {writeOutcomes(`{"id":"subject.Other.test_x","outcome":"failed"}`), "not in the expected selection"},
		"control char": {writeOutcomes(`{"id":"subject.Guard.test_guard\u0007","outcome":"failed"}`), "id"},
		"over size":    {`head -c 4194305 /dev/zero > "$MUTATE_OUTCOMES"`, "over 4194304 bytes"},
		"over entries": {many, "over 100000 entries"},
		// Codex #334 P2: nesting far below the byte cap must be invalid outcomes, never an unexpected
		// error that ends the campaign. A linear scan refuses it before decoding, on every Python:
		// 3.13's decoder raised RecursionError; CI's newer python3 decoded it, and repr() of it overflowed.
		"deep nesting": {`awk 'BEGIN { for (i = 0; i < 100000; i++) printf "["; for (i = 0; i < 100000; i++) printf "]" }' > "$MUTATE_OUTCOMES"`,
			"nested too deeply"},
		"nested in an entry": {`printf '{"version":1,"complete":true,"tests":[[[[[[[[[[[[[[[[[1]]]]]]]]]]]]]]]]]}' > "$MUTATE_OUTCOMES"`,
			"nested too deeply"},
		"shallow nesting in an entry": {`printf '{"version":1,"complete":true,"tests":[[[[[[1]]]]]]}' > "$MUTATE_OUTCOMES"`,
			"entry 0 is not an object"},
		"wrong version": {`printf '{"version":2,"complete":true,"tests":[` + subjectFailed + `]}' > "$MUTATE_OUTCOMES"`,
			"version"},
	}
	for name, c := range cases {
		t.Run(name, func(t *testing.T) {
			f := newFixture(t, outcomesCheck)
			o := f.run(t, f.mutants(t, []map[string]any{guardMutant("m", c.body+"; exit 1")}), f.outcomesArgs(t)...)
			require.Equal(t, 5, o.code, o.stdout+o.stderr)
			assert.Equal(t, "NON-DISCRIMINATING", o.outcomes()["m"])
			got := reason(t, o, "m")
			assert.True(t, strings.HasPrefix(got, "invalid outcomes"), got)
			assert.Contains(t, got, c.want)
			assert.Contains(t, o.retained(t), "m")
		})
	}
}

// Codex P1: the outcomes path is opened without blocking and never followed. A FIFO, a symlink to
// a forged file, a hard link and a directory are each refused (fail closed) and the runner ends
// within an external deadline.
func TestSpecialOutcomesFilesRefused(t *testing.T) {
	forged := `printf '%s' '{"version":1,"complete":true,"tests":[` + subjectFailed + "," + reapPassed + `]}' > ../forged.json; `
	cases := map[string]struct{ body, want string }{
		"fifo":      {`rm -f "$MUTATE_OUTCOMES"; mkfifo "$MUTATE_OUTCOMES"`, "not a regular file"},
		"symlink":   {forged + `rm -f "$MUTATE_OUTCOMES"; ln -s forged.json "$MUTATE_OUTCOMES"`, "link"},
		"hard link": {forged + `rm -f "$MUTATE_OUTCOMES"; ln ../forged.json "$MUTATE_OUTCOMES"`, "link"},
		"directory": {`rm -f "$MUTATE_OUTCOMES"; mkdir "$MUTATE_OUTCOMES"`, "not a regular file"},
	}
	for name, c := range cases {
		t.Run(name, func(t *testing.T) {
			f := newFixture(t, outcomesCheck)
			o := f.invokeWithin(t, 120*time.Second, f.mutants(t, []map[string]any{guardMutant("m", c.body+"; exit 1")}),
				f.outcomesArgs(t)...)
			require.Equal(t, 5, o.code, o.stdout+o.stderr)
			assert.Equal(t, "NON-DISCRIMINATING", o.outcomes()["m"], "a forged file reached through a link is never read")
			got := reason(t, o, "m")
			assert.True(t, strings.HasPrefix(got, "invalid outcomes"), got)
			assert.Contains(t, got, c.want)
			assert.Contains(t, o.retained(t), "m")
		})
	}
}

// Exit 0 with a failing test, or with an expected test missing, is a contradiction or an
// incomplete selection: never a clean survivor.
func TestSurvivorMustBeCompleteAndConsistent(t *testing.T) {
	cases := map[string]struct{ body, want string }{
		"failing test":  {writeOutcomes(subjectFailed + "," + reapPassed), "contradictory"},
		"missing test":  {writeOutcomes(reapPassed), "incomplete selection"},
		"harness error": {writeOutcomes(subjectPassed + "," + reapError), "contradictory"},
	}
	for name, c := range cases {
		t.Run(name, func(t *testing.T) {
			f := newFixture(t, outcomesCheck)
			o := f.run(t, f.mutants(t, []map[string]any{guardMutant("m", c.body+"; exit 0")}), f.outcomesArgs(t)...)
			require.Equal(t, 5, o.code, o.stdout+o.stderr)
			assert.Equal(t, "INCOMPLETE", o.outcomes()["m"])
			assert.Contains(t, reason(t, o, "m"), c.want)
			assert.Contains(t, o.retained(t), "m")
		})
	}
}

// A kill exit whose outcomes show no failing test at all is not a kill either.
func TestKillExitWithNoFailingTest(t *testing.T) {
	f := newFixture(t, outcomesCheck)
	o := f.run(t, f.mutants(t, []map[string]any{guardMutant("quiet", "exit 1")}), f.outcomesArgs(t)...)
	require.Equal(t, 5, o.code, o.stdout+o.stderr)
	assert.Equal(t, "NON-DISCRIMINATING", o.outcomes()["quiet"])
	assert.Equal(t, "no failing test", reason(t, o, "quiet"))
}

// A confirmation that is not a discriminating kill does not confirm one, and BOTH runs of the
// mutant are retained with their outcomes copies (Codex P2).
func TestConfirmationMustAlsoDiscriminate(t *testing.T) {
	f := newFixture(t, outcomesCheck)
	flag := filepath.Join(f.root, "first-run-done")
	body := fmt.Sprintf(`if [ -e %q ]; then %s; else touch %q; %s; fi; echo run > ../evidence.left; exit 1`,
		flag, writeOutcomes(subjectPassed+","+reapError), flag, writeOutcomes(subjectFailed+","+reapPassed))
	o := f.run(t, f.mutants(t, []map[string]any{guardMutant("second-is-harness", body)}), f.outcomesArgs(t)...)
	require.Equal(t, 5, o.code, o.stdout+o.stderr)
	assert.Equal(t, "NON-DISCRIMINATING", o.outcomes()["second-is-harness"])
	assert.Equal(t, "harness error only", o.result(t, "second-is-harness")["confirm"].(map[string]any)["class_reason"])
	o.requireKept(t)
	kept := o.retained(t)
	for _, name := range []string{"second-is-harness", "second-is-harness (again)"} {
		require.Contains(t, kept, name)
		assert.FileExists(t, filepath.Join(fmt.Sprint(kept[name]["dir"]), "evidence.left"), name)
		assert.NotEmpty(t, kept[name]["outcomes"], name)
	}
}

// Root, condition 4: with --outcomes a baseline is clean only with exit 0, a complete file, the
// exact expected selection, and every test passed. Each case stops before any mutant (exit 4).
func TestBaselineMustBeCleanAndComplete(t *testing.T) {
	cases := map[string]struct{ check, want string }{
		"no outcomes":     {passingCheck, "the baseline wrote no structured outcomes"},
		"harness error":   {checkWith(subjectPassed + "," + reapError), "harness error"},
		"failed test":     {checkWith(subjectFailed + "," + reapPassed), "failed"},
		"skipped test":    {checkWith(`{"id":"subject.Guard.test_guard","outcome":"skipped"}` + "," + reapPassed), "skipped"},
		"missing test":    {checkWith(subjectPassed), "missing"},
		"extra test":      {checkWith(subjectPassed + "," + reapPassed + `,{"id":"subject.Other.test_x","outcome":"passed"}`), "not in the expected selection"},
		"unfinished file": {"#!/bin/sh\nprintf '{\"version\":1,\"complete\":false,\"tests\":[" + subjectPassed + "," + reapPassed + "]}' > \"$MUTATE_OUTCOMES\"\n: GUARD\nexit 0\n", "complete"},
	}
	for name, c := range cases {
		t.Run(name, func(t *testing.T) {
			f := newFixture(t, c.check)
			o := f.run(t, f.mutants(t, []map[string]any{guardMutant("m", "exit 1")}), f.outcomesArgs(t)...)
			require.Equal(t, 4, o.code, o.stdout+o.stderr)
			assert.Contains(t, o.stderr, "the baseline")
			assert.Contains(t, o.stderr, c.want)
			assert.NotContains(t, o.outcomes(), "m")
		})
	}
}

// Harness ids match exactly: no prefix or pattern, and every listed id must be in the selection.
func TestHarnessIdsMatchExactly(t *testing.T) {
	near := "suite.HarnessReap.test_reap_more" // a subject test whose id extends a harness id
	nearError := `{"id":"suite.HarnessReap.test_reap_more","outcome":"error"}`
	nearPassed := `{"id":"suite.HarnessReap.test_reap_more","outcome":"passed"}`
	t.Run("prefix is not a match", func(t *testing.T) {
		f := newFixture(t, checkWith(subjectPassed+","+reapPassed+","+nearPassed))
		m := guardMutant("near", writeOutcomes(subjectPassed+","+reapPassed+","+nearError)+"; exit 1")
		o := f.run(t, f.mutants(t, []map[string]any{m}), "--outcomes", "--outcomes-adapter", "unittest",
			"--expect-tests", f.idList(t, "expect-tests.json", subjectID, reapID, near),
			"--harness-tests", f.idList(t, "harness-tests.json", reapID))
		require.Equal(t, 0, o.code, o.stdout+o.stderr)
		assert.Equal(t, "KILLED", o.outcomes()["near"])
	})
	t.Run("pattern refused", func(t *testing.T) {
		f := newFixture(t, outcomesCheck)
		o := f.run(t, f.mutants(t, []map[string]any{guardMutant("m", "exit 1")}), "--outcomes", "--outcomes-adapter", "unittest",
			"--expect-tests", f.idList(t, "expect-tests.json", subjectID, reapID),
			"--harness-tests", f.idList(t, "harness-tests.json", "suite.HarnessReap.*"))
		require.Equal(t, 2, o.code, o.stdout+o.stderr)
		assert.Contains(t, o.stderr, "not in the expected selection")
		noDockerCall(t, f.log)
	})
	// Codex #334 P2: a selection nested past the decoder's recursion is refused in argument
	// validation with its reason, never a traceback.
	t.Run("deeply nested selection refused", func(t *testing.T) {
		f := newFixture(t, outcomesCheck)
		deep := filepath.Join(f.root, "deep.json")
		require.NoError(t, os.WriteFile(deep, []byte(strings.Repeat("[", 100000)+strings.Repeat("]", 100000)), 0o644))
		o := f.run(t, f.mutants(t, []map[string]any{guardMutant("m", "exit 1")}), "--outcomes", "--outcomes-adapter", "unittest",
			"--expect-tests", deep)
		require.Equal(t, 2, o.code, o.stdout+o.stderr)
		assert.Contains(t, o.stderr, "nested too deeply")
		assert.NotContains(t, o.stderr, "Traceback")
		noDockerCall(t, f.log)
	})
	// An id that is a nested value within the depth bound is named in a bounded form: the message
	// recurses through it only to a fixed bound (reprlib), and a long one is cut.
	t.Run("nested id named boundedly", func(t *testing.T) {
		f := newFixture(t, outcomesCheck)
		bad := filepath.Join(f.root, "bad.json")
		long := strings.Repeat("x", 5000)
		require.NoError(t, os.WriteFile(bad, []byte(`[[[[[[["`+long+`"]]]]]]]`), 0o644))
		o := f.run(t, f.mutants(t, []map[string]any{guardMutant("m", "exit 1")}), "--outcomes", "--outcomes-adapter", "unittest",
			"--expect-tests", bad)
		require.Equal(t, 2, o.code, o.stdout+o.stderr)
		assert.Contains(t, o.stderr, "is not 1 to 512 printable ASCII characters")
		assert.NotContains(t, o.stderr, long, "an untrusted value is never printed whole")
		assert.NotContains(t, o.stderr, "Traceback")
		noDockerCall(t, f.log)
	})
	t.Run("outcomes need a selection", func(t *testing.T) {
		f := newFixture(t, outcomesCheck)
		o := f.run(t, f.mutants(t, []map[string]any{guardMutant("m", "exit 1")}), "--outcomes", "--outcomes-adapter", "unittest")
		require.Equal(t, 2, o.code, o.stdout+o.stderr)
		assert.Contains(t, o.stderr, "--expect-tests")
	})
}

// Structured outcomes need a declared, supported reporter adapter (Codex r4, P2). An undeclared
// or unsupported one (Go among them) is refused before any docker run, with no autodetection;
// a supported one is recorded in the report.
func TestOutcomesAdapterMustBeSupported(t *testing.T) {
	selection := func(f fixture, t *testing.T) []string {
		return []string{"--expect-tests", f.idList(t, "expect-tests.json", subjectID, reapID),
			"--harness-tests", f.idList(t, "harness-tests.json", reapID)}
	}
	for _, c := range []struct {
		name, want string
		adapter    []string
	}{
		{"undeclared", "--outcomes needs --outcomes-adapter (unittest or pytest)", nil},
		{"go", "--outcomes-adapter go is not supported (unittest or pytest)", []string{"--outcomes-adapter", "go"}},
		{"empty", "--outcomes-adapter  is not supported (unittest or pytest)", []string{"--outcomes-adapter", ""}},
		{"case", "--outcomes-adapter Unittest is not supported (unittest or pytest)", []string{"--outcomes-adapter", "Unittest"}},
	} {
		t.Run(c.name, func(t *testing.T) {
			f := newFixture(t, outcomesCheck)
			args := append(append([]string{"--outcomes"}, c.adapter...), selection(f, t)...)
			o := f.run(t, f.mutants(t, []map[string]any{guardMutant("m", "exit 1")}), args...)
			require.Equal(t, 2, o.code, o.stdout+o.stderr)
			assert.Contains(t, o.stderr, c.want)
			noDockerCall(t, f.log)
		})
	}
	t.Run("adapter without outcomes", func(t *testing.T) {
		f := newFixture(t, passingCheck)
		o := f.run(t, f.mutants(t, []map[string]any{guardMutant("m", "exit 1")}), "--outcomes-adapter", "unittest")
		require.Equal(t, 2, o.code, o.stdout+o.stderr)
		assert.Contains(t, o.stderr, "--outcomes-adapter needs --outcomes")
		noDockerCall(t, f.log)
	})
	t.Run("supported adapter is recorded", func(t *testing.T) {
		f := newFixture(t, outcomesCheck)
		o := f.run(t, f.mutants(t, []map[string]any{guardMutant("m", writeOutcomes(subjectFailed+","+reapPassed)+"; exit 1")}),
			f.outcomesArgs(t)...)
		require.Equal(t, 0, o.code, o.stdout+o.stderr)
		assert.Equal(t, "unittest", o.report["outcomes_adapter"])
		assert.Contains(t, o.stdout, "outcomes: unittest")
	})
}

// Retention is bounded by count, and the bound stops the campaign instead of deleting evidence.
// A mutant reserves two places (its run and its confirmation): with one retained and a cap of 2,
// the next mutant does not start.
func TestRetentionIsBounded(t *testing.T) {
	f := newFixture(t, passingCheck)
	o := f.run(t, f.mutants(t, []map[string]any{guardMutant("m1", "exit 143"), guardMutant("m2", "exit 143")}),
		"--max-retained-runs", "2")
	require.Equal(t, 6, o.code, o.stdout+o.stderr)
	assert.Contains(t, fmt.Sprint(o.report["stopped"]), "--max-retained-runs")
	assert.NotContains(t, o.outcomes(), "m2", "no mutant starts without room for its run and its confirmation")
	o.requireKept(t)
	kept := o.retained(t)
	assert.Len(t, kept, 1)
	assert.Contains(t, kept, "m1")
}

// Codex r2, P2-2: the cap holds exactly even when a confirmation becomes the finding. Both runs of
// m1 are retained (2 of 2), and m2 does not start; the count never passes the cap.
func TestConfirmationFitsRetentionCap(t *testing.T) {
	f := newFixture(t, outcomesCheck)
	flag := filepath.Join(f.root, "first-run-done")
	body := fmt.Sprintf(`if [ -e %q ]; then %s; else touch %q; %s; fi; exit 1`,
		flag, writeOutcomes(subjectPassed+","+reapError), flag, writeOutcomes(subjectFailed+","+reapPassed))
	args := append(f.outcomesArgs(t), "--max-retained-runs", "2")
	o := f.run(t, f.mutants(t, []map[string]any{guardMutant("m1", body), guardMutant("m2", "exit 143")}), args...)
	require.Equal(t, 6, o.code, o.stdout+o.stderr)
	assert.Equal(t, "NON-DISCRIMINATING", o.outcomes()["m1"])
	assert.NotContains(t, o.outcomes(), "m2")
	kept := o.retained(t)
	assert.Len(t, kept, 2, "never more than the cap")
	assert.Contains(t, kept, "m1")
	assert.Contains(t, kept, "m1 (again)")
}

// A cap smaller than one mutant's reservation is refused before any run; with confirmations off
// the reservation is one place.
func TestRetentionCapBelowReservation(t *testing.T) {
	t.Run("refused with confirmations", func(t *testing.T) {
		f := newFixture(t, passingCheck)
		o := f.run(t, f.mutants(t, []map[string]any{guardMutant("m1", "exit 143")}), "--max-retained-runs", "1")
		require.Equal(t, 2, o.code, o.stdout+o.stderr)
		assert.Contains(t, o.stderr, "--max-retained-runs 1 is below one mutant's reservation (2)")
		noDockerCall(t, f.log)
	})
	t.Run("one place without confirmations", func(t *testing.T) {
		f := newFixture(t, passingCheck)
		o := f.run(t, f.mutants(t, []map[string]any{guardMutant("m1", "exit 143"), guardMutant("m2", "exit 143")}),
			"--max-retained-runs", "1", "--no-confirm-kills")
		require.Equal(t, 6, o.code, o.stdout+o.stderr)
		assert.NotContains(t, o.outcomes(), "m2")
		assert.Len(t, o.retained(t), 1)
	})
	t.Run("zero refused", func(t *testing.T) {
		f := newFixture(t, passingCheck)
		o := f.run(t, f.mutants(t, []map[string]any{guardMutant("m1", "exit 1")}),
			"--max-retained-runs", "0", "--no-confirm-kills")
		require.Equal(t, 2, o.code, o.stdout+o.stderr)
		assert.Contains(t, o.stderr, "--max-retained-runs 0 is below one mutant's reservation (1)")
		noDockerCall(t, f.log)
	})
}

// Retention is bounded by size too: the work-directory bound counts retained runs and stops the
// campaign rather than trimming them. INTERFACE red (red run 1, corrected): today the campaign
// already stops with exit 6 here, for another reason (m1's directory is still present while its
// confirmation is copied), and the test fails only on the missing report["retained"].
func TestRetainedRunsCountAgainstWorkBound(t *testing.T) {
	f := newFixture(t, passingCheck)
	require.NoError(t, os.WriteFile(filepath.Join(f.tree, "pad.bin"), make([]byte, 2<<20), 0o644))
	// pristine 2 MiB + one live copy 2 MiB fits 6 MiB; pristine + one retained + one live does not.
	o := f.run(t, f.mutants(t, []map[string]any{guardMutant("m1", "exit 143"), guardMutant("m2", "exit 143")}),
		"--max-work-mib", "6", "--no-warm-gocache")
	require.Equal(t, 6, o.code, o.stdout+o.stderr)
	assert.NotContains(t, o.outcomes(), "m2")
	o.requireKept(t)
	kept := o.retained(t)
	assert.Len(t, kept, 1)
	assert.Contains(t, kept, "m1")
}

// The opt-in wider policy keeps every mutant run: both originals AND both confirmations, each
// with its directory and log (Codex P2).
func TestRetainAllKeepsEveryMutantRun(t *testing.T) {
	f := newFixture(t, passingCheck)
	o := f.run(t, f.mutants(t, []map[string]any{guardMutant("m1", "echo a > ../evidence.left; exit 1"),
		guardMutant("m2", "echo b > ../evidence.left; exit 1")}), "--retain-runs", "all")
	require.Equal(t, 0, o.code, o.stdout+o.stderr)
	o.requireKept(t)
	kept := o.retained(t)
	assert.Len(t, kept, 4)
	for _, name := range []string{"m1", "m1 (again)", "m2", "m2 (again)"} {
		require.Contains(t, kept, name)
		assert.FileExists(t, filepath.Join(fmt.Sprint(kept[name]["dir"]), "evidence.left"), name)
	}
}

// The accounting the design states: with retain-all and confirmations, a bound of 4 allows two
// killed mutants; the third does not start, and neither does the after baseline.
func TestRetainAllAccounting(t *testing.T) {
	f := newFixture(t, passingCheck)
	o := f.run(t, f.mutants(t, []map[string]any{guardMutant("m1", "exit 1"), guardMutant("m2", "exit 1"),
		guardMutant("m3", "exit 1")}), "--retain-runs", "all", "--max-retained-runs", "4")
	require.Equal(t, 6, o.code, o.stdout+o.stderr)
	assert.Equal(t, "KILLED", o.outcomes()["m1"])
	assert.Equal(t, "KILLED", o.outcomes()["m2"])
	assert.NotContains(t, o.outcomes(), "m3")
	assert.NotContains(t, o.outcomes(), "baseline (after)")
	assert.Len(t, o.retained(t), 4)
}

// keepOutcomesProg loads the runner as a module and calls Runner.keep_outcomes directly, with a
// stand-in for the runner that has only the work directory it reads, for run directories named
// as prepare() names them. It prints each copy's file name and bytes, then the outcomes directory.
const keepOutcomesProg = `
import importlib.util, os, sys
from pathlib import Path
from types import SimpleNamespace
spec = importlib.util.spec_from_file_location("ms", sys.argv[1])
ms = importlib.util.module_from_spec(spec); sys.modules["ms"] = ms; spec.loader.exec_module(ms)
work = Path(sys.argv[2])
runner = SimpleNamespace(work=SimpleNamespace(path=work))
for name in ("100-m", "1000-m", "1001-m--again-"):
    dest = ms.Runner.keep_outcomes(runner, SimpleNamespace(dir=str(work / name)), name.encode())
    print(Path(dest).name, Path(dest).read_bytes().decode())
print(" ".join(sorted(os.listdir(work / "outcomes"))))
`

// Codex #334 P2: a kept outcomes copy is named by the run's whole sequence number. "{seq:03d}" is
// a minimum width, so run 1000 must not become 100.json: that collides with run 100's copy under
// O_EXCL and stops the campaign. Reaching run 1000 through the fake docker would take 1000 runs,
// so this calls keep_outcomes itself, for the names prepare() gives runs 100, 1000 and 1001.
func TestOutcomesCopyKeepsWholeRunNumber(t *testing.T) {
	work := t.TempDir()
	cmd := exec.Command(python(t), "-I", "-B", "-c", keepOutcomesProg, script(t, "mutate-sandboxed.py"), work)
	var stderr strings.Builder
	cmd.Stderr = &stderr
	out, err := cmd.Output()
	require.NoError(t, err, string(out)+stderr.String())
	assert.Equal(t, "100.json 100-m\n1000.json 1000-m\n1001.json 1001-m--again-\n100.json 1000.json 1001.json\n", string(out))
}

// readIDListFlagsProg loads the runner as a module and calls read_id_list on argv[2] with os.open
// replaced by a recorder, then prints how many times that path was opened, whether the flags of the
// first open include O_CLOEXEC, and the ids read.
const readIDListFlagsProg = `
import importlib.util, os, sys
from pathlib import Path
spec = importlib.util.spec_from_file_location("ms", sys.argv[1])
ms = importlib.util.module_from_spec(spec); sys.modules["ms"] = ms; spec.loader.exec_module(ms)
target, seen, real = sys.argv[2], [], os.open
def recorder(path, flags, *a, **k):
    if str(path) == target:
        seen.append(flags)
    return real(path, flags, *a, **k)
os.open = recorder
try:
    ids, _ = ms.read_id_list(Path(target), "--expect-tests")
finally:
    os.open = real
print(len(seen), bool(seen) and bool(seen[0] & os.O_CLOEXEC), ",".join(ids))
`

// TXE-9626: read_id_list names O_CLOEXEC in its open, as read_outcomes does. Since PEP 446 a
// descriptor from os.open is non-inheritable anyway, so this cannot be seen in behaviour: the test
// records the flags the runner passes.
func TestReadIDListOpensCloseOnExec(t *testing.T) {
	ids := filepath.Join(t.TempDir(), "ids.json")
	require.NoError(t, os.WriteFile(ids, []byte(`["subject.Guard.test_guard"]`), 0o644))
	cmd := exec.Command(python(t), "-I", "-B", "-c", readIDListFlagsProg, script(t, "mutate-sandboxed.py"), ids)
	var stderr strings.Builder
	cmd.Stderr = &stderr
	out, err := cmd.Output()
	require.NoError(t, err, string(out)+stderr.String())
	assert.Equal(t, "1 True subject.Guard.test_guard\n", string(out), "read_id_list opens its file once, with O_CLOEXEC")
}
