// Copyright (C) 2026 TXE
// SPDX-License-Identifier: GPL-3.0-or-later

package main

import (
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func readWorkflow(t *testing.T) string {
	t.Helper()
	src, err := os.ReadFile(filepath.Join("..", "..", "..", ".github", "workflows", "ci.yaml"))
	require.NoError(t, err)
	// .gitattributes is text=auto, so a Windows checkout has CRLF line endings.
	return strings.ReplaceAll(string(src), "\r\n", "\n")
}

// section returns the text after the line `start` up to the next line matching next, or "".
func section(text, start string, next *regexp.Regexp) string {
	_, s, found := strings.Cut(text, start)
	if !found {
		return ""
	}
	if loc := next.FindStringIndex(s); loc != nil {
		s = s[:loc[0]+1]
	}
	return s
}

var (
	nextJob  = regexp.MustCompile(`\n  [a-z][a-z0-9_-]*:\n`)
	nextStep = regexp.MustCompile(`\n      - name: `)
)

// perTestResultProblems lists what ci.yaml's test-ubuntu job lacks of TXE-9625's steps; none means
// every Linux test shard keeps, checks and uploads its per-test results and records its python3.
func perTestResultProblems(wf string) []string {
	var problems []string
	need := func(ok bool, format string, args ...any) {
		if !ok {
			problems = append(problems, fmt.Sprintf(format, args...))
		}
	}
	job := section(wf, "\n  test-ubuntu:\n", nextJob)
	if job == "" {
		return []string{"ci.yaml has no test-ubuntu job"}
	}
	stepOf := func(name string) string {
		s := section(job, "\n      - name: "+name+"\n", nextStep)
		need(s != "", "test-ubuntu has no step %q", name)
		return s
	}
	at := func(name string) int { return strings.Index(job, "\n      - name: "+name+"\n") }

	interp := stepOf("Record the interpreter")
	need(strings.Contains(interp, "python3 --version"), "the interpreter step does not run python3 --version")
	need(strings.Contains(interp, "command -v python3"), "the interpreter step does not name python3's path")

	test := stepOf("Test")
	need(strings.Contains(test, `mkdir -p "${RUNNER_TEMP}/go-test-json"`), "the Test step does not make go-test-json")
	calls := regexp.MustCompile(`(?m)^\s*gotestsum .*$`).FindAllString(test, -1)
	need(len(calls) > 0, "the Test step does not call gotestsum")
	for _, c := range calls {
		need(strings.Contains(c, `--jsonfile "${RUNNER_TEMP}/go-test-json/group-${group}.json"`),
			"a gotestsum call keeps no per-test results: %s", strings.TrimSpace(c))
	}

	check := stepOf("Check per-test results")
	need(strings.Contains(check, "if: ${{ !cancelled() }}"), "the check does not run after a test failure")
	need(strings.Contains(check,
		`go run ./scripts/ci/gotestjsoncheck -plan "${RUNNER_TEMP}/go-test-plan.tsv" -dir "${RUNNER_TEMP}/go-test-json"`),
		"the check does not run gotestjsoncheck on the plan and the results")

	upload := stepOf("Upload per-test results")
	for _, want := range []string{
		"if: ${{ !cancelled() }}",
		"uses: actions/upload-artifact@cf430e030ddbb5b0abf93d22962f4752f3646cd9 # v7.0.2",
		"name: go-test-json-${{ matrix.suite }}-${{ matrix.shard }}of${{ matrix.shards }}",
		"path: ${{ runner.temp }}/go-test-json/",
		"if-no-files-found: error",
		"retention-days: 14",
	} {
		need(strings.Contains(upload, want), "the upload step lacks %q", want)
	}

	// The interpreter is recorded before the tests; the check and the upload come after them.
	if interp != "" && test != "" {
		need(at("Record the interpreter") < at("Test"), "the interpreter is recorded after the tests")
	}
	if test != "" && check != "" {
		need(at("Test") < at("Check per-test results"), "the check runs before the tests")
	}
	if test != "" && upload != "" {
		need(at("Test") < at("Upload per-test results"), "the upload runs before the tests")
	}
	return problems
}

// TXE-9625: every Linux test shard keeps machine-readable per-test results, checks them, uploads
// them and records the interpreter the txe/mutate tests run. A PR can then quote a named case's
// pass event at its exact head, not only a package's "ok".
func TestCIUbuntuKeepsPerTestResults(t *testing.T) {
	t.Parallel()
	assert.Empty(t, perTestResultProblems(readWorkflow(t)))
}

// Each line the steps need is load-bearing: ci.yaml with any one of them removed fails the check.
// The inputs are edited copies of the workflow text in memory; nothing else changes.
func TestCIUbuntuPerTestResultsNegatives(t *testing.T) {
	t.Parallel()
	wf := readWorkflow(t)
	require.Empty(t, perTestResultProblems(wf))
	job := section(wf, "\n  test-ubuntu:\n", nextJob)
	require.Equal(t, 1, strings.Count(wf, job), "the job text is unique")
	const ifNotCancelled = "        if: ${{ !cancelled() }}\n"
	for _, edit := range []struct{ old, replacement string }{
		{"          python3 --version\n", ""},
		{"          command -v python3\n", ""},
		{`          mkdir -p "${RUNNER_TEMP}/go-test-json"` + "\n", ""},
		{ifNotCancelled + "        shell: bash\n        run: go run", "        shell: bash\n        run: go run"},
		{`        run: go run ./scripts/ci/gotestjsoncheck -plan "${RUNNER_TEMP}/go-test-plan.tsv" -dir "${RUNNER_TEMP}/go-test-json"` + "\n", ""},
		{ifNotCancelled + "        uses: actions/upload-artifact", "        uses: actions/upload-artifact"},
		{"          if-no-files-found: error\n", ""},
		{"          retention-days: 14\n", ""},
		{"          path: ${{ runner.temp }}/go-test-json/\n", ""},
		{"          name: go-test-json-${{ matrix.suite }}-${{ matrix.shard }}of${{ matrix.shards }}\n", ""},
		{"      - name: Record the interpreter\n", ""},
		{"      - name: Check per-test results\n", ""},
		{"      - name: Upload per-test results\n", ""},
	} {
		require.Equal(t, 1, strings.Count(job, edit.old), "the anchor occurs exactly once in test-ubuntu: %q", edit.old)
		cut := strings.Replace(wf, job, strings.Replace(job, edit.old, edit.replacement, 1), 1)
		assert.NotEmpty(t, perTestResultProblems(cut), "removing %q must fail the check", edit.old)
	}
	// A gotestsum call without --jsonfile fails it too.
	plain := strings.Replace(wf, job, strings.Replace(job, ` --jsonfile "${RUNNER_TEMP}/go-test-json/group-${group}.json"`, "", 1), 1)
	require.NotEqual(t, wf, plain)
	assert.NotEmpty(t, perTestResultProblems(plain))
}
