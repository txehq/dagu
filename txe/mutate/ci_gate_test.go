// Copyright (C) 2026 TXE
// SPDX-License-Identifier: GPL-3.0-or-later

package mutate_test

import (
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// TestCIMacOSGuardJobGate holds the gate of ci.yaml's macOS job for the guard's mention tests
// (TXE-9429). The job exists because those tests run the host's /bin/bash, and a change to the job
// alone must run it: a workflow-only commit (the first push that shows main's test failing on
// Apple's bash) would otherwise skip the job and give no evidence either way.
func TestCIMacOSGuardJobGate(t *testing.T) {
	t.Parallel()
	src, err := os.ReadFile(filepath.Join("..", "..", ".github", "workflows", "ci.yaml"))
	require.NoError(t, err)
	wf := string(src)

	// The job: gated on its own output, on macOS, running the mention tests.
	_, job, found := strings.Cut(wf, "\n  test-txe-mutate-macos:\n")
	require.True(t, found, "ci.yaml has no test-txe-mutate-macos job")
	if next := regexp.MustCompile(`\n  [a-z][a-z0-9_-]*:\n`).FindStringIndex(job); next != nil {
		job = job[:next[0]+1]
	}
	assert.Contains(t, job, "    needs: changes\n")
	assert.Contains(t, job, "    if: needs.changes.outputs.txe_mutate == 'true'\n")
	assert.Contains(t, job, "    runs-on: macos-15\n")
	assert.Contains(t, job, "-run '^TestGuardMention' ./txe/mutate/")

	// The changes job publishes the output.
	assert.Contains(t, wf, "      txe_mutate: ${{ steps.filter.outputs.txe_mutate }}\n")

	// Every exit path of the filter script sets it. The script's only early exits are
	// `if ...; then ... exit 0; fi` blocks: each line that mentions exit must be exactly `exit 0`,
	// and the lines between it and the `if` that opens its block must set txe_mutate=true. The
	// normal path must set it from txe_mutate_changed after the loop that computes it. What this
	// does not cover: an exit hidden in a function, a sourced file or an `||` (each line naming exit
	// must be a bare `exit 0`, so those fail here instead of passing).
	_, script, found := strings.Cut(wf, "      - name: Detect changed paths\n")
	require.True(t, found, "ci.yaml has no Detect changed paths step")
	// The step is the job's last; it ends where the next job (or its comment) starts at two spaces.
	if end := regexp.MustCompile(`\n\n  \S`).FindStringIndex(script); end != nil {
		script = script[:end[0]]
	}
	lines := strings.Split(script, "\n")
	set := `echo "txe_mutate=true" >> "${GITHUB_OUTPUT}"`
	exitWord := regexp.MustCompile(`\bexit\b`)
	exits := 0
	for i, line := range lines {
		if !exitWord.MatchString(line) {
			continue
		}
		exits++
		require.Equal(t, "exit 0", strings.TrimSpace(line), "line %d: an exit this check cannot pair with its block: %q", i, line)
		// Walk back to the `if` that opens this exit's block. Meeting a `fi` or another exit first
		// means this exit is not inside its own block, so it cannot borrow an earlier block's line.
		opened := false
		setsIt := false
		for j := i - 1; j >= 0; j-- {
			trimmed := strings.TrimSpace(lines[j])
			if trimmed == "fi" || exitWord.MatchString(trimmed) {
				break
			}
			if strings.HasPrefix(trimmed, "if ") {
				opened = true
				break
			}
			if trimmed == set {
				setsIt = true
			}
		}
		assert.True(t, opened, "line %d: exit 0 outside an if block", i)
		assert.True(t, setsIt, "line %d: an early exit of the changes job does not set txe_mutate first", i)
	}
	assert.Positive(t, exits, "the filter script's early exits were not found")
	initLine := slices.IndexFunc(lines, func(l string) bool { return strings.TrimSpace(l) == "txe_mutate_changed=false" })
	loopEnd := slices.IndexFunc(lines, func(l string) bool { return strings.HasPrefix(strings.TrimSpace(l), `done <<< "${changed_files}"`) })
	final := slices.IndexFunc(lines, func(l string) bool {
		return strings.TrimSpace(l) == `echo "txe_mutate=${txe_mutate_changed}" >> "${GITHUB_OUTPUT}"`
	})
	require.True(t, initLine >= 0 && loopEnd > initLine && final > loopEnd,
		"txe_mutate_changed must be initialised before the loop and published after it (lines %d, %d, %d)", initLine, loopEnd, final)

	// The path patterns that set it include the package and the workflow itself.
	cases := regexp.MustCompile(`(?m)^\s*([^\s()]+)\)\n\s*txe_mutate_changed=true\n`).FindAllStringSubmatch(wf, -1)
	require.Len(t, cases, 1, "exactly one case arm sets txe_mutate_changed")
	patterns := strings.Split(cases[0][1], "|")
	for _, want := range []string{"txe/mutate/*", "go.mod", "go.sum", ".github/workflows/ci.yaml"} {
		assert.True(t, slices.Contains(patterns, want), "the txe_mutate gate must include %s; it has %q", want, patterns)
	}

	// And the workflow runs on a pull request that changes only the workflow.
	_, rest, found := strings.Cut(wf, "\n  pull_request:\n")
	require.True(t, found, "ci.yaml has no pull_request trigger")
	pr, _, found := strings.Cut(rest, "\n  workflow_dispatch:")
	require.True(t, found, "ci.yaml's triggers end without workflow_dispatch")
	assert.Contains(t, pr, `      - ".github/workflows/ci.yaml"`)
}
