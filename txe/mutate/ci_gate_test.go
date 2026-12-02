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

	// The changes job publishes the output, and sets it on every early exit and from the loop.
	assert.Contains(t, wf, "      txe_mutate: ${{ steps.filter.outputs.txe_mutate }}\n")
	assert.Equal(t, 3, strings.Count(wf, `echo "txe_mutate=true" >> "${GITHUB_OUTPUT}"`),
		"every early exit of the changes job (workflow_dispatch, no base, base not fetched) must set txe_mutate")
	assert.Contains(t, wf, `echo "txe_mutate=${txe_mutate_changed}" >> "${GITHUB_OUTPUT}"`)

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
