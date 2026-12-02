// Copyright (C) 2026 TXE
// SPDX-License-Identifier: GPL-3.0-or-later

package main

import (
	"bytes"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// markerRe is an expectation written at the end of a fixture line:
// "// want:<rule>" for a reported finding, "// allowed:<rule>" for one a
// directive keeps. The test removes markers before linting, so they are
// never part of a directive's reason.
var markerRe = regexp.MustCompile(`\s*//\s*(want|allowed):([a-z-]+)\s*$`)

// The fixtures live under testdata with a .txt suffix, which the lint never
// reads, so the hazards they plant cannot fail the repository's own run.
func TestFixtures(t *testing.T) {
	t.Parallel()
	for _, fixture := range []string{"bad_test.go.txt", "good_test.go.txt", "directives_test.go.txt"} {
		t.Run(fixture, func(t *testing.T) {
			t.Parallel()
			data, err := os.ReadFile(filepath.Join("testdata", fixture))
			require.NoError(t, err)
			src, want, allowed := stripMarkers(data)
			rel := "internal/fixture/" + strings.TrimSuffix(fixture, ".txt")
			res := lintSources([]source{{rel: rel, data: src}})
			assert.Equal(t, 1, res.Files, "the fixture parses")
			assert.Equal(t, want, keys(res.Findings), "findings (line:rule)\n%s", lines(res.Findings))
			assert.Equal(t, allowed, keys(res.Allowed), "allowed (line:rule)\n%s", lines(res.Allowed))
		})
	}
}

// A helper declared in one file of a package is followed from another file
// of the same package, and not from another package.
func TestServerHelpersArePerPackage(t *testing.T) {
	t.Parallel()
	helper := []byte("package p\n\nimport \"net/http/httptest\"\n\nfunc remote() *httptest.Server { return httptest.NewServer(nil) }\n")
	user := []byte("package p\n\nfunc TestX() {\n\tsrv := remote()\n\tsrv.Close()\n\t_ = srv.URL\n}\n")
	res := lintSources([]source{{rel: "a/helper_test.go", data: helper}, {rel: "a/user_test.go", data: user}})
	assert.Equal(t, []string{"6:closed-address-use"}, keys(res.Findings))

	res = lintSources([]source{{rel: "a/helper_test.go", data: helper}, {rel: "b/user_test.go", data: user}})
	assert.Empty(t, res.Findings, "a helper in another package is not followed")
}

func TestLintedPaths(t *testing.T) {
	t.Parallel()
	assert.True(t, linted("internal/x/a_test.go"))
	assert.True(t, linted("conformance/harness/runner.go"))
	assert.False(t, linted("internal/tools/closedaddrlint/testdata/bad_test.go.txt"))
	assert.False(t, linted("internal/x/testdata/a_test.go"))
	assert.False(t, linted("ui/node_modules/x/a.go"))
	assert.False(t, linted("README.md"))
}

func TestRunUsage(t *testing.T) {
	t.Parallel()
	var out, errOut bytes.Buffer
	assert.Equal(t, 2, run([]string{"a", "b"}, &out, &errOut), "two roots are a usage error")
}

func stripMarkers(data []byte) (src []byte, want, allowed []string) {
	want, allowed = []string{}, []string{}
	var out [][]byte
	for i, line := range bytes.Split(data, []byte("\n")) {
		if m := markerRe.FindSubmatchIndex(line); m != nil {
			key := fmt.Sprintf("%d:%s", i+1, line[m[4]:m[5]])
			if string(line[m[2]:m[3]]) == "want" {
				want = append(want, key)
			} else {
				allowed = append(allowed, key)
			}
			line = line[:m[0]]
		}
		out = append(out, line)
	}
	return bytes.Join(out, []byte("\n")), want, allowed
}

func keys(fs []Finding) []string {
	out := []string{}
	for _, f := range fs {
		out = append(out, fmt.Sprintf("%d:%s", f.Line, f.Rule))
	}
	return out
}

func lines(fs []Finding) string {
	var b strings.Builder
	for _, f := range fs {
		b.WriteString(f.String())
		b.WriteString("\n")
	}
	return b.String()
}
