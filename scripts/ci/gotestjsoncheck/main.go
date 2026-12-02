// Copyright (C) 2026 TXE
// SPDX-License-Identifier: GPL-3.0-or-later

// Command gotestjsoncheck checks the per-test results CI's Linux test jobs keep (TXE-9625).
//
//	go run ./scripts/ci/gotestjsoncheck -plan PLAN.tsv -dir DIR
//
// PLAN.tsv is the shard plan from scripts/ci/go-test-suite.sh: one row per go test invocation,
// space-separated packages, a tab, and a -run regexp that may be empty. The Test step writes row N's
// go test -json stream (via gotestsum --jsonfile) to DIR/group-N.json. This check fails when a row's
// file is missing or empty, when a line is not a test2json event, or when a package the row names
// has no package result (an event with a pass, fail or skip action and no test): that package did
// not run to the end. It does not judge whether tests passed; the Test step does. It prints each
// package's result and test counts, so the job log carries a receipt too.
package main

import (
	"bufio"
	"bytes"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
)

func main() {
	if err := run(os.Args[1:], os.Stdout); err != nil {
		fmt.Fprintln(os.Stderr, "gotestjsoncheck:", err)
		os.Exit(1)
	}
}

// event is the part of a test2json event this check reads.
type event struct {
	Action  string
	Package string
	Test    string
}

type counts struct {
	result               string
	passed, failed, skip int
}

func run(args []string, out io.Writer) error {
	fs := flag.NewFlagSet("gotestjsoncheck", flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	planPath := fs.String("plan", "", "the shard plan (go-test-plan.tsv)")
	dir := fs.String("dir", "", "the directory holding group-N.json")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if *planPath == "" || *dir == "" {
		return errors.New("usage: gotestjsoncheck -plan PLAN.tsv -dir DIR")
	}
	rows, err := readPlan(*planPath)
	if err != nil {
		return err
	}
	var problems []string
	for i, pkgs := range rows {
		group := i + 1
		name := filepath.Join(*dir, fmt.Sprintf("group-%d.json", group))
		results, err := readResults(name)
		if err != nil {
			problems = append(problems, fmt.Sprintf("group %d (%s): %v", group, name, err))
			continue
		}
		for _, pkg := range pkgs {
			c, ok := results[pkg]
			if !ok || c.result == "" {
				problems = append(problems, fmt.Sprintf("group %d (%s): %s has no package result: it did not run to the end", group, name, pkg))
				continue
			}
			fmt.Fprintf(out, "%s: %s (tests: %d passed, %d failed, %d skipped)\n", pkg, c.result, c.passed, c.failed, c.skip)
		}
	}
	if len(problems) > 0 {
		return errors.New(strings.Join(problems, "\n"))
	}
	return nil
}

// readPlan returns each plan row's packages. A row is read for every line, as the Test step's
// `while read` loop does, so row N is group N.
func readPlan(path string) ([][]string, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("plan: %w", err)
	}
	var rows [][]string
	for line := range strings.SplitSeq(strings.TrimSuffix(string(raw), "\n"), "\n") {
		if line == "" {
			continue
		}
		pkgs, _, _ := strings.Cut(line, "\t")
		fields := strings.Fields(pkgs)
		if len(fields) == 0 {
			return nil, fmt.Errorf("plan: a row names no package: %q", line)
		}
		rows = append(rows, fields)
	}
	if len(rows) == 0 {
		return nil, fmt.Errorf("plan %s has no rows", path)
	}
	return rows, nil
}

// readResults reads one go test -json stream and returns, per package, its package result and the
// count of test results (subtests included).
func readResults(path string) (map[string]*counts, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer func() { _ = f.Close() }()
	results := map[string]*counts{}
	sc := bufio.NewScanner(f)
	sc.Buffer(make([]byte, 0, 1<<20), 64<<20) // an Output line can be long
	n, seen := 0, 0
	for sc.Scan() {
		n++
		line := bytes.TrimSpace(sc.Bytes())
		if len(line) == 0 {
			continue
		}
		var e event
		if err := json.Unmarshal(line, &e); err != nil {
			return nil, fmt.Errorf("line %d is not JSON: %v", n, err)
		}
		if e.Action == "" || e.Package == "" {
			return nil, fmt.Errorf("line %d is not a test2json event (no Action or Package)", n)
		}
		seen++
		c := results[e.Package]
		if c == nil {
			c = &counts{}
			results[e.Package] = c
		}
		switch {
		case e.Test == "" && (e.Action == "pass" || e.Action == "fail" || e.Action == "skip"):
			c.result = e.Action
		case e.Test != "" && e.Action == "pass":
			c.passed++
		case e.Test != "" && e.Action == "fail":
			c.failed++
		case e.Test != "" && e.Action == "skip":
			c.skip++
		}
	}
	if err := sc.Err(); err != nil {
		return nil, err
	}
	if seen == 0 {
		return nil, errors.New("the file is empty: it holds no test2json event")
	}
	return results, nil
}
