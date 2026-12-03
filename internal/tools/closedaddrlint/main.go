// Copyright (C) 2026 TXE
// SPDX-License-Identifier: GPL-3.0-or-later

// Command closedaddrlint fails when Go code goes on using the address of a
// server or listener it has closed (TXE-9609).
//
// Closing an httptest.Server or a net.Listener gives its port back to the
// kernel, which can hand it to the next server any test starts: tests in a
// package run in parallel, and `go test ./...` runs package binaries side by
// side. A test that closes a server to get an "unreachable" address, and
// then dials that address, can reach another test's server instead. In
// internal/txe/authn that made a downed issuer answer with another test's
// keys (TXE-9595). An address that must stay unreachable comes from
// internal/test/unreachable, which keeps the port held for the whole test.
//
// It reports two rules, in every tracked .go file outside testdata:
//
//   - closed-address-use: in one function body, a server is closed by a
//     call that is not deferred, and later in the body its URL, Listener,
//     Addr(), Client() or Certificate(), or a variable derived from them
//     (url := srv.URL, addr := ln.Addr().String()), is used. A server is a
//     variable or field assigned from httptest.NewServer, NewTLSServer,
//     NewUnstartedServer, net.Listen, net.ListenTCP, or a function of the
//     same package declared to return *httptest.Server, net.Listener or
//     *net.TCPListener. A function literal is a body of its own, so
//     t.Cleanup(srv.Close) and t.Cleanup(func() { srv.Close() }) are fine.
//   - released-port-return: a function returns an address or port derived
//     from a server it has closed, or closes in a deferred call: a "free
//     port" helper. Whoever binds the port later races every other test for
//     it (TXE-9615).
//
// A finding that is right as written is kept with a directive on its line or
// the line above, and the directive must say why:
//
//	//closedaddrlint:allow <reason of at least three words>
//
// A directive with no reason, or one that allows nothing, is itself a finding.
//
// The lint resolves names with go/types but refuses every import, so it
// builds and loads nothing, and it knows no type from another package. A
// name is keyed by the declaration it refers to, so a nested block's own srv
// is another server than the srv it shadows (TXE-9644). It follows the
// sources above and nothing else: a server reached through an interface, a
// map, or a helper in another package is not seen. An identifier go/types
// cannot resolve is keyed by its name alone.
//
// It follows each branch of an if, switch or select on its own, and after
// them a server is closed if any branch that goes on leaves it closed, and a
// variable holds every address any such branch leaves in it: url := srv.URL;
// if change { url = "x" } still holds srv's address (TXE-9644). For a
// variable, a server counts as closed only on a path on which the variable
// still holds its address, so if change { srv.Close(); url = "x" } leaves
// url safe to dial.
//
// Known limits. A loop body is walked once, in source order, with no
// fixpoint: a server closed late in one iteration and used early in the
// next is not reported. A closed server's port is tracked through
// assignment, not through a value stored in a struct, slice or map.
//
// Usage:
//
//	go run ./internal/tools/closedaddrlint [-v] [repository root]
//
// It lints the files git lists as tracked or untracked-but-not-ignored. It
// reads source text only; it does not build or run anything.
package main

import (
	"flag"
	"fmt"
	"io"
	"os"
)

func main() {
	os.Exit(run(os.Args[1:], os.Stdout, os.Stderr))
}

func run(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("closedaddrlint", flag.ContinueOnError)
	fs.SetOutput(stderr)
	verbose := fs.Bool("v", false, "also list the findings kept by a closedaddrlint:allow directive")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	root := "."
	switch fs.NArg() {
	case 0:
	case 1:
		root = fs.Arg(0)
	default:
		_, _ = fmt.Fprintln(stderr, "usage: closedaddrlint [-v] [repository root]")
		return 2
	}
	files, err := listFiles(root)
	if err != nil {
		_, _ = fmt.Fprintf(stderr, "closedaddrlint: %v\n", err)
		return 2
	}
	res, err := lintFiles(root, files)
	if err != nil {
		_, _ = fmt.Fprintf(stderr, "closedaddrlint: %v\n", err)
		return 2
	}
	if *verbose {
		for _, f := range res.Allowed {
			_, _ = fmt.Fprintf(stdout, "allowed %s (%s)\n", f, f.Reason)
		}
	}
	for _, f := range res.Findings {
		_, _ = fmt.Fprintln(stdout, f)
	}
	_, _ = fmt.Fprintf(stdout, "closedaddrlint: %d files, %d findings, %d allowed\n", res.Files, len(res.Findings), len(res.Allowed))
	if len(res.Findings) > 0 {
		_, _ = fmt.Fprintln(stdout, "A closed server's port can go to another test's server. Use internal/test/unreachable for an address nothing answers. See internal/tools/closedaddrlint/main.go.")
		return 1
	}
	return 0
}
