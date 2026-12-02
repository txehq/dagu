// Copyright (C) 2026 TXE
// SPDX-License-Identifier: GPL-3.0-or-later

// Package unreachable gives a test a loopback address that nothing answers
// on, and whose port no other test's server is given, for as long as the
// test runs (TXE-9609).
//
// The usual way to get such an address, starting an httptest.Server or a
// net.Listener and closing it, gives the port back to the kernel. Tests in a
// package run in parallel and `go test ./...` runs package binaries side by
// side, so the next server anyone starts can get that port, and the test then
// reaches it instead of nothing (TXE-9595). internal/tools/closedaddrlint
// reports that idiom.
//
// Here the port is held by the local end of a loopback TCP connection that
// the package makes to a listener of its own, which it then closes; both
// ends stay open until the test ends. Nothing listens on the port, so a
// connection to it is refused at once with ECONNREFUSED, which is what
// dialling a closed server gives: a test's assertions about an unreachable
// peer keep their meaning. (A socket that is only bound, and never connected,
// would also hold the port, but darwin drops a connection attempt to it, so
// the dial waits about eight seconds and times out instead of being refused.)
// On Windows a refused connection takes about two seconds, as it does for a
// closed server.
//
// The port is in use, so the kernel gives it to no port-0 bind, which is how
// httptest and net.Listen(":0") pick theirs. On linux and windows an explicit
// bind to the port fails as well. On darwin a listener that sets
// SO_REUSEADDR, as Go's do, can still bind it by number: only a test that
// binds a port number it learned earlier does that, which is the race of the
// free-port helpers (TXE-9615), not this one.
package unreachable

import (
	"net"
	"strconv"
	"testing"
)

// Port returns a loopback port nothing answers on, held for the rest of t.
func Port(t testing.TB) int {
	t.Helper()
	peer, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("unreachable: listen for the holding connection: %v", err)
	}
	dialer := net.Dialer{LocalAddr: &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1)}}
	held, err := dialer.Dial("tcp4", peer.Addr().String())
	if err != nil {
		_ = peer.Close()
		t.Fatalf("unreachable: open the holding connection: %v", err)
	}
	other, err := peer.Accept()
	closeErr := peer.Close()
	if err != nil {
		_ = held.Close()
		t.Fatalf("unreachable: accept the holding connection: %v", err)
	}
	if closeErr != nil {
		_ = held.Close()
		_ = other.Close()
		t.Fatalf("unreachable: close the holding listener: %v", closeErr)
	}
	port := held.LocalAddr().(*net.TCPAddr).Port
	t.Cleanup(func() {
		_ = other.Close()
		_ = held.Close()
	})
	return port
}

// Addr returns "127.0.0.1:<port>" for a port nothing answers on, held for the
// rest of t.
func Addr(t testing.TB) string {
	t.Helper()
	return net.JoinHostPort("127.0.0.1", strconv.Itoa(Port(t)))
}

// URL returns "http://127.0.0.1:<port>" for a port nothing answers on, held
// for the rest of t.
func URL(t testing.TB) string {
	t.Helper()
	return "http://" + Addr(t)
}
