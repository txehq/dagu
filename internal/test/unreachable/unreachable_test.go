// Copyright (C) 2026 TXE
// SPDX-License-Identifier: GPL-3.0-or-later

package unreachable_test

import (
	"net"
	"net/http"
	"net/http/httptest"
	"runtime"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/dagucloud/dagu/v2/internal/test/unreachable"
)

// A connection to the address is refused, as one to a closed server is, so
// an assertion about an unreachable peer means the same thing.
func TestAConnectionIsRefused(t *testing.T) {
	t.Parallel()
	addr := unreachable.Addr(t)
	conn, err := net.DialTimeout("tcp", addr, 10*time.Second)
	if conn != nil {
		_ = conn.Close()
	}
	require.Error(t, err)
	assert.True(t, refused(err), "a dial is refused, not cut off or timed out: %v", err)
}

// No other server can take the address while the test runs. On linux and
// windows not even a listener asking for the port by number can. On darwin
// one that sets SO_REUSEADDR, as Go's do, can bind beside the holding
// connection; that needs the number learned earlier (the free-port helpers'
// race, TXE-9615), and the port-0 check below covers what darwin does hold.
func TestTheAddressStaysHeld(t *testing.T) {
	t.Parallel()
	addr := unreachable.Addr(t)
	ln, err := net.Listen("tcp", addr)
	if err == nil {
		_ = ln.Close()
	}
	if runtime.GOOS == "darwin" {
		return
	}
	require.Error(t, err, "a listener took the held address %s", addr)
}

// A port-0 bind, which is how httptest and net.Listen(":0") pick a port,
// never gets the held port, on every platform.
func TestAPortZeroBindNeverGetsTheHeldPort(t *testing.T) {
	t.Parallel()
	port := unreachable.Port(t)
	var listeners []net.Listener
	t.Cleanup(func() {
		for _, ln := range listeners {
			_ = ln.Close()
		}
	})
	for range 256 {
		ln, err := net.Listen("tcp", "127.0.0.1:0")
		require.NoError(t, err)
		listeners = append(listeners, ln)
		require.NotEqual(t, port, ln.Addr().(*net.TCPAddr).Port, "a port-0 listener was given the held port")
	}
}

// The negative control: the idiom the package replaces does give its port
// back. A listener can take a closed server's address at once, which is what
// TestTheAddressStaysHeld would see if the port were not held.
func TestAClosedServerGivesItsPortBack(t *testing.T) {
	t.Parallel()
	server := httptest.NewServer(http.NotFoundHandler())
	addr := server.Listener.Addr().String()
	server.Close()
	ln, err := net.Listen("tcp", addr) //closedaddrlint:allow the control shows the port is reusable
	require.NoError(t, err, "the closed server's port could not be taken; the control proves nothing")
	_ = ln.Close()
}

// The port is released when the test that holds it ends, and the three forms
// name the same port.
func TestThePortIsReleasedWithTheTest(t *testing.T) {
	t.Parallel()
	var addr string
	t.Run("holder", func(t *testing.T) {
		port := unreachable.Port(t)
		require.Positive(t, port)
		addr = net.JoinHostPort("127.0.0.1", strconv.Itoa(port))
		url := unreachable.URL(t)
		assert.True(t, strings.HasPrefix(url, "http://127.0.0.1:"), url)
		assert.NotEqual(t, "http://"+addr, url, "each call holds its own port")
	})
	ln, err := net.Listen("tcp", addr)
	require.NoError(t, err, "the port was still held after its test ended")
	_ = ln.Close()
}
