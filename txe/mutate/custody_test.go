//go:build !windows

// Copyright (C) 2026 TXE
// SPDX-License-Identifier: GPL-3.0-or-later

package mutate_test

import (
	"bytes"
	"encoding/json"
	"errors"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

// custodyFileEnv names a run-specific custody record. When it is set, every process group the
// shell test starts is appended to it as JSON lines: once at launch (pgid, launch time) with the
// leader's start time read while the leader still exists, and again when the group settles.
// A caller that had to SIGKILL the test cleans up from this record only (TXE-9429).
const custodyFileEnv = "TXE_MUTATE_CUSTODY_FILE"

// groupCustody owns the process groups one test starts. Each child is started with Setsid, so its
// pid is its session's and process group's id. Ownership is never inferred from a listing:
//   - From Start until Wait returns, the leader is our unreaped child, so its pid, and with it the
//     group id, cannot be reused.
//   - After Wait, settle checks the group at once. A group that still has members keeps its id
//     reserved (POSIX does not reuse a pid that is a live process group's id), and only our
//     descendants can be in our session's group. So a non-empty group is ours: settle lists its
//     members (argument-free), kills it and waits until it is empty. An empty group is settled.
//     The residual: the group empties and the kernel reuses that exact pid as a new group between
//     Wait returning and the check, a few microseconds later.
//   - On SIGTERM, SIGINT or SIGHUP to the test process, the handler kills every group still open
//     (launched and not yet settled) and exits. SIGKILL cannot be handled: the caller then works
//     from the custody record (plan-r4 §5).
type groupCustody struct {
	mu     sync.Mutex
	open   map[int]string // pgid -> test name, launched and not yet settled
	record *os.File       // the custody record, or nil
	stop   chan struct{}
}

// newGroupCustody opens the custody record named by custodyFileEnv, if set, and installs the
// signal handler for the life of the calling test.
func newGroupCustody(t *testing.T) *groupCustody {
	t.Helper()
	c := &groupCustody{open: map[int]string{}, stop: make(chan struct{})}
	if path := os.Getenv(custodyFileEnv); path != "" {
		require.True(t, filepath.IsAbs(path), "%s must be an absolute path", custodyFileEnv)
		f, err := os.OpenFile(path, os.O_WRONLY|os.O_APPEND|os.O_CREATE, 0o600)
		require.NoError(t, err)
		c.record = f
	}
	signals := make(chan os.Signal, 1)
	signal.Notify(signals, syscall.SIGTERM, syscall.SIGINT, syscall.SIGHUP)
	go func() {
		select {
		case sig := <-signals:
			c.mu.Lock()
			for pgid := range c.open {
				err := syscall.Kill(-pgid, syscall.SIGKILL)
				c.write(map[string]any{"event": "killed-on-signal", "pgid": pgid, "signal": sig.String(), "error": errText(err)})
			}
			if c.record != nil {
				_ = c.record.Sync()
			}
			c.mu.Unlock()
			os.Exit(2)
		case <-c.stop:
		}
	}()
	t.Cleanup(func() {
		signal.Stop(signals)
		close(c.stop)
		c.mu.Lock()
		defer c.mu.Unlock()
		for pgid, name := range c.open {
			t.Errorf("process group %d (%s) was never settled", pgid, name)
		}
		if c.record != nil {
			require.NoError(t, c.record.Close())
		}
	})
	return c
}

// write appends one JSON line to the record. The caller holds c.mu.
func (c *groupCustody) write(entry map[string]any) {
	if c.record == nil {
		return
	}
	entry["at"] = time.Now().UTC().Format(time.RFC3339Nano)
	line, _ := json.Marshal(entry)
	_, _ = c.record.Write(append(line, '\n'))
}

// launched records a group right after Start, before its leader can be reaped: first the bare
// fact, then the leader's start time, read while the leader is alive (empty if it has already
// exited and become a zombie that ps no longer reports a start for).
func (c *groupCustody) launched(t *testing.T, pgid int) {
	c.mu.Lock()
	c.open[pgid] = t.Name()
	c.write(map[string]any{"event": "launched", "pgid": pgid, "test": t.Name(), "test_pid": os.Getpid()})
	c.mu.Unlock()
	lstart := processStart(pgid)
	c.mu.Lock()
	c.write(map[string]any{"event": "leader", "pgid": pgid, "leader_lstart": lstart})
	c.mu.Unlock()
}

// settle runs after Wait on every path (success, failure, timeout): the group must be empty. If
// it is not, its members are listed, the group is killed, and the run fails, because no fixture
// here starts a background process.
func (c *groupCustody) settle(t *testing.T, pgid int) {
	t.Helper()
	how, members := "empty", ""
	switch err := syscall.Kill(-pgid, 0); {
	case errors.Is(err, syscall.ESRCH):
	case errors.Is(err, syscall.EPERM):
		// A group we may not signal is not one of ours: never touch it.
		how = "foreign"
		t.Errorf("process group %d exists but is not signalable by this user; left alone", pgid)
	default:
		members = groupMembers(pgid)
		_ = syscall.Kill(-pgid, syscall.SIGKILL)
		how = "not-confirmed-empty"
		for deadline := time.Now().Add(5 * time.Second); time.Now().Before(deadline); time.Sleep(50 * time.Millisecond) {
			if errors.Is(syscall.Kill(-pgid, 0), syscall.ESRCH) {
				how = "killed"
				break
			}
		}
		t.Errorf("process group %d outlived its run's leader (%s); members:\n%s", pgid, how, members)
	}
	c.mu.Lock()
	delete(c.open, pgid)
	c.write(map[string]any{"event": "settled", "pgid": pgid, "how": how, "members": members})
	c.mu.Unlock()
}

// psListing runs ps with an argument-free format and a fixed locale and PATH. Nothing it prints
// includes a process's arguments or environment.
func psListing(args ...string) string {
	cmd := exec.Command("/bin/ps", args...)
	cmd.Env = []string{"LC_ALL=C", "PATH=/usr/bin:/bin"}
	var out bytes.Buffer
	cmd.Stdout = &out
	if err := cmd.Run(); err != nil && out.Len() == 0 {
		return ""
	}
	return out.String()
}

// processStart is pid's start time as ps prints lstart, or "" when ps no longer reports one.
func processStart(pid int) string {
	return strings.TrimSpace(psListing("-o", "lstart=", "-p", strconv.Itoa(pid)))
}

// groupMembers lists, without arguments, every process whose process group is pgid.
func groupMembers(pgid int) string {
	var b strings.Builder
	for line := range strings.SplitSeq(psListing("-axo", "pid=,ppid=,pgid=,lstart=,comm="), "\n") {
		fields := strings.Fields(line)
		if len(fields) >= 3 && fields[2] == strconv.Itoa(pgid) {
			b.WriteString(strings.TrimSpace(line) + "\n")
		}
	}
	return b.String()
}

func errText(err error) string {
	if err == nil {
		return ""
	}
	return err.Error()
}
