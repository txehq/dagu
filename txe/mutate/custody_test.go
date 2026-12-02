//go:build !windows

// Copyright (C) 2026 TXE
// SPDX-License-Identifier: GPL-3.0-or-later

package mutate_test

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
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
// shell test starts is appended to it as JSON lines (launched, leader, settled or outstanding),
// and a caller that had to SIGKILL the test reports from this record and signals nothing: with the
// test gone, the leaders are reaped by launchd or init and their group ids are unanchored (TXE-9429).
const custodyFileEnv = "TXE_MUTATE_CUSTODY_FILE"

// groupCustody owns the process groups one test starts. Each child is started with Setsid, so its
// pid is its session's and process group's id.
//
// The ownership anchor is the leader itself, kept UNREAPED: a process that has not been reaped,
// running or a zombie, keeps its pid, and so the group id, from being reused. So the test reaps
// the leader itself, and only at the very end. It polls the leader's state with ps until it is a
// zombie (never Process.Wait, which reaps first), then makes sure no other member of the group is
// left, killing the group if one is, and only when the group is confirmed to hold nothing but the
// zombie leader does it reap it (cmd.Wait) and close custody, in one step under c.mu. Every
// signal this code sends to a group (the run's bound, settlement, the signal handler) is sent
// while that group's leader is unreaped, so it can never reach a reused id.
//
// A group that cannot be confirmed empty stays OUTSTANDING: its leader is left unreaped, it stays
// in c.open, the record says "outstanding", and the run fails. Only confirmed emptiness writes
// "settled".
//
// Launch and the signal handler are serialised by c.mu: Start and registration happen under the
// lock, and the handler takes the lock, marks custody closing (no new launch), kills every open
// group and exits while holding it. A handled signal therefore cannot fall between Start and
// registration. SIGKILL cannot be handled: the caller then reports from the record (plan-r6 §2).
//
// Every record write is checked. The first failure is kept, reported, and fails the test as
// incomplete custody; the signal handler reports its write and sync failures on stderr.
type groupCustody struct {
	mu        sync.Mutex
	open      map[int]string // pgid -> test name: launched, leader not yet reaped
	closing   bool           // a handled signal arrived; no new launch
	record    *os.File       // the custody record, or nil
	recordErr error          // the first failed record write
	stop      chan struct{}
}

// newGroupCustody opens the custody record named by custodyFileEnv, if set, and installs the
// signal handler for the life of the calling test.
func newGroupCustody(t *testing.T) *groupCustody {
	t.Helper()
	c := &groupCustody{open: map[int]string{}, stop: make(chan struct{})}
	if path := os.Getenv(custodyFileEnv); path != "" {
		require.True(t, filepath.IsAbs(path), "%s must be an absolute path", custodyFileEnv)
		f, err := os.OpenFile(path, os.O_WRONLY|os.O_APPEND|os.O_CREATE, 0o600)
		require.NoError(t, err, "custody record %s", path)
		c.record = f
	}
	signals := make(chan os.Signal, 1)
	signal.Notify(signals, syscall.SIGTERM, syscall.SIGINT, syscall.SIGHUP)
	go func() {
		select {
		case sig := <-signals:
			c.mu.Lock() // held until exit: no launch, reap or close can follow
			c.closing = true
			for pgid := range c.open {
				// Every open group's leader is unreaped (see the type comment), so pgid is ours.
				err := syscall.Kill(-pgid, syscall.SIGKILL)
				if werr := c.write(map[string]any{"event": "killed-on-signal", "pgid": pgid, "signal": sig.String(), "error": errText(err)}); werr != nil {
					fmt.Fprintf(os.Stderr, "custody: record write failed for group %d: %v\n", pgid, werr)
				}
			}
			if c.record != nil {
				if err := c.record.Sync(); err != nil {
					fmt.Fprintf(os.Stderr, "custody: record sync failed: %v\n", err)
				}
			}
			if c.recordErr != nil {
				fmt.Fprintf(os.Stderr, "custody: record incomplete: %v\n", c.recordErr)
			}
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
			t.Errorf("custody: process group %d (%s) was never confirmed empty; its leader is left unreaped and the record says outstanding", pgid, name)
		}
		if c.record != nil {
			if err := c.record.Sync(); err != nil {
				c.fail(err)
			}
			if err := c.record.Close(); err != nil {
				c.fail(err)
			}
		}
		if c.recordErr != nil {
			t.Errorf("custody: the record is incomplete, so a caller cannot rely on it: %v", c.recordErr)
		}
	})
	return c
}

// fail keeps the first record failure. The caller holds c.mu.
func (c *groupCustody) fail(err error) {
	if c.recordErr == nil {
		c.recordErr = err
	}
}

// write appends one JSON line to the record and checks it fully. The caller holds c.mu.
func (c *groupCustody) write(entry map[string]any) error {
	if c.record == nil {
		return nil
	}
	entry["at"] = time.Now().UTC().Format(time.RFC3339Nano)
	line, err := json.Marshal(entry)
	if err == nil {
		var n int
		line = append(line, '\n')
		n, err = c.record.Write(line)
		if err == nil && n != len(line) {
			err = fmt.Errorf("short write: %d of %d bytes", n, len(line))
		}
	}
	if err != nil {
		err = fmt.Errorf("custody record %v: %w", entry["event"], err)
		c.fail(err)
	}
	return err
}

// runResult is what custody.run reports about one run.
type runResult struct {
	waitErr  error // cmd.Wait's error, when the leader was reaped
	reaped   bool  // the group was confirmed empty and the leader reaped
	timedOut bool  // the bound passed and the group was killed
}

// run starts cmd in its own session and process group, records it, and keeps its leader
// unreaped until the group is confirmed to hold nothing else; then it reaps the leader with
// cmd.Wait and closes custody. bound limits the run; past it the group is killed.
func (c *groupCustody) run(t *testing.T, cmd *exec.Cmd, bound time.Duration) runResult {
	t.Helper()
	var r runResult
	if cmd.SysProcAttr == nil {
		cmd.SysProcAttr = &syscall.SysProcAttr{}
	}
	cmd.SysProcAttr.Setsid = true

	c.mu.Lock()
	if c.closing {
		c.mu.Unlock()
		t.Fatal("custody: a signal is being handled; no new run starts")
	}
	if err := cmd.Start(); err != nil {
		c.mu.Unlock()
		require.NoError(t, err)
	}
	pgid := cmd.Process.Pid
	c.open[pgid] = t.Name()
	werr := c.write(map[string]any{"event": "launched", "pgid": pgid, "test": t.Name(), "test_pid": os.Getpid()})
	c.mu.Unlock()
	if werr != nil {
		t.Errorf("custody: %v", werr)
	}
	// The leader is unreaped, so this is its own start time. It identifies the leader in a caller's
	// report after a SIGKILL; the in-process custody does not use it, so a failure is recorded, not
	// fatal (plan-r6).
	lstart, lerr := processStart(pgid)
	c.mu.Lock()
	werr = c.write(map[string]any{"event": "leader", "pgid": pgid, "leader_lstart": lstart, "lstart_error": errText(lerr)})
	c.mu.Unlock()
	if werr != nil {
		t.Errorf("custody: %v", werr)
	}

	// Wait for the leader to exit WITHOUT reaping it. Past the bound, kill the group (anchored).
	// Only a successful ps that shows a zombie ends the wait; a failed ps is uncertainty, never exit.
	deadline, giveUp := time.Now().Add(bound), time.Now().Add(bound+10*time.Second)
	for {
		stat, err := leaderStat(pgid)
		if err == nil && strings.HasPrefix(stat, "Z") {
			break
		}
		if !r.timedOut && time.Now().After(deadline) {
			r.timedOut = true
			_ = syscall.Kill(-pgid, syscall.SIGKILL)
		}
		if time.Now().After(giveUp) {
			_, all, _ := groupListing(pgid, false)
			c.outstanding(t, pgid, fmt.Sprintf("the leader was not seen to exit by %s past its bound (last state %q, last ps error: %s)", giveUp.Sub(deadline), stat, errText(err)), all)
			return r
		}
		time.Sleep(10 * time.Millisecond)
	}

	// The leader is a zombie we have not reaped: the group is still ours. Nothing else may be in it,
	// and only a validated listing can say so.
	how := "empty"
	others, all, err := groupListing(pgid, true)
	if err != nil {
		c.outstanding(t, pgid, "the group could not be listed, so its emptiness is unproven: "+err.Error(), all)
		return r
	}
	if others != "" {
		_ = syscall.Kill(-pgid, syscall.SIGKILL)
		how = "killed"
		for until := time.Now().Add(5 * time.Second); ; time.Sleep(50 * time.Millisecond) {
			left, now, lerr := groupListing(pgid, true)
			if lerr == nil && left == "" {
				break
			}
			if time.Now().After(until) {
				c.outstanding(t, pgid, "the group was not confirmed empty 5 s after SIGKILL: "+errText(lerr), now)
				return r
			}
		}
		t.Errorf("custody: process group %d outlived its leader (a background descendant); killed and confirmed gone. members were:\n%s", pgid, others)
	}

	// Confirmed: only the unreaped leader is left. Reap it and close custody in one step, so the
	// signal handler can never see an open group whose leader is already reaped. The pipes have
	// no writer left, so cmd.Wait returns at once (WaitDelay bounds only the pipes).
	c.mu.Lock()
	r.waitErr = cmd.Wait()
	r.reaped = true
	delete(c.open, pgid)
	werr = c.write(map[string]any{"event": "settled", "pgid": pgid, "how": how})
	c.mu.Unlock()
	if werr != nil {
		t.Errorf("custody: %v", werr)
	}
	return r
}

// outstanding leaves a group open, its leader unreaped, and records why. The run fails.
func (c *groupCustody) outstanding(t *testing.T, pgid int, why, members string) {
	t.Helper()
	c.mu.Lock()
	werr := c.write(map[string]any{"event": "outstanding", "pgid": pgid, "why": why, "members": members})
	c.mu.Unlock()
	t.Errorf("custody: process group %d is outstanding: %s; members:\n%s", pgid, why, members)
	if werr != nil {
		t.Errorf("custody: %v", werr)
	}
}

// psBound limits each ps call, so an inspection cannot outlast the run's own bound unseen.
const psBound = 10 * time.Second

// psListing runs ps with an argument-free format and a fixed locale and PATH; nothing it prints
// includes a process's arguments or environment. It FAILS CLOSED: a non-zero exit, a signal,
// the bound or a failed start is an error, and no output is returned with an error, so a caller
// can never read emptiness from a listing that did not succeed. Every use below queries a process
// that must exist (an unreaped leader) or the whole table, so there is no "no match" exit to allow.
func psListing(args ...string) (string, error) {
	ctx, cancel := context.WithTimeout(context.Background(), psBound)
	defer cancel()
	cmd := exec.CommandContext(ctx, "/bin/ps", args...) // a direct child, killed only through os.Process
	cmd.Env = []string{"LC_ALL=C", "PATH=/usr/bin:/bin"}
	cmd.WaitDelay = time.Second
	var out, stderr bytes.Buffer
	cmd.Stdout, cmd.Stderr = &out, &stderr
	err := cmd.Run()
	if err == nil && ctx.Err() != nil {
		err = ctx.Err()
	}
	if err != nil {
		return "", fmt.Errorf("ps %s: %w (stderr %q)", strings.Join(args, " "), err, strings.TrimSpace(stderr.String()))
	}
	return out.String(), nil
}

// processStart is pid's start time as ps prints lstart.
func processStart(pid int) (string, error) {
	out, err := psListing("-o", "lstart=", "-p", strconv.Itoa(pid))
	if err != nil {
		return "", err
	}
	if s := strings.TrimSpace(out); s != "" {
		return s, nil
	}
	return "", fmt.Errorf("ps reported no start time for %d", pid)
}

// leaderStat is the state ps reports for pid, which must exist (it is our unreaped leader).
func leaderStat(pid int) (string, error) {
	out, err := psListing("-o", "stat=", "-p", strconv.Itoa(pid))
	if err != nil {
		return "", err
	}
	if s := strings.TrimSpace(out); s != "" {
		return s, nil
	}
	return "", fmt.Errorf("ps reported no state for %d", pid)
}

// groupListing reads the whole process table once and returns the members of pgid's group other
// than its leader, and all of them, without arguments. The listing proves something only if it
// validates: ps succeeded, every line parses (numeric pid and pgid, a state), and it shows the
// group's own leader (pid == pgid), as a zombie when zombieLeader is set. Otherwise it is an error,
// and an error never counts as an empty group.
func groupListing(pgid int, zombieLeader bool) (others, all string, err error) {
	out, err := psListing("-axo", "pid=,pgid=,stat=,lstart=,comm=")
	if err != nil {
		return "", "", err
	}
	var o, a strings.Builder
	sawLeader := false
	for line := range strings.SplitSeq(out, "\n") {
		if strings.TrimSpace(line) == "" {
			continue
		}
		fields := strings.Fields(line)
		if len(fields) < 3 {
			return "", "", fmt.Errorf("ps listing has an unparseable line %q", line)
		}
		pid, perr := strconv.Atoi(fields[0])
		group, gerr := strconv.Atoi(fields[1])
		if perr != nil || gerr != nil {
			return "", "", fmt.Errorf("ps listing has an unparseable line %q", line)
		}
		if group != pgid {
			continue
		}
		entry := strings.TrimSpace(line) + "\n"
		a.WriteString(entry)
		if pid == pgid {
			sawLeader = !zombieLeader || strings.HasPrefix(fields[2], "Z")
			continue
		}
		o.WriteString(entry)
	}
	if !sawLeader {
		return "", a.String(), fmt.Errorf("the listing does not show group %d's own leader (zombie required: %v), so it proves nothing about the group", pgid, zombieLeader)
	}
	return o.String(), a.String(), nil
}

func errText(err error) string {
	if err == nil {
		return ""
	}
	return err.Error()
}

var errNotReaped = errors.New("the run's process group was not confirmed empty, so its leader was not reaped")
