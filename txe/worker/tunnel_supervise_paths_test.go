// Copyright (C) 2026 TXE
// SPDX-License-Identifier: GPL-3.0-or-later

//go:build unix

package worker_test

import (
	"encoding/json"
	"fmt"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// The two ways the dagu tunnel recovers when the API server's forward it depends on (the
// Hivelocity kube API forward on 127.0.0.1:26443) is replaced, and the launch loop while that
// forward is not accepting (TXE-9542; txehq/txe docs/specs/hivelocity-tunnel-liveness/design.md
// §5.2, TXE-9529):
//
//	path A  kubectl's connection to the API server closes and kubectl exits: the supervisor exits
//	        with kubectl's code and records nothing; launchd starts it again.
//	path B  kubectl stays up with its streams broken: the supervisor replaces it only after its
//	        own required time, doubled for each replacement it recorded in the last hour.
//	loop    while the API server refuses, each new kubectl exits at start; each exit is passed
//	        through and recorded nowhere, so nothing bounds how many launches there are: only
//	        launchd's spacing between them.
//
// These pin today's behaviour; whether path A should be counted is a question for the
// supervisor's owner, and these tests do not decide it.

// upstreamKubectl stands in for `kubectl port-forward` whose life is tied to its connection to
// the API server, here a local listener the test owns (the "upstream"). At start it appends its
// pid to the launches file and connects to the upstream: refused, it exits 1 at once, as kubectl
// does when it cannot reach the API server. Connected, it serves the UI and coordinator ports as
// a healthy forward, and exits 1 when the upstream closes its connection, as kubectl does when its
// shared connection ends. SIGTERM, SIGINT and SIGHUP end it with 0, as the main fake does.
//
// With a 6th argument "probed" (TXE-9723), it does not exit when the upstream closes: it writes
// the same line, then accepts each connection on both ports and closes it unanswered, so both of
// the supervisor's probes fail at once, and exits 1 only once it has accepted a connection on the
// coordinator port, holding that connection open until it exits. The supervisor probes that port
// only after the UI probe has failed, so it has run one failing round, and logged it, before
// kubectl's exit can be seen: the order that the default mode leaves to the scheduler.
//
// With a 6th argument "held" (TXE-9752), it waits after it has recorded its launch, before it
// tries the upstream, until the test opens the FIFO at <launches>.hold for writing: the test
// decides when kubectl may exit, so a round can be made to run first with no sleep.
const upstreamKubectl = `
import os, signal, socket, sys, threading
upstream, ui, coord, launches, pid_file = sys.argv[1:6]
probed = sys.argv[6:7] == ["probed"]
held = sys.argv[6:7] == ["held"]
lost = threading.Event()
with open(launches, "a") as f:
    f.write(f"{os.getpid()}\n")
open(pid_file, "w").write(str(os.getpid()))
for s in (signal.SIGTERM, signal.SIGINT, signal.SIGHUP):
    signal.signal(s, lambda n, _f: os._exit(0))
if held:
    open(launches + ".hold", "rb").close()
try:
    up = socket.create_connection(("127.0.0.1", int(upstream)), timeout=2)
except OSError as e:
    sys.stderr.write(f"fake kubectl: upstream refused ({type(e).__name__})\n")
    sys.exit(1)
up.settimeout(None)
def serve(port, kind):
    ls = socket.socket(); ls.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    ls.bind(("127.0.0.1", int(port))); ls.listen(16)
    while True:
        c, _ = ls.accept()
        if lost.is_set():
            if kind == "h2":
                os._exit(1)
            c.close()
            continue
        try:
            if kind == "http":
                c.recv(4096)
                c.sendall(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\n{}")
            else:
                c.recv(64)
                c.sendall(b"\x00\x00\x00\x04\x00\x00\x00\x00\x00")
        except OSError:
            pass
        finally:
            c.close()
for port, kind in ((ui, "http"), (coord, "h2")):
    threading.Thread(target=serve, args=(port, kind), daemon=True).start()
while up.recv(4096):
    pass
sys.stderr.write("fake kubectl: lost connection to the upstream\n")
if not probed:
    sys.exit(1)
sys.stderr.flush()
lost.set()
threading.Event().wait()
`

// upstreamRig is one supervised agent's files, kept across launches the way launchd's agent keeps
// its state file: the history, the launches record, and the fake's script.
type upstreamRig struct {
	dir, state, launches, fake, workerLog string
	upstream, ui, coord                   int
}

func newUpstreamRig(t *testing.T, history []byte) *upstreamRig {
	t.Helper()
	r := &upstreamRig{dir: t.TempDir()}
	r.state = filepath.Join(r.dir, "supervise-state.json")
	r.launches = filepath.Join(r.dir, "launches")
	r.fake = filepath.Join(r.dir, "fake-kubectl.py")
	r.workerLog = filepath.Join(r.dir, "worker.log")
	require.NoError(t, os.WriteFile(r.fake, []byte(upstreamKubectl), 0o600))
	require.NoError(t, os.WriteFile(r.state, history, 0o600))
	r.upstream, r.ui, r.coord = freePort(t), freePort(t), freePort(t)
	return r
}

// launch starts one supervisor over the fake with the short timings of startSupervised, the way
// launchd starts the agent: a new process each time, over the same state file.
func (r *upstreamRig) launch(t *testing.T, n int) *supervised {
	t.Helper()
	return r.launchWith(t, n, "", nil)
}

// launchWith is launch with the fake in the given mode ("" for the default) and extra supervisor
// options, which override the short timings.
func (r *upstreamRig) launchWith(t *testing.T, n int, mode string, extra []string) *supervised {
	t.Helper()
	script := supervisorScript(t)
	py, err := exec.LookPath("python3")
	require.NoError(t, err)
	s := &supervised{dir: r.dir, state: r.state, pidFile: filepath.Join(r.dir, fmt.Sprintf("pid.%d", n))}
	args := []string{"-I", script, "--ui-port", fmt.Sprint(r.ui), "--coord-port", fmt.Sprint(r.coord),
		"--worker-log", r.workerLog, "--state", r.state,
		"--interval", "0.2", "--grace", "0.3", "--probe-timeout", "0.3", "--unhealthy-after", "1.5",
		"--worker-gap", "0.6", "--kill-timeout", "0.5"}
	args = append(args, extra...)
	args = append(args, "--", py, "-I", r.fake, fmt.Sprint(r.upstream), fmt.Sprint(r.ui), fmt.Sprint(r.coord), r.launches, s.pidFile)
	if mode != "" {
		args = append(args, mode)
	}
	s.cmd = exec.Command(py, args...)
	s.stderr = &syncBuffer{}
	s.cmd.Stdout, s.cmd.Stderr = s.stderr, s.stderr
	s.cmd.Env = []string{"PATH=/usr/bin:/bin"}
	require.NoError(t, s.cmd.Start())
	s.done = make(chan error, 1)
	go func() { s.done <- s.cmd.Wait() }()
	t.Cleanup(func() {
		_ = s.cmd.Process.Kill()
		if pid := s.childPid(); pid > 0 {
			_ = syscall.Kill(pid, syscall.SIGKILL)
		}
	})
	return s
}

func (r *upstreamRig) launchCount(t *testing.T) int {
	t.Helper()
	b, err := os.ReadFile(r.launches)
	if os.IsNotExist(err) {
		return 0
	}
	require.NoError(t, err)
	return len(strings.Fields(string(b)))
}

func (r *upstreamRig) history(t *testing.T) []byte {
	t.Helper()
	b, err := os.ReadFile(r.state)
	require.NoError(t, err)
	return b
}

// recentHistory is a state file holding replacements at the given ages, all inside the hour.
func recentHistory(ages ...time.Duration) []byte {
	now := time.Now()
	restarts := make([]float64, 0, len(ages))
	for _, a := range ages {
		restarts = append(restarts, float64(now.Add(-a).UnixNano())/1e9)
	}
	b, _ := json.Marshal(map[string][]float64{"restarts": restarts})
	return b
}

// Path A: the forward is healthy until its connection to the API server closes; kubectl then
// exits 1. The supervisor exits 1 too, with no replacement, and its history is byte for byte what
// it was: an exit of kubectl is not one of the supervisor's own replacements and never slows the
// next one.
//
// A stream check may run between the upstream closing and the supervisor seeing kubectl's exit, and
// log the path B line (TXE-9723): that line is allowed. The exit is still passed through at once:
// with secondRoundReplaces, a second failing round would have replaced the forward, so no
// "replacing" and an unchanged history show at most one failing round ran before the exit was taken.
// TestTunnelSupervisePathAPassesKubectlsExitAfterAStreamCheck runs that order every time.
func TestTunnelSupervisePathAPassesKubectlsExitWhenItsUpstreamCloses(t *testing.T) {
	seeded := recentHistory(10 * time.Minute)
	r, s := closeUpstreamAfterHealthyRounds(t, "", seeded)

	assert.Equal(t, 1, s.exit(t, 5*time.Second), "the supervisor exits with kubectl's code")
	out := s.stderr.String()
	assert.Contains(t, out, "fake kubectl: lost connection to the upstream")
	assert.LessOrEqual(t, strings.Count(out, "new streams through the forward are failing"), 1)
	assert.NotContains(t, out, "replacing", "the exit is passed through at once, not after a second failing round")
	assert.Equal(t, seeded, r.history(t), "path A is not recorded in the supervisor's history")
	assert.Equal(t, 1, r.launchCount(t))
}

// secondRoundReplaces makes a second failing round replace the forward: new streams alone are
// enough after 1 ms (2 ms with the seeded replacement), and the first failing round has failed for
// 0 s. So a run that ends with kubectl's code, no "replacing" and an unchanged history ran at most
// one failing round, and took kubectl's exit at the wait that follows it.
var secondRoundReplaces = []string{"--streams-only-after", "0.001"}

// closeUpstreamAfterHealthyRounds starts one supervisor over a fake kubectl in the given mode,
// lets it run several healthy rounds, and then closes the fake's connection to the upstream.
func closeUpstreamAfterHealthyRounds(t *testing.T, mode string, seeded []byte) (*upstreamRig, *supervised) {
	t.Helper()
	r := newUpstreamRig(t, seeded)
	up, err := net.Listen("tcp", fmt.Sprintf("127.0.0.1:%d", r.upstream))
	require.NoError(t, err)
	t.Cleanup(func() { _ = up.Close() })
	conns := make(chan net.Conn, 1)
	go func() {
		if c, err := up.Accept(); err == nil {
			conns <- c
		}
	}()

	s := r.launchWith(t, 1, mode, secondRoundReplaces)
	var conn net.Conn
	select {
	case conn = <-conns:
	case <-time.After(5 * time.Second):
		t.Fatalf("the fake kubectl never reached the upstream; output:\n%s", s.stderr)
	}
	// Several healthy rounds first, so the exit below is not a start-up failure.
	s.stillRunning(t, time.Second)
	require.NoError(t, conn.Close())
	return r, s
}

// Path A when a stream check runs before kubectl's exit is seen (TXE-9723): the fake holds its exit
// until the supervisor has probed both ports, so the supervisor logs the path B line every time.
// The line is allowed: the exit is still passed through at the next wait, with no replacement, the
// history byte for byte what it was, and one launch.
func TestTunnelSupervisePathAPassesKubectlsExitAfterAStreamCheck(t *testing.T) {
	seeded := recentHistory(10 * time.Minute)
	r, s := closeUpstreamAfterHealthyRounds(t, "probed", seeded)

	assert.Equal(t, 1, s.exit(t, 5*time.Second), "the supervisor exits with kubectl's code")
	out := s.stderr.String()
	assert.Contains(t, out, "fake kubectl: lost connection to the upstream")
	assert.Equal(t, 1, strings.Count(out, "new streams through the forward are failing"), "one failing round ran")
	assert.NotContains(t, out, "replacing", "the exit was taken at the wait after that round, not at a second one")
	assert.Equal(t, seeded, r.history(t), "path A is not recorded in the supervisor's history")
	assert.Equal(t, 1, r.launchCount(t))
}

// Path B, end to end: kubectl stays up while every new stream fails and the worker's heartbeats
// fail, and the supervisor has replaced it twice in the last hour. It replaces it no earlier than
// the required time doubled twice: 0.5 s × 2² = 2 s here, as 90 s × 2² = 360 s at the installed
// defaults (TestTunnelSupervisePathBBoundsAtTheInstalledDefaults). The history then holds the two
// seeded replacements and this one.
func TestTunnelSupervisePathBWaitsTheDoubledTwiceBound(t *testing.T) {
	dir := t.TempDir()
	state := filepath.Join(dir, "state.json")
	require.NoError(t, os.WriteFile(state, recentHistory(20*time.Minute, 5*time.Minute), 0o600))
	s := startSupervised(t, "ok", "--state", state, "--unhealthy-after", "0.5", "--max-unhealthy-after", "600")
	s.stillRunning(t, 600*time.Millisecond)

	start := time.Now()
	s.setMode(t, "dead-all")
	assert.Equal(t, 75, s.exit(t, 15*time.Second))
	assert.GreaterOrEqual(t, time.Since(start), 2*time.Second, "replaced before 0.5 s × 2²")
	assert.Equal(t, fmt.Sprintf("%d\n", syscall.SIGTERM), s.signals())
	assert.Regexp(t, `replacing the forward: new streams failing for \d+s and worker heartbeats failing for \d+s \(required 2s\)`,
		s.stderr.String())
	var got map[string][]float64
	b, err := os.ReadFile(state)
	require.NoError(t, err)
	require.NoError(t, json.Unmarshal(b, &got))
	assert.Len(t, got["restarts"], 3, "the two seeded replacements and this one")
}

// Path B at the installed agent's timings, on injected clocks with 30 s rounds: the install passes
// no timing option, so the parser's defaults are the bounds (--unhealthy-after 90,
// --max-unhealthy-after 600, --streams-only-after 300, --interval 30, --kill-timeout 10, as the
// TXE-9529 design read on 2026-12-02). With two replacements in the last hour the forward is
// replaced no earlier than 360 s when the worker fails too, and 600 s (the cap of 1200 s) when only
// new streams fail; with three, both are capped at 600 s. A replacement exactly an hour old no
// longer counts at the round it would decide.
func TestTunnelSupervisePathBBoundsAtTheInstalledDefaults(t *testing.T) {
	script := supervisorScript(t)
	program := `
import importlib.util, json, sys
sys.dont_write_bytecode = True
spec = importlib.util.spec_from_file_location("ts", sys.argv[1]); ts = importlib.util.module_from_spec(spec); spec.loader.exec_module(ts)
a = ts.parse(["--ui-port", "1", "--coord-port", "2", "--worker-log", "w", "--state", "s", "--", "kubectl"])
W = 1_000_000.0
def replace(restarts, worker):
    """The first 30 s round (from 0) at which the verdict says replace, and its reason; None up to 1200 s."""
    v = ts.Verdict(a.unhealthy_after, a.max_unhealthy_after, list(restarts), a.streams_only_after)
    for m in range(0, 1201, 30):
        reason = v.observe(m, W + m, False, None if worker is None else W + worker)
        if reason:
            return m, reason
    return None, None
def first(restarts, worker):
    return replace(restarts, worker)[0]
def at(restarts, worker, m):
    """Whether a verdict that has seen failures since 0 says replace at monotonic m."""
    v = ts.Verdict(a.unhealthy_after, a.max_unhealthy_after, list(restarts), a.streams_only_after)
    v.observe(0, W, False, None if worker is None else W + worker)
    return bool(v.observe(m, W + m, False, None if worker is None else W + worker))
two = [W - 1200, W - 300]
three = [W - 1800, W - 1200, W - 300]
print(json.dumps({
  "defaults": [a.unhealthy_after, a.max_unhealthy_after, a.streams_only_after, a.interval, a.kill_timeout],
  "none_both": first([], -1000),
  "two_both": first(two, -1000),
  "two_both_359": at(two, -1000, 359.9), "two_both_360": at(two, -1000, 360),
  "two_alone": first(two, None),
  "two_alone_599": at(two, None, 599.9), "two_alone_600": at(two, None, 600),
  "three_both": first(three, -1000), "three_both_reason": replace(three, -1000)[1],
  "three_both_599": at(three, -1000, 599.9),
  # an hour old exactly at the 180 s round, the one it decides: it no longer counts there
  "expired": first([W + 180 - 3600, W - 300], -1000),
}))
`
	stdout, stderr, err := python(t, "-c", program, script)
	require.NoError(t, err, stderr)
	var got struct {
		Defaults     []float64 `json:"defaults"`
		NoneBoth     *int      `json:"none_both"`
		TwoBoth      *int      `json:"two_both"`
		TwoAlone     *int      `json:"two_alone"`
		ThreeBoth    *int      `json:"three_both"`
		ThreeReason  string    `json:"three_both_reason"`
		Expired      *int      `json:"expired"`
		TwoBoth359   bool      `json:"two_both_359"`
		TwoBoth360   bool      `json:"two_both_360"`
		TwoAlone599  bool      `json:"two_alone_599"`
		TwoAlone600  bool      `json:"two_alone_600"`
		ThreeBoth599 bool      `json:"three_both_599"`
	}
	require.NoError(t, json.Unmarshal([]byte(stdout), &got))

	assert.Equal(t, []float64{90, 600, 300, 30, 10}, got.Defaults, "the installed agent's timings changed: update TXE-9529 §5.2")
	round := func(p *int) any { // nil when no round up to 1200 s replaced
		if p == nil {
			return nil
		}
		return *p
	}
	assert.Equal(t, 90, round(got.NoneBoth), "no recent replacement: 90 s")
	assert.Equal(t, 360, round(got.TwoBoth), "two in the hour: 90 s × 2²")
	assert.False(t, got.TwoBoth359)
	assert.True(t, got.TwoBoth360)
	assert.Equal(t, 600, round(got.TwoAlone), "two in the hour, new streams alone: 300 s × 2² capped at 600 s")
	assert.False(t, got.TwoAlone599)
	assert.True(t, got.TwoAlone600)
	assert.Equal(t, 600, round(got.ThreeBoth), "three in the hour: 90 s × 2³ capped at 600 s")
	assert.False(t, got.ThreeBoth599)
	// The new-streams-alone bound is also 600 s here; the reason shows the worker-and-streams bound
	// itself was capped, not passed over by the other.
	assert.Contains(t, got.ThreeReason, "worker heartbeats failing")
	assert.Contains(t, got.ThreeReason, "(required 600s)")
	assert.Equal(t, 180, round(got.Expired), "a replacement exactly an hour old no longer counts")
}

// hangLimit bounds a wait for an event that a working supervisor and fake reach in well under a
// second on an idle host. It exists only so that a hang fails with the supervisor's output, which
// a go test -timeout panic would lose; it is over 20 times the longest stall seen on a CI runner
// (4.9 s, TXE-9670), so no passing run comes near it, and nothing here measures elapsed time.
const hangLimit = 2 * time.Minute

// refusedGrace keeps the supervisor's first round 30 s away while a refused kubectl exits within
// milliseconds of its start: only a supervisor that does not take that exit at its wait ever runs
// a round before it.
var refusedGrace = []string{"--grace", "30"}

// exitTakenBeforeAnyRound is whether the supervisor's output shows that no round ran: each round
// with kubectl gone fails both probes and logs "failing", and a replacement logs "replacing".
func exitTakenBeforeAnyRound(out string) bool {
	return !strings.Contains(out, "failing") && !strings.Contains(out, "replacing")
}

// waitForOutput waits until the supervisor's output contains want, failing if the supervisor
// exits first or nothing comes within hangLimit.
func waitForOutput(t *testing.T, s *supervised, want string) {
	t.Helper()
	limit := time.After(hangLimit)
	for {
		wake := s.stderr.next()
		if strings.Contains(s.stderr.String(), want) {
			return
		}
		select {
		case <-wake:
		case err := <-s.done:
			// A write and the exit can both be ready, and select picks either: look once more,
			// and leave the exit in s.done for the caller's s.exit.
			if strings.Contains(s.stderr.String(), want) {
				s.done <- err
				return
			}
			t.Fatalf("supervisor exited (%v) before %q; output:\n%s", err, want, s.stderr)
		case <-limit:
			t.Fatalf("no %q within %s; output:\n%s", want, hangLimit, s.stderr)
		}
	}
}

// releaseHeld lets a "held" fake go on by opening its FIFO for writing. The open blocks until the
// fake has opened the FIFO for reading: a failing round shows only that the fake is not serving,
// not that it has reached its open yet (a slow start looks the same to the probes), so the release
// waits for the reader rather than assuming one. It fails if nothing opens within hangLimit; a
// cleanup then opens the read end so that the blocked open returns.
//
// It does not watch the supervisor's exit: a released fake is refused and exits at once, and so
// may the supervisor, before this function has read the release, and a select with both ready
// picks either (TXE-9752 review). The exit stays in s.done for the caller's s.exit; a fake that
// dies before it reaches its open fails here at hangLimit, with the output.
func releaseHeld(t *testing.T, s *supervised, hold string) {
	t.Helper()
	released := make(chan error, 1)
	go func() {
		f, err := os.OpenFile(hold, os.O_WRONLY, 0)
		if err == nil {
			err = f.Close()
		}
		released <- err
	}()
	t.Cleanup(func() {
		if f, err := os.OpenFile(hold, os.O_RDONLY|syscall.O_NONBLOCK, 0); err == nil {
			_ = f.Close()
		}
	})
	select {
	case err := <-released:
		require.NoError(t, err)
	case <-time.After(hangLimit):
		t.Fatalf("the held fake never opened %s within %s; output:\n%s", hold, hangLimit, s.stderr)
	}
}

// The shape exitTakenBeforeAnyRound exists to catch (TXE-9752): a refused kubectl whose exit is
// seen only after a round. The fake is held until the supervisor, at its default 0.3 s grace, has
// logged a failing round, and only then refused; the order is forced by the test, not by timing.
// The run takes well under the 3 s that the loop test's former elapsed-time bound allowed, so
// that bound passed this shape; the outcome does not.
func TestTunnelSuperviseRefusedLaunchOutcomeSeesAnExitTakenAtARound(t *testing.T) {
	r := newUpstreamRig(t, recentHistory(10*time.Minute))
	hold := r.launches + ".hold"
	require.NoError(t, syscall.Mkfifo(hold, 0o600))

	s := r.launchWith(t, 1, "held", nil)
	waitForOutput(t, s, "new streams through the forward are failing")
	releaseHeld(t, s, hold)

	assert.Equal(t, 1, s.exit(t, hangLimit), "the supervisor exits with kubectl's code")
	out := s.stderr.String()
	assert.Contains(t, out, "fake kubectl: upstream refused")
	assert.False(t, exitTakenBeforeAnyRound(out), "an exit seen only after a round must not pass; output:\n%s", out)
}

// Repeated early exits before the upstream recovers. A harness plays launchd: it starts the agent,
// and after each exit starts it again one ThrottleInterval (5 s) later. The spacing is kept on a
// virtual clock, so the test does not sleep it. While the upstream refuses (the first 20 s), each
// kubectl exits 1 at start; from then the upstream accepts and the next launch stays up.
//
// Each of the N = 20 s / 5 s = 4 refused launches ends the supervisor with kubectl's code, at once,
// and records nothing; the first launch after the upstream accepts is the one that recovers; there
// are N + 1 launches in all. Nothing here bounds N: it is the refused time over launchd's spacing,
// and the supervisor's history, unchanged, cannot slow or stop the loop.
//
// "At once" is an outcome, not an elapsed time (TXE-9752): each refused launch runs with
// refusedGrace, and its output shows no round ran (exitTakenBeforeAnyRound), so the supervisor
// took kubectl's exit at its wait. TestTunnelSuperviseRefusedLaunchOutcomeSeesAnExitTakenAtARound
// shows that the outcome catches an exit seen only after a round.
func TestTunnelSuperviseRepeatedEarlyExitsBeforeTheUpstreamRecovers(t *testing.T) {
	const (
		spacing    = 5 * time.Second  // launchd's ThrottleInterval, on the virtual clock
		refusedFor = 20 * time.Second // the upstream refuses until this virtual time
		maxLaunch  = 20
	)
	seeded := recentHistory(10 * time.Minute)
	r := newUpstreamRig(t, seeded)

	var (
		virtual   time.Duration
		codes     []int
		recovered int
		up        net.Listener
	)
	for n := 1; n <= maxLaunch; n++ {
		if up == nil && virtual >= refusedFor {
			l, err := net.Listen("tcp", fmt.Sprintf("127.0.0.1:%d", r.upstream))
			require.NoError(t, err)
			up = l
			t.Cleanup(func() { _ = l.Close() })
		}
		if up == nil {
			s := r.launchWith(t, n, "", refusedGrace)
			code := s.exit(t, hangLimit)
			out := s.stderr.String()
			assert.Contains(t, out, "fake kubectl: upstream refused", "launch %d", n)
			assert.True(t, exitTakenBeforeAnyRound(out), "launch %d: the exit is passed through at start, before any round; output:\n%s", n, out)
			codes = append(codes, code)
			assert.Equal(t, seeded, r.history(t), "launch %d: an early exit is recorded", n)
			virtual += spacing
			continue
		}
		s := r.launch(t, n) // the default 0.3 s grace: the recovered forward is probed for real
		accepted := make(chan net.Conn, 1)
		go func() {
			if c, err := up.Accept(); err == nil {
				accepted <- c
			}
		}()
		select {
		case c := <-accepted:
			t.Cleanup(func() { _ = c.Close() })
		case <-time.After(hangLimit):
			t.Fatalf("launch %d never reached the upstream; output:\n%s", n, s.stderr)
		}
		s.stillRunning(t, 1500*time.Millisecond)
		assert.NotContains(t, s.stderr.String(), "failing", "the recovered forward is healthy")
		recovered = n
		break
	}

	wantRefused := int(refusedFor / spacing)
	assert.Equal(t, []int{1, 1, 1, 1}, codes, "each refused launch exits with kubectl's code")
	assert.Len(t, codes, wantRefused, "refused launches = refused time / spacing")
	assert.Equal(t, wantRefused+1, recovered, "recovery is the first launch after the upstream accepts")
	assert.Equal(t, wantRefused+1, r.launchCount(t), "launches = N + 1")
	assert.Equal(t, seeded, r.history(t), "no early exit is recorded in the supervisor's history")
}
