// Copyright (C) 2026 Yota Hamada
// SPDX-License-Identifier: GPL-3.0-or-later

package runtime_test

import (
	"context"
	"fmt"
	"os"
	"path"
	"path/filepath"
	"syscall"
	"testing"
	"time"

	"github.com/dagucloud/dagu/v2/internal/cmn/cmdutil"
	"github.com/dagucloud/dagu/v2/internal/ir"
	"github.com/dagucloud/dagu/v2/internal/runtime"
	"github.com/dagucloud/dagu/v2/internal/runtime/builtin/chat"
	"github.com/dagucloud/dagu/v2/internal/test"
	"github.com/google/uuid"
	"github.com/stretchr/testify/require"
)

func successStep(name string, depends ...string) ir.Step {
	return newStep(name, withDepends(depends...), withCommand("exit 0"))
}

func failStep(name string, depends ...string) ir.Step {
	return newStep(name, withDepends(depends...), withCommand("exit 1"))
}

func waitStep(name string, depends ...string) ir.Step {
	return newStep(name, withDepends(depends...), withCommand("exit 0"), withApproval(&ir.ApprovalConfig{}))
}

type stepOption func(*ir.Step)

func withDepends(depends ...string) stepOption {
	return func(step *ir.Step) {
		step.Depends = depends
	}
}

func withContinueOn(c ir.ContinueOn) stepOption {
	return func(step *ir.Step) {
		step.ContinueOn = c
	}
}

func withRetryPolicy(limit int, interval time.Duration) stepOption {
	return func(step *ir.Step) {
		step.RetryPolicy.Limit = limit
		step.RetryPolicy.Interval = interval
	}
}

func withRepeatPolicy(repeat bool, interval time.Duration) stepOption {
	return func(step *ir.Step) {
		if repeat {
			step.RepeatPolicy.RepeatMode = ir.RepeatModeWhile
		}
		step.RepeatPolicy.Interval = interval
	}
}

func withPrecondition(condition *ir.Condition) stepOption {
	return func(step *ir.Step) {
		step.Preconditions = []*ir.Condition{condition}
	}
}

func withScript(script string) stepOption {
	return func(step *ir.Step) {
		step.Script = script
	}
}

func withWorkingDir(dir string) stepOption {
	return func(step *ir.Step) {
		step.Dir = dir
	}
}

func withOutput(output string) stepOption {
	return func(step *ir.Step) {
		step.Output = output
	}
}

func withStdout(stdout string) stepOption {
	return func(step *ir.Step) {
		step.Stdout = stdout
	}
}

func withStderr(stderr string) stepOption {
	return func(step *ir.Step) {
		step.Stderr = stderr
	}
}

func withStdin(stdin string) stepOption {
	return func(step *ir.Step) {
		step.Stdin = stdin
	}
}

func withEnvVars(envs ...string) stepOption {
	return func(step *ir.Step) {
		step.Env = append(step.Env, envs...)
	}
}

// parseCommand parses a command string into a CommandEntry.
func parseCommand(command string) ir.CommandEntry {
	cmd, args, err := cmdutil.SplitCommand(command)
	if err != nil {
		panic(fmt.Errorf("failed to parse command %q: %w", command, err))
	}
	return ir.CommandEntry{
		Command:     cmd,
		Args:        args,
		CmdWithArgs: command,
	}
}

func withCommand(command string) stepOption {
	return func(step *ir.Step) {
		step.Commands = []ir.CommandEntry{parseCommand(command)}
	}
}

func withShell(shell string) stepOption {
	return func(step *ir.Step) {
		step.Shell = shell
	}
}

func sequentialGuardScript(name, lockDir string) string {
	if windowsShellTest() {
		return fmt.Sprintf(`
			$lockFile = %s
			try {
				$lock = [System.IO.File]::Open($lockFile, [System.IO.FileMode]::CreateNew, [System.IO.FileAccess]::Write, [System.IO.FileShare]::None)
			} catch [System.IO.IOException] {
				Write-Error "sequential step %s overlapped another active step"
				exit 1
			}
			try {
				%s
			} finally {
				$lock.Dispose()
				Remove-Item -LiteralPath $lockFile -Force -ErrorAction SilentlyContinue
			}
		`, test.PowerShellQuote(shellTestPath(lockDir)), name,
			test.Sleep(platformTestDuration(300*time.Millisecond, 600*time.Millisecond)))
	}

	return fmt.Sprintf(`
		lock_dir=%s
		if ! mkdir "$lock_dir"; then
			echo "sequential step %s overlapped another active step" >&2
			exit 1
		fi
		trap 'rmdir "$lock_dir"' EXIT
		%s
	`, test.PosixQuote(lockDir), name, test.Sleep(300*time.Millisecond))
}

func concurrentBarrierScript(name, readyDir string, readyCount int, timeout time.Duration) string {
	timeoutSeconds := int(timeout / time.Second)
	if timeout%time.Second != 0 {
		timeoutSeconds++
	}
	if windowsShellTest() {
		return fmt.Sprintf(`
			$readyDir = %s
			New-Item -ItemType Directory -Path $readyDir -Force | Out-Null
			New-Item -ItemType File -Path (Join-Path $readyDir %s) -Force | Out-Null
			$deadline = (Get-Date).AddSeconds(%d)
			while (@(Get-ChildItem -LiteralPath $readyDir -File).Count -lt %d) {
				if ((Get-Date) -ge $deadline) {
					Write-Error "concurrent step %s did not observe all active steps"
					exit 1
				}
				Start-Sleep -Milliseconds 50
			}
		`, test.PowerShellQuote(shellTestPath(readyDir)), test.PowerShellQuote(name),
			timeoutSeconds, readyCount, name)
	}

	return fmt.Sprintf(`
		ready_dir=%s
		mkdir -p "$ready_dir"
		: > "$ready_dir/%s"
		deadline=$(( $(date +%%s) + %d ))
		while true; do
			ready_count=$(find "$ready_dir" -type f | wc -l | tr -d '[:space:]')
			if [ "$ready_count" -ge %d ]; then
				break
			fi
			if [ "$(date +%%s)" -ge "$deadline" ]; then
				echo "concurrent step %s did not observe all active steps" >&2
				exit 1
			fi
			%s
		done
	`, test.PosixQuote(readyDir), name, timeoutSeconds, readyCount, name,
		test.Sleep(50*time.Millisecond))
}

func withID(id string) stepOption {
	return func(step *ir.Step) {
		step.ID = id
	}
}

func withApproval(approval *ir.ApprovalConfig) stepOption {
	return func(step *ir.Step) {
		step.Approval = approval
	}
}

func withHumanTask(task *ir.HumanTaskConfig) stepOption {
	return func(step *ir.Step) {
		step.HumanTask = task
	}
}

func withStepTimeout(d time.Duration) stepOption {
	return func(step *ir.Step) {
		step.Timeout = d
	}
}

func newStep(name string, opts ...stepOption) ir.Step {
	step := ir.Step{Name: name}
	for _, opt := range opts {
		opt(&step)
	}

	return step
}

type testHelper struct {
	test.Helper

	runner *runtime.Runner
	cfg    *runtime.Config
}

type runnerOption func(*runtime.Config)

func withTimeout(d time.Duration) runnerOption {
	return func(cfg *runtime.Config) {
		cfg.Timeout = d
	}
}

func withMaxActiveRuns(n int) runnerOption {
	return func(cfg *runtime.Config) {
		cfg.MaxActiveSteps = n
	}
}

func withForcedStatus(status ir.Status) runnerOption {
	return func(cfg *runtime.Config) {
		cfg.ForcedStatus = &status
	}
}

func withDAGAutoRetry(count, limit int, isRoot bool) runnerOption {
	return func(cfg *runtime.Config) {
		cfg.DAGRunAutoRetryCount = count
		cfg.DAGRunAutoRetryLimit = limit
		cfg.DAGRunIsRoot = isRoot
	}
}

func newHandlerStep(_ *testing.T, name, id, command string) ir.Step {
	return ir.Step{
		Name:     name,
		ID:       id,
		Commands: []ir.CommandEntry{parseCommand(command)},
	}
}

func withOnInit(step ir.Step) runnerOption {
	return func(cfg *runtime.Config) {
		cfg.OnInit = &step
	}
}

func withSkipHandlers() runnerOption {
	return func(cfg *runtime.Config) {
		cfg.SkipHandlers = true
	}
}

func withOnSuccess(step ir.Step) runnerOption {
	return func(cfg *runtime.Config) {
		cfg.OnSuccess = &step
	}
}

func withOnFailure(step ir.Step) runnerOption {
	return func(cfg *runtime.Config) {
		cfg.OnFailure = &step
	}
}

func withOnExit(step ir.Step) runnerOption {
	return func(cfg *runtime.Config) {
		cfg.OnExit = &step
	}
}

func withOnAbort(step ir.Step) runnerOption {
	return func(cfg *runtime.Config) {
		cfg.OnAbort = &step
	}
}

func setupRunner(t *testing.T, opts ...runnerOption) testHelper {
	t.Helper()

	th := test.Setup(t)

	cfg := &runtime.Config{
		LogDir:   th.Config.Paths.LogDir,
		DAGRunID: uuid.Must(uuid.NewV7()).String(),
	}
	for _, opt := range opts {
		opt(cfg)
	}
	r := runtime.New(cfg)

	return testHelper{
		Helper: th,
		runner: r,
		cfg:    cfg,
	}
}

func platformTestDuration(nonWindows, windows time.Duration) time.Duration {
	if windowsShellTest() {
		return windows
	}
	return nonWindows
}

func (th testHelper) newPlan(t *testing.T, steps ...ir.Step) planHelper {
	t.Helper()

	plan, err := runtime.NewPlan(steps...)
	require.NoError(t, err)

	return planHelper{
		testHelper: th,
		Plan:       plan,
		workDir:    t.TempDir(),
	}
}

type planHelper struct {
	testHelper
	*runtime.Plan
	workDir string
}

func (ph planHelper) assertRun(t *testing.T, expectedStatus ir.Status) runResult {
	t.Helper()

	dag := &ir.DAG{Name: "test_dag", WorkingDir: ph.workDir}
	logFilename := fmt.Sprintf("%s_%s.log", dag.Name, ph.cfg.DAGRunID)
	logFilePath := path.Join(ph.cfg.LogDir, logFilename)

	ctx := runtime.NewContext(ph.Context, dag, ph.cfg.DAGRunID, logFilePath)

	progressCh := make(chan runtime.ProgressUpdate)
	drained := drainProgress(progressCh)

	err := ph.runner.Run(ctx, ph.Plan, progressCh)

	close(progressCh)

	switch expectedStatus {
	case ir.Succeeded, ir.Aborted, ir.Waiting, ir.Rejected:
		require.NoError(t, err)

	case ir.Failed:
		require.Error(t, err)

	case ir.PartiallySucceeded:
		// A failed step allowed to continue reports an error; a step an
		// executor marked partially succeeded does not.

	case ir.Running, ir.NotStarted, ir.Queued:
		t.Errorf("unexpected status %s", expectedStatus)

	}

	require.Equal(t, expectedStatus.String(), ph.runner.Status(ctx, ph.Plan).String(),
		"expected status %s, got %s", expectedStatus, ph.runner.Status(ctx, ph.Plan))

	return runResult{
		planHelper: ph,
		Done:       <-drained,
		Error:      err,
	}
}

func (ph planHelper) signal(sig syscall.Signal) {
	ph.runner.Signal(ph.Context, ph.Plan, sig, nil, false)
}

func (ph planHelper) cancel(t *testing.T) {
	t.Helper()

	ph.runner.Cancel(ph.Plan)
}

type runResult struct {
	planHelper
	Done  []*runtime.Node
	Error error
}

func (rr runResult) assertNodeStatus(t *testing.T, stepName string, expected ir.NodeStatus) {
	t.Helper()

	target := rr.GetNodeByName(stepName)
	if target == nil {
		if rr.cfg.OnExit != nil && rr.cfg.OnExit.Name == stepName {
			target = rr.runner.HandlerNode(ir.HandlerOnExit)
		}
		if rr.cfg.OnSuccess != nil && rr.cfg.OnSuccess.Name == stepName {
			target = rr.runner.HandlerNode(ir.HandlerOnSuccess)
		}
		if rr.cfg.OnFailure != nil && rr.cfg.OnFailure.Name == stepName {
			target = rr.runner.HandlerNode(ir.HandlerOnFailure)
		}
		if rr.cfg.OnAbort != nil && rr.cfg.OnAbort.Name == stepName {
			target = rr.runner.HandlerNode(ir.HandlerOnAbort)
		}
	}

	require.NotNil(t, target, "step %s not found", stepName)
	require.Equal(t, expected.String(), target.State().Status.String(), "expected status %q, got %q", expected.String(), target.State().Status.String())
}

func (rr runResult) nodeByName(t *testing.T, stepName string) *runtime.Node {
	t.Helper()

	if node := rr.GetNodeByName(stepName); node != nil {
		return node
	}

	if rr.cfg.OnExit != nil && rr.cfg.OnExit.Name == stepName {
		return rr.runner.HandlerNode(ir.HandlerOnExit)
	}
	if rr.cfg.OnSuccess != nil && rr.cfg.OnSuccess.Name == stepName {
		return rr.runner.HandlerNode(ir.HandlerOnSuccess)
	}
	if rr.cfg.OnFailure != nil && rr.cfg.OnFailure.Name == stepName {
		return rr.runner.HandlerNode(ir.HandlerOnFailure)
	}
	if rr.cfg.OnAbort != nil && rr.cfg.OnAbort.Name == stepName {
		return rr.runner.HandlerNode(ir.HandlerOnAbort)
	}

	require.FailNow(t, "step not found", "step %s not found in nodes", stepName)
	return nil
}

// mockMessagesHandler is a mock implementation of ChatMessagesHandler for testing.
type mockMessagesHandler struct {
	messages   map[string][]ir.LLMMessage
	readErr    error
	writeErr   error
	writeCalls int
}

var _ runtime.ChatMessagesHandler = (*mockMessagesHandler)(nil)

func newMockMessagesHandler() *mockMessagesHandler {
	return &mockMessagesHandler{
		messages: make(map[string][]ir.LLMMessage),
	}
}

func (m *mockMessagesHandler) ReadStepMessages(_ context.Context, stepName string) ([]ir.LLMMessage, error) {
	if m.readErr != nil {
		return nil, m.readErr
	}
	return m.messages[stepName], nil
}

func (m *mockMessagesHandler) WriteStepMessages(_ context.Context, stepName string, messages []ir.LLMMessage) error {
	m.writeCalls++
	if m.writeErr != nil {
		return m.writeErr
	}
	m.messages[stepName] = messages
	return nil
}

func withMessagesHandler(handler runtime.ChatMessagesHandler) runnerOption {
	return func(cfg *runtime.Config) {
		cfg.MessagesHandler = handler
	}
}

func withExecutorType(t string) stepOption {
	return func(step *ir.Step) {
		step.ExecutorConfig.Type = t
	}
}

func chatStep(name string, depends ...string) ir.Step {
	return newStep(name, withDepends(depends...), withExecutorType(ir.ExecutorTypeChat))
}

// pollUntil calls cond every 5 ms until it reports true or returns an error,
// and returns that error. It sets no wall-clock deadline, and that is safe
// because go test -timeout still catches a condition that never comes: it
// fails the test binary, after 10 minutes by default (CI's test shards set no
// other value), and prints the stack of every goroutine. A deadline would
// instead assert a latency the code does not promise: in TXE-9670 a loaded CI
// runner took 4.9 s for an attempt that takes 10 ms on an idle one.
// TestSelectHasNoWindow and TestNoEventuallyWindow refuse such a deadline.
//
// A poll can still miss a state that lasts only briefly, and then it waits
// for good. Hold such a state open until the test acts, with gatedCommand or
// newGate. cond must return an error once the state can no longer come, so
// that the test fails at once instead of hanging.
func pollUntil(cond func() (bool, error)) error {
	for {
		ok, err := cond()
		if ok || err != nil {
			return err
		}
		time.Sleep(5 * time.Millisecond)
	}
}

// waitUntil polls cond with pollUntil until it holds, and returns nil. Once
// plan has finished, it reads cond one last time and returns an error naming
// what if cond still fails, since the state can no longer come. Runner.Run
// defers plan.Finish, so the plan counts as running while lifecycle handlers
// run.
//
// It does not touch t. Callers usually run it in a goroutine, which must not
// call t.FailNow, so they send the error on a buffered channel and check it in
// the test goroutine with require.NoError.
func waitUntil(plan *runtime.Plan, what string, cond func() bool) error {
	return pollUntil(func() (bool, error) {
		if cond() {
			return true, nil
		}
		if plan.IsFinished() {
			if cond() {
				return true, nil
			}
			return false, fmt.Errorf("the run finished before %s", what)
		}
		return false, nil
	})
}

// waitForNodeStatus waits with waitUntil until the named node has status.
func waitForNodeStatus(plan *runtime.Plan, name string, status ir.NodeStatus) error {
	return waitUntil(plan, fmt.Sprintf("step %s reached status %v", name, status), func() bool {
		node := plan.GetNodeByName(name)
		return node != nil && node.State().Status == status
	})
}

// waitForNodeDoneCount waits with waitUntil until the named node's DoneCount
// is at least minCount.
func waitForNodeDoneCount(plan *runtime.Plan, name string, minCount int) error {
	return waitUntil(plan, fmt.Sprintf("step %s finished %d times", name, minCount), func() bool {
		node := plan.GetNodeByName(name)
		return node != nil && node.State().DoneCount >= minCount
	})
}

// waitForNodeRepeatScheduled waits with waitUntil until the named node has
// finished once and the runner has started to repeat it. Repeated is never
// cleared, so the state holds once reached.
func waitForNodeRepeatScheduled(plan *runtime.Plan, name string) error {
	return waitUntil(plan, fmt.Sprintf("step %s was repeated", name), func() bool {
		node := plan.GetNodeByName(name)
		return node != nil && node.State().DoneCount >= 1 && node.State().Repeated
	})
}

// waitForFile waits with waitUntil until path exists.
func waitForFile(plan *runtime.Plan, path string) error {
	return waitUntil(plan, path+" existed", func() bool {
		_, err := os.Stat(path)
		return err == nil
	})
}

// actWhen runs wait in a goroutine and then, if wait returned nil, act. The
// returned channel yields wait's error once act has returned. Check it in the
// test goroutine with require.NoError after the run, so a state that never
// came fails the test.
func actWhen(wait func() error, act func()) <-chan error {
	result := make(chan error, 1)
	go func() {
		err := wait()
		if err == nil {
			act()
		}
		result <- err
	}()
	return result
}

// gate holds a step's command open: the command writes started, then waits
// until release exists. A test waits for started, so that a short state
// such as Running cannot pass before it looks, and acts while the step is
// held.
type gate struct {
	started, release string
}

// newGate returns a gate in a new temporary directory. Its cleanup writes
// release, so that a command the test never stopped or released does not
// outlive the test.
func newGate(t *testing.T) gate {
	t.Helper()
	dir := t.TempDir()
	g := gate{started: filepath.Join(dir, "started"), release: filepath.Join(dir, "release")}
	t.Cleanup(func() { _ = g.open() })
	return g
}

// command is the step command that writes started and waits for release.
func (g gate) command() string { return gatedCommand(g.started, g.release) }

// open writes release, which lets the command finish.
func (g gate) open() error { return os.WriteFile(g.release, nil, 0o600) }

// drainProgress consumes progress updates until ch is closed, acknowledging
// each one so the runner is never left waiting on a durability ack. The
// returned channel yields the nodes seen, in order, once ch is drained.
func drainProgress(ch chan runtime.ProgressUpdate) <-chan []*runtime.Node {
	drained := make(chan []*runtime.Node, 1)
	go func() {
		var nodes []*runtime.Node
		for update := range ch {
			update.Ack(nil)
			nodes = append(nodes, update.Node)
		}
		drained <- nodes
	}()
	return drained
}

func init() {
	chat.RegisterMockExecutors()
}
