// Copyright (C) 2026 TXE
// SPDX-License-Identifier: GPL-3.0-or-later

// Package elapsedtime holds the repository check that no test asserts an
// elapsed-time upper bound (TXE-9750, which folds in the internal/runtime
// check of TXE-9686 and the txe/worker check planned in TXE-9753).
//
// A test that asserts something finished within a time measures a latency the
// code does not promise, and a loaded CI runner fails it without any defect.
// In TXE-9670 a loaded runner took 4.9 s for an attempt that takes 10 ms on an
// idle one; in TXE-9750 a Windows runner took 220 ms for retries a test
// bounded at 200 ms.
//
// Assert the outcome that the bound stood for instead: a status, an error, a
// count, or a value the code under test recorded. Where the bound showed that
// a wait was interrupted, make the thing waited on never end by itself, so
// that a missed interrupt hangs into go test -timeout, which prints every
// goroutine's stack.
//
// A decidable lower bound passes: assert.GreaterOrEqual(t, time.Since(start),
// d) says "not before d", and a loaded runner can only make it pass more
// easily. The check passes a time.Since call only where it can read that
// direction from source: every use is the lower-bound argument of a testify
// assert or require Greater, GreaterOrEqual, Less or LessOrEqual (or an f
// form), either the call itself or a variable the same top-level function
// assigns it to. Every other use is refused: an upper bound, a bare
// comparison such as `if time.Since(start) > d { t.Fatal() }` (whose
// direction depends on the branch), a log, arithmetic, a method call on the
// result, or a call that takes it. Every time.Until is refused.
//
// The check reads source, so it has limits. It reads *_test.go files only,
// and only function declarations, not package-level variables. It does not
// see a loop bound by time.Now().Before(deadline), t2.Sub(t1) on stored
// times, a helper of another package that measures for the test, or a
// testify assertion object (a := assert.New(t)), whose calls it refuses as
// undecidable. A variable is matched by name within its top-level function.
package elapsedtime

import (
	"go/ast"
	"go/parser"
	"go/token"
	"io/fs"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// allowed names the measurements TestNoElapsedTimeUpperBound lets stay,
// keyed by "file function" with the file's path from the module root, with
// how many sites in that function it refuses and why. The count must match
// exactly: a new site in an allowed function fails, and so does an entry
// whose sites are gone, so that the entry is deleted with them. A
// pre-existing upper bound names the ticket that drains it; a function with a
// bound and log lines is counted whole, so draining the bound recounts it.
var allowed = map[string]struct {
	count  int
	reason string
}{
	// conformance
	"conformance/spec014_step_run_command/step_run_command_test.go TestCommandFormPowerShellWhenAvailable": {2, notAssertion + "log and adaptive budget"},
	"conformance/spec015_step_run_script/step_run_script_test.go TestScriptFormPowerShellWhenAvailable":    {2, notAssertion + "log and adaptive budget"},
	"conformance/spec039_wait/wait_test.go TestWaitDurationBlocks":                                         {1, notAssertion + "a lower bound whose value is also logged"},
	"conformance/spec072_browser/client_certificate_test.go TestBrowserGuardReportsMissingCertificate":     {1, drainedBy + "TXE-9757"},
	"conformance/spec074_computer/bench_test.go runBenchTask":                                              {1, notAssertion + "benchmark measurement"},
	"conformance/spec083_continuous_runs/api_test.go TestThreeYearsOfSamples":                              {1, drainedBy + "TXE-9757"},

	// internal/browserhost
	"internal/browserhost/certproxy/lifecycle_test.go TestBrowserIDTellsTheWatchWhatItNeeds":           {3, notAssertion + "log"},
	"internal/browserhost/certproxy/pac_test.go TestPACEvaluator":                                      {1, drainedBy + "TXE-9759"},
	"internal/browserhost/devtoolsgate/start_test.go TestStartSeesTheBrowserEndWhileItsHelperLives":    {1, notAssertion + "log"},
	"internal/browserhost/writegate/gate_test.go record":                                               {3, notAssertion + "timeline recorder"},
	"internal/cmd/status_test.go boundedWaitTimeout":                                                   {1, notAssertion + "adaptive budget"},
	"internal/cmn/mailer/mailer_test.go TestMailerTimeout":                                             {1, drainedBy + "TXE-9758"},
	"internal/cmn/value/substitute_unix_test.go TestRunCommandWithContext_DefaultTimeout":              {1, drainedBy + "TXE-9758"},
	"internal/cmn/value/substitute_unix_test.go TestRunCommandWithContext_UsesParentDeadline":          {1, drainedBy + "TXE-9758"},
	"internal/desktop/capture_test.go TestComposeLeavesOutAWindowThatDoesNotDraw":                      {1, drainedBy + "TXE-9759"},
	"internal/desktop/elements_e2e_darwin_test.go TestDarwinDirectInput":                               {3, drainedBy + "TXE-9759 (one bound, two logs)"},
	"internal/desktop/elements_e2e_darwin_test.go TestDarwinElements":                                  {2, notAssertion + "log"},
	"internal/desktop/elements_e2e_windows_test.go median":                                             {1, notAssertion + "timing measurement, logged"},
	"internal/desktop/elements_e2e_windows_test.go TestWindowsDirectInput":                             {4, drainedBy + "TXE-9759 (one bound, three logs)"},
	"internal/desktop/elements_e2e_windows_test.go TestWindowsElements":                                {3, notAssertion + "log"},
	"internal/desktop/elements_e2e_windows_test.go TestWindowsElementsOfChromiumPage":                  {1, notAssertion + "log"},
	"internal/desktop/elements_e2e_windows_test.go TestWindowsElementTimings":                          {1, notAssertion + "log"},
	"internal/engine/main_test.go warmUpPowerShell":                                                    {1, notAssertion + "log"},
	"internal/gitsync/pull_external_test.go TestPullAfterRacyEdit":                                     {1, notAssertion + "a sleep to a file-time boundary"},
	"internal/samples/reader_test.go TestSamplesTiers":                                                 {1, drainedBy + "TXE-9759"},
	"internal/service/frontend/api/v1/editor_scope_steps_test.go TestScopeUpstreamLarge":               {1, drainedBy + "TXE-9763"},
	"internal/service/frontend/auth/session_watch_test.go closedIn":                                    {1, notAssertion + "a measurement its callers compare for equality on a fake clock"},
	"internal/service/frontend/auth/session_watch_test.go TestSessionWatchClosesAtTheSecondTheTokenExpires": {2, notAssertion + "adaptive budget"},
	"internal/service/frontend/auth/session_watch_test.go TestSessionWatchSurvivesAnOutageInsideTheLimit":   {1, notAssertion + "adaptive budget"},
	"internal/service/frontend/auth/session_watch_test.go TestSessionWatchWithASmallGap":                    {1, notAssertion + "adaptive budget"},

	// internal/intg
	"internal/intg/distr/lifecycle_test.go TestCancellation_SingleTask":                                               {1, drainedBy + "TXE-9760"},
	"internal/intg/distr/lifecycle_test.go TestCancellation_WorkerStopDeadlineCancelsHangingHandler":                  {1, drainedBy + "TXE-9760"},
	"internal/intg/distr/refused_worker_test.go TestRefusedWorkerStopsItsRunningStepWithinTheBound":                   {1, notAssertion + "a poll condition"},
	"internal/intg/distr/worker_channel_proofs_test.go TestChannelProofAnExpiredAttemptsQueueSlotComesBack":           {2, drainedBy + "TXE-9760 (one bound, one log)"},
	"internal/intg/distr/worker_channel_rig_test.go TestChannelRigOffline15m":                                         {1, notAssertion + "log"},
	"internal/intg/distr/worker_channel_upload_test.go serve":                                                         {1, notAssertion + "a stream's duration, logged"},
	"internal/intg/distr/worker_channel_upload_test.go TestChannelUploadManyFilesAtTheMeasuredRate":                   {1, notAssertion + "log"},
	"internal/intg/distr/worker_channel_upload_test.go TestChannelUploadStopsWithinItsBoundAfterACancel":              {2, drainedBy + "TXE-9760 (one bound, one log)"},
	"internal/intg/distr/worker_channel_upload_test.go uploadFile":                                                    {1, notAssertion + "a measurement its callers log or lower-bound"},
	"internal/intg/machineauth/issuer_test.go token":                                                                  {1, notAssertion + "a fake issuer's code expiry"},
	"internal/intg/machineauth/release_test.go cancelFromHub":                                                         {1, notAssertion + "log"},
	"internal/intg/machineauth/release_test.go revokeAtIssuer":                                                        {1, notAssertion + "log"},
	"internal/intg/machineauth/release_test.go revokeOwner":                                                           {1, notAssertion + "log"},
	"internal/intg/machineauth/release_test.go staleAttempt":                                                          {1, drainedBy + "TXE-9760"},
	"internal/intg/sched_test.go TestScheduleEditWhileSuspendedDoesNotSuppressNewSlot":                                {1, notAssertion + "fake clock"},
	"internal/intg/sched_test.go TestSchedulerPauseSuppressesDispatchUntilResumed":                                    {1, notAssertion + "fake clock"},
	"internal/intg/sftp_test.go TestSFTPExecutorIntegration":                                                          {1, drainedBy + "TXE-9760"},
	"internal/intg/ssh_test.go TestSSHExecutorIntegration":                                                            {3, drainedBy + "TXE-9760"},

	// internal/runtime subpackages, which the TXE-9686 check did not read
	"internal/runtime/agent/agent_test.go TestStopConcurrentDeadline":                                                            {2, notAssertion + "adaptive budget"},
	"internal/runtime/agent/agent_test.go TestStopSharedDeadline":                                                                {1, notAssertion + "a sleep to a deadline"},
	"internal/runtime/agent/status_pusher_test.go TestPushStatusUsesBoundedContext":                                              {1, drainedBy + "TXE-9761"},
	"internal/runtime/builtin/browser/stagehand_test.go TestStagehandBoundsUnresponsivePage":                                     {1, drainedBy + "TXE-9762"},
	"internal/runtime/builtin/browser/stagehand_test.go TestStagehandGotoEndsWithItsLoad":                                        {1, drainedBy + "TXE-9762"},
	"internal/runtime/builtin/browser/stagehand_test.go TestStagehandSearchingWindowWaitEndsWithTimeout":                         {1, drainedBy + "TXE-9762"},
	"internal/runtime/builtin/browser/stagehand_test.go TestStagehandSelectorWaitKeepsItsTimeout":                                {1, drainedBy + "TXE-9762"},
	"internal/runtime/builtin/browser/stagehand_test.go TestStagehandWaitsForTheFrameAPressLoads":                                {1, drainedBy + "TXE-9762"},
	"internal/runtime/builtin/browser/stagehand_test.go TestStagehandWorksBehindASearchingWindow":                                {1, drainedBy + "TXE-9762"},
	"internal/runtime/builtin/clickhouse/clickhouse_test.go TestTimeoutStopsStatementOnServer":                                   {1, drainedBy + "TXE-9761"},
	"internal/runtime/builtin/clickhouse/live_test.go TestLive_Timeout":                                                          {1, drainedBy + "TXE-9761"},
	"internal/runtime/builtin/command/command_cancel_unix_test.go TestCommandExecutor_CancelBeforeStart":                         {1, drainedBy + "TXE-9761"},
	"internal/runtime/builtin/command/command_cancel_unix_test.go TestCommandExecutor_TimeoutKillsAtOnceWithoutGrace":            {1, drainedBy + "TXE-9761"},
	"internal/runtime/builtin/computer/computer_test.go TestConditionsOnValues":                                                  {1, drainedBy + "TXE-9762"},
	"internal/runtime/builtin/computer/computer_test.go TestHandlerClearsAScreenThatComesUpSometimes":                            {1, drainedBy + "TXE-9762"},
	"internal/runtime/builtin/computer/computer_test.go TestPollSleepEndsWhenAPersonStarts":                                      {1, drainedBy + "TXE-9762"},
	"internal/runtime/builtin/computer/steady_elements_test.go TestSteadyReadEndsWithItsOperation":                               {1, drainedBy + "TXE-9762"},
	"internal/runtime/builtin/computer/steady_elements_test.go TestSteadyReadWaitsForTheWindowsToSettle":                         {1, drainedBy + "TXE-9762"},
	"internal/runtime/builtin/dag/enqueue_test.go enqueueConcurrencyWaitTimeout":                                                 {1, notAssertion + "adaptive budget"},
	"internal/runtime/builtin/docker/cancel_test.go TestClientExec_StopsStepProcessAndDescendants_WhenContextCanceled":           {2, drainedBy + "TXE-9761 (the bound and its message)"},
	"internal/runtime/builtin/docker/cancel_test.go TestClientRun_LeavesStoppedContainer_WhenKeepContainerAndCanceled":           {2, drainedBy + "TXE-9761 (the bound and its message)"},
	"internal/runtime/builtin/docker/cancel_test.go TestClientRun_StopsContainer_WhenContextCanceled":                            {2, drainedBy + "TXE-9761 (the bound and its message)"},
	"internal/runtime/builtin/docker/cancel_test.go TestRemoveContainerForCleanup_CancelsBlockedRequest":                         {1, drainedBy + "TXE-9761"},
	"internal/runtime/builtin/docker/cancel_test.go TestStopContainer_ForceKillsAfterBlockedStop":                                {1, drainedBy + "TXE-9761"},
	"internal/runtime/builtin/http/http_windows_test.go TestHTTPExecutor_WindowsPerformance":                                     {1, notAssertion + "log of an average"},
	"internal/runtime/builtin/http/http_windows_test.go TestHTTPExecutor_WindowsSpecific":                                        {1, drainedBy + "TXE-9761"},
	"internal/runtime/builtin/js/js_test.go TestJS_Timeout":                                                                      {1, drainedBy + "TXE-9761"},

	// internal/service
	"internal/service/frontend/terminal/connection_test.go TestConnection_CleanupReportsAShellThatDoesNotGo":                      {1, drainedBy + "TXE-9763"},
	"internal/service/frontend/terminal/manager_test.go TestManager_ShutdownObservesCleanupWithinRemainingBudget":                 {1, drainedBy + "TXE-9763"},
	"internal/service/frontend/terminal/manager_test.go TestManager_ShutdownReturnsPromptlyWhenDeadlineExpires":                   {1, drainedBy + "TXE-9763"},
	"internal/service/frontend/terminal/manager_test.go TestManager_ShutdownWaitsForActiveSessionsOnly":                           {1, drainedBy + "TXE-9763"},
	"internal/service/notification/command_test.go TestDeliverCommandTimesOut":                                                    {1, drainedBy + "TXE-9763"},
	"internal/service/notification/command_unix_test.go TestDeliverCommandStopsLeftoverChildren":                                  {1, notAssertion + "a sleep to a deadline"},
	"internal/service/worker/coordreport/artifact_segments_test.go TestACancelledCallerStopsAMovingUpload":                        {1, drainedBy + "TXE-9763"},
	"internal/service/worker/coordreport/artifact_segments_test.go TestAnUploadThatDoesNotMoveEndsWithinItsWindow":                {1, drainedBy + "TXE-9763"},
	"internal/service/worker/coordreport/artifact_segments_test.go TestSmallFilesThatNeverLandEndWithinTheWindow":                 {1, drainedBy + "TXE-9763"},
	"internal/service/worker/coordreport/artifact_segments_test.go TestTheWindowCoversTheFirstCall":                               {1, drainedBy + "TXE-9763"},
	"internal/service/worker/remote_handler_test.go TestFinalSchedulerLogStatusPusher_BoundsSchedulerLogFinalization":             {1, drainedBy + "TXE-9763"},
	"internal/service/worker/worker_test.go TestWorkerStopDeadline":                                                               {1, drainedBy + "TXE-9763"},

	// internal/txe
	"internal/txe/cliauth/authorize_test.go TestAuthorizeDeadlineCoversDiscovery":                                  {1, drainedBy + "TXE-9764"},
	"internal/txe/cliauth/authorize_test.go TestAuthorizeTimesOut":                                                 {1, drainedBy + "TXE-9764"},
	"internal/txe/probe/kubernetes_test.go TestExecPluginIsBounded":                                                {2, drainedBy + "TXE-9764 (the bound and its message)"},
	"internal/txe/registry/paramschema_test.go TestParamSchemaBoundsItsWork":                                       {1, drainedBy + "TXE-9764"},
	"internal/txe/review/claimwait_test.go TestTheRenderedRetryPolicyWaitsOnlyForAHeldClaim":                       {2, notAssertion + "a lower bound returned from a closure"},
	"internal/txe/review/units_test.go TestCommandEffector":                                                        {1, drainedBy + "TXE-9764"},
	"internal/txe/transportauth/credential_test.go TestWaitingForARenewalEndsWithTheCallersContext":                {1, drainedBy + "TXE-9764"},
	"internal/txe/transportauth/renewal_trace_test.go TestRenewalKeepsTheCallersDeadlineAndCancellation":           {2, drainedBy + "TXE-9764"},
	"internal/txe/workerchannel/channel_test.go TestPollWithNoTaskAnswersEmptyWithinItsLimit":                      {1, drainedBy + "TXE-9764"},

	// txe/mutate
	"txe/mutate/guard_registry_test.go TestGuardRegistryReviewP1":              {1, drainedBy + "TXE-9765"},
	"txe/mutate/mutate_test.go TestCleanupInsideDeadline":                      {1, drainedBy + "TXE-9765"},
	"txe/mutate/mutate_test.go TestDeadlineCoversImageCheck":                   {1, drainedBy + "TXE-9765"},
	"txe/mutate/mutate_test.go TestDeadlineStopsRun":                           {1, drainedBy + "TXE-9765"},
	"txe/mutate/mutate_test.go TestDemoDeadlineCoversImageCheck":               {1, drainedBy + "TXE-9765"},
	"txe/mutate/mutate_test.go TestDemoDeadlineRemovesOnlyRecorded":            {1, drainedBy + "TXE-9765"},
	"txe/mutate/mutate_test.go TestDiagnosticDeadlineExhaustedIsSix":           {1, drainedBy + "TXE-9765"},
	"txe/mutate/mutate_test.go TestDiagnosticSettlementPastDeadlineIsSix":      {1, drainedBy + "TXE-9765"},
	"txe/mutate/mutate_test.go TestEndCheckReserveExhaustedIsSix":              {1, drainedBy + "TXE-9765"},
	"txe/mutate/mutate_test.go TestStoppedCheckInsideDeadline":                 {1, drainedBy + "TXE-9765"},
	"txe/mutate/mutate_test.go TestWarmCacheRefusesSpecialFile":                {1, drainedBy + "TXE-9765"},
	"txe/mutate/mutate_test.go TestWriteBoundsStopRun":                         {1, drainedBy + "TXE-9765"},
	"txe/mutate/seed_toolchain_test.go TestSeedBudgetCountsToolchainDiscovery": {1, drainedBy + "TXE-9765"},

	// txe/worker, as TXE-9753 found them
	"txe/worker/edgeproof/edgeproof_test.go TestAStalledEdgeCannotHoldACheckPastItsDeadline":                       {1, drainedBy + "TXE-9755"},
	"txe/worker/logpipe_test.go TestLogpipeExitsWhenTheWorkerCannotStart":                                          {1, drainedBy + "TXE-9753"},
	"txe/worker/logpipe_test.go TestLogpipeForwardsSignalsWithABoundedWait":                                        {1, drainedBy + "TXE-9753"},
	"txe/worker/logpipe_test.go TestLogpipeStopsWhenAGrandchildKeepsWritingAfterTheWorkerExits":                    {1, drainedBy + "TXE-9753"},
	"txe/worker/logpipe_test.go TestLogpipeStopsWhenTheWorkerExitsThoughAGrandchildHoldsThePipe":                   {1, drainedBy + "TXE-9753"},
	"txe/worker/systemd_lifecycle_linux_test.go TestSystemdLifecycle":                                              {1, drainedBy + "TXE-9753"},
	"txe/worker/tunnel_supervise_paths_test.go TestTunnelSupervisePathAPassesKubectlsExitWhenItsUpstreamCloses":    {1, "pre-existing upper bound; PR #358 (TXE-9723) deletes it and must delete this entry"},
	"txe/worker/tunnel_supervise_paths_test.go TestTunnelSuperviseRepeatedEarlyExitsBeforeTheUpstreamRecovers":     {1, drainedBy + "TXE-9752"},
}

// Reason prefixes for allowed.
const (
	drainedBy    = "pre-existing upper bound, drained by "
	notAssertion = "not an assertion: "
)

// TestNoElapsedTimeUpperBound refuses an elapsed-time measurement in any test
// of the module that is not a decidable lower bound (see the package doc).
func TestNoElapsedTimeUpperBound(t *testing.T) {
	t.Parallel()
	perFunc := map[string][]string{}
	for _, s := range repoSites(t, moduleRoot(t)) {
		perFunc[s.key] = append(perFunc[s.key], s.site)
	}
	assert.Empty(t, unallowed(perFunc, allowed),
		"an elapsed-time measurement that is not a decidable lower bound; assert the outcome instead (TXE-9750), or allowlist it with a reason and a draining ticket")
}

// elapsedSite is one refused measurement.
type elapsedSite struct {
	key    string // "file function", the allowlist key
	site   string // "file:line function"
	offset int    // for source order
}

// lowerBoundArg maps a testify comparison to the index, in its arguments
// after t, of the value whose being large makes it pass: the first value of
// Greater, the second of Less.
var lowerBoundArg = map[string]int{
	"Greater": 1, "Greaterf": 1, "GreaterOrEqual": 1, "GreaterOrEqualf": 1,
	"Less": 2, "Lessf": 2, "LessOrEqual": 2, "LessOrEqualf": 2,
}

// elapsedUpperBounds returns each measurement of elapsed time in file that is
// not a decidable lower bound, in source order. rel is the file's path from
// the module root, with forward slashes.
func elapsedUpperBounds(fset *token.FileSet, file *ast.File, rel string) []elapsedSite {
	var found []elapsedSite
	for _, decl := range file.Decls {
		fn, ok := decl.(*ast.FuncDecl)
		if !ok || fn.Body == nil {
			continue
		}
		report := func(n ast.Node) {
			pos := fset.Position(n.Pos())
			found = append(found, elapsedSite{
				key:    rel + " " + fn.Name.Name,
				site:   rel + ":" + strconv.Itoa(pos.Line) + " " + fn.Name.Name,
				offset: pos.Offset,
			})
		}

		parents := parentsOf(fn.Body)
		var sinceCalls []*ast.CallExpr
		assignedTo := map[*ast.CallExpr]string{} // a Since call assigned to a variable
		defining := map[*ast.Ident]bool{}        // an identifier being assigned, not used
		ast.Inspect(fn.Body, func(n ast.Node) bool {
			switch n := n.(type) {
			case *ast.CallExpr:
				switch {
				case isTimeCall(n, "Until"):
					report(n)
				case isTimeCall(n, "Since"):
					sinceCalls = append(sinceCalls, n)
				}
			case *ast.AssignStmt:
				for i, lhs := range n.Lhs {
					id, ok := lhs.(*ast.Ident)
					if !ok {
						continue
					}
					defining[id] = true
					if len(n.Lhs) == len(n.Rhs) && id.Name != "_" {
						if call, ok := n.Rhs[i].(*ast.CallExpr); ok && isTimeCall(call, "Since") {
							assignedTo[call] = id.Name
						}
					}
				}
			case *ast.ValueSpec:
				for i, id := range n.Names {
					defining[id] = true
					if len(n.Names) == len(n.Values) && id.Name != "_" {
						if call, ok := n.Values[i].(*ast.CallExpr); ok && isTimeCall(call, "Since") {
							assignedTo[call] = id.Name
						}
					}
				}
			}
			return true
		})

		vars := map[string][]*ast.CallExpr{}
		for _, call := range sinceCalls {
			if name, ok := assignedTo[call]; ok {
				vars[name] = append(vars[name], call)
				continue
			}
			if !isLowerBound(call, parents) {
				report(call)
			}
		}
		for name, calls := range vars {
			uses := usesOf(fn.Body, name, defining, parents)
			if len(uses) == 0 {
				for _, call := range calls {
					report(call)
				}
				continue
			}
			for _, use := range uses {
				if !isLowerBound(use, parents) {
					report(use)
				}
			}
		}
	}
	sort.SliceStable(found, func(i, j int) bool { return found[i].offset < found[j].offset })
	return found
}

// parentsOf maps each node under root to its parent.
func parentsOf(root ast.Node) map[ast.Node]ast.Node {
	parents := map[ast.Node]ast.Node{}
	var stack []ast.Node
	ast.Inspect(root, func(n ast.Node) bool {
		if n == nil {
			stack = stack[:len(stack)-1]
			return false
		}
		if len(stack) > 0 {
			parents[n] = stack[len(stack)-1]
		}
		stack = append(stack, n)
		return true
	})
	return parents
}

// usesOf returns each identifier in body that reads the variable name: not
// one being assigned, and not a field or key of the same name.
func usesOf(body ast.Node, name string, defining map[*ast.Ident]bool, parents map[ast.Node]ast.Node) []*ast.Ident {
	var uses []*ast.Ident
	ast.Inspect(body, func(n ast.Node) bool {
		id, ok := n.(*ast.Ident)
		if !ok || id.Name != name || defining[id] {
			return true
		}
		switch p := parents[id].(type) {
		case *ast.SelectorExpr:
			if p.Sel == id {
				return true
			}
		case *ast.KeyValueExpr:
			if p.Key == id {
				return true
			}
		}
		uses = append(uses, id)
		return true
	})
	return uses
}

// isLowerBound reports whether e is, directly, the lower-bound argument of an
// assert or require comparison in lowerBoundArg.
func isLowerBound(e ast.Expr, parents map[ast.Node]ast.Node) bool {
	call, ok := parents[e].(*ast.CallExpr)
	if !ok {
		return false
	}
	sel, ok := call.Fun.(*ast.SelectorExpr)
	if !ok {
		return false
	}
	pkg, ok := sel.X.(*ast.Ident)
	if !ok || (pkg.Name != "assert" && pkg.Name != "require") {
		return false
	}
	want, ok := lowerBoundArg[sel.Sel.Name]
	return ok && want < len(call.Args) && call.Args[want] == e
}

// isTimeCall reports whether call is time.<name>(...).
func isTimeCall(call *ast.CallExpr, name string) bool {
	sel, ok := call.Fun.(*ast.SelectorExpr)
	if !ok || sel.Sel.Name != name {
		return false
	}
	pkg, ok := sel.X.(*ast.Ident)
	return ok && pkg.Name == "time"
}

// moduleRoot walks up from the test's directory to the go.mod.
func moduleRoot(t *testing.T) string {
	t.Helper()
	dir, err := os.Getwd()
	require.NoError(t, err)
	for {
		if _, err := os.Stat(filepath.Join(dir, "go.mod")); err == nil {
			return dir
		}
		parent := filepath.Dir(dir)
		require.NotEqual(t, dir, parent, "no go.mod above the test")
		dir = parent
	}
}

// skippedDirs are trees that hold no test source of the module's own.
var skippedDirs = map[string]bool{"node_modules": true, "testdata": true, "vendor": true}

// repoSites parses every *_test.go file under root and returns its sites.
// Build tags do not matter: each file is parsed, not compiled.
func repoSites(t *testing.T, root string) []elapsedSite {
	t.Helper()
	var sites []elapsedSite
	parsed := 0
	err := filepath.WalkDir(root, func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if d.IsDir() {
			if path != root && (skippedDirs[d.Name()] || strings.HasPrefix(d.Name(), ".")) {
				return filepath.SkipDir
			}
			return nil
		}
		if !strings.HasSuffix(path, "_test.go") {
			return nil
		}
		fset := token.NewFileSet()
		file, err := parser.ParseFile(fset, path, nil, parser.SkipObjectResolution)
		if err != nil {
			return err
		}
		parsed++
		rel, err := filepath.Rel(root, path)
		if err != nil {
			return err
		}
		sites = append(sites, elapsedUpperBounds(fset, file, filepath.ToSlash(rel))...)
		return nil
	})
	require.NoError(t, err)
	require.Greater(t, parsed, 1000, "the walk found the module's test files")
	return sites
}

// unallowed returns the sites in perFunc that allowed does not cover, and a
// line for each allowlist entry that no longer matches, sorted. An entry
// covers a function only when its count matches exactly.
func unallowed(perFunc map[string][]string, allowed map[string]struct {
	count  int
	reason string
}) []string {
	var found []string
	for key, sites := range perFunc {
		if entry, ok := allowed[key]; ok && entry.count == len(sites) {
			continue
		}
		found = append(found, sites...)
	}
	for key, entry := range allowed {
		if _, ok := perFunc[key]; !ok {
			found = append(found, "stale allowlist entry "+key+" ("+entry.reason+")")
		}
	}
	sort.Strings(found)
	return found
}

// TestElapsedUpperBoundsFindsTheShapes keeps the check honest: it must find
// each upper-bound and undecidable shape and pass each lower bound. The
// shapes are TXE-9753's.
func TestElapsedUpperBoundsFindsTheShapes(t *testing.T) {
	t.Parallel()
	const src = `package p

func direct(t *testing.T) {
	assert.Less(t, time.Since(start), time.Second)
}

func requireF(t *testing.T) {
	require.LessOrEqualf(t, time.Since(start), time.Second, "msg")
}

func assertions(t *testing.T) {
	a := assert.New(t)
	a.Less(time.Since(start), time.Second)
}

func reversed(t *testing.T) {
	assert.Greater(t, time.Second, time.Since(start))
}

func viaVar(t *testing.T) {
	took := time.Since(start)
	assert.Less(t, took, time.Second)
}

func bothWays(t *testing.T) {
	took := time.Since(start)
	assert.Greater(t, took, time.Second)
	assert.Less(t, took, 2*time.Second)
}

func ifFatal(t *testing.T) {
	if time.Since(start) > time.Second {
		t.Fatal("slow")
	}
}

func bare(t *testing.T) {
	ok := time.Since(start) < time.Second
	_ = ok
}

func logged(t *testing.T) {
	t.Log(time.Since(start))
}

func until(t *testing.T) {
	assert.Greater(t, time.Until(deadline), time.Duration(0))
}

func lowerBound(t *testing.T) {
	assert.GreaterOrEqual(t, time.Since(start), time.Second)
}

func lowerReversed(t *testing.T) {
	require.Less(t, time.Second, time.Since(start))
}

func lowerViaVar(t *testing.T) {
	took := time.Since(start)
	assert.Greater(t, took, time.Second)
}

func otherSince(t *testing.T) {
	assert.Less(t, clock.Since(start), time.Second)
}

func inClosure(t *testing.T) {
	go func() {
		assert.Less(t, time.Since(start), time.Second)
	}()
}

func lowerAndLogged(t *testing.T) {
	took := time.Since(start)
	t.Logf("took %s", took)
	assert.Greater(t, took, time.Second)
}

func assigned(t *testing.T) {
	var took time.Duration
	took = time.Since(start)
	assert.GreaterOrEqual(t, took, time.Second)
}

func wrapped(t *testing.T) {
	assert.Greater(t, time.Since(start).Seconds(), 1.0)
}
`
	fset := token.NewFileSet()
	file, err := parser.ParseFile(fset, "fixture_test.go", src, parser.SkipObjectResolution)
	require.NoError(t, err)
	var got []string
	for _, s := range elapsedUpperBounds(fset, file, "fixture_test.go") {
		got = append(got, s.key+" @ "+s.site)
	}
	assert.Equal(t, []string{
		"fixture_test.go direct @ fixture_test.go:4 direct",
		"fixture_test.go requireF @ fixture_test.go:8 requireF",
		"fixture_test.go assertions @ fixture_test.go:13 assertions",
		"fixture_test.go reversed @ fixture_test.go:17 reversed",
		"fixture_test.go viaVar @ fixture_test.go:22 viaVar",
		"fixture_test.go bothWays @ fixture_test.go:28 bothWays",
		"fixture_test.go ifFatal @ fixture_test.go:32 ifFatal",
		"fixture_test.go bare @ fixture_test.go:38 bare",
		"fixture_test.go logged @ fixture_test.go:43 logged",
		"fixture_test.go until @ fixture_test.go:47 until",
		"fixture_test.go inClosure @ fixture_test.go:69 inClosure",
		"fixture_test.go lowerAndLogged @ fixture_test.go:75 lowerAndLogged",
		"fixture_test.go wrapped @ fixture_test.go:86 wrapped",
	}, got)
}

// TestElapsedUpperBoundsAllowlistRules pins the allowlist's rules: an entry
// covers its function only at its exact count, and an entry whose sites are
// gone is reported so that it is deleted with them.
func TestElapsedUpperBoundsAllowlistRules(t *testing.T) {
	t.Parallel()
	allowed := map[string]struct {
		count  int
		reason string
	}{
		"a_test.go Covered": {1, "covered"},
		"a_test.go Grew":    {1, "one allowed"},
		"a_test.go Gone":    {1, "drained"},
	}
	perFunc := map[string][]string{
		"a_test.go Covered": {"a_test.go:3 Covered"},
		"a_test.go Grew":    {"a_test.go:7 Grew", "a_test.go:8 Grew"},
		"a_test.go New":     {"a_test.go:12 New"},
	}
	assert.Equal(t, []string{
		"a_test.go:12 New",
		"a_test.go:7 Grew",
		"a_test.go:8 Grew",
		"stale allowlist entry a_test.go Gone (drained)",
	}, unallowed(perFunc, allowed))
}
