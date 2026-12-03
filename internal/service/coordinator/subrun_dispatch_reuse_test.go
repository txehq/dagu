// Copyright (C) 2026 Yota Hamada
// SPDX-License-Identifier: GPL-3.0-or-later

package coordinator

import (
	"testing"
	"time"

	"github.com/dagucloud/dagu/v2/internal/dagrun"
	"github.com/dagucloud/dagu/v2/internal/ir"
	"github.com/dagucloud/dagu/v2/internal/persis"
	coordinatorv1 "github.com/dagucloud/dagu/v2/proto/coordinator/v1"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// subTask is a dispatch of the child run under the fixture's root run.
func (f *strandedFixture) subTask(child ir.DAGRunRef, op coordinatorv1.Operation) *coordinatorv1.DispatchRequest {
	return &coordinatorv1.DispatchRequest{Task: &coordinatorv1.Task{
		DagRunId:         child.ID,
		Target:           child.Name,
		Operation:        op,
		RootDagRunName:   f.ref.Name,
		RootDagRunId:     f.ref.ID,
		ParentDagRunName: f.ref.Name,
		ParentDagRunId:   f.ref.ID,
		Definition:       "name: " + child.Name + "\nsteps:\n  - name: step1\n    run: echo hello",
		QueueName:        "q",
	}}
}

func (f *strandedFixture) subAttemptID(t *testing.T, child ir.DAGRunRef) string {
	t.Helper()
	attempt, err := f.repository.FindSubAttempt(t.Context(), f.ref, child.ID)
	require.NoError(t, err)
	return attempt.ID()
}

// A sub-DAG's retry is dispatched under the same, deterministic sub-run id as
// its first run. The coordinator creates the retry's attempt as a retry, so it
// is a new attempt of the existing sub-run; a second START of a sub-run that
// already ran is a duplicate id and fails loudly (TXE-9666).
func TestDispatchSubDAGRetryReusesTheSubRun(t *testing.T) {
	t.Parallel()
	registerCommandExecutorCapsForCoordinatorTest()
	f := newStrandedFixture(t, nil)
	child := ir.NewDAGRunRef("child-dag", "child-run")

	_, err := f.h.Dispatch(t.Context(), f.subTask(child, coordinatorv1.Operation_OPERATION_START))
	require.NoError(t, err)
	first := f.subAttemptID(t, child)

	_, err = f.h.Dispatch(t.Context(), f.subTask(child, coordinatorv1.Operation_OPERATION_RETRY))
	require.NoError(t, err, "a sub-DAG retry is dispatched")
	retry := f.subAttemptID(t, child)
	assert.NotEqual(t, first, retry, "the retry is a new attempt of the same sub-run")

	_, err = f.h.Dispatch(t.Context(), f.subTask(child, coordinatorv1.Operation_OPERATION_START))
	require.Error(t, err, "a second START of a sub-run that already ran is refused")
	assert.Contains(t, err.Error(), dagrun.ErrDAGRunAlreadyExists.Error())
	assert.Equal(t, retry, f.subAttemptID(t, child), "the refused START left no attempt")
}

// A sub-run whose only attempts are hidden reads as not found to the parent,
// which then dispatches a START for it; that START is admitted and creates the
// sub-run's first visible attempt.
func TestDispatchSubDAGStartOverHiddenOnlySubRun(t *testing.T) {
	t.Parallel()
	registerCommandExecutorCapsForCoordinatorTest()
	f := newStrandedFixture(t, nil)
	child := ir.NewDAGRunRef("child-dag", "child-run")

	dag := &ir.DAG{Name: child.Name}
	hidden, err := f.repository.CreateAttempt(t.Context(), dag, time.Now(), child.ID,
		persis.DAGRunCreateAttemptOptions{RootDAGRun: f.ref})
	require.NoError(t, err)
	require.NoError(t, hidden.Open(t.Context()))
	status := ir.InitialStatus(dag)
	status.DAGRunID = child.ID
	status.Root = f.ref
	status.AttemptID = hidden.ID()
	status.Status = ir.NotStarted
	require.NoError(t, hidden.Write(t.Context(), status))
	require.NoError(t, hidden.Close(t.Context()))
	require.NoError(t, hidden.Hide(t.Context()))

	resp, err := f.h.GetDAGRunStatus(t.Context(), &coordinatorv1.GetDAGRunStatusRequest{
		DagName: child.Name, DagRunId: child.ID,
		RootDagRunName: f.ref.Name, RootDagRunId: f.ref.ID,
	})
	require.NoError(t, err)
	require.False(t, resp.GetFound(), "a hidden-only sub-run reads as not found")

	_, err = f.h.Dispatch(t.Context(), f.subTask(child, coordinatorv1.Operation_OPERATION_START))
	require.NoError(t, err, "the parent's START over a hidden-only sub-run is admitted")
	assert.NotEqual(t, hidden.ID(), f.subAttemptID(t, child))

	resp, err = f.h.GetDAGRunStatus(t.Context(), &coordinatorv1.GetDAGRunStatusRequest{
		DagName: child.Name, DagRunId: child.ID,
		RootDagRunName: f.ref.Name, RootDagRunId: f.ref.ID,
	})
	require.NoError(t, err)
	assert.True(t, resp.GetFound())
}
