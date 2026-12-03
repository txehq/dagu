// Copyright (C) 2026 Yota Hamada
// SPDX-License-Identifier: GPL-3.0-or-later

package dagrun

import (
	"os"
	"testing"
	"time"

	"github.com/dagucloud/dagu/v2/internal/dagrun"
	"github.com/dagucloud/dagu/v2/internal/ir"
	"github.com/dagucloud/dagu/v2/internal/persis"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// A sub-run id names one sub-run under its root. Creating it again without
// Retry is a duplicate id, as for a root run: the store refuses it with
// ErrDAGRunAlreadyExists instead of turning the second run into a newer
// attempt of the first (TXE-9650, where the path resolver then looped).
// Retry reuses the directory, and a directory with no visible attempt is not
// a run yet, so it is reused as before.
func TestSubRunCreateRefusesAnExistingSubRun(t *testing.T) {
	t.Parallel()

	const rootID, subID = "root-run", "sub-run"
	root := ir.NewDAGRunRef("test_DAG", rootID)
	ts := time.Date(2026, 12, 3, 1, 0, 0, 0, time.UTC)

	setup := func(t *testing.T) RepositoryTest {
		t.Helper()
		th := setupTestRepository(t)
		_ = th.CreateAttempt(t, ts, rootID, ir.Running)
		return th
	}
	create := func(th RepositoryTest, at time.Time, retry bool) (dagrun.Attempt, error) {
		return th.Backend.CreateAttempt(th.Context, persis.DAGRunCreateAttemptRequest{
			DAG:        th.DAG("child").DAG,
			Timestamp:  at,
			DAGRunID:   subID,
			RootDAGRun: root,
			Retry:      retry,
		})
	}
	write := func(t *testing.T, th RepositoryTest, att dagrun.Attempt, st ir.Status) {
		t.Helper()
		require.NoError(t, att.Open(th.Context))
		status := ir.InitialStatus(th.DAG("child").DAG)
		status.DAGRunID = subID
		status.Root = root
		status.AttemptID = att.ID()
		status.Status = st
		require.NoError(t, att.Write(th.Context, status))
		require.NoError(t, att.Close(th.Context))
	}
	attemptDirs := func(t *testing.T, th RepositoryTest) []string {
		t.Helper()
		dataRoot := th.Backend.dataRoot(root.Name)
		run, err := dataRoot.FindByDAGRunID(th.Context, rootID)
		require.NoError(t, err)
		sub, err := run.FindSubDAGRun(th.Context, subID)
		require.NoError(t, err)
		entries, err := os.ReadDir(sub.baseDir)
		require.NoError(t, err)
		var dirs []string
		for _, e := range entries {
			if e.IsDir() {
				dirs = append(dirs, e.Name())
			}
		}
		return dirs
	}

	t.Run("a non-retry create of an existing sub-run is refused", func(t *testing.T) {
		t.Parallel()
		th := setup(t)
		first, err := create(th, ts, false)
		require.NoError(t, err)
		write(t, th, first, ir.Succeeded)

		_, err = create(th, ts.Add(time.Second), false)
		require.ErrorIs(t, err, dagrun.ErrDAGRunAlreadyExists)
		assert.Contains(t, err.Error(), subID)

		assert.Len(t, attemptDirs(t, th), 1, "the refused create left no attempt")
		latest, err := th.Repository.FindSubAttempt(th.Context, root, subID)
		require.NoError(t, err)
		assert.Equal(t, first.ID(), latest.ID(), "the first run is still the sub-run's latest")
	})

	t.Run("a retry reuses the sub-run directory", func(t *testing.T) {
		t.Parallel()
		th := setup(t)
		first, err := create(th, ts, false)
		require.NoError(t, err)
		write(t, th, first, ir.Failed)

		retry, err := create(th, ts.Add(time.Second), true)
		require.NoError(t, err)
		write(t, th, retry, ir.Succeeded)

		assert.Len(t, attemptDirs(t, th), 2)
		latest, err := th.Repository.FindSubAttempt(th.Context, root, subID)
		require.NoError(t, err)
		assert.Equal(t, retry.ID(), latest.ID())
	})

	t.Run("a sub-run with only hidden attempts is created again", func(t *testing.T) {
		t.Parallel()
		th := setup(t)
		first, err := create(th, ts, false)
		require.NoError(t, err)
		write(t, th, first, ir.NotStarted)
		concrete, ok := first.(*Attempt)
		require.True(t, ok, "expected *Attempt, got %T", first)
		require.NoError(t, concrete.Hide(th.Context))
		_, err = th.Repository.FindSubAttempt(th.Context, root, subID)
		require.ErrorIs(t, err, dagrun.ErrNoStatusData, "a hidden-only sub-run has no visible attempt")

		second, err := create(th, ts.Add(time.Second), false)
		require.NoError(t, err)
		write(t, th, second, ir.Succeeded)

		assert.Len(t, attemptDirs(t, th), 2, "the hidden attempt and the new one")
		latest, err := th.Repository.FindSubAttempt(th.Context, root, subID)
		require.NoError(t, err)
		assert.Equal(t, second.ID(), latest.ID())
	})
}
