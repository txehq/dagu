// Copyright (C) 2026 Yota Hamada
// SPDX-License-Identifier: GPL-3.0-or-later

package dagrun

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/dagucloud/dagu/v2/internal/ir"
	"github.com/dagucloud/dagu/v2/internal/persis"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// A tracked attempt is journaled under the ID it is created with, for a root
// run and a sub-DAG run, and ending the preparation removes the entry.
func TestCreateAttemptJournalsTrackedPreparation(t *testing.T) {
	t.Parallel()
	th := setupTestRepository(t)
	dag := th.DAG("prep_dag").DAG
	child := th.DAG("prep_child").DAG
	root := ir.NewDAGRunRef(dag.Name, "prep-run")
	before := time.Now().UTC()

	untracked, err := th.Backend.CreateAttempt(th.Context, persis.DAGRunCreateAttemptRequest{
		DAG: dag, Timestamp: time.Now(), DAGRunID: root.ID,
	})
	require.NoError(t, err)
	preparations, err := th.Backend.ListAttemptPreparations(th.Context)
	require.NoError(t, err)
	assert.Empty(t, preparations, "an untracked attempt is not journaled")

	tracked, err := th.Backend.CreateAttempt(th.Context, persis.DAGRunCreateAttemptRequest{
		DAG: dag, Timestamp: time.Now(), DAGRunID: root.ID, Retry: true, TrackPreparation: true,
	})
	require.NoError(t, err)
	require.NotEqual(t, untracked.ID(), tracked.ID())
	sub, err := th.Backend.CreateAttempt(th.Context, persis.DAGRunCreateAttemptRequest{
		DAG: child, RootDAGRun: root, Timestamp: time.Now(), DAGRunID: "child-run", TrackPreparation: true,
	})
	require.NoError(t, err)

	preparations, err = th.Backend.ListAttemptPreparations(th.Context)
	require.NoError(t, err)
	require.Len(t, preparations, 2)
	byAttempt := map[string]persis.AttemptPreparation{}
	for _, p := range preparations {
		byAttempt[p.AttemptID] = p
		preparedAt, err := time.Parse(time.RFC3339Nano, p.PreparedAt)
		require.NoError(t, err)
		assert.False(t, preparedAt.Before(before.Add(-time.Second)))
	}
	assert.Equal(t, root, byAttempt[tracked.ID()].Run)
	assert.Equal(t, root, byAttempt[tracked.ID()].RootRun)
	assert.Equal(t, ir.NewDAGRunRef(child.Name, "child-run"), byAttempt[sub.ID()].Run)
	assert.Equal(t, root, byAttempt[sub.ID()].RootRun)

	require.NoError(t, th.Backend.EndAttemptPreparation(th.Context, byAttempt[tracked.ID()]))
	require.NoError(t, th.Backend.EndAttemptPreparation(th.Context, byAttempt[tracked.ID()]), "ending twice is not an error")
	preparations, err = th.Backend.ListAttemptPreparations(th.Context)
	require.NoError(t, err)
	require.Len(t, preparations, 1)
	assert.Equal(t, sub.ID(), preparations[0].AttemptID)
}

// The journal lives beside the run tree, never in it, where it would be read
// as a DAG's runs.
func TestPreparationJournalIsOutsideTheRunTree(t *testing.T) {
	t.Parallel()
	th := setupTestRepository(t)
	_, err := th.Backend.CreateAttempt(th.Context, persis.DAGRunCreateAttemptRequest{
		DAG: th.DAG("prep_dag").DAG, Timestamp: time.Now(), DAGRunID: "prep-run", TrackPreparation: true,
	})
	require.NoError(t, err)
	rel, err := filepath.Rel(th.TmpDir, th.Backend.preparationDir)
	require.NoError(t, err)
	assert.True(t, strings.HasPrefix(rel, ".."), "journal %s is inside the run tree", rel)
	roots, err := th.Backend.listRoot(th.Context, "")
	require.NoError(t, err)
	assert.Len(t, roots, 1, "only the DAG is a root")
}

// An entry that cannot be read is skipped; the rest are still listed, oldest
// first.
func TestListAttemptPreparationsSkipsUnreadableEntries(t *testing.T) {
	t.Parallel()
	th := setupTestRepository(t)
	dag := th.DAG("prep_dag").DAG
	for _, id := range []string{"prep-1", "prep-2"} {
		_, err := th.Backend.CreateAttempt(th.Context, persis.DAGRunCreateAttemptRequest{
			DAG: dag, Timestamp: time.Now(), DAGRunID: id, TrackPreparation: true,
		})
		require.NoError(t, err)
	}
	// Two calls in a row can read the same time on Windows' coarse clock, so
	// the instants are set. The older one goes to the last file by name, so
	// neither file name order nor text order is oldest first: on a whole
	// second the text drops its fraction and sorts after a later one's
	// (TXE-9462).
	byName := attemptIDsByFileName(t, th.Backend.preparationDir)
	require.Len(t, byName, 2)
	older, newer := byName[1], byName[0]
	setPreparedAt(t, th.Backend.preparationDir, map[string]string{
		older: "2026-06-08T12:00:00Z",
		newer: "2026-06-08T12:00:00.1Z",
	})
	require.NoError(t, os.WriteFile(filepath.Join(th.Backend.preparationDir, "garbage.json"), []byte("{"), 0600))

	preparations, err := th.Backend.ListAttemptPreparations(th.Context)
	require.NoError(t, err)
	require.Len(t, preparations, 2)
	assert.Equal(t, older, preparations[0].AttemptID)
	assert.Equal(t, newer, preparations[1].AttemptID)
}

// attemptIDsByFileName lists the attempt IDs of the journal entries in dir in
// file name order, the order os.ReadDir returns.
func attemptIDsByFileName(t *testing.T, dir string) []string {
	t.Helper()
	entries, err := os.ReadDir(dir)
	require.NoError(t, err)
	var ids []string
	for _, e := range entries {
		entry, err := readPreparation(filepath.Join(dir, e.Name()))
		require.NoError(t, err)
		ids = append(ids, entry.AttemptID)
	}
	return ids
}

// Entries prepared at the same instant are listed by file name, the same
// order on every read, even when the instant is written in different text.
func TestListAttemptPreparationsOrdersTiesByFileName(t *testing.T) {
	t.Parallel()
	th := setupTestRepository(t)
	dag := th.DAG("prep_dag").DAG
	for _, id := range []string{"prep-1", "prep-2", "prep-3"} {
		_, err := th.Backend.CreateAttempt(th.Context, persis.DAGRunCreateAttemptRequest{
			DAG: dag, Timestamp: time.Now(), DAGRunID: id, TrackPreparation: true,
		})
		require.NoError(t, err)
	}

	want := attemptIDsByFileName(t, th.Backend.preparationDir)
	require.Len(t, want, 3)
	// One instant, two spellings: the last file by name gets the spelling
	// that is smallest as text, so a sort by the text lists it first.
	setPreparedAt(t, th.Backend.preparationDir, map[string]string{
		want[0]: "2026-06-08T12:00:00Z",
		want[1]: "2026-06-08T12:00:00Z",
		want[2]: "2026-06-08T12:00:00.000Z",
	})

	for range 2 {
		preparations, err := th.Backend.ListAttemptPreparations(th.Context)
		require.NoError(t, err)
		var got []string
		for _, p := range preparations {
			got = append(got, p.AttemptID)
		}
		assert.Equal(t, want, got)
	}
}

// setPreparedAt rewrites the PreparedAt of the journal entries of the given
// attempts, keeping each entry under its own name.
func setPreparedAt(t *testing.T, dir string, byAttempt map[string]string) {
	t.Helper()
	entries, err := os.ReadDir(dir)
	require.NoError(t, err)
	seen := 0
	for _, e := range entries {
		path := filepath.Join(dir, e.Name())
		entry, err := readPreparation(path)
		require.NoError(t, err)
		at, ok := byAttempt[entry.AttemptID]
		if !ok {
			continue
		}
		entry.PreparedAt = at
		data, err := json.Marshal(entry)
		require.NoError(t, err)
		require.NoError(t, os.WriteFile(path, data, 0600))
		seen++
	}
	require.Equal(t, len(byAttempt), seen, "every attempt has an entry")
}
