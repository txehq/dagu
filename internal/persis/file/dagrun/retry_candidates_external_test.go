// Copyright (C) 2026 Yota Hamada
// SPDX-License-Identifier: GPL-3.0-or-later

package dagrun_test

import (
	"bytes"
	"context"
	"fmt"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/dagucloud/dagu/v2/internal/dagrun"
	"github.com/dagucloud/dagu/v2/internal/ir"
	"github.com/dagucloud/dagu/v2/internal/persis"
	filedagrun "github.com/dagucloud/dagu/v2/internal/persis/file/dagrun"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestStoreListRetryCandidatesTracksFailedRunWrites(t *testing.T) {
	t.Parallel()

	ctx := context.Background()
	repository := newFileRepository(t.TempDir(), persis.DAGRunRepositoryOptions{LatestStatusToday: true})

	now := time.Date(2026, 6, 8, 12, 0, 0, 0, time.UTC)
	dag := retryCandidateDAG()

	successAttempt, _ := writeRetryCandidateStatus(t, ctx, repository, dag, now, "success-run", ir.Succeeded)
	defer func() { require.NoError(t, successAttempt.Close(ctx)) }()
	failedAttempt, failedStatus := writeRetryCandidateStatus(t, ctx, repository, dag, now.Add(time.Second), "failed-run", ir.Failed)
	defer func() { require.NoError(t, failedAttempt.Close(ctx)) }()

	candidates, err := repository.ListRetryCandidates(ctx, persis.NewUTC(now.Add(-time.Hour)))
	require.NoError(t, err)
	require.Len(t, candidates, 1)
	assert.Equal(t, "failed-run", candidates[0].DAGRunID)
	assert.Equal(t, ir.Failed, candidates[0].Status)
	assert.Equal(t, 2, candidates[0].AutoRetryLimit)
	assert.NotEmpty(t, candidates[0].ProcGroup)

	failedStatus.AutoRetryCount = 1
	require.NoError(t, failedAttempt.Write(ctx, *failedStatus))

	candidates, err = repository.ListRetryCandidates(ctx, persis.NewUTC(now.Add(-time.Hour)))
	require.NoError(t, err)
	require.Len(t, candidates, 1)
	assert.Equal(t, 1, candidates[0].AutoRetryCount)

	failedStatus.Status = ir.Queued
	failedStatus.QueuedAt = now.Add(2 * time.Second).Format(time.RFC3339)
	require.NoError(t, failedAttempt.Write(ctx, *failedStatus))

	candidates, err = repository.ListRetryCandidates(ctx, persis.NewUTC(now.Add(-time.Hour)))
	require.NoError(t, err)
	assert.Empty(t, candidates)
}

func TestStoreListRetryCandidatesRebuildsMissingCandidateDirectory(t *testing.T) {
	t.Parallel()

	ctx := context.Background()
	baseDir := t.TempDir()
	repository := newFileRepository(baseDir, persis.DAGRunRepositoryOptions{LatestStatusToday: true})

	now := time.Date(2026, 6, 8, 12, 0, 0, 0, time.UTC)
	dag := retryCandidateDAG()

	attempt, _ := writeRetryCandidateStatus(t, ctx, repository, dag, now, "failed-run", ir.Failed)
	defer func() { require.NoError(t, attempt.Close(ctx)) }()

	candidateDir := filepath.Join(baseDir, dag.Name, "dag-runs", "2026", "06", "08", ".dagrun.retry-candidates")
	require.NoError(t, os.RemoveAll(candidateDir))

	candidates, err := repository.ListRetryCandidates(ctx, persis.NewUTC(now.Add(-time.Hour)))
	require.NoError(t, err)
	require.Len(t, candidates, 1)
	assert.Equal(t, "failed-run", candidates[0].DAGRunID)
	require.DirExists(t, candidateDir)
}

func TestStoreListRetryCandidatesRebuildsDirtyCandidateDirectory(t *testing.T) {
	t.Parallel()

	ctx := context.Background()
	baseDir := t.TempDir()
	repository := newFileRepository(baseDir, persis.DAGRunRepositoryOptions{LatestStatusToday: true})

	now := time.Date(2026, 6, 8, 12, 0, 0, 0, time.UTC)
	dag := retryCandidateDAG()
	candidateDir := filepath.Join(baseDir, dag.Name, "dag-runs", "2026", "06", "08", ".dagrun.retry-candidates")
	require.NoError(t, os.MkdirAll(filepath.Dir(candidateDir), 0750))
	require.NoError(t, os.WriteFile(candidateDir, []byte("not a directory"), 0600))

	attempt, _ := writeRetryCandidateStatus(t, ctx, repository, dag, now, "failed-run", ir.Failed)
	defer func() { require.NoError(t, attempt.Close(ctx)) }()

	candidates, err := repository.ListRetryCandidates(ctx, persis.NewUTC(now.Add(-time.Hour)))
	require.NoError(t, err)
	require.Len(t, candidates, 1)
	assert.Equal(t, "failed-run", candidates[0].DAGRunID)
	require.DirExists(t, candidateDir)
}

func TestStoreListRetryCandidatesRebuildsCorruptedCandidateFile(t *testing.T) {
	t.Parallel()

	ctx := context.Background()
	baseDir := t.TempDir()
	repository := newFileRepository(baseDir, persis.DAGRunRepositoryOptions{LatestStatusToday: true})

	now := time.Date(2026, 6, 8, 12, 0, 0, 0, time.UTC)
	dag := retryCandidateDAG()
	candidateDir := filepath.Join(baseDir, dag.Name, "dag-runs", "2026", "06", "08", ".dagrun.retry-candidates")

	attempt, _ := writeRetryCandidateStatus(t, ctx, repository, dag, now, "failed-run", ir.Failed)
	defer func() { require.NoError(t, attempt.Close(ctx)) }()

	candidates, err := repository.ListRetryCandidates(ctx, persis.NewUTC(now.Add(-time.Hour)))
	require.NoError(t, err)
	require.Len(t, candidates, 1)

	entries, err := os.ReadDir(candidateDir)
	require.NoError(t, err)
	require.Len(t, entries, 1)
	require.NoError(t, os.WriteFile(filepath.Join(candidateDir, entries[0].Name()), []byte("{"), 0600))

	candidates, err = repository.ListRetryCandidates(ctx, persis.NewUTC(now.Add(-time.Hour)))
	require.NoError(t, err)
	require.Len(t, candidates, 1)
	assert.Equal(t, "failed-run", candidates[0].DAGRunID)
}

func TestStoreListRetryCandidatesRemovesCandidateWhenRunIsGone(t *testing.T) {
	t.Parallel()

	ctx := context.Background()
	baseDir := t.TempDir()
	repository := newFileRepository(baseDir, persis.DAGRunRepositoryOptions{LatestStatusToday: true})

	now := time.Date(2026, 6, 8, 12, 0, 0, 0, time.UTC)
	dag := retryCandidateDAG()
	attempt, _ := writeRetryCandidateStatus(t, ctx, repository, dag, now, "failed-run", ir.Failed)
	require.NoError(t, attempt.Close(ctx))

	candidates, err := repository.ListRetryCandidates(ctx, persis.NewUTC(now.Add(-time.Hour)))
	require.NoError(t, err)
	require.Len(t, candidates, 1)

	require.NoError(t, repository.RemoveDAGRun(ctx, ir.NewDAGRunRef(dag.Name, "failed-run"), persis.DAGRunRemoveOptions{}))

	candidates, err = repository.ListRetryCandidates(ctx, persis.NewUTC(now.Add(-time.Hour)))
	require.NoError(t, err)
	assert.Empty(t, candidates)
}

func TestStoreListRetryCandidatesCachesUnchangedFiles(t *testing.T) {
	ctx := context.Background()
	baseDir := t.TempDir()
	repository := newFileRepository(baseDir, persis.DAGRunRepositoryOptions{LatestStatusToday: true})

	now := time.Date(2026, 6, 8, 12, 0, 0, 0, time.UTC)
	dag := retryCandidateDAG()
	for i := range 8 {
		attempt, _ := writeRetryCandidateStatus(t, ctx, repository, dag, now.Add(time.Duration(i)*time.Second), fmt.Sprintf("failed-run-%d", i), ir.Failed)
		require.NoError(t, attempt.Close(ctx))
	}

	candidateDir := filepath.Join(baseDir, dag.Name, "dag-runs", "2026", "06", "08", ".dagrun.retry-candidates")
	entries, err := os.ReadDir(candidateDir)
	require.NoError(t, err)
	require.Len(t, entries, 8)

	// Where directory entries carry no file identity (a ReFS volume on
	// Windows, as some windows-latest hosts mount the temp drive), the cache
	// reads every candidate by design, so there is no warm saving to measure.
	// TestStoreListRetryCandidatesRereadsWhenIdentityIsUnknown covers that
	// path on every platform (TXE-9448). The volume is read independently of
	// the cache's probe, so a probe that stops finding an identity where there
	// is one fails here instead of skipping.
	lacks, volume := volumeLacksFileIdentity(t, candidateDir)
	known, err := filedagrun.RetryCandidateIdentityKnownForTest(candidateDir)
	require.NoError(t, err)
	require.Equal(t, !lacks, known, "the cache's identity probe disagrees with the volume (%s)", volume)
	if lacks {
		t.Skipf("directory entries under %s carry no file identity (%s); the retry-candidate cache rereads there by design (TXE-9448)", candidateDir, volume)
	}

	var candidatePaths []string
	for _, entry := range entries {
		candidatePaths = append(candidatePaths, filepath.Join(candidateDir, entry.Name()))
	}

	from := persis.NewUTC(now.Add(-time.Hour))
	var scanErr error
	mtime := now
	coldAllocs := testing.AllocsPerRun(5, func() {
		mtime = mtime.Add(time.Second)
		for _, path := range candidatePaths {
			if err := os.Chtimes(path, mtime, mtime); err != nil {
				scanErr = err
				return
			}
		}
		_, scanErr = repository.ListRetryCandidates(ctx, from)
	})
	require.NoError(t, scanErr)

	warmAllocs := testing.AllocsPerRun(5, func() {
		_, scanErr = repository.ListRetryCandidates(ctx, from)
	})
	require.NoError(t, scanErr)
	assert.LessOrEqual(t, warmAllocs, coldAllocs*0.75)
}

// A candidate file changed without a change in size, mode or modification
// time is served from the cache only when the scan can trust the directory
// entries' file identity. Without one (ReFS on Windows) the scan rereads it, so
// a same-size replacement, such as a retry limit going from 2 to 3, is never
// hidden behind the remembered candidate (TXE-9448).
func TestStoreListRetryCandidatesRereadsWhenIdentityIsUnknown(t *testing.T) {
	tests := []struct {
		name      string
		known     bool
		wantLimit int
	}{
		// The rewrite below keeps the file's identity too, which the writer
		// (fileutil.WriteFileAtomic) never does; this case proves the scan
		// reached the cache, so the other case's reread is the fallback's.
		{name: "identity known: the cache answers", known: true, wantLimit: 2},
		{name: "identity unknown: the file is read", known: false, wantLimit: 3},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			ctx := context.Background()
			baseDir := t.TempDir()
			store := filedagrun.NewStore(baseDir)
			filedagrun.SetRetryCandidateIdentityKnownForTest(store, tt.known)
			repository := persis.NewDAGRunRepository(
				store,
				filedagrun.NewWorkDirStore(filepath.Join(baseDir, ".dag-run-work"), baseDir),
				persis.DAGRunRepositoryOptions{LatestStatusToday: true},
			)

			now := time.Date(2026, 6, 8, 12, 0, 0, 0, time.UTC)
			dag := retryCandidateDAG()
			attempt, _ := writeRetryCandidateStatus(t, ctx, repository, dag, now, "failed-run", ir.Failed)
			require.NoError(t, attempt.Close(ctx))

			from := persis.NewUTC(now.Add(-time.Hour))
			candidates, err := repository.ListRetryCandidates(ctx, from)
			require.NoError(t, err)
			require.Len(t, candidates, 1)
			require.Equal(t, 2, candidates[0].AutoRetryLimit)

			candidateDir := filepath.Join(baseDir, dag.Name, "dag-runs", "2026", "06", "08", ".dagrun.retry-candidates")
			entries, err := os.ReadDir(candidateDir)
			require.NoError(t, err)
			require.Len(t, entries, 1)
			path := filepath.Join(candidateDir, entries[0].Name())
			before, err := os.Stat(path)
			require.NoError(t, err)
			data, err := os.ReadFile(path)
			require.NoError(t, err)
			require.Equal(t, 1, bytes.Count(data, []byte(`"autoRetryLimit":2`)))
			changed := bytes.Replace(data, []byte(`"autoRetryLimit":2`), []byte(`"autoRetryLimit":3`), 1)
			require.NoError(t, os.WriteFile(path, changed, 0o600))
			require.NoError(t, os.Chtimes(path, before.ModTime(), before.ModTime()))
			after, err := os.Stat(path)
			require.NoError(t, err)
			require.Equal(t, before.Size(), after.Size(), "the change keeps the size")
			require.True(t, before.ModTime().Equal(after.ModTime()), "the change keeps the modification time")

			candidates, err = repository.ListRetryCandidates(ctx, from)
			require.NoError(t, err)
			require.Len(t, candidates, 1)
			assert.Equal(t, tt.wantLimit, candidates[0].AutoRetryLimit)
		})
	}
}

// A candidate entry that is a link is read through to its target every scan:
// its entry describes the link, which an atomic replacement of the target
// leaves unchanged, so a cached link would serve the old target forever. The
// directory's identity probe passes here, on its regular candidate (TXE-9448).
func TestStoreListRetryCandidatesRereadsALinkedCandidate(t *testing.T) {
	t.Parallel()

	ctx := context.Background()
	baseDir := t.TempDir()
	repository := newFileRepository(baseDir, persis.DAGRunRepositoryOptions{LatestStatusToday: true})

	now := time.Date(2026, 6, 8, 12, 0, 0, 0, time.UTC)
	dag := retryCandidateDAG()
	attempt, _ := writeRetryCandidateStatus(t, ctx, repository, dag, now, "failed-run", ir.Failed)
	require.NoError(t, attempt.Close(ctx))

	candidateDir := filepath.Join(baseDir, dag.Name, "dag-runs", "2026", "06", "08", ".dagrun.retry-candidates")
	entries, err := os.ReadDir(candidateDir)
	require.NoError(t, err)
	require.Len(t, entries, 1)
	data, err := os.ReadFile(filepath.Join(candidateDir, entries[0].Name()))
	require.NoError(t, err)
	require.Equal(t, 1, bytes.Count(data, []byte(`"autoRetryLimit":2`)))

	// The target is not a candidate name, so only the link reads it. The link
	// sorts after the hex-named candidate, so the probe samples the regular one.
	target := filepath.Join(candidateDir, "linked.payload")
	require.NoError(t, os.WriteFile(target, data, 0o600))
	if err := os.Symlink("linked.payload", filepath.Join(candidateDir, "zz-linked.json")); err != nil {
		t.Skipf("cannot create a symbolic link here: %v", err)
	}

	from := persis.NewUTC(now.Add(-time.Hour))
	limits := func() []int {
		t.Helper()
		candidates, err := repository.ListRetryCandidates(ctx, from)
		require.NoError(t, err)
		var got []int
		for _, c := range candidates {
			got = append(got, c.AutoRetryLimit)
		}
		return got
	}
	require.ElementsMatch(t, []int{2, 2}, limits())

	// Replace the target atomically; the link itself does not change.
	changed := bytes.Replace(data, []byte(`"autoRetryLimit":2`), []byte(`"autoRetryLimit":3`), 1)
	tmp := filepath.Join(candidateDir, "linked.payload.tmp")
	require.NoError(t, os.WriteFile(tmp, changed, 0o600))
	require.NoError(t, os.Rename(tmp, target))

	assert.ElementsMatch(t, []int{2, 3}, limits())
}

func TestStoreListRetryCandidatesBoundsCache(t *testing.T) {
	tests := []struct {
		name           string
		limit          int
		candidateCount int
		expectedCache  int
	}{
		{name: "bounded", limit: 2, candidateCount: 3, expectedCache: 2},
		{name: "disabled", limit: 0, candidateCount: 1, expectedCache: 0},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			ctx := context.Background()
			baseDir := t.TempDir()
			store := filedagrun.NewStore(baseDir, filedagrun.WithRetryCandidateCacheLimit(tt.limit))
			repository := persis.NewDAGRunRepository(
				store,
				filedagrun.NewWorkDirStore(filepath.Join(baseDir, ".dag-run-work"), baseDir),
				persis.DAGRunRepositoryOptions{LatestStatusToday: true},
			)

			now := time.Date(2026, 6, 8, 12, 0, 0, 0, time.UTC)
			dag := retryCandidateDAG()
			for i := range tt.candidateCount {
				attempt, _ := writeRetryCandidateStatus(t, ctx, repository, dag, now.Add(time.Duration(i)*time.Second), fmt.Sprintf("failed-run-%d", i), ir.Failed)
				require.NoError(t, attempt.Close(ctx))
			}

			from := persis.NewUTC(now.Add(-time.Hour))
			for range 2 {
				candidates, err := repository.ListRetryCandidates(ctx, from)
				require.NoError(t, err)
				assert.Len(t, candidates, tt.candidateCount)
				assert.Equal(t, tt.expectedCache, filedagrun.RetryCandidateCacheSizeForTest(store))
			}
		})
	}
}

func TestStoreListRetryCandidatesIgnoresChildAttemptStatusFiles(t *testing.T) {
	t.Parallel()

	ctx := context.Background()
	baseDir := t.TempDir()
	repository := newFileRepository(baseDir, persis.DAGRunRepositoryOptions{LatestStatusToday: true})

	now := time.Date(2026, 6, 8, 12, 0, 0, 0, time.UTC)
	parentDAG := retryCandidateDAG()
	parentAttempt, _ := writeRetryCandidateStatus(t, ctx, repository, parentDAG, now, "parent-run", ir.Running)
	defer func() { require.NoError(t, parentAttempt.Close(ctx)) }()

	rootRef := ir.NewDAGRunRef(parentDAG.Name, "parent-run")
	childDAG := retryCandidateDAG()
	childDAG.Name = "child-retry-dag"
	childAttempt, err := repository.CreateAttempt(ctx, childDAG, now.Add(time.Second), "child-run", persis.DAGRunCreateAttemptOptions{
		RootDAGRun: rootRef,
		AttemptID:  "child-attempt",
	})
	require.NoError(t, err)
	require.NoError(t, childAttempt.Open(ctx))
	defer func() { require.NoError(t, childAttempt.Close(ctx)) }()

	childStatus := ir.InitialStatus(childDAG)
	childStatus.DAGRunID = "child-run"
	childStatus.AttemptID = childAttempt.ID()
	childStatus.Status = ir.Failed
	childStatus.StartedAt = now.Add(time.Second).Format(time.RFC3339)
	childStatus.FinishedAt = now.Add(2 * time.Second).Format(time.RFC3339)
	require.NoError(t, childAttempt.Write(ctx, childStatus))

	candidates, err := repository.ListRetryCandidates(ctx, persis.NewUTC(now.Add(-time.Hour)))
	require.NoError(t, err)
	assert.Empty(t, candidates)

	runDir := filepath.Join(
		baseDir,
		parentDAG.Name,
		"dag-runs",
		"2026",
		"06",
		"08",
		"dag-run_20260608_120000Z_parent-run",
	)
	require.NoDirExists(t, filepath.Join(runDir, filedagrun.SubDAGRunsDir, ".dagrun.retry-candidates"))
	require.NoDirExists(t, filepath.Join(runDir, filedagrun.LegacySubDAGRunsDir, ".dagrun.retry-candidates"))
}

func retryCandidateDAG() *ir.DAG {
	return &ir.DAG{
		Name:     "retry-dag",
		Location: "/tmp/retry-dag.yaml",
		RetryPolicy: &ir.DAGRetryPolicy{
			Limit:       2,
			Interval:    time.Minute,
			Backoff:     0,
			MaxInterval: 10 * time.Minute,
		},
	}
}

func writeRetryCandidateStatus(
	t *testing.T,
	ctx context.Context,
	repository *persis.DAGRunRepository,
	dag *ir.DAG,
	ts time.Time,
	runID string,
	status ir.Status,
) (dagrun.Attempt, *ir.DAGRunStatus) {
	t.Helper()

	attempt, err := repository.CreateAttempt(ctx, dag, ts, runID, persis.DAGRunCreateAttemptOptions{
		AttemptID: runID + "-attempt",
	})
	require.NoError(t, err)
	require.NoError(t, attempt.Open(ctx))

	runStatus := ir.InitialStatus(dag)
	runStatus.DAGRunID = runID
	runStatus.AttemptID = attempt.ID()
	runStatus.Status = status
	runStatus.StartedAt = ts.Format(time.RFC3339)
	runStatus.FinishedAt = ts.Add(time.Minute).Format(time.RFC3339)
	require.NoError(t, attempt.Write(ctx, runStatus))
	return attempt, &runStatus
}
