// Copyright (C) 2026 Yota Hamada
// SPDX-License-Identifier: GPL-3.0-or-later

package coordinator

import (
	"context"
	"math"
	"os"
	"path/filepath"
	goruntime "runtime"
	"runtime/debug"
	"sort"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/dagucloud/dagu/v2/internal/ir"
	coordinatorv1 "github.com/dagucloud/dagu/v2/proto/coordinator/v1"
)

// A dispatch that creates a new attempt of a run whose previous attempt the
// handler still holds open closes the previous one, and Handler.Close leaves
// no attempt's file open (TXE-9701). The handler used to overwrite its cache
// entry, so the displaced attempt's status file stayed open with nothing left
// to close it but a GC finalizer; on Windows that failed the test's TempDir
// cleanup whenever no GC ran first.
//
// GC is off for the test so that no finalizer can close a leaked file before
// the check: the result does not depend on when a collection runs. The open
// files are read from /proc/self/fd, which only Linux has. On Windows a leak
// still shows as a TempDir cleanup failure.
func TestHandlerCloseLeavesNoAttemptFileOpen(t *testing.T) {
	if goruntime.GOOS != "linux" {
		t.Skip("lists open files through /proc/self/fd, which only Linux has")
	}
	// Not parallel: the GC settings are process-wide.
	gcPercent := debug.SetGCPercent(-1)
	memoryLimit := debug.SetMemoryLimit(math.MaxInt64)
	t.Cleanup(func() {
		debug.SetGCPercent(gcPercent)
		debug.SetMemoryLimit(memoryLimit)
	})
	registerCommandExecutorCapsForCoordinatorTest()

	t.Run("SubRunRetry", func(t *testing.T) {
		f := newStrandedFixture(t, nil)
		child := ir.NewDAGRunRef("child-dag", "child-run")
		_, err := f.h.Dispatch(t.Context(), f.subTask(child, coordinatorv1.Operation_OPERATION_START))
		require.NoError(t, err)
		_, err = f.h.Dispatch(t.Context(), f.subTask(child, coordinatorv1.Operation_OPERATION_RETRY))
		require.NoError(t, err)

		f.h.Close(context.Background())
		assert.Empty(t, openFilesUnder(t, f.runsDir), "Handler.Close left an attempt file open")
	})

	t.Run("RootRunRetry", func(t *testing.T) {
		f := newStrandedFixture(t, nil)
		_, err := f.h.Dispatch(t.Context(), retryTask())
		require.NoError(t, err)
		_, err = f.h.Dispatch(t.Context(), retryTask())
		require.NoError(t, err)

		f.h.Close(context.Background())
		assert.Empty(t, openFilesUnder(t, f.runsDir), "Handler.Close left an attempt file open")
	})
}

// openFilesUnder returns the paths under dir that this process holds open,
// read from /proc/self/fd.
func openFilesUnder(t *testing.T, dir string) []string {
	t.Helper()
	entries, err := os.ReadDir("/proc/self/fd")
	require.NoError(t, err)
	prefix := filepath.Clean(dir) + string(filepath.Separator)
	var open []string
	for _, entry := range entries {
		target, err := os.Readlink(filepath.Join("/proc/self/fd", entry.Name()))
		if err != nil {
			continue // closed since the directory was read
		}
		if rel, ok := strings.CutPrefix(target, prefix); ok {
			open = append(open, rel)
		}
	}
	sort.Strings(open)
	return open
}
