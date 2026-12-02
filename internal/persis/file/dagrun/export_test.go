// Copyright (C) 2026 Yota Hamada
// SPDX-License-Identifier: GPL-3.0-or-later

package dagrun

import (
	"context"
	"os"
)

// UpdateLatestAttemptPointerForTest exposes latest-attempt pointer updates to external tests.
func UpdateLatestAttemptPointerForTest(ctx context.Context, statusFile string) error {
	return updateLatestAttemptPointer(ctx, statusFile)
}

// LatestAttemptPointerPathForTest exposes latest-attempt pointer paths to external tests.
func LatestAttemptPointerPathForTest(dagRunsDir string) string {
	return latestAttemptPointerPath(dagRunsDir)
}

// SetRetryCandidateIdentityKnownForTest makes every later scan of store treat
// candidate directory entries as carrying a file identity, or not, instead of
// probing the volume.
func SetRetryCandidateIdentityKnownForTest(store *Store, known bool) {
	store.retryCandidates.mu.Lock()
	defer store.retryCandidates.mu.Unlock()

	store.retryCandidates.identityKnown = func(string, []os.DirEntry) bool { return known }
}

// RetryCandidateIdentityKnownForTest runs the production identity probe on dir.
func RetryCandidateIdentityKnownForTest(dir string) (bool, error) {
	entries, err := os.ReadDir(dir)
	if err != nil {
		return false, err
	}
	return probeRetryCandidateIdentity(dir, entries), nil
}

// RetryCandidateCacheSizeForTest reports retained retry candidate summaries.
func RetryCandidateCacheSizeForTest(store *Store) int {
	store.retryCandidates.mu.Lock()
	defer store.retryCandidates.mu.Unlock()

	return len(store.retryCandidates.entries)
}
