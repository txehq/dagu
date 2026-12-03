// Copyright (C) 2026 Yota Hamada
// SPDX-License-Identifier: GPL-3.0-or-later

package browserhost_test

import (
	"context"
	"os"
	"testing"
	"time"

	"github.com/dagucloud/dagu/v2/internal/browserhost"
	"github.com/dagucloud/dagu/v2/internal/cmn/procutil"
	"github.com/stretchr/testify/require"
)

// slotWait bounds how long a test waits for a slot that should come free.
const slotWait = 10 * time.Second

func TestTakeSlotWithoutLimitNeverWaits(t *testing.T) {
	dir := t.TempDir()
	for range 3 {
		slot, err := browserhost.TakeSlot(context.Background(), dir, 0, func() { t.Error("waited without a limit") })
		require.NoError(t, err)
		require.Nil(t, slot)
	}
}

func TestTakeSlotWaitsUntilAnOpenBrowserReleasesIt(t *testing.T) {
	dir := t.TempDir()
	ctx, cancel := context.WithTimeout(context.Background(), slotWait)
	defer cancel()
	first, err := browserhost.TakeSlot(ctx, dir, 1, nil)
	require.NoError(t, err)

	waiting := make(chan struct{})
	taken := make(chan error, 1)
	go func() {
		slot, err := browserhost.TakeSlot(ctx, dir, 1, func() { close(waiting) })
		slot.Release()
		taken <- err
	}()
	select {
	case <-waiting:
	case <-ctx.Done():
		t.Fatal("the second browser did not wait for the first")
	}
	first.Release()
	require.NoError(t, <-taken)
}

// Slots taken back to back by one process are separate slots. Their names
// were the pid and time.Now().UnixNano(), which repeats on Windows within one
// process: the second slot then overwrote the first one's record, the limit
// let one browser too many open, and releasing either slot freed both
// (TXE-9665).
func TestTakeSlotBackToBackInOneProcessTakesSeparateSlots(t *testing.T) {
	const limit = 50
	dir := t.TempDir()
	ctx, cancel := context.WithTimeout(context.Background(), slotWait)
	defer cancel()
	slots := make([]*browserhost.Slot, 0, limit)
	for range limit {
		slot, err := browserhost.TakeSlot(ctx, dir, limit, func() { t.Error("waited with free slots") })
		require.NoError(t, err)
		slots = append(slots, slot)
	}

	// Every slot is held, so one more waits.
	full, cancelFull := context.WithTimeout(context.Background(), 1500*time.Millisecond)
	defer cancelFull()
	_, err := browserhost.TakeSlot(full, dir, limit, nil)
	require.ErrorIs(t, err, context.DeadlineExceeded, "a slot was taken twice: the limit let one browser too many open")

	// Releasing one slot frees that slot and no other.
	slots[0].Release()
	next, err := browserhost.TakeSlot(ctx, dir, limit, nil)
	require.NoError(t, err)
	still, cancelStill := context.WithTimeout(context.Background(), 1500*time.Millisecond)
	defer cancelStill()
	_, err = browserhost.TakeSlot(still, dir, limit, nil)
	require.ErrorIs(t, err, context.DeadlineExceeded, "releasing one slot freed another")

	next.Release()
	for _, slot := range slots[1:] {
		slot.Release()
	}
}

// A browser left open after its step keeps its slot until its process exits.
func TestTakeSlotCountsABrowserUntilItsProcessExits(t *testing.T) {
	dir := t.TempDir()
	pid, _, exited := startHungBrowserProcess(t)
	slot, err := browserhost.TakeSlot(context.Background(), dir, 1, nil)
	require.NoError(t, err)
	startedAt, _ := procutil.StartTime(pid)
	require.NoError(t, slot.Hold(pid, startedAt))

	busy, cancel := context.WithTimeout(context.Background(), 1500*time.Millisecond)
	defer cancel()
	_, err = browserhost.TakeSlot(busy, dir, 1, nil)
	require.ErrorIs(t, err, context.DeadlineExceeded)

	process, err := os.FindProcess(pid)
	require.NoError(t, err)
	require.NoError(t, process.Kill())
	<-exited
	free, cancel := context.WithTimeout(context.Background(), slotWait)
	defer cancel()
	next, err := browserhost.TakeSlot(free, dir, 1, nil)
	require.NoError(t, err)
	next.Release()
}
