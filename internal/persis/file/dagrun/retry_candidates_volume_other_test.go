// Copyright (C) 2026 Yota Hamada
// SPDX-License-Identifier: GPL-3.0-or-later

//go:build !windows

package dagrun_test

import (
	"runtime"
	"testing"
)

// volumeLacksFileIdentity reports false off Windows: os.SameFile compares the
// device and inode numbers every directory entry carries.
func volumeLacksFileIdentity(*testing.T, string) (bool, string) {
	return false, runtime.GOOS + " directory entries carry device and inode numbers"
}
