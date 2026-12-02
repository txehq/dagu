// Copyright (C) 2026 Yota Hamada
// SPDX-License-Identifier: GPL-3.0-or-later

//go:build windows

package dagrun_test

import (
	"fmt"
	"testing"

	"golang.org/x/sys/windows"
)

// volumeLacksFileIdentity reports whether the volume holding dir gives
// directory entries no file identity, read independently of the cache's probe:
// Go's os.ReadDir reads entries with a file ID only on a volume that reports
// object-ID support, as NTFS does and ReFS does not.
func volumeLacksFileIdentity(t *testing.T, dir string) (bool, string) {
	t.Helper()
	// The volume that holds dir, which a mount point or junction can make
	// differ from its drive's root.
	dirp, err := windows.UTF16PtrFromString(dir)
	if err != nil {
		t.Fatal(err)
	}
	volumePath := make([]uint16, windows.MAX_PATH+1)
	if err := windows.GetVolumePathName(dirp, &volumePath[0], uint32(len(volumePath))); err != nil {
		t.Fatalf("read the volume path of %s: %v", dir, err)
	}
	root := windows.UTF16ToString(volumePath)
	rootp, err := windows.UTF16PtrFromString(root)
	if err != nil {
		t.Fatal(err)
	}
	var serial, maxLen, flags uint32
	fsName := make([]uint16, windows.MAX_PATH+1)
	if err := windows.GetVolumeInformation(rootp, nil, 0, &serial, &maxLen, &flags, &fsName[0], uint32(len(fsName))); err != nil {
		t.Fatalf("read the volume information of %s: %v", root, err)
	}
	return flags&windows.FILE_SUPPORTS_OBJECT_IDS == 0,
		fmt.Sprintf("volume %s is %s, flags %#x", root, windows.UTF16ToString(fsName), flags)
}
