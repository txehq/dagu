//go:build !windows

// Copyright (C) 2026 TXE
// SPDX-License-Identifier: GPL-3.0-or-later

package mutate_test

import (
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// cleanupProg loads the runner as a module and drives its own cleanup: a WorkDir under argv[2]
// whose seed holds a module tree the way `go mod download` writes one (directories 0555, files
// 0444), plus a link out of it to a read-only directory the runner did not create. finish() is
// then called with a passing exit and nothing kept. It prints the exit, whether the work
// directory is gone, the report's cleanup_error, and the outside directory's mode afterwards.
// With argv[3] == "locked" a file in the seed carries the user-immutable flag (macOS chflags),
// which no chmod clears: the removal must fail and say so. With argv[3] == "sealed" a directory
// in the seed has mode 0000; the runner never changes a directory it cannot open, on any
// platform, so the removal must fail and say so there too. With argv[3] == "foreign" the runner
// sees an effective uid that owns none of the tree (os.geteuid is replaced in this process only:
// a directory of another uid cannot be made without root), so it must change no directory's mode,
// and the removal must fail and say so. A fifth line gives the toolchain directory's mode after
// the cleanup, or "gone".
const cleanupProg = `
import argparse, importlib.util, os, stat, sys
from pathlib import Path
spec = importlib.util.spec_from_file_location("ms", sys.argv[1])
ms = importlib.util.module_from_spec(spec); sys.modules["ms"] = ms; spec.loader.exec_module(ms)
root = Path(sys.argv[2])
outside = root / "outside"; outside.mkdir(); (outside / "keep").write_text("x")
os.chmod(outside / "keep", 0o444); os.chmod(outside, 0o555)
work = ms.WorkDir(root)
mod = work.path / "seed" / "gomodcache" / "golang.org" / "toolchain@v0.0.1-go1.27.4.darwin-arm64"
(mod / "bin").mkdir(parents=True)
(mod / "bin" / "go").write_text("binary")
(mod / "go.mod").write_text("module golang.org/toolchain")
os.symlink(outside, mod / "out")
locked = mod / "bin" / "locked"
if sys.argv[3] == "locked":
    locked.write_text("x")
sealed = mod / "sealed"
if sys.argv[3] == "sealed":
    sealed.mkdir(); (sealed / "f").write_text("x")
for d, dirs, files in os.walk(work.path / "seed", topdown=False):
    for f in files:
        p = Path(d) / f
        if not p.is_symlink():
            os.chmod(p, 0o444)
    os.chmod(d, 0o555)
if sys.argv[3] == "locked":
    os.chflags(locked, stat.UF_IMMUTABLE)
if sys.argv[3] == "sealed":
    os.chmod(sealed, 0)
real_geteuid = os.geteuid
if sys.argv[3] == "foreign":
    os.geteuid = lambda: real_geteuid() + 1
try:
    args = argparse.Namespace(keep=False, report=None)
    report = {}
    code = ms.finish(args, report, work, ms.EXIT_OK)
    os.geteuid = real_geteuid
    print(code)
    print("gone" if not work.path.exists() else "kept")
    print(report.get("cleanup_error", ""))
    print(oct(os.lstat(outside).st_mode & 0o777), oct(os.lstat(outside / "keep").st_mode & 0o777))
    print(oct(os.lstat(mod).st_mode & 0o777) if os.path.lexists(mod) else "gone")
finally:
    os.geteuid = real_geteuid
    if os.path.lexists(locked):
        os.chflags(locked, 0)
`

// runCleanup runs cleanupProg and returns its five lines. The test's TempDir is made writable
// again afterwards, so a failing runner cannot leave it unremovable.
func runCleanup(t *testing.T, mode string) []string {
	t.Helper()
	root := t.TempDir()
	t.Cleanup(func() {
		// Walk reads a directory before calling this for it, so a 0000 one arrives with err set.
		_ = filepath.Walk(root, func(p string, info os.FileInfo, _ error) error {
			if info != nil && info.IsDir() {
				_ = os.Chmod(p, 0o755)
			}
			return nil
		})
	})
	cmd := exec.Command(python(t), "-I", "-B", "-c", cleanupProg, script(t, "mutate-sandboxed.py"), root, mode)
	var stderr strings.Builder
	cmd.Stderr = &stderr
	out, err := cmd.Output()
	require.NoError(t, err, string(out)+stderr.String())
	lines := strings.Split(strings.TrimSuffix(string(out), "\n"), "\n")
	require.Len(t, lines, 5, string(out)+stderr.String())
	return lines
}

// TXE-9551: Go writes its module cache read-only, and the runner's own seed holds one. A passing
// run's cleanup removes it, so the run exits 0 and keeps nothing, and it changes nothing it did
// not create: the link's read-only target keeps its modes.
func TestCleanupRemovesReadOnlyModuleTree(t *testing.T) {
	lines := runCleanup(t, "plain")
	assert.Equal(t, "0", lines[0], "a clean run exits by its real result")
	assert.Equal(t, "gone", lines[1], "the work directory is removed")
	assert.Equal(t, "", lines[2], "no cleanup error")
	assert.Equal(t, "0o555 0o444", lines[3], "a path outside the work directory keeps its modes")
	assert.Equal(t, "gone", lines[4])
}

// What chmod cannot make removable is still reported: exit 5, the directory kept, cleanup_error set.
func TestCleanupStillReportsWhatItCannotRemove(t *testing.T) {
	if runtime.GOOS != "darwin" {
		t.Skip("the user-immutable flag is set with chflags, macOS only")
	}
	lines := runCleanup(t, "locked")
	assert.Equal(t, "5", lines[0], "a pass whose cleanup failed is a finding")
	assert.Equal(t, "kept", lines[1])
	assert.Contains(t, lines[2], "/seed/gomodcache/golang.org/toolchain@", "the error names what could not be removed")
	assert.Equal(t, "0o555 0o444", lines[3])
}

// A directory the runner cannot open is never changed, on any platform (Linux has no chmod by
// name that refuses to follow a link), so it is reported, not removed. Off macOS this is the
// check, in CI, that a cleanup that cannot remove something is a finding.
func TestCleanupLeavesAnUnopenableDirectory(t *testing.T) {
	if os.Getuid() == 0 {
		t.Skip("root opens through permissions")
	}
	lines := runCleanup(t, "sealed")
	assert.Equal(t, "5", lines[0], "a pass whose cleanup failed is a finding")
	assert.Equal(t, "kept", lines[1])
	assert.Contains(t, lines[2], "/seed/gomodcache/golang.org/toolchain@", "the error names what could not be removed")
	assert.Equal(t, "0o555 0o444", lines[3])
}

// The runner changes the mode only of a directory its own effective uid owns. Seen through an
// euid that owns none of the tree, cleanup changes no mode (the read-only toolchain directory
// stays 0555) and the removal's failure is reported.
func TestCleanupChangesNoDirectoryItDoesNotOwn(t *testing.T) {
	if os.Getuid() == 0 {
		t.Skip("root removes through permissions")
	}
	lines := runCleanup(t, "foreign")
	assert.Equal(t, "5", lines[0], "a pass whose cleanup failed is a finding")
	assert.Equal(t, "kept", lines[1])
	assert.Contains(t, lines[2], "/seed/gomodcache/golang.org/toolchain@", "the error names what could not be removed")
	assert.Equal(t, "0o555 0o444", lines[3])
	assert.Equal(t, "0o555", lines[4], "no fchmod of a directory another uid owns")
}
