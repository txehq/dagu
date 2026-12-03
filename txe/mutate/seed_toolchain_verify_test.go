//go:build !windows

// Copyright (C) 2026 TXE
// SPDX-License-Identifier: GPL-3.0-or-later

package mutate_test

import (
	"archive/zip"
	"encoding/json"
	"fmt"
	"io"
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"syscall"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"golang.org/x/mod/sumdb/dirhash"
)

// TXE-9677: before the seed runs a cached official toolchain, the runner copies it into an owned
// directory, hashing the exact bytes it writes, and runs that copy only when the hash equals the
// module's .ziphash in the shared cache. Threat model (cc3's ruling, root's conditions): this
// detects an accidental or partial change to the cache; the .ziphash is mutable together with the
// tree, so a deliberate coordinated replacement is out of scope.

// toolchainFile is one file of a fake toolchain as go leaves it in the module cache.
type toolchainFile struct {
	rel  string
	body string
	mode fs.FileMode
}

// fakeToolchainFiles is the layout of an official toolchain the runner's rules depend on: the
// exec-mode paths go marks (bin, pkg/tool, lib/**/go_*_*_exec), a source file that carries an exec
// bit in the cache but is outside that policy, and two _go.mod files, each with the go.mod copy
// go writes beside it after extraction (toolchain/select.go).
func fakeToolchainFiles(gobin, version string) []toolchainFile {
	return []toolchainFile{
		{"bin/go", gobin, 0o755},
		{"bin/gofmt", "#!/bin/sh\nexit 0\n", 0o755},
		{"VERSION", version + "\ntime 2026-12-01T00:00:00Z\n", 0o644},
		{"LICENSE", "fixture licence\n", 0o644},
		{"pkg/tool/testos_testarch/compile", "#!/bin/sh\nexit 0\n", 0o755},
		{"lib/time/go_testos_testarch_exec", "#!/bin/sh\nexit 0\n", 0o755},
		{"lib/time/zoneinfo.zip", "zones\n", 0o644},
		{"src/run.bash", "#!/bin/sh\nexit 0\n", 0o755},
		{"src/_go.mod", "module std\n\ngo 1.27\n", 0o644},
		{"src/go.mod", "module std\n\ngo 1.27\n", 0o644},
		{"src/cmd/_go.mod", "module cmd\n\ngo 1.27\n", 0o644},
		{"src/cmd/go.mod", "module cmd\n\ngo 1.27\n", 0o644},
	}
}

// goModCopy reports whether rel is a go.mod that go wrote after extraction: one with a _go.mod
// beside it in the same directory. Such a file is not in the module's zip.
func goModCopy(files []toolchainFile, rel string) bool {
	dir, base := filepath.Split(rel)
	return base == "go.mod" && slices.ContainsFunc(files, func(f toolchainFile) bool { return f.rel == dir+"_go.mod" })
}

// zipHash is the module's h1 as go records it in the .ziphash: golang.org/x/mod's dirhash over the
// zip's files, which are the extracted files without go's go.mod copies.
func zipHash(t *testing.T, dir, prefix string, files []toolchainFile) string {
	t.Helper()
	var names []string
	paths := map[string]string{}
	for _, f := range files {
		if goModCopy(files, f.rel) {
			continue
		}
		n := prefix + "/" + f.rel
		names = append(names, n)
		paths[n] = filepath.Join(dir, filepath.FromSlash(f.rel))
	}
	h, err := dirhash.Hash1(names, func(n string) (io.ReadCloser, error) { return os.Open(paths[n]) })
	require.NoError(t, err)
	return h
}

// cacheToolchain writes the fake toolchain into the shared module cache at go's path for it and
// records its .ziphash beside the module's zip path. It returns the tree, the .ziphash path and
// the hash.
func cacheToolchain(t *testing.T, modcache, name, goos, goarch, gobin, version string) (string, string, string) {
	t.Helper()
	module := "toolchain@v0.0.1-" + name + "." + goos + "-" + goarch
	dir := filepath.Join(modcache, "golang.org", module)
	files := fakeToolchainFiles(gobin, version)
	for _, f := range files {
		p := filepath.Join(dir, filepath.FromSlash(f.rel))
		require.NoError(t, os.MkdirAll(filepath.Dir(p), 0o755))
		require.NoError(t, os.WriteFile(p, []byte(f.body), f.mode))
	}
	h := zipHash(t, dir, "golang.org/"+module, files)
	zh := filepath.Join(modcache, "cache", "download", "golang.org", "toolchain", "@v", "v0.0.1-"+name+"."+goos+"-"+goarch+".ziphash")
	require.NoError(t, os.MkdirAll(filepath.Dir(zh), 0o755))
	require.NoError(t, os.WriteFile(zh, []byte(h), 0o644))
	return dir, zh, h
}

// writableOnCleanup gives every directory under dir its owner's rwx again before the test's
// temporary directory is removed: the runner's toolchain copy is read-only on purpose.
func writableOnCleanup(t *testing.T, dir string) {
	t.Helper()
	t.Cleanup(func() {
		_ = filepath.WalkDir(dir, func(p string, d fs.DirEntry, err error) error {
			if err == nil && d.IsDir() {
				_ = os.Chmod(p, 0o700)
			}
			return nil
		})
	})
}

// TestSeedToolchainVerified runs the whole runner with a host go older than go.mod's go line, so
// the seed must use the cached go1.27.4, and changes the cache after go "extracted" it. Only an
// unchanged toolchain seeds, and it seeds from the owned copy; every change is refused with exit 2,
// the version and the path named, and no go other than the host's ever runs.
func TestSeedToolchainVerified(t *testing.T) {
	const goos, goarch, name = "testos", "testarch", "go1.27.4"
	cases := []struct {
		name     string
		change   func(t *testing.T, dir, zh, outside string)
		wantCode int
		wantOut  []string
	}{
		{name: "unchanged toolchain seeds from the owned copy", wantCode: 0},
		{name: "tampered bin/go", wantCode: 2, wantOut: []string{name, ".ziphash", "hash"},
			change: func(t *testing.T, dir, _, _ string) { appendTo(t, filepath.Join(dir, "bin", "go"), "\n# tampered\n") }},
		{name: "deleted file", wantCode: 2, wantOut: []string{name, ".ziphash", "hash"},
			change: func(t *testing.T, dir, _, _ string) { require.NoError(t, os.Remove(filepath.Join(dir, "LICENSE"))) }},
		{name: "extra file", wantCode: 2, wantOut: []string{name, ".ziphash", "hash"},
			change: func(t *testing.T, dir, _, _ string) {
				require.NoError(t, os.WriteFile(filepath.Join(dir, "src", "extra.go"), []byte("package x\n"), 0o644))
			}},
		{name: "go.mod differs from its _go.mod", wantCode: 2, wantOut: []string{name, ".ziphash", "hash"},
			change: func(t *testing.T, dir, _, _ string) {
				appendTo(t, filepath.Join(dir, "src", "go.mod"), "require x v1\n")
			}},
		{name: "go.mod with no _go.mod beside it", wantCode: 2, wantOut: []string{name, ".ziphash", "hash"},
			change: func(t *testing.T, dir, _, _ string) {
				require.NoError(t, os.WriteFile(filepath.Join(dir, "lib", "time", "go.mod"), []byte("module x\n"), 0o644))
			}},
		{name: "missing .ziphash", wantCode: 2, wantOut: []string{name, ".ziphash"},
			change: func(t *testing.T, _, zh, _ string) { require.NoError(t, os.Remove(zh)) }},
		{name: "mismatched .ziphash", wantCode: 2, wantOut: []string{name, ".ziphash", "hash"},
			change: func(t *testing.T, _, zh, _ string) {
				require.NoError(t, os.WriteFile(zh, []byte("h1:"+strings.Repeat("A", 43)+"="), 0o644))
			}},
		{name: "malformed .ziphash", wantCode: 2, wantOut: []string{name, ".ziphash"},
			change: func(t *testing.T, _, zh, _ string) {
				require.NoError(t, os.WriteFile(zh, []byte("not a hash\n"), 0o644))
			}},
		{name: ".ziphash is a symlink", wantCode: 2, wantOut: []string{name, ".ziphash"},
			change: func(t *testing.T, _, zh, outside string) {
				raw, err := os.ReadFile(zh)
				require.NoError(t, err)
				target := filepath.Join(outside, "ziphash")
				require.NoError(t, os.WriteFile(target, raw, 0o644))
				require.NoError(t, os.Remove(zh))
				require.NoError(t, os.Symlink(target, zh))
			}},
		{name: "symlinked file", wantCode: 2, wantOut: []string{name, "LICENSE", "symlink"},
			change: func(t *testing.T, dir, _, outside string) {
				target := filepath.Join(outside, "LICENSE")
				require.NoError(t, os.WriteFile(target, []byte("fixture licence\n"), 0o644))
				require.NoError(t, os.Remove(filepath.Join(dir, "LICENSE")))
				require.NoError(t, os.Symlink(target, filepath.Join(dir, "LICENSE")))
			}},
		{name: "path escape through a symlinked directory", wantCode: 2, wantOut: []string{name, "lib", "symlink"},
			change: func(t *testing.T, dir, _, outside string) {
				moved := filepath.Join(outside, "lib")
				require.NoError(t, os.Rename(filepath.Join(dir, "lib"), moved))
				require.NoError(t, os.Symlink(moved, filepath.Join(dir, "lib")))
			}},
		{name: "special file", wantCode: 2, wantOut: []string{name, "fifo", "special"},
			change: func(t *testing.T, dir, _, _ string) {
				require.NoError(t, syscall.Mkfifo(filepath.Join(dir, "src", "fifo"), 0o644))
			}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			f := newFixture(t, passingCheck)
			writableOnCleanup(t, f.workRoot)
			require.NoError(t, os.WriteFile(filepath.Join(f.tree, "go.mod"), []byte("module example.com/fixture\n\ngo 1.27.4\n"), 0o644))
			goLog := filepath.Join(f.root, "go.log")
			env, err := json.Marshal(map[string]string{
				"GOMODCACHE": f.modcache, "GOCACHE": f.gocache, "GOPATH": filepath.Join(f.root, "fake-gopath"),
				"GOPROXY": "https://proxy.example,direct", "GOTOOLCHAIN": "local",
				"GOVERSION": "go1.27.3", "GOHOSTOS": goos, "GOHOSTARCH": goarch,
			})
			require.NoError(t, err)
			bin := filepath.Join(f.root, "bin")
			require.NoError(t, os.MkdirAll(bin, 0o755))
			hostGo := filepath.Join(bin, "go")
			require.NoError(t, os.WriteFile(hostGo, []byte(fakeGoProg(goLog, "1.27.3", string(env))), 0o755))
			t.Setenv("PATH", bin+string(os.PathListSeparator)+os.Getenv("PATH"))
			t.Setenv("GOTOOLCHAIN", "local")
			dir, zh, want := cacheToolchain(t, f.modcache, name, goos, goarch, fakeGoProg(goLog, "1.27.4", "{}"), name)
			outside := t.TempDir()
			if tc.change != nil {
				tc.change(t, dir, zh, outside)
			}

			report := filepath.Join(f.root, "report.json")
			cmd := exec.Command(python(t), "-I", "-B", script(t, "mutate-sandboxed.py"), "--mutants",
				f.mutants(t, []map[string]any{cleanupMutant}), "--tree", f.tree, "--workdir-root", f.workRoot,
				"--docker", f.docker, "--report", report, "--keep", "--image", "fixture-image", "--", "sh", "check.sh")
			out, _ := cmd.CombinedOutput()
			require.Equal(t, tc.wantCode, cmd.ProcessState.ExitCode(), string(out))
			for _, w := range tc.wantOut {
				assert.Contains(t, string(out), w)
			}

			var downloads []goCall
			for _, c := range goCalls(t, goLog) {
				if len(c.Args) >= 2 && c.Args[0] == "mod" && c.Args[1] == "download" {
					downloads = append(downloads, c)
				}
				if tc.wantCode != 0 {
					assert.Equal(t, hostGo, c.Go, "a refused toolchain never runs, from the cache or a copy")
				}
			}
			raw, err := os.ReadFile(report)
			require.NoError(t, err)
			var rep map[string]any
			require.NoError(t, json.Unmarshal(raw, &rep))
			workdir, _ := rep["workdir"].(string)
			require.NotEmpty(t, workdir)
			assert.NoDirExists(t, filepath.Join(workdir, "seed-toolchain"), "the owned copy is removed, whatever the outcome")
			if tc.wantCode != 0 {
				assert.Empty(t, downloads, "a refused seed downloads nothing")
				return
			}
			require.Len(t, downloads, 1)
			assert.Equal(t, filepath.Join(workdir, "seed-toolchain", "bin", "go"), downloads[0].Go,
				"the seed runs the owned copy, never the cache in place")
			seedGo, ok := rep["seed_go"].(map[string]any)
			require.True(t, ok)
			assert.Equal(t, downloads[0].Go, seedGo["path"])
			assert.Equal(t, want, seedGo["h1"])
			copied, _ := seedGo["copied_from"].(string)
			assert.Equal(t, evalPath(t, dir), evalPath(t, copied))
		})
	}
}

func evalPath(t *testing.T, p string) string {
	t.Helper()
	r, err := filepath.EvalSymlinks(p)
	require.NoError(t, err)
	return r
}

func appendTo(t *testing.T, p, text string) {
	t.Helper()
	fh, err := os.OpenFile(p, os.O_APPEND|os.O_WRONLY, 0)
	require.NoError(t, err)
	_, err = fh.WriteString(text)
	require.NoError(t, err)
	require.NoError(t, fh.Close())
}

// copyProg loads the runner as a module and calls copy_toolchain(src, dest, prefix, deadline) in
// one of these modes, printing "ok <h1>", "refused: ..." or "stopped: ...":
//   - copy: as the runner calls it, then the copy's entries and their modes, as JSON;
//   - run-copy: then overwrites the source's bin/go and runs the copy's bin/go, printing its output;
//   - concurrent <rel>: the source file rel grows while it is being read;
//   - appears: a new file appears in the source's top directory after the copy listed it, when the
//     check walk starts;
//   - maxfiles/maxbytes/maxdepth <n>: with that bound;
//   - deadline: with a deadline already passed;
//   - rewalk-deadline: the clock passes the deadline when the check walk starts;
//   - rewalk-cap <n>: with the entry bound n, which the copy fits, and 1000 new entries in the
//     source's top directory when the check walk starts; then prints "rewalk-pulled <k>", the
//     directory entries the check walk pulled from its listings after it started (a walk that
//     lists or sorts a directory whole pulls all 1020).
//
// The check walk's start is seen as the second listing of the source's top directory, known by its
// device and inode (the copy lists it first; the destination is listed too, and is not it). The bounds, the
// read seam, the clock and the listing are patched in the loaded module only: the runner takes no
// flag or variable that changes them.
const copyProg = `
import importlib.util, json, os, stat, subprocess, sys, time
from pathlib import Path
spec = importlib.util.spec_from_file_location("ms", sys.argv[1])
ms = importlib.util.module_from_spec(spec); sys.modules["ms"] = ms; spec.loader.exec_module(ms)
mode, src, dest, prefix = sys.argv[2], Path(sys.argv[3]), Path(sys.argv[4]), sys.argv[5]
arg = sys.argv[6] if len(sys.argv) > 6 else ""
deadline = time.monotonic() + 60
if mode == "maxfiles": ms.TOOLCHAIN_MAX_FILES = int(arg)
if mode == "maxbytes": ms.TOOLCHAIN_MAX_BYTES = int(arg)
if mode == "maxdepth": ms.TOOLCHAIN_MAX_DEPTH = int(arg)
if mode == "deadline": deadline = time.monotonic() - 1
orig = ms.read_chunk
fired = []
class Clock:
    """The runner's time module, with monotonic able to jump forward."""
    def __init__(self): self.offset = 0.0
    def monotonic(self): return time.monotonic() + self.offset
    def __getattr__(self, name): return getattr(time, name)
clock = Clock()
ms.time = clock
rewalk_pulled = [0]
class Listing:
    """A directory listing that counts the entries pulled from it after the check walk started."""
    def __init__(self, it): self.it = it
    def __enter__(self): self.it.__enter__(); return self
    def __exit__(self, *a): return self.it.__exit__(*a)
    def __iter__(self): return self
    def __next__(self):
        e = next(self.it)
        if fired:
            rewalk_pulled[0] += 1
        return e
def on_rewalk(hook):
    """Run hook when the source's top directory is listed a second time (the check walk)."""
    real_os = os
    top = os.stat(src)
    listings = [0]
    class Os:
        def __getattr__(self, name): return getattr(real_os, name)
        def scandir(self, fd):
            if isinstance(fd, int):
                st = real_os.fstat(fd)
                if (st.st_dev, st.st_ino) == (top.st_dev, top.st_ino):
                    listings[0] += 1
                    if listings[0] == 2 and not fired:
                        fired.append(1)
                        hook()
            return Listing(real_os.scandir(fd))
    ms.os = Os()
if mode == "rewalk-deadline":
    def jump(): clock.offset = 1e6
    on_rewalk(jump)
if mode == "rewalk-cap":
    ms.TOOLCHAIN_MAX_FILES = int(arg)
    def flood():
        for i in range(1000):
            (src / f"flood-{i:04d}").write_text("")
    on_rewalk(flood)
if mode == "concurrent":
    target = src / arg
    def changing(fd):
        if not fired and os.fstat(fd).st_ino == os.stat(target).st_ino:
            fired.append(1)
            with open(target, "ab") as fh:
                fh.write(b"# changed mid-copy\n")
        return orig(fd)
    ms.read_chunk = changing
if mode == "appears":
    on_rewalk(lambda: (src / "AAA-late").write_text("late\n"))
try:
    ident = ms.make_owned_dir(dest)
    h1 = ms.copy_toolchain(src, dest, ident, prefix, deadline)
except ms.Refused as e:
    print("refused:", e)
    if mode == "rewalk-cap":
        print("rewalk-pulled", rewalk_pulled[0])
    sys.exit(0)
except ms.Stopped as e:
    print("stopped:", e); sys.exit(0)
print("ok", h1)
if mode == "copy":
    modes = {}
    for root, dirs, files in os.walk(dest):
        for n in dirs + files:
            p = os.path.join(root, n)
            modes[os.path.relpath(p, dest)] = oct(stat.S_IMODE(os.lstat(p).st_mode))
    print(json.dumps(modes, sort_keys=True))
if mode == "run-copy":
    os.chmod(src / "bin" / "go", 0o755)
    (src / "bin" / "go").write_text("#!/bin/sh\necho REPLACED\n")
    print(subprocess.run([str(dest / "bin" / "go")], capture_output=True, text=True).stdout.strip())
`

// TestToolchainCopy checks copy_toolchain itself: its h1 is golang.org/x/mod's for the zip go
// extracted (a zip built here, hashed by dirhash.HashZip, extracted the way go does it), the copy's
// modes follow the reviewed policy whatever the cache's modes are, the copy and not the source is
// what runs, and a change during the copy or a bound passed is refused, never copied through.
func TestToolchainCopy(t *testing.T) {
	const prefix = "golang.org/toolchain@v0.0.1-go1.27.4.testos-testarch"
	marker := "#!/bin/sh\necho ORIGINAL\n"
	files := fakeToolchainFiles(marker, "go1.27.4")

	// The zip go downloads holds no go.mod copies; go writes them when it first uses the toolchain.
	zipPath := filepath.Join(t.TempDir(), "toolchain.zip")
	zf, err := os.Create(zipPath)
	require.NoError(t, err)
	zw := zip.NewWriter(zf)
	for _, f := range files {
		if goModCopy(files, f.rel) {
			continue
		}
		w, err := zw.Create(prefix + "/" + f.rel)
		require.NoError(t, err)
		_, err = io.WriteString(w, f.body)
		require.NoError(t, err)
	}
	require.NoError(t, zw.Close())
	require.NoError(t, zf.Close())
	want, err := dirhash.HashZip(zipPath, dirhash.Hash1)
	require.NoError(t, err)

	extract := func(t *testing.T) string {
		src := filepath.Join(t.TempDir(), "src")
		for _, f := range files {
			p := filepath.Join(src, filepath.FromSlash(f.rel))
			require.NoError(t, os.MkdirAll(filepath.Dir(p), 0o755))
			require.NoError(t, os.WriteFile(p, []byte(f.body), f.mode))
		}
		return src
	}
	run := func(t *testing.T, mode, src string, extra ...string) (string, string) {
		destRoot := t.TempDir()
		writableOnCleanup(t, destRoot)
		dest := filepath.Join(destRoot, "copy")
		args := append([]string{"-I", "-B", "-c", copyProg, script(t, "mutate-sandboxed.py"), mode, src, dest, prefix}, extra...)
		out, err := exec.Command(python(t), args...).CombinedOutput()
		require.NoError(t, err, string(out))
		return string(out), dest
	}

	t.Run("h1 equals x/mod's HashZip of the zip go extracted", func(t *testing.T) {
		out, _ := run(t, "copy", extract(t))
		lines := strings.SplitN(out, "\n", 3)
		require.Equal(t, "ok "+want, lines[0], out)
		var modes map[string]string
		require.NoError(t, json.Unmarshal([]byte(lines[1]), &modes))
		for rel, m := range map[string]string{
			"bin": "0o500", "bin/go": "0o500", "bin/gofmt": "0o500",
			"pkg/tool/testos_testarch/compile": "0o500", "lib/time/go_testos_testarch_exec": "0o500",
			"lib/time/zoneinfo.zip": "0o400", "src/run.bash": "0o400", "VERSION": "0o400",
			"src/go.mod": "0o400", "src/_go.mod": "0o400", "src": "0o500", "lib/time": "0o500",
		} {
			assert.Equal(t, m, modes[rel], "mode of %s in the copy", rel)
		}
		assert.Len(t, modes, len(files)+8, "every file and directory, and nothing else: %v", modes)
	})
	t.Run("the copy is what runs", func(t *testing.T) {
		out, _ := run(t, "run-copy", extract(t))
		assert.Equal(t, "ok "+want+"\nORIGINAL\n", out, "changing the source after the copy has no effect on what runs")
	})
	t.Run("a file changing during the copy is refused", func(t *testing.T) {
		out, _ := run(t, "concurrent", extract(t), "bin/go")
		assert.Contains(t, out, "refused:")
		assert.Contains(t, out, "bin/go")
		assert.Contains(t, out, "changed")
	})
	t.Run("a file appearing during the copy is refused", func(t *testing.T) {
		out, _ := run(t, "appears", extract(t))
		assert.Contains(t, out, "refused:")
		assert.Contains(t, out, "changed")
	})
	t.Run("more files than the bound", func(t *testing.T) {
		out, _ := run(t, "maxfiles", extract(t), "3")
		assert.Contains(t, out, "refused:")
		assert.Contains(t, out, "3 files")
	})
	t.Run("more bytes than the bound", func(t *testing.T) {
		out, _ := run(t, "maxbytes", extract(t), "10")
		assert.Contains(t, out, "refused:")
		assert.Contains(t, out, "10 bytes")
	})
	t.Run("deeper than the bound", func(t *testing.T) {
		out, _ := run(t, "maxdepth", extract(t), "1")
		assert.Contains(t, out, "refused:")
		assert.Contains(t, out, "1 levels")
	})
	t.Run("the deadline passes", func(t *testing.T) {
		out, _ := run(t, "deadline", extract(t))
		assert.Contains(t, out, "stopped:")
	})
	// Root's review of b46db977, finding 2: the check walk had no deadline and no entry bound.
	t.Run("the deadline passes during the check walk", func(t *testing.T) {
		out, _ := run(t, "rewalk-deadline", extract(t))
		assert.Contains(t, out, "stopped:", "the check walk spends the same time bound")
	})
	t.Run("more entries than the bound appear before the check walk", func(t *testing.T) {
		// 12 files and 8 directories: the copy fits a bound of 20 exactly.
		out, _ := run(t, "rewalk-cap", extract(t), "20")
		assert.Contains(t, out, "refused:")
		var k int
		i := strings.Index(out, "rewalk-pulled ")
		require.GreaterOrEqual(t, i, 0, out)
		_, err := fmt.Sscanf(out[i:], "rewalk-pulled %d", &k)
		require.NoError(t, err, out)
		assert.LessOrEqual(t, k, 21, "the check walk stops as it lists, within the bound, never after listing all 1020")
	})
	t.Run("a destination that already exists is refused", func(t *testing.T) {
		src := extract(t)
		destRoot := t.TempDir()
		dest := filepath.Join(destRoot, "copy")
		require.NoError(t, os.Mkdir(dest, 0o700))
		out, err := exec.Command(python(t), "-I", "-B", "-c", copyProg, script(t, "mutate-sandboxed.py"), "copy", src, dest, prefix).CombinedOutput()
		require.NoError(t, err, string(out))
		assert.Contains(t, string(out), "refused:")
	})
}

// seedProg loads the runner as a module and drives its seed with stand-ins for the run's work
// directory and budget (the Runner's room and remaining), over a fake cached toolchain src whose
// .ziphash is zh:
//   - pre-existing: <work>/seed-toolchain already exists, holding a file the runner did not write;
//     seed_toolchain must refuse it and leave it, file and all;
//   - post-copy-deadline: seed_modules, with seed_go choosing src and seed_env returning an empty
//     environment, finds the budget spent at "seeding", after a successful copy; the copy must be
//     removed all the same.
//
// It prints the outcome, then whether the pre-existing file was kept or whether the copy is left.
const seedProg = `
import importlib.util, sys
from pathlib import Path
spec = importlib.util.spec_from_file_location("ms", sys.argv[1])
ms = importlib.util.module_from_spec(spec); sys.modules["ms"] = ms; spec.loader.exec_module(ms)
mode, src, zh, workdir, prefix, pristine = sys.argv[2], sys.argv[3], sys.argv[4], Path(sys.argv[5]), sys.argv[6], Path(sys.argv[7])
class Work:
    path = workdir
class Budget:
    deadline = None
    def room(self, what, sources=(), skip=()):
        pass
    def remaining(self, what):
        if mode == "post-copy-deadline" and what == "seeding":
            raise ms.Stopped("the budget was spent after the copy")
        return 60.0
gosel = {"path": src + "/bin/go", "version": "go1.27.4", "source": "cached toolchain", "dir": src,
         "prefix": prefix, "ziphash": zh, "why": "the seed needs go1.27.4"}
dest = workdir / "seed-toolchain"
if mode == "pre-existing":
    dest.mkdir()
    (dest / "keep").write_text("not the runner's\n")
    try:
        ms.seed_toolchain(gosel, Work(), Budget())
        print("ran")
    except ms.Refused as e:
        print("refused:", e)
    print("kept" if (dest / "keep").is_file() else "DELETED")
if mode == "post-copy-deadline":
    ms.seed_go = lambda *a, **k: dict(gosel)
    ms.seed_env = lambda *a, **k: {}
    try:
        ms.seed_modules(None, Work(), pristine, Path(src), {}, Budget())
        print("ran")
    except ms.Stopped as e:
        print("stopped:", e)
    print("copy left" if dest.exists() else "copy removed")
`

// TestSeedToolchainOwnedCopy covers root's review of b46db977, findings 1 and 3: the toolchain's
// copy is removed only when this run created it (a seed-toolchain that already exists is refused
// and left as it is), and it is removed whatever stops the seed after the copy, including the
// budget check before the download.
func TestSeedToolchainOwnedCopy(t *testing.T) {
	const prefix = "golang.org/toolchain@v0.0.1-go1.27.4.testos-testarch"
	setup := func(t *testing.T) (string, string, string, string) {
		root := t.TempDir()
		src := filepath.Join(root, "cache", "toolchain")
		files := fakeToolchainFiles("#!/bin/sh\nexit 0\n", "go1.27.4")
		for _, f := range files {
			p := filepath.Join(src, filepath.FromSlash(f.rel))
			require.NoError(t, os.MkdirAll(filepath.Dir(p), 0o755))
			require.NoError(t, os.WriteFile(p, []byte(f.body), f.mode))
		}
		zh := filepath.Join(root, "cache", "toolchain.ziphash")
		require.NoError(t, os.WriteFile(zh, []byte(zipHash(t, src, prefix, files)), 0o644))
		work := filepath.Join(root, "work")
		pristine := filepath.Join(root, "pristine")
		require.NoError(t, os.MkdirAll(work, 0o755))
		require.NoError(t, os.MkdirAll(pristine, 0o755))
		writableOnCleanup(t, work)
		return src, zh, work, pristine
	}
	run := func(t *testing.T, mode string) string {
		src, zh, work, pristine := setup(t)
		out, err := exec.Command(python(t), "-I", "-B", "-c", seedProg, script(t, "mutate-sandboxed.py"), mode,
			src, zh, work, prefix, pristine).CombinedOutput()
		require.NoError(t, err, string(out))
		return string(out)
	}
	t.Run("a seed-toolchain that already exists is refused and kept", func(t *testing.T) {
		out := run(t, "pre-existing")
		assert.Contains(t, out, "refused:")
		assert.Contains(t, out, "already exists")
		assert.Contains(t, out, "\nkept\n", "the runner removes only a copy it created")
	})
	t.Run("a budget spent after the copy still removes the copy", func(t *testing.T) {
		out := run(t, "post-copy-deadline")
		assert.Contains(t, out, "stopped:")
		assert.Contains(t, out, "\ncopy removed\n")
	})
}
