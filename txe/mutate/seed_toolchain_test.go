//go:build !windows

// Copyright (C) 2026 TXE
// SPDX-License-Identifier: GPL-3.0-or-later

package mutate_test

import (
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// fakeGoProg is a go that records each call (its own path, its arguments and the environment the
// seed sets) and follows the real go's toolchain rules closely enough to show a switch:
//   - `env -json` answers with envJSON, except that a GOTOOLCHAIN in its environment is reported,
//     and an explicit one (goX.Y.Z) makes GOVERSION that toolchain's, as the real go switches to it
//     before it answers;
//   - `mod download` under GOTOOLCHAIN=local refuses when go.mod's go line is newer than its own
//     version (TXE-9666's message); under any other GOTOOLCHAIN it "fetches" the toolchain an
//     explicit value, the go line or the toolchain line asks for when that is newer than its own,
//     recording {"fetch": name}, the download the runner must never cause.
func fakeGoProg(log, version, envJSON string) string {
	return `#!/usr/bin/env python3
import json, os, re, sys
LOG = ` + fmt.Sprintf("%q", log) + `
VERSION = ` + fmt.Sprintf("%q", version) + `
def record(rec):
    with open(LOG, "a") as f:
        f.write(json.dumps(rec) + "\n")
record({"go": sys.argv[0], "args": sys.argv[1:], "env": {k: os.environ.get(k) for k in
    ("GOTOOLCHAIN", "GOMODCACHE", "GOPROXY", "HOME", "GOWORK", "GOENV")}})
tc = os.environ.get("GOTOOLCHAIN", "")
num = lambda v: tuple(int(x) for x in v.split("."))
if tc.startswith("go") and num(tc[2:]) > num(VERSION):
    # An explicit newer toolchain: the real go switches to it, downloading it, before any command.
    sys.stderr.write(f"go: downloading {tc}\n")
    record({"fetch": tc})
if sys.argv[1:3] == ["env", "-json"]:
    out = json.loads(` + fmt.Sprintf("%q", envJSON) + `)
    if tc:
        out["GOTOOLCHAIN"] = tc
    if tc.startswith("go"):
        out["GOVERSION"] = tc
    print(json.dumps(out))
elif sys.argv[1:3] == ["mod", "download"]:
    text = open("go.mod").read() if os.path.exists("go.mod") else ""
    m = re.search(r"(?m)^\s*go\s+(\S+)", text)
    need = m.group(1) if m else None
    m = re.search(r"(?m)^\s*toolchain\s+go(\S+)", text)
    want = m.group(1) if m else None
    if tc == "local":
        if need and num(need) > num(VERSION):
            sys.stderr.write(f"go: go.mod requires go >= {need} (running go {VERSION}; GOTOOLCHAIN=local)\n")
            sys.exit(1)
    else:
        target = tc[2:] if tc.startswith("go") else max([v for v in (need, want) if v] or [VERSION], key=num)
        if num(target) > num(VERSION):
            sys.stderr.write(f"go: downloading go{target}\n")
            record({"fetch": "go" + target})
    os.makedirs(os.path.join(os.environ["GOMODCACHE"], "cache", "download"), exist_ok=True)
`
}

// goVersionProg loads the runner as a module and prints, one line each: the order Go gives its
// version strings, toolchain_name for a language-only go line, the directives of go.mod texts
// (a comment, a require block, indented top-level directives), what each ambiguous text gives
// (a go or toolchain block, a repeated go line, a go line with extra words, an unclosed block),
// and what an unreadable version gives.
const goVersionProg = `
import importlib.util, sys, tempfile
from pathlib import Path
spec = importlib.util.spec_from_file_location("ms", sys.argv[1])
ms = importlib.util.module_from_spec(spec); sys.modules["ms"] = ms; spec.loader.exec_module(ms)
order = ["1.20.14", "1.27", "1.27beta1", "1.27rc1", "1.27rc2", "1.27.0", "1.27.3", "1.27.4", "1.27.10", "1.28"]
keys = [ms.go_version_key(v) for v in order]
print(all(a < b for a, b in zip(keys, keys[1:])))
print(ms.toolchain_name("1.27"), ms.toolchain_name("1.27.4"), ms.toolchain_name("1.27rc1"))
d = Path(tempfile.mkdtemp()) / "go.mod"
def parse(text):
    d.write_text(text)
    try:
        return sorted(ms.gomod_directives(d).items())
    except ms.Refused:
        return "refused"
print(parse("module x // go 9.9\nrequire (\n\tgo 1.0\n\ttoolchain go9.9\n)\n\ngo 1.27.4 // the floor\ntoolchain go1.27.5\n"))
print(parse("module x\n\n\tgo 1.27.4\n  toolchain go1.27.5\n"))
print(parse("module x\nrequire example.com/y v1.0.0\n"))
print([parse(t) for t in ("module x\ngo (\n\t1.27.4\n)\n", "module x\ntoolchain (\n\tgo1.27.5\n)\n",
                          "module x\ngo 1.27.3\ngo 1.27.4\n", "module x\ngo 1.27.4 extra\n",
                          "module x\nrequire (\n\texample.com/y v1.0.0\ngo 1.27.4\n")])
print(ms.go_version_key("1.27.x"), ms.go_version_key("2.0"), ms.go_version_key("1.27.4 "))
`

func TestGoVersionOrder(t *testing.T) {
	out, err := exec.Command(python(t), "-I", "-B", "-c", goVersionProg, script(t, "mutate-sandboxed.py")).CombinedOutput()
	require.NoError(t, err, string(out))
	assert.Equal(t, "True\n"+
		"go1.27.0 go1.27.4 go1.27rc1\n"+
		"[('go', '1.27.4'), ('toolchain', 'go1.27.5')]\n"+
		"[('go', '1.27.4'), ('toolchain', 'go1.27.5')]\n"+
		"[]\n"+
		"['refused', 'refused', 'refused', 'refused', 'refused']\n"+
		"None None None\n", string(out))
}

// slowGoProg is a host go 1.27.4 whose version read (`env -json` naming GOVERSION) takes
// discoverS seconds and whose `mod download` never finishes by itself.
func slowGoProg(gomodcache, gocache, gopath string, discoverS int) string {
	return `#!/usr/bin/env python3
import json, sys, time
if sys.argv[1:3] == ["env", "-json"]:
    if "GOVERSION" in sys.argv:
        time.sleep(` + fmt.Sprint(discoverS) + `)
    print(json.dumps({"GOMODCACHE": ` + fmt.Sprintf("%q", gomodcache) + `, "GOCACHE": ` + fmt.Sprintf("%q", gocache) + `,
                      "GOPATH": ` + fmt.Sprintf("%q", gopath) + `, "GOVERSION": "go1.27.4", "GOHOSTOS": "testos", "GOHOSTARCH": "testarch"}))
elif sys.argv[1:3] == ["mod", "download"]:
    time.sleep(600)
`
}

// Root's re-review of 255bc126, finding 2: seed_go's version read spends the budget, so the seed's
// go mod download must get what is left after it, not a limit computed before it. With --deadline
// 15 the command budget ends at 10 s (the reserve is 5 s) and the hard end is at 15 s. The version
// read takes 8 s; a limit computed before it (about 9.5 s) let the download run to about 18 s,
// past the hard end. Recomputed, the download is stopped at the command budget, exit 6.
func TestSeedBudgetCountsToolchainDiscovery(t *testing.T) {
	f := newFixture(t, passingCheck)
	require.NoError(t, os.WriteFile(filepath.Join(f.tree, "go.mod"), []byte("module example.com/fixture\n\ngo 1.27.4\n"), 0o644))
	bin := filepath.Join(f.root, "bin")
	require.NoError(t, os.MkdirAll(bin, 0o755))
	require.NoError(t, os.WriteFile(filepath.Join(bin, "go"), []byte(slowGoProg(f.modcache, f.gocache, filepath.Join(f.root, "fake-gopath"), 8)), 0o755))
	t.Setenv("PATH", bin+string(os.PathListSeparator)+os.Getenv("PATH"))
	cmd := exec.Command(python(t), "-I", "-B", script(t, "mutate-sandboxed.py"), "--mutants",
		f.mutants(t, []map[string]any{cleanupMutant}), "--tree", f.tree, "--workdir-root", f.workRoot,
		"--docker", f.docker, "--image", "fixture-image", "--deadline", "15", "--", "sh", "check.sh")
	start := time.Now()
	out, _ := cmd.CombinedOutput()
	took := time.Since(start)
	assert.Equal(t, 6, cmd.ProcessState.ExitCode(), string(out))
	assert.Contains(t, string(out), "seeding")
	assert.Less(t, took, 14*time.Second, "the seed stopped inside the hard end (15 s), not a full pre-discovery limit after it")
}

type goCall struct {
	Go    string            `json:"go"`
	Args  []string          `json:"args"`
	Env   map[string]string `json:"env"`
	Fetch string            `json:"fetch"`
}

func goCalls(t *testing.T, log string) []goCall {
	t.Helper()
	raw, err := os.ReadFile(log)
	require.NoError(t, err)
	var calls []goCall
	for line := range strings.SplitSeq(strings.TrimSpace(string(raw)), "\n") {
		var c goCall
		require.NoError(t, json.Unmarshal([]byte(line), &c))
		calls = append(calls, c)
	}
	return calls
}

// TXE-9667: the seed's go is chosen from the copy's go.mod, never from whatever go is first on the
// host's PATH. The host go's version and platform are read from that binary itself under
// GOTOOLCHAIN=local, so a caller's GOTOOLCHAIN cannot make them describe a different toolchain.
// A host go older than go.mod's go line seeds with the matching official toolchain already cached
// in the shared module cache (as a hash-checked owned copy since TXE-9677; owned caches), and is refused, naming the version and
// the path, when that toolchain is absent or is not what its directory says. Every seed runs with
// GOTOOLCHAIN=local, whatever the caller set, so no seed switches or fetches a toolchain. The red
// form of the first case is TXE-9666's refusal: "go: go.mod requires go >= 1.27.4 (running go
// 1.27.3; GOTOOLCHAIN=local)".
func TestSeedToolchainFollowsGoMod(t *testing.T) {
	const goos, goarch = "testos", "testarch"
	cases := []struct {
		name     string
		host     string // the host go's version
		caller   string // the caller's GOTOOLCHAIN, "" for unset (the go env file's local applies)
		gomod    string
		cached   string // the toolchain directory's name, "" for none
		version  string // what its VERSION file says
		wantCode int
		wantGo   string   // "host", or the toolchain name whose bin/go must seed
		wantOut  []string // text the refusal must carry
	}{
		{name: "host older: toolchain cached", host: "1.27.3", gomod: "go 1.27.4\n",
			cached: "go1.27.4", version: "go1.27.4", wantCode: 0, wantGo: "go1.27.4"},
		{name: "host older: toolchain absent", host: "1.27.3", gomod: "go 1.27.4\n",
			wantCode: 2, wantOut: []string{"go1.27.4", "toolchain@v0.0.1-go1.27.4." + goos + "-" + goarch,
				"GOTOOLCHAIN=go1.27.4 go version"}},
		{name: "host older: VERSION disagrees", host: "1.27.3", gomod: "go 1.27.4\n",
			cached: "go1.27.4", version: "go1.27.5", wantCode: 2,
			wantOut: []string{"go1.27.4", "go1.27.5", "VERSION"}},
		{name: "host older: toolchain line chosen", host: "1.27.3", gomod: "go 1.27.4\n\ntoolchain go1.27.5\n",
			cached: "go1.27.5", version: "go1.27.5", wantCode: 0, wantGo: "go1.27.5"},
		{name: "host older: indented go line", host: "1.27.3", gomod: "\tgo 1.27.4\n",
			cached: "go1.27.4", version: "go1.27.4", wantCode: 0, wantGo: "go1.27.4"},
		{name: "host satisfies go.mod", host: "1.27.4", gomod: "// a comment\ngo 1.27.4\n",
			wantCode: 0, wantGo: "host"},
		// Root's review of b9155450, finding 1: the caller's explicit GOTOOLCHAIN made `go env`
		// report the switched toolchain's GOVERSION, so the PATH binary passed as new enough.
		{name: "caller explicit GOTOOLCHAIN: host older and toolchain absent", host: "1.27.3", caller: "go1.27.4",
			gomod: "go 1.27.4\n", wantCode: 2, wantOut: []string{"the host go is go1.27.3", "toolchain@v0.0.1-go1.27.4."}},
		{name: "caller explicit GOTOOLCHAIN: host older and toolchain cached", host: "1.27.3", caller: "go1.27.4",
			gomod: "go 1.27.4\n", cached: "go1.27.4", version: "go1.27.4", wantCode: 0, wantGo: "go1.27.4"},
		{name: "caller explicit uncached GOTOOLCHAIN: host satisfies go.mod", host: "1.27.4", caller: "go1.27.5",
			gomod: "go 1.27.4\n", wantCode: 0, wantGo: "host"},
		// Finding 2: the host branch kept the caller's GOTOOLCHAIN, so auto switched to (and
		// fetched) a newer toolchain line.
		{name: "caller auto: host satisfies go line and toolchain line is newer", host: "1.27.4", caller: "auto",
			gomod: "go 1.27.4\ntoolchain go1.27.5\n", wantCode: 0, wantGo: "host"},
		{name: "caller auto: host older and toolchain absent", host: "1.27.3", caller: "auto",
			gomod: "go 1.27.4\n", wantCode: 2, wantOut: []string{"toolchain@v0.0.1-go1.27.4."}},
		{name: "host older: go block refused", host: "1.27.3", gomod: "go (\n\t1.27.4\n)\n",
			cached: "go1.27.4", version: "go1.27.4", wantCode: 2, wantOut: []string{"go.mod"}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			f := newFixture(t, passingCheck)
			require.NoError(t, os.WriteFile(filepath.Join(f.tree, "go.mod"), []byte("module example.com/fixture\n\n"+tc.gomod), 0o644))
			goLog := filepath.Join(f.root, "go.log")
			gopath := filepath.Join(f.root, "fake-gopath")
			env, err := json.Marshal(map[string]string{
				"GOMODCACHE": f.modcache, "GOCACHE": f.gocache, "GOPATH": gopath,
				"GOPROXY": "https://proxy.example,direct", "GOTOOLCHAIN": "local",
				"GOVERSION": "go" + tc.host, "GOHOSTOS": goos, "GOHOSTARCH": goarch,
			})
			require.NoError(t, err)
			bin := filepath.Join(f.root, "bin")
			require.NoError(t, os.MkdirAll(bin, 0o755))
			require.NoError(t, os.WriteFile(filepath.Join(bin, "go"), []byte(fakeGoProg(goLog, tc.host, string(env))), 0o755))
			t.Setenv("PATH", bin+string(os.PathListSeparator)+os.Getenv("PATH"))
			if tc.caller != "" {
				t.Setenv("GOTOOLCHAIN", tc.caller)
			} else {
				t.Setenv("GOTOOLCHAIN", "") // restored after the test
				require.NoError(t, os.Unsetenv("GOTOOLCHAIN"))
			}
			writableOnCleanup(t, f.workRoot)
			if tc.cached != "" {
				// With the .ziphash go records at extraction (TXE-9677), so only VERSION can disagree.
				cacheToolchain(t, f.modcache, tc.cached, goos, goarch, fakeGoProg(goLog, strings.TrimPrefix(tc.cached, "go"), "{}"), tc.version)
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
				assert.Empty(t, c.Fetch, "no seed switches to or fetches a toolchain")
				if len(c.Args) >= 2 && c.Args[0] == "mod" && c.Args[1] == "download" {
					downloads = append(downloads, c)
				}
				if c.Fetch == "" {
					// Root's re-review of 255bc126: resolve_shared's `go env` (the shared caches and
					// proxy facts) ran under the caller's GOTOOLCHAIN, so an explicit one switched and
					// fetched before seed_go. Every call of any go, on the actual main path, is local.
					assert.Equal(t, "local", c.Env["GOTOOLCHAIN"], "%s %v runs without a toolchain switch", c.Go, c.Args)
				}
			}
			if tc.wantCode != 0 {
				assert.Empty(t, downloads, "a refused seed downloads nothing, with any go")
				assert.Empty(t, dockerRuns(t, f.log), "a refused seed starts no container")
				return
			}
			require.Len(t, downloads, 1, "the seed ran go mod download once")
			d := downloads[0]
			if tc.wantGo == "host" {
				assert.Equal(t, filepath.Join(bin, "go"), d.Go)
			}
			assert.Equal(t, "local", d.Env["GOTOOLCHAIN"], "every seed runs the chosen go as itself")
			realMod, err := filepath.EvalSymlinks(f.modcache)
			require.NoError(t, err)
			assert.NotContains(t, d.Env["GOMODCACHE"], realMod, "the seed's module cache stays owned")
			assert.Equal(t, os.Getenv("HOME"), d.Env["HOME"], "HOME is never overridden")
			assert.Equal(t, "off", d.Env["GOWORK"])
			assert.Equal(t, "off", d.Env["GOENV"])
			assert.True(t, strings.HasPrefix(d.Env["GOPROXY"], "file://"+filepath.Join(realMod, "cache", "download")))

			raw, err := os.ReadFile(report)
			require.NoError(t, err)
			var rep map[string]any
			require.NoError(t, json.Unmarshal(raw, &rep))
			seedGo, ok := rep["seed_go"].(map[string]any)
			require.True(t, ok, "the report records which go seeded")
			assert.Equal(t, d.Go, seedGo["path"])
			if tc.wantGo != "host" {
				// TXE-9677: the cached toolchain seeds from its owned, hash-checked copy, never in place.
				workdir, _ := rep["workdir"].(string)
				assert.Equal(t, filepath.Join(workdir, "seed-toolchain", "bin", "go"), d.Go)
				assert.Equal(t, "cached toolchain", seedGo["source"])
				assert.Equal(t, tc.wantGo, seedGo["version"])
				assert.Contains(t, seedGo["copied_from"], "toolchain@v0.0.1-"+tc.wantGo+"."+goos+"-"+goarch)
			}
		})
	}
}
