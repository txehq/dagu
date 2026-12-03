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

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// fakeGoProg is a go that records each call (its own path, its arguments and the environment the
// seed sets) and, like the real go under GOTOOLCHAIN=local, refuses `mod download` when the
// copy's go.mod needs a newer go than its own version. `env -json` answers with envJSON.
func fakeGoProg(log, version, envJSON string) string {
	return `#!/usr/bin/env python3
import json, os, re, sys
LOG = ` + fmt.Sprintf("%q", log) + `
VERSION = ` + fmt.Sprintf("%q", version) + `
with open(LOG, "a") as f:
    f.write(json.dumps({"go": sys.argv[0], "args": sys.argv[1:], "env": {k: os.environ.get(k) for k in
        ("GOTOOLCHAIN", "GOMODCACHE", "GOPROXY", "HOME", "GOWORK", "GOENV")}}) + "\n")
if sys.argv[1:3] == ["env", "-json"]:
    print(` + fmt.Sprintf("%q", envJSON) + `)
elif sys.argv[1:3] == ["mod", "download"]:
    need = None
    if os.path.exists("go.mod"):
        m = re.search(r"(?m)^go\s+(\S+)", open("go.mod").read())
        need = m.group(1) if m else None
    num = lambda v: tuple(int(x) for x in v.split("."))
    if need and num(need) > num(VERSION) and os.environ.get("GOTOOLCHAIN") == "local":
        sys.stderr.write(f"go: go.mod requires go >= {need} (running go {VERSION}; GOTOOLCHAIN=local)\n")
        sys.exit(1)
    os.makedirs(os.path.join(os.environ["GOMODCACHE"], "cache", "download"), exist_ok=True)
`
}

// goVersionProg loads the runner as a module and prints, one line each: the order Go gives its
// version strings, toolchain_name for a language-only go line, the directives of a go.mod with a
// comment and a block, and what an unreadable version gives.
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
d.write_text("module x // go 9.9\nrequire (\n\tgo 1.0\n)\n\ngo 1.27.4 // the floor\ntoolchain go1.27.5\n")
print(sorted(ms.gomod_directives(d).items()))
print(ms.go_version_key("1.27.x"), ms.go_version_key("2.0"), ms.go_version_key("1.27.4 "))
`

func TestGoVersionOrder(t *testing.T) {
	out, err := exec.Command(python(t), "-I", "-B", "-c", goVersionProg, script(t, "mutate-sandboxed.py")).CombinedOutput()
	require.NoError(t, err, string(out))
	assert.Equal(t, "True\ngo1.27.0 go1.27.4 go1.27rc1\n[('go', '1.27.4'), ('toolchain', 'go1.27.5')]\nNone None None\n", string(out))
}

type goCall struct {
	Go   string            `json:"go"`
	Args []string          `json:"args"`
	Env  map[string]string `json:"env"`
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
// host's PATH. A host go older than go.mod's go line seeds with the matching official toolchain
// already cached in the shared module cache (run in place, GOTOOLCHAIN=local, owned caches), and
// is refused, naming the version and the path, when that toolchain is absent or is not what its
// directory says. A host go that satisfies go.mod keeps seeding as before. The red form of the
// first case is TXE-9666's refusal: "go: go.mod requires go >= 1.27.4 (running go 1.27.3;
// GOTOOLCHAIN=local)".
func TestSeedToolchainFollowsGoMod(t *testing.T) {
	const goos, goarch = "testos", "testarch"
	cases := []struct {
		name     string
		host     string // the host go's version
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
		{name: "host satisfies go.mod", host: "1.27.4", gomod: "// a comment\ngo 1.27.4\n",
			wantCode: 0, wantGo: "host"},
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
			var tcGo string
			if tc.cached != "" {
				dir := filepath.Join(f.modcache, "golang.org", "toolchain@v0.0.1-"+tc.cached+"."+goos+"-"+goarch)
				require.NoError(t, os.MkdirAll(filepath.Join(dir, "bin"), 0o755))
				tcGo = filepath.Join(dir, "bin", "go")
				require.NoError(t, os.WriteFile(tcGo, []byte(fakeGoProg(goLog, strings.TrimPrefix(tc.cached, "go"), "{}")), 0o755))
				require.NoError(t, os.WriteFile(filepath.Join(dir, "VERSION"), []byte(tc.version+"\ntime 2026-12-01T00:00:00Z\n"), 0o644))
			}

			report := filepath.Join(f.root, "report.json")
			cmd := exec.Command(python(t), "-I", "-B", script(t, "mutate-sandboxed.py"), "--mutants",
				f.mutants(t, []map[string]any{cleanupMutant}), "--tree", f.tree, "--workdir-root", f.workRoot,
				"--docker", f.docker, "--report", report, "--image", "fixture-image", "--", "sh", "check.sh")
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
			} else {
				realGo, err := filepath.EvalSymlinks(tcGo)
				require.NoError(t, err)
				assert.Equal(t, realGo, d.Go, "the cached toolchain seeds, in place")
				assert.Equal(t, "local", d.Env["GOTOOLCHAIN"], "the chosen toolchain never switches again")
			}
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
		})
	}
}
