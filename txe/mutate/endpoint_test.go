//go:build !windows

// Copyright (C) 2026 TXE
// SPDX-License-Identifier: GPL-3.0-or-later

package mutate_test

// TXE-9403: the runner selects its Docker endpoint explicitly and refuses a mismatch before any
// bind. Row numbers refer to DESIGN rev 4.2 §6 (.scratch/txe-9403/DESIGN.md in the PR). These
// tests start no container and contact no daemon: the end-to-end rows use the fake docker, the
// unit rows load the runner through importlib with its seams replaced, and the contract rows run
// the real docker CLI only for metadata (`context inspect`, `context show`) or against a socket
// that does not exist.

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"sort"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

const canary = "CANARY-9403-never-printed"

// msPrelude loads the runner as `ms` from argv[1].
const msPrelude = `
import importlib.util, json, os, socket, stat, subprocess, sys, time
from pathlib import Path
spec = importlib.util.spec_from_file_location("ms", sys.argv[1])
ms = importlib.util.module_from_spec(spec); sys.modules["ms"] = ms; spec.loader.exec_module(ms)
def v(f):
    try:
        r = f()
        return "ok" if r is None or r is True or not isinstance(r, bool) else "false"
    except ms.Refused as e:
        return "refused"
    except ms.Stopped:
        return "stopped"
`

// py runs an importlib program and returns its stdout; it must exit 0.
func py(t *testing.T, env []string, prog string, args ...string) string {
	t.Helper()
	cmd := exec.Command(python(t), append([]string{"-I", "-B", "-c", msPrelude + prog, script(t, "mutate-sandboxed.py")}, args...)...)
	if env != nil {
		cmd.Env = env
	}
	out, err := cmd.Output()
	var stderr string
	if ee, ok := err.(*exec.ExitError); ok {
		stderr = string(ee.Stderr)
	}
	require.NoError(t, err, string(out)+stderr)
	return string(out)
}

// lines turns "name: verdict" output into a map.
func lines(out string) map[string]string {
	m := map[string]string{}
	for l := range strings.SplitSeq(strings.TrimSpace(out), "\n") {
		k, v, _ := strings.Cut(l, ": ")
		m[k] = v
	}
	return m
}

// writeContext writes a docker context in the CLI's own store layout.
func writeContext(t *testing.T, store, name, host string) {
	t.Helper()
	sum := sha256.Sum256([]byte(name))
	d := filepath.Join(store, "contexts", "meta", hex.EncodeToString(sum[:]))
	require.NoError(t, os.MkdirAll(d, 0o700))
	raw, err := json.Marshal(map[string]any{"Name": name, "Metadata": map[string]any{},
		"Endpoints": map[string]any{"docker": map[string]any{"Host": host, "SkipTLSVerify": false}}})
	require.NoError(t, err)
	require.NoError(t, os.WriteFile(filepath.Join(d, "meta.json"), raw, 0o600))
}

func writeConfig(t *testing.T, store string, cfg map[string]any) {
	t.Helper()
	require.NoError(t, os.MkdirAll(store, 0o700))
	raw, err := json.Marshal(cfg)
	require.NoError(t, err)
	require.NoError(t, os.WriteFile(filepath.Join(store, "config.json"), raw, 0o600))
}

func probes(t *testing.T, log string) []map[string]string {
	t.Helper()
	raw, err := os.ReadFile(log + ".probes")
	if os.IsNotExist(err) {
		return nil
	}
	require.NoError(t, err)
	var out []map[string]string
	for l := range strings.SplitSeq(strings.TrimSpace(string(raw)), "\n") {
		var m map[string]string
		require.NoError(t, json.Unmarshal([]byte(l), &m))
		out = append(out, m)
	}
	return out
}

func workEntries(t *testing.T, f fixture) []string {
	t.Helper()
	es, err := os.ReadDir(f.workRoot)
	require.NoError(t, err)
	var names []string
	for _, e := range es {
		names = append(names, e.Name())
	}
	return names
}

func noCanary(t *testing.T, o outcome) {
	t.Helper()
	raw, _ := json.Marshal(o.report)
	for _, s := range []string{o.stdout, o.stderr, string(raw)} {
		assert.NotContains(t, s, canary)
		assert.NotContains(t, s, "203.0.113.9")
		assert.NotContains(t, s, "remote-dev.example")
	}
}

// Rows 1-17, 20, 22, 23, 26, 28, 29: the caller's settings against the pinned endpoint, end to end.
func TestEndpointMatrix(t *testing.T) {
	type tc struct {
		env       []string
		setup     func(t *testing.T, f fixture, ep *fakeEndpoint)
		code      int
		want      []string
		probes    int
		zeroCalls bool // not even the daemon identity read
	}
	remote := "tcp://u:" + canary + "@203.0.113.9:2376"
	cases := map[string]tc{
		"1 no overrides": {code: 7},
		"2 DOCKER_HOST tcp": {env: []string{"DOCKER_HOST=" + remote}, code: 2,
			want: []string{"DOCKER_HOST does not name the pinned socket", "scheme tcp"}, zeroCalls: true},
		"3 DOCKER_HOST ssh": {env: []string{"DOCKER_HOST=ssh://u@remote-dev.example"}, code: 2,
			want: []string{"DOCKER_HOST", "scheme ssh"}, zeroCalls: true},
		"5 DOCKER_CONTEXT remote": {env: []string{"DOCKER_CONTEXT=remote-dev"}, code: 2, probes: 1,
			want: []string{"DOCKER_CONTEXT does not name the pinned socket", "scheme tcp"}, zeroCalls: true},
		"7 DOCKER_CONFIG currentContext remote": {code: 2, probes: 1, zeroCalls: true,
			want: []string{"DOCKER_CONFIG currentContext does not name the pinned socket"},
			setup: func(t *testing.T, f fixture, ep *fakeEndpoint) {
				writeConfig(t, ep.callerStore, map[string]any{"currentContext": "remote-dev"})
			}},
		"8 home store currentContext remote": {code: 2, probes: 1, zeroCalls: true,
			want: []string{"currentContext does not name the pinned socket"},
			setup: func(t *testing.T, f fixture, ep *fakeEndpoint) {
				writeConfig(t, filepath.Join(f.root, "home", ".docker"), map[string]any{"currentContext": "remote-dev"})
				writeContext(t, filepath.Join(f.root, "home", ".docker"), "remote-dev", remote)
			}},
		"9 both set, local host": {env: []string{"DOCKER_CONTEXT=remote-dev"}, code: 2, zeroCalls: true,
			want: []string{"DOCKER_HOST and DOCKER_CONTEXT are both set"}},
		"9 both set, remote host": {env: []string{"DOCKER_HOST=" + remote, "DOCKER_CONTEXT=local"}, code: 2,
			zeroCalls: true, want: []string{"both set"}},
		"10 losing source disagrees": {code: 2, probes: 1, zeroCalls: true, want: []string{"currentContext"},
			setup: func(t *testing.T, f fixture, ep *fakeEndpoint) {
				writeConfig(t, ep.callerStore, map[string]any{"currentContext": "remote-dev"})
			}},
		"11 DOCKER_TLS_VERIFY": {env: []string{"DOCKER_TLS_VERIFY=1"}, code: 2, zeroCalls: true, want: []string{"DOCKER_TLS_VERIFY is set"}},
		"12 DOCKER_CERT_PATH":  {env: []string{"DOCKER_CERT_PATH=/x"}, code: 2, zeroCalls: true, want: []string{"DOCKER_CERT_PATH is set"}},
		"13 DOCKER_TLS":        {env: []string{"DOCKER_TLS=1"}, code: 2, zeroCalls: true, want: []string{"DOCKER_TLS is set"}},
		"14 empty values":      {env: []string{"DOCKER_HOST=", "DOCKER_CONTEXT="}, code: 7},
		"15 nonexistent context": {env: []string{"DOCKER_CONTEXT=nosuch"}, code: 2, probes: 1, zeroCalls: true,
			want: []string{"cannot resolve DOCKER_CONTEXT"}},
		"15 probe empty":     {env: []string{"DOCKER_CONTEXT=local"}, code: 2, probes: 1, zeroCalls: true, want: []string{"cannot resolve"}, setup: probeMode("empty")},
		"15 probe malformed": {env: []string{"DOCKER_CONTEXT=local"}, code: 2, probes: 1, zeroCalls: true, want: []string{"cannot resolve"}, setup: probeMode("malformed")},
		"15 probe exit 1":    {env: []string{"DOCKER_CONTEXT=local"}, code: 2, probes: 1, zeroCalls: true, want: []string{"cannot resolve"}, setup: probeMode("exit1")},
		"16 probe past the deadline": {env: []string{"DOCKER_CONTEXT=local"}, code: 6, probes: 1, zeroCalls: true,
			want: []string{"deadline"}, setup: probeMode("hang")},
		"20 daemon id mismatch": {code: 2, want: []string{"is not the pinned daemon"},
			setup: func(t *testing.T, f fixture, ep *fakeEndpoint) {
				require.NoError(t, os.WriteFile(f.log+".info", []byte(`"OTHER:DAEMON"`+"\t"+`"x"`+"\n"), 0o644))
			}},
		"26 info id only":     {code: 2, want: []string{"cannot identify the daemon"}, setup: infoLine(`"ID"` + "\n")},
		"26 info extra field": {code: 2, want: []string{"cannot identify the daemon"}, setup: infoLine(`"ID"` + "\t\"n\"\t\"x\"\n")},
		"26 info non-JSON":    {code: 2, want: []string{"cannot identify the daemon"}, setup: infoLine("ID\tn\n")},
		"26 info empty name":  {code: 2, want: []string{"cannot identify the daemon"}, setup: infoLine(`"ID"` + "\t\"\"\n")},
		"26 info bad id":      {code: 2, want: []string{"cannot identify the daemon"}, setup: infoLine(`"a b"` + "\t\"n\"\n")},
		"29 caller HOME store wins": {code: 2, probes: 1, zeroCalls: true, want: []string{"currentContext"},
			setup: func(t *testing.T, f fixture, ep *fakeEndpoint) {
				writeConfig(t, filepath.Join(f.root, "home", ".docker"), map[string]any{"currentContext": "remote-dev"})
				writeContext(t, filepath.Join(f.root, "home", ".docker"), "remote-dev", remote)
			}},
	}
	for name, c := range cases {
		t.Run(name, func(t *testing.T) {
			f := newFixture(t, passingCheck)
			ep := endpointOf(t, f.docker)
			writeContext(t, ep.callerStore, "remote-dev", remote)
			writeContext(t, ep.callerStore, "local", "unix://"+ep.sock)
			f.env = c.env
			if strings.HasPrefix(name, "9 both set, local") {
				f.env = append(f.env, "DOCKER_HOST=unix://"+ep.sock)
			}
			if strings.HasPrefix(name, "8 ") || strings.HasPrefix(name, "29 ") {
				f.env = append(f.env, "DOCKER_CONFIG=", "HOME="+filepath.Join(f.root, "home"))
			}
			if strings.HasPrefix(name, "10 ") {
				f.env = append(f.env, "DOCKER_HOST=unix://"+ep.sock)
			}
			if c.setup != nil {
				c.setup(t, f, ep)
			}
			args := []string{}
			if strings.HasPrefix(name, "16 ") {
				args = append(args, "--deadline", "4")
			}
			o := f.diag(t, args...)
			require.Equal(t, c.code, o.code, o.stdout+o.stderr)
			for _, w := range c.want {
				assert.Contains(t, o.stderr, w)
			}
			assert.Len(t, probes(t, f.log), c.probes, "probes")
			if c.code != 0 && c.code != 7 {
				assert.Empty(t, workEntries(t, f), "row 22: no work directory on a refusal")
				assert.True(t, onlyIdentityRead(t, f.log), "no operational call but the identity read, so no container")
			}
			if c.zeroCalls {
				assert.NoFileExists(t, f.log, "zero pinned calls of any kind")
			}
			noCanary(t, o)
		})
	}
}

func probeMode(mode string) func(t *testing.T, f fixture, ep *fakeEndpoint) {
	return func(t *testing.T, f fixture, ep *fakeEndpoint) {
		require.NoError(t, os.WriteFile(f.log+".probe-mode", []byte(mode), 0o644))
	}
}

func infoLine(line string) func(t *testing.T, f fixture, ep *fakeEndpoint) {
	return func(t *testing.T, f fixture, ep *fakeEndpoint) {
		require.NoError(t, os.WriteFile(f.log+".info", []byte(line), 0o644))
	}
}

// Rows 1, 4, 6, 14, 31: the passing cases record the endpoint, and every call is pinned (the
// fake's own checks; any unpinned call fails the test at cleanup).
func TestEndpointPassesAndRecords(t *testing.T) {
	for name, env := range map[string]func(ep *fakeEndpoint) []string{
		"1 none":                 func(ep *fakeEndpoint) []string { return nil },
		"4 DOCKER_HOST local":    func(ep *fakeEndpoint) []string { return []string{"DOCKER_HOST=unix://" + ep.sock} },
		"6 DOCKER_CONTEXT local": func(ep *fakeEndpoint) []string { return []string{"DOCKER_CONTEXT=local"} },
	} {
		t.Run(name, func(t *testing.T) {
			f := newFixture(t, passingCheck)
			ep := endpointOf(t, f.docker)
			writeContext(t, ep.callerStore, "local", "unix://"+ep.sock)
			f.env = env(ep)
			o := f.diag(t)
			require.Equal(t, 7, o.code, o.stdout+o.stderr)
			assert.Contains(t, o.stderr, "TEST DOUBLE: no endpoint guarantee")
			de := o.report["docker_endpoint"].(map[string]any)
			assert.Equal(t, false, de["guarantee"])
			assert.Equal(t, "unix://"+ep.sock, de["endpoint"])
			assert.Equal(t, "empty", de["config"])
			assert.Equal(t, fakeDaemonID, de["daemon"].(map[string]any)["id"])
			trace := de["trace"].([]any)
			if name == "1 none" {
				assert.Empty(t, trace)
				assert.Empty(t, probes(t, f.log), "no probe when no source is supplied")
			} else {
				require.Len(t, trace, 1)
				assert.Equal(t, true, trace[0].(map[string]any)["agrees"])
				assert.Equal(t, "unix", trace[0].(map[string]any)["scheme"])
			}
			raw, err := os.ReadFile(f.log)
			require.NoError(t, err)
			assert.True(t, strings.HasPrefix(string(raw), `["info"`), "the identity read comes first")
		})
	}
	// 31: a wrapper's env -i handoff, the client given absolutely and not on PATH.
	t.Run("31 env -i handoff", func(t *testing.T) {
		f := newFixture(t, passingCheck)
		ep := endpointOf(t, f.docker)
		report := filepath.Join(f.root, "report.json")
		args := append([]string{"-I", "-B", script(t, "mutate-sandboxed.py"), "--diagnostic", "--tree", f.tree,
			"--shared-modcache", f.modcache, "--shared-gocache", f.gocache, "--workdir-root", f.workRoot,
			"--no-seed", "--report", report, "--image", "fixture-image"}, dockerFlags(t, f.docker)...)
		cmd := exec.Command(python(t), append(args, "--", "sh", "check.sh")...)
		goBin, err := exec.LookPath("go") // the runner itself reads `go env`; the client is not on this PATH
		require.NoError(t, err)
		cmd.Env = []string{"PATH=" + filepath.Dir(goBin) + ":/usr/bin:/bin", "HOME=" + filepath.Join(f.root, "home"),
			"DOCKER_CONFIG=" + ep.callerStore}
		out, err := cmd.CombinedOutput()
		var ee *exec.ExitError
		require.ErrorAs(t, err, &ee, string(out))
		assert.Equal(t, 7, ee.ExitCode(), string(out))
	})
}

// Rows 17, 18, 19, 27, 28, 32: socket, store and client refusals; a replaced socket; a store that
// gains a file.
func TestEndpointInputsRefused(t *testing.T) {
	t.Run("17 socket missing, relative, regular file", func(t *testing.T) {
		f := newFixture(t, passingCheck)
		ep := endpointOf(t, f.docker)
		reg := filepath.Join(ep.dir, "regular")
		require.NoError(t, os.WriteFile(reg, nil, 0o600))
		for _, sock := range []string{filepath.Join(ep.dir, "nosock"), "rel/s", reg} {
			o := f.diag(t, "--docker-socket", sock)
			assert.Equal(t, 2, o.code, o.stderr)
			assert.NoFileExists(t, f.log, "zero calls")
		}
	})
	t.Run("18 --docker in any spelling", func(t *testing.T) {
		f := newFixture(t, passingCheck)
		for _, extra := range [][]string{{"--docker", f.docker}, {"--docker=" + f.docker}, {"--docker-s", "x"}} {
			o := f.diag(t, extra...)
			assert.Equal(t, 2, o.code, o.stderr)
			assert.Contains(t, o.stderr, "unrecognized arguments")
		}
	})
	t.Run("19 socket replaced between pin and run", func(t *testing.T) {
		f := newFixture(t, passingCheck)
		require.NoError(t, os.WriteFile(f.log+".swapsock", nil, 0o644))
		o := f.diag(t)
		assert.Equal(t, 2, o.code, o.stdout+o.stderr)
		assert.Contains(t, o.stderr, "was replaced since the pin")
		assert.Empty(t, dockerRuns(t, f.log), "no container on a replaced socket")
	})
	t.Run("27 config dir refused", func(t *testing.T) {
		for name, mk := range map[string]func(ep *fakeEndpoint) string{
			"missing":   func(ep *fakeEndpoint) string { return filepath.Join(ep.dir, "nodir") },
			"non-empty": func(ep *fakeEndpoint) string { d := filepath.Join(ep.dir, "full"); mkdirFile(t, d, 0o700); return d },
			"mode 0755": func(ep *fakeEndpoint) string {
				d := filepath.Join(ep.dir, "open")
				require.NoError(t, os.Mkdir(d, 0o755))
				require.NoError(t, os.Chmod(d, 0o755))
				return d
			},
			"symlinked": func(ep *fakeEndpoint) string {
				d := filepath.Join(ep.dir, "cfglink")
				require.NoError(t, os.Symlink(ep.config, d))
				return d
			},
		} {
			t.Run(name, func(t *testing.T) {
				f := newFixture(t, passingCheck)
				o := f.diag(t, "--docker-config-dir", mk(endpointOf(t, f.docker)))
				assert.Equal(t, 2, o.code, o.stderr)
				assert.Contains(t, o.stderr, "docker config dir")
				assert.NoFileExists(t, f.log, "refused before any docker call")
			})
		}
	})
	t.Run("28 the store gains a file", func(t *testing.T) {
		f := newFixture(t, passingCheck)
		require.NoError(t, os.WriteFile(f.log+".configwrite", nil, 0o644))
		o := f.run(t, f.mutants(t, []map[string]any{cleanupMutant}))
		assert.Equal(t, 5, o.code, o.stdout+o.stderr)
		assert.Equal(t, true, o.report["docker_config_changed"])
	})
	t.Run("32 client relative", func(t *testing.T) {
		f := newFixture(t, passingCheck)
		o := f.diag(t, "--docker-test-double", "docker")
		assert.Equal(t, 2, o.code, o.stderr)
		assert.NoFileExists(t, f.log)
	})
}

func mkdirFile(t *testing.T, d string, mode os.FileMode) {
	t.Helper()
	require.NoError(t, os.Mkdir(d, mode))
	require.NoError(t, os.WriteFile(filepath.Join(d, "f"), nil, 0o600))
	require.NoError(t, os.Chmod(d, mode))
}

// The namespace policy, the socket rules (F1, F2, F8), clients, stores, the daemon id file and the
// platform policies, through the runner's seams: rows 34, 34a, 35, 36, 37, 40, 41, 42, 46, 47, 47a.
func TestEndpointNamespaceSeams(t *testing.T) {
	base := trustedDir(t)
	prog := `
base = Path(sys.argv[2])
uid, gid = os.getuid(), os.getgid()
OV = {}
_real_lstat = os.lstat
def fake_lstat(p, *a, **k):
    st = _real_lstat(p, *a, **k)
    o = OV.get(str(p))
    if not o:
        return st
    l = list(st)[:10]
    for i, val in o.items():
        l[i] = val
    return os.stat_result(l)
os.lstat = fake_lstat
ACL = {}
ms.read_acl = lambda p: ACL.get(p, [])
def out(name, r):
    print(name + ": " + r)
mac, dbl = ms.Policy("mac"), ms.Policy("test-double")
ms._platform = lambda: "linux"
d = base / "d"; d.mkdir(mode=0o700); (d / "x").mkdir()
out("plain", v(lambda: ms.check_namespace(str(d / "x"), "x", dbl)))
w = base / "w"; w.mkdir(); os.chmod(w, 0o777); (w / "x").mkdir()
out("0777", v(lambda: ms.check_namespace(str(w / "x"), "x", dbl)))
os.chmod(w, 0o1777)
out("1777", v(lambda: ms.check_namespace(str(w / "x"), "x", dbl)))
g = base / "g"; g.mkdir(); os.chmod(g, 0o770); (g / "x").mkdir()
out("group-writable", v(lambda: ms.check_namespace(str(g / "x"), "x", dbl)))
OV[str(g)] = {5: 80}
ms._platform = lambda: "darwin"
out("admin mac", v(lambda: ms.check_namespace(str(g / "x"), "x", mac)))
ms._platform = lambda: "linux"
out("admin linux", v(lambda: ms.check_namespace(str(g / "x"), "x", ms.Policy("enrolled", ms.Enrolled("/s", 4242, 4243, "t")))))
del OV[str(g)]
OV[str(d)] = {4: 4242}
out("other owner", v(lambda: ms.check_namespace(str(d / "x"), "x", dbl)))
del OV[str(d)]
real = base / "real"; real.mkdir(); (real / "x").mkdir(); (base / "link").symlink_to(real)
out("symlinked ancestor", v(lambda: ms.check_namespace(str(base / "link" / "x"), "x", dbl)))
(base / "flink").symlink_to(real / "x")
out("final symlink", v(lambda: ms.check_namespace(str(base / "flink"), "x", dbl)))
ms._platform = lambda: "darwin"
ACL[str(d)] = ["0: group:everyone deny delete"]
out("47a deny ancestor", v(lambda: ms.check_namespace(str(d / "x"), "x", dbl)))
ACL[str(d)] = ["0: user:other allow add_file,write"]
out("47a allow-write ancestor", v(lambda: ms.check_namespace(str(d / "x"), "x", dbl)))
ACL[str(d)] = ["garbage"]
out("unparseable acl", v(lambda: ms.check_namespace(str(d / "x"), "x", dbl)))
ACL.clear()
ms._platform = lambda: "linux"
# sockets
sd = base / "sd"; sd.mkdir(mode=0o750)
sp = str(sd / "s"); socket.socket(socket.AF_UNIX).bind(sp)
os.chmod(sp, 0o755)
out("socket", v(lambda: ms.check_socket(sp, dbl)))
ent = ms.Enrolled(sp, 4242, 4243, "test")
OV[str(sd)] = {4: 4242}; OV[sp] = {4: 4242}
out("34 daemon_user dir", v(lambda: ms.check_socket(sp, ms.Policy("enrolled", ent))))
out("34 not the daemon_user", v(lambda: ms.check_socket(sp, ms.Policy("enrolled", ms.Enrolled(sp, 4343, 4243, "t")))))
OV[sp] = {4: 4242, 5: 4243, 0: stat.S_IFSOCK | 0o660}
out("34a 0660 daemon_group", v(lambda: ms.check_socket(sp, ms.Policy("enrolled", ent))))
OV[sp] = {4: 4242, 5: 9999, 0: stat.S_IFSOCK | 0o660}
out("34a other group write", v(lambda: ms.check_socket(sp, ms.Policy("enrolled", ent))))
OV[sp] = {4: 4242, 5: 4243, 0: stat.S_IFSOCK | 0o666}
out("34a 0666", v(lambda: ms.check_socket(sp, ms.Policy("enrolled", ent))))
OV.clear()
ms._platform = lambda: "darwin"
OV[sp] = {5: 9999, 0: stat.S_IFSOCK | 0o660}
out("34a mac other group", v(lambda: ms.check_socket(sp, mac)))
OV[sp] = {5: gid, 0: stat.S_IFSOCK | 0o660}
out("34a mac primary group", v(lambda: ms.check_socket(sp, mac)))
OV.clear()
ms._platform = lambda: "linux"
# 36: cc3's measured layout, /var/run -> /run with /run 0777
# (short names: macOS limits a unix socket path to 104 bytes; "r" plays /run, "v/r" /var/run)
lay = base / "l"; (lay / "r").mkdir(parents=True); os.chmod(lay / "r", 0o777)
socket.socket(socket.AF_UNIX).bind(str(lay / "r" / "s"))
out("36 0777 parent", v(lambda: ms.check_socket(str(lay / "r" / "s"), ms.Policy("enrolled", ms.Enrolled(str(lay / "r" / "s"), 0, 0, "t")))))
os.chmod(lay / "r", 0o1777)
out("36 1777 parent", v(lambda: ms.check_socket(str(lay / "r" / "s"), dbl)))
# 35: realpath and inode
t35 = base / "t"; (t35 / "r").mkdir(parents=True); (t35 / "v").mkdir()
(t35 / "v" / "r").symlink_to(t35 / "r")
s35 = str(t35 / "r" / "s"); socket.socket(socket.AF_UNIX).bind(s35)
other = str(t35 / "r" / "o"); socket.socket(socket.AF_UNIX).bind(other)
st35 = os.lstat(s35)
out("35 via link", str(ms.host_agrees("unix://" + str(t35 / "v" / "r" / "s"), s35, (st35.st_dev, st35.st_ino))))
out("35 other socket", str(ms.host_agrees("unix://" + str(t35 / "v" / "r" / "o"), s35, (st35.st_dev, st35.st_ino))))
out("35 tcp", str(ms.host_agrees("tcp://h:1", s35, (st35.st_dev, st35.st_ino))))
# 37 and the allowlists
out("37 linux wrapper", str(ms._client_listed("/usr/local/bin/docker", "linux")))
out("linux usr bin", str(ms._client_listed("/usr/bin/docker", "linux")))
out("mac cellar", str(ms._client_listed("/opt/homebrew/Cellar/docker/29.7.1/bin/docker", "darwin")))
out("mac cellar deeper", str(ms._client_listed("/opt/homebrew/Cellar/docker/a/b/bin/docker", "darwin")))
# 46, 40: platform policies
def inp(**k):
    base_k = dict(docker_socket=None, docker_config_dir=None, docker_daemon_id_file=None, docker_client=None,
                  inherited={}, deadline=None)
    base_k.update(k)
    return ms.EndpointInputs(**base_k)
out("46 linux no flag", v(lambda: ms.select_socket(inp(), "linux")))
out("46 linux any path", v(lambda: ms.select_socket(inp(docker_socket=sp), "linux")))
ms._account_home = lambda: "/Users/acct"
out("mac default", ms.select_socket(inp(), "darwin")[0])
out("mac unenrolled", v(lambda: ms.select_socket(inp(docker_socket="/var/run/docker.sock"), "darwin")))
args = ms.parse(["--diagnostic", "--image", "img", "--tree", str(base), "--", "true"])
out("40 parse without endpoint flags", "ok")
out("40 pin refuses on linux", v(lambda: ms.pin_docker_endpoint(ms.endpoint_inputs(args, {}))))
# stores (27 seams, 41, 42)
st = base / "store"; st.mkdir(mode=0o700)
out("store ok", v(lambda: ms.check_store(str(st), dbl)))
out("store none", v(lambda: ms.check_store(None, dbl)))
ms._platform = lambda: "darwin"
ACL[str(st)] = ["0: user:other allow write"]
out("41 store allow-write acl", v(lambda: ms.check_store(str(st), dbl)))
ACL.clear()
ms._platform = lambda: "linux"
OV[str(st)] = {4: 4242}
out("27 store other owner", v(lambda: ms.check_store(str(st), dbl)))
OV.clear()
open42 = base / "open42"; open42.mkdir(); os.chmod(open42, 0o755)
idf42 = base / "id42"
out("42 install refuses an existing 0755 store", v(lambda: ms.provision_docker_state(inp(docker_config_dir=str(open42), docker_daemon_id_file=str(idf42), docker_client="/x", docker_socket=sp, test_double=True))))
out("42 never chmod-ed", oct(stat.S_IMODE(os.lstat(open42).st_mode)))
out("42 no id file", str(idf42.exists()))
# 47: the daemon id file
def idfile(name, text, mode):
    p = base / name; p.write_text(text); os.chmod(p, mode); return str(p)
good = idfile("id-good", "AB:CD\n", 0o400)
out("47 good", ms.read_daemon_id_file(good, dbl))
out("47 missing on mac", v(lambda: ms.read_daemon_id_file(None, mac)))
out("47 missing under CI policy", str(ms.read_daemon_id_file(None, ms.Policy("enrolled", ent))))
out("47 mode 0644", v(lambda: ms.read_daemon_id_file(idfile("id-open", "AB\n", 0o644), dbl)))
out("47 two lines", v(lambda: ms.read_daemon_id_file(idfile("id-two", "AB\nCD\n", 0o400), dbl)))
out("47 bad grammar", v(lambda: ms.read_daemon_id_file(idfile("id-bad", "a b\n", 0o400), dbl)))
(base / "id-link").symlink_to(good)
out("47 symlink", v(lambda: ms.read_daemon_id_file(str(base / "id-link"), dbl)))
ACL[good] = ["0: group:everyone deny delete"]
out("47 any acl on the file", v(lambda: ms.read_daemon_id_file(good, dbl)))
ACL.clear()
`
	got := lines(py(t, nil, prog, base))
	want := map[string]string{
		"plain": "ok", "0777": "refused", "1777": "refused", "group-writable": "refused",
		"admin mac": "ok", "admin linux": "refused", "other owner": "refused",
		"symlinked ancestor": "refused", "final symlink": "refused",
		"47a deny ancestor": "ok", "47a allow-write ancestor": "refused", "unparseable acl": "refused",
		"socket": "ok", "34 daemon_user dir": "ok", "34 not the daemon_user": "refused",
		"34a 0660 daemon_group": "ok", "34a other group write": "refused", "34a 0666": "refused",
		"34a mac other group": "refused", "34a mac primary group": "ok",
		"36 0777 parent": "refused", "36 1777 parent": "refused",
		"35 via link": "('unix', True)", "35 other socket": "('unix', False)", "35 tcp": "('tcp', False)",
		"37 linux wrapper": "False", "linux usr bin": "True", "mac cellar": "True", "mac cellar deeper": "False",
		"46 linux no flag": "refused", "46 linux any path": "refused",
		"mac default": "/Users/acct/.orbstack/run/docker.sock", "mac unenrolled": "refused",
		"40 parse without endpoint flags": "ok", "40 pin refuses on linux": "refused",
		"store ok": "ok", "store none": "refused", "41 store allow-write acl": "refused",
		"27 store other owner":                      "refused",
		"42 install refuses an existing 0755 store": "refused", "42 never chmod-ed": "0o755", "42 no id file": "False",
		"47 good": "AB:CD", "47 missing on mac": "refused", "47 missing under CI policy": "None",
		"47 mode 0644": "refused", "47 two lines": "refused", "47 bad grammar": "refused",
		"47 symlink": "refused", "47 any acl on the file": "refused",
	}
	assert.Equal(t, want, got)
}

// Rows 33, 39, 43, 48, 49: typed operations, the golden argv, process groups and typed reads,
// against a pinned fake endpoint.
func TestEndpointOperations(t *testing.T) {
	root := t.TempDir()
	log := filepath.Join(root, "docker.log")
	docker := fakeDocker(t, root, log)
	ep := endpointOf(t, docker)
	prog := pinPy + `
def out(name, r):
    print(name + ": " + str(r))
for bad in ["-H x", "--host=x", "--context=x", "-c", "--config"]:
    out("33 inspect " + bad, v(lambda: EP.inspect_owner(bad)))
    out("33 image " + bad, v(lambda: EP.image_config(bad)))
    out("33 rm " + bad, v(lambda: EP.rm_force(bad)))
spec = ms.RunSpec(name="mutate-sandboxed-0123456789ab-001", cidfile=Path("/w/cids/001.cid"),
                  owner_token="0123456789abcdef0123456789abcdef", network="none", pids=4096, memory="8g", cpus="4",
                  user=(501, 20), workdir="/work/src", mounts=((Path("/"), "/work", False),),
                  env=(("GOFLAGS", "-modcacherw -count=1"), ("GOENV", "off")), image="fixture-image",
                  command=("go", "test", "--host", "./..."))
import dataclasses
out("33 bad name", v(lambda: EP.run_container(dataclasses.replace(spec, name="-x"))))
out("33 bad network", v(lambda: EP.run_container(dataclasses.replace(spec, network="--host=x"))))
out("33 bad memory", v(lambda: EP.run_container(dataclasses.replace(spec, memory="8G"))))
out("33 bad cpus", v(lambda: EP.run_container(dataclasses.replace(spec, cpus="0"))))
out("33 bad pids", v(lambda: EP.run_container(dataclasses.replace(spec, pids=0))))
out("33 bad image", v(lambda: EP.run_container(dataclasses.replace(spec, image="--host=x"))))
out("33 mount comma", v(lambda: EP.run_container(dataclasses.replace(spec, mounts=((Path("/"), "/a,b", False),)))))
out("49 sandbox key", v(lambda: EP.run_container(dataclasses.replace(spec, env=(("MUTATE_SANDBOXED", "0"),)))))
out("49 bad token", v(lambda: EP.run_container(dataclasses.replace(spec, owner_token="ABC"))))
print("43 golden: " + json.dumps(list(EP.run_container(spec)._argv)))
# 39: the caller's own process group
p = EP.rm_force("nosuch").popen(stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, start_new_session=True)
out("39 own group", os.getpgid(p.pid) != os.getpgid(0) if p.poll() is None else "exited")
p.wait()
# 48: typed reads
out("48 owner absent", EP.inspect_owner("nosuch").run(timeout=10))
open(sys.argv[3] + ".daemondown", "w").close()  # argv[2] is the fake docker, argv[3] its log
out("48 owner other error", v(lambda: EP.inspect_owner("nosuch").run(timeout=10)))
os.remove(sys.argv[3] + ".daemondown")
out("48 parse owner malformed", v(lambda: ms.parse_owner(0, "/n x\n", "")))
out("48 parse running true", ms.parse_running(0, "true\n", ""))
out("48 parse running garbage", v(lambda: ms.parse_running(0, "yes\n", "")))
out("48 parse running absent", ms.parse_running(1, "", "Error: No such object: x"))
out("48 parse running exit 2", v(lambda: ms.parse_running(2, "", "Error: No such object: x")))
`
	got := lines(py(t, pinEnv(t, docker), prog, docker, log))
	var admitted []string
	for k, v := range got {
		if (strings.HasPrefix(k, "33 ") || strings.HasPrefix(k, "49 ")) && v != "refused" {
			admitted = append(admitted, k+"="+v)
		}
	}
	sort.Strings(admitted)
	assert.Empty(t, admitted, "every option-like or out-of-grammar input is refused before any exec")
	assert.Contains(t, []string{"True", "exited"}, got["39 own group"])
	assert.Equal(t, "Absent", got["48 owner absent"])
	assert.Equal(t, "refused", got["48 owner other error"])
	assert.Equal(t, "refused", got["48 parse owner malformed"])
	assert.Equal(t, "Running(running=True)", got["48 parse running true"])
	assert.Equal(t, "refused", got["48 parse running garbage"])
	assert.Equal(t, "Absent", got["48 parse running absent"])
	assert.Equal(t, "refused", got["48 parse running exit 2"])

	// 43 GOLDEN: today's mutation argv (origin/main 2df086f9, Runner.docker_argv), plus only the
	// --host pair after the client. TXE-9394's extensions must keep this test green.
	var golden []string
	require.NoError(t, json.Unmarshal([]byte(got["43 golden"]), &golden))
	want := []string{docker, "--host", "unix://" + ep.sock,
		"run", "--rm", "--pull", "never", "--log-driver", "none", "--name", "mutate-sandboxed-0123456789ab-001",
		"--cidfile", "/w/cids/001.cid", "--label", "txe.mutate-sandboxed.owner=0123456789abcdef0123456789abcdef",
		"--network", "none", "--cap-drop", "ALL", "--security-opt", "no-new-privileges", "--pids-limit", "4096",
		"--memory", "8g", "--cpus", "4", "--read-only", "--tmpfs", "/tmp:rw,size=256m", "--user", "501:20",
		"--workdir", "/work/src", "--entrypoint", "",
		"--mount", "type=bind,source=/,target=/work",
		"--env", "GOENV=off", "--env", "GOFLAGS=-modcacherw -count=1", "--env", "MUTATE_SANDBOXED=1",
		"fixture-image", "go", "test", "--host", "./..."}
	assert.Equal(t, want, golden)
}

// Row 48a: the ImageConfig contract, row for row from DESIGN rev 4.2 §5's table.
func TestParseImageConfigContract(t *testing.T) {
	id := `"sha256:` + strings.Repeat("a", 64) + `"`
	rows := []struct {
		Line string `json:"line"`
		Want string `json:"want"`
	}{
		{id + "\tnull\tnull\tnull\n", "ok () '' ()"},
		{id + "\t[]\t\"\"\t{}\n", "ok () '' ()"},
		{id + "\t[\"A=1\",\"B=2\"]\t\"1000:1000\"\t{\"/b\":{},\"/a\":{}}\n", "ok ('A=1', 'B=2') '1000:1000' ('/a', '/b')"},
		{"null\tnull\tnull\tnull\n", "refused id"},
		{`"sha256:abc"` + "\tnull\tnull\tnull\n", "refused id"},
		{"\"x\"\tnull\tnull\tnull\n", "refused id"},
		{id + "\t{}\tnull\tnull\n", "refused env"},
		{id + "\t[1]\tnull\tnull\n", "refused env"},
		{id + "\t[\"NOEQUALS\"]\tnull\tnull\n", "refused env"},
		{id + "\tnull\t1\tnull\n", "refused user"},
		{id + "\tnull\t\"" + strings.Repeat("u", 257) + "\"\tnull\n", "refused user"},
		{id + "\tnull\t\"a\\u0001b\"\tnull\n", "refused user"},
		{id + "\tnull\tnull\t[]\n", "refused volumes"},
		{id + "\tnull\tnull\t\"x\"\n", "refused volumes"},
		{id + "\tnull\tnull\tnot-json\n", "refused volumes"},
		{id + "\tnull\tnull\n", "refused shape"},
		{id + "\tnull\tnull\tnull\tnull\n", "refused shape"},
		{id + "\tnull\tnull\tnull", "refused shape"},
		{id + "\tnull\tnull\tnull\n\n", "refused shape"},
	}
	raw, err := json.Marshal(rows)
	require.NoError(t, err)
	prog := `
for row in json.loads(sys.argv[2]):
    try:
        c = ms.parse_image_config(row["line"])
        print("ok %r %r %r" % (c.env, c.user, c.volumes))
    except ms.Refused as e:
        msg = str(e)
        assert msg.startswith("cannot read image config: "), msg
        print("refused " + msg.split(": ", 1)[1])
`
	out := strings.Split(strings.TrimSpace(py(t, nil, prog, string(raw))), "\n")
	require.Len(t, out, len(rows))
	for i, r := range rows {
		assert.Equal(t, r.Want, out[i], "row %d: %q", i, r.Line)
	}
	// The VOLUME refusal consumes only the parsed record.
	got := py(t, nil, `
print(v(lambda: ms.refuse_declared_volumes("img", ())))
print(v(lambda: ms.refuse_declared_volumes("img", ("/data",))))
`)
	assert.Equal(t, "ok\nrefused\n", got)
}

// Rows 38, 38a: pull_image's single-use lifecycle. No credential exists before execution; the
// temporary store holds only the ref's host while the pull runs and is gone after every reap,
// kill, finalize or spawn failure; the canary never reaches an output.
func TestPullImageLifecycle(t *testing.T) {
	root := t.TempDir()
	log := filepath.Join(root, "docker.log")
	docker := fakeDocker(t, root, log)
	auths := filepath.Join(root, "auths")
	writeConfig(t, auths, map[string]any{"auths": map[string]any{
		"ghcr.io":    map[string]any{"auth": canary},
		"other.test": map[string]any{"auth": "other-host-value"},
	}})
	helpers := filepath.Join(root, "helpers")
	writeConfig(t, helpers, map[string]any{"credHelpers": map[string]any{"ghcr.io": "x"}})
	store := filepath.Join(root, "store")
	writeConfig(t, store, map[string]any{"credsStore": "osxkeychain"})
	ref := "ghcr.io/txehq/img@sha256:" + strings.Repeat("b", 64)
	prog := pinPy + `
import gc
log, auths, helpers, store, ref = sys.argv[3:8]  # argv[2] is the fake docker
def out(name, r):
    print(name + ": " + str(r))
def stores():
    return sorted(os.listdir(ms._PULL_PARENT[0])) if ms._PULL_PARENT else []
out("38 tag ref", v(lambda: EP.pull_image("ghcr.io/txehq/img:latest", Path(auths))))
out("38 credHelpers", v(lambda: EP.pull_image(ref, Path(helpers)).run(timeout=10)))
out("38 credsStore", v(lambda: EP.pull_image(ref, Path(store)).run(timeout=10)))
p = EP.pull_image(ref, Path(auths))
out("38a prepared only", stores())
del p; gc.collect()
out("38a abandoned", stores())
p = EP.pull_image(ref, Path(auths))
r = p.run(timeout=10)
out("38a run", (r.returncode, stores()))
out("38a second execution", v(lambda: p.run(timeout=10)))
open(log + ".pullhang", "w").close()
try:
    EP.pull_image(ref, Path(auths)).run(timeout=0.5)
except subprocess.TimeoutExpired:
    out("38a run timeout", stores())
pp = EP.pull_image(ref, Path(auths)).popen(stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, start_new_session=True)
out("38a popen running", len(stores()))
pp.terminate_and_reap()
out("38a terminate_and_reap", (stores(), pp.returncode is not None))
pp = EP.pull_image(ref, Path(auths)).popen(stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
pid = pp.pid
del pp; gc.collect()
out("38a dropped handle", stores())
os.remove(log + ".pullhang")
with EP.pull_image(ref, Path(auths)).popen(stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL) as pq:
    out("38a popen wait", pq.wait())
out("38a after wait", stores())
real_popen = subprocess.Popen
def boom(*a, **k):
    raise OSError("spawn failed")
subprocess.Popen = boom
try:
    EP.pull_image(ref, Path(auths)).popen(stdout=None, stderr=None)
except OSError:
    out("38a spawn failure store", stores())
subprocess.Popen = real_popen
out("38 report hosts", EP.report().get("pull_auth_hosts"))
`
	out := py(t, pinEnv(t, docker), prog, docker, log, auths, helpers, store, ref)
	got := lines(out)
	assert.Equal(t, "refused", got["38 tag ref"])
	assert.Equal(t, "refused", got["38 credHelpers"])
	assert.Equal(t, "refused", got["38 credsStore"])
	assert.Equal(t, "[]", got["38a prepared only"], "no store exists at preparation")
	assert.Equal(t, "[]", got["38a abandoned"])
	assert.Equal(t, "(0, [])", got["38a run"])
	assert.Equal(t, "refused", got["38a second execution"])
	assert.Equal(t, "[]", got["38a run timeout"])
	assert.Equal(t, "1", got["38a popen running"])
	assert.Equal(t, "([], True)", got["38a terminate_and_reap"])
	assert.Equal(t, "[]", got["38a dropped handle"])
	assert.Equal(t, "0", got["38a popen wait"])
	assert.Equal(t, "[]", got["38a after wait"])
	assert.Equal(t, "[]", got["38a spawn failure store"])
	assert.NotContains(t, out, canary)

	// What the fake saw while each pull ran: a store holding only ghcr.io's entry.
	raw, err := os.ReadFile(log + ".pulls")
	require.NoError(t, err)
	for l := range strings.SplitSeq(strings.TrimSpace(string(raw)), "\n") {
		var rec struct {
			Files  []string                  `json:"files"`
			Config map[string]map[string]any `json:"config"`
		}
		require.NoError(t, json.Unmarshal([]byte(l), &rec))
		assert.Equal(t, []string{"config.json"}, rec.Files)
		hosts := make([]string, 0, len(rec.Config["auths"]))
		for h := range rec.Config["auths"] {
			hosts = append(hosts, h)
		}
		sort.Strings(hosts)
		assert.Equal(t, []string{"ghcr.io"}, hosts)
	}
	for _, f := range []string{log, log + ".full"} {
		b, err := os.ReadFile(f)
		require.NoError(t, err)
		assert.NotContains(t, string(b), canary, "no auth value in any argv or environment")
	}
}

// Rows 44, 45: importing the runner has no side effects, and the one adapter gives the same inputs
// as a hand-built EndpointInputs.
func TestEndpointImportPurityAndAdapter(t *testing.T) {
	prog := `
import importlib.util, os, subprocess, argparse, sys
class Watched(dict):
    def __getitem__(self, k):
        raise AssertionError("environment read at import: " + k)
    def get(self, k, d=None):
        raise AssertionError("environment read at import: " + k)
def boom(*a, **k):
    raise AssertionError("process or parser at import")
real = (os.environ, subprocess.Popen, subprocess.run, argparse.ArgumentParser)
os.environ = Watched()
subprocess.Popen = subprocess.run = argparse.ArgumentParser = boom
spec = importlib.util.spec_from_file_location("ms", sys.argv[1])
ms = importlib.util.module_from_spec(spec); sys.modules["ms"] = ms; spec.loader.exec_module(ms)
os.environ, subprocess.Popen, subprocess.run, argparse.ArgumentParser = real
print("pure")
args = ms.parse(["--diagnostic", "--image", "i", "--tree", "/", "--docker-socket", "/s", "--docker-config-dir", "/c",
                 "--docker-daemon-id-file", "/d", "--docker-client", "/usr/bin/docker", "--", "true"])
env = {"DOCKER_HOST": "unix:///s", "HOME": "/h", "PATH": "/p", "OTHER": "x"}
a = ms.endpoint_inputs(args, env)
b = ms.EndpointInputs(docker_socket="/s", docker_config_dir="/c", docker_daemon_id_file="/d",
                      docker_client="/usr/bin/docker", inherited={"DOCKER_HOST": "unix:///s", "HOME": "/h"},
                      deadline=None, path="/p", test_double=False)
print("same", a.docker_socket == b.docker_socket and dict(a.inherited) == dict(b.inherited) and a.path == b.path
      and a.docker_client == b.docker_client and a.test_double == b.test_double)
`
	cmd := exec.Command(python(t), "-I", "-B", "-c", prog, script(t, "mutate-sandboxed.py"))
	cmd.Env = []string{}
	out, err := cmd.CombinedOutput()
	require.NoError(t, err, string(out))
	assert.Equal(t, "pure\nsame True\n", string(out))
}

// trustedClient is the real docker CLI when a trusted one is installed; CI=true makes its absence
// a failure, so the contract cannot silently stop being checked.
func trustedClient(t *testing.T) string {
	t.Helper()
	var candidates []string
	switch runtime.GOOS {
	case "darwin":
		m, _ := filepath.Glob("/opt/homebrew/Cellar/docker/*/bin/docker")
		candidates = append(m, "/Applications/OrbStack.app/Contents/MacOS/xbin/docker",
			"/Applications/Docker.app/Contents/Resources/bin/docker")
	case "linux":
		candidates = []string{"/usr/bin/docker"}
	}
	for _, c := range candidates {
		if st, err := os.Stat(c); err == nil && st.Mode().IsRegular() {
			return c
		}
	}
	if os.Getenv("CI") == "true" {
		t.Fatalf("no trusted docker client among %v: the real-CLI contract must run in CI", candidates)
	}
	t.Skipf("no trusted docker client among %v", candidates)
	return ""
}

// The real-CLI precedence contract (daemon-free): `context show` gives the precedence the runner's
// step 4 relies on, and `context inspect NAME` gives a context's endpoint from the store alone.
func TestDockerCLIPrecedenceContract(t *testing.T) {
	client := trustedClient(t)
	store := t.TempDir()
	writeContext(t, store, "alpha", "unix:///alpha.sock")
	writeContext(t, store, "beta", "tcp://beta.invalid:2376")
	run := func(env []string, args ...string) (string, int) {
		cmd := exec.Command(client, args...)
		cmd.Env = append([]string{"PATH=/usr/bin:/bin", "HOME=" + store}, env...)
		out, err := cmd.Output()
		code := 0
		if ee, ok := err.(*exec.ExitError); ok {
			code = ee.ExitCode()
		}
		return strings.TrimSpace(string(out)), code
	}
	show := func(env ...string) string {
		out, code := run(append([]string{"DOCKER_CONFIG=" + store}, env...), "context", "show")
		require.Equal(t, 0, code)
		return out
	}
	assert.Equal(t, "default", show(), "nothing set")
	assert.Equal(t, "alpha", show("DOCKER_CONTEXT=alpha"))
	assert.Equal(t, "default", show("DOCKER_HOST=unix:///x.sock"), "DOCKER_HOST selects the default context")
	assert.Equal(t, "default", show("DOCKER_HOST=unix:///x.sock", "DOCKER_CONTEXT=alpha"), "DOCKER_HOST wins over DOCKER_CONTEXT")
	assert.Equal(t, "default", show("DOCKER_HOST=", "DOCKER_CONTEXT="), "empty values are unset")
	writeConfig(t, store, map[string]any{"currentContext": "beta"})
	assert.Equal(t, "beta", show(), "the store's currentContext")
	assert.Equal(t, "alpha", show("DOCKER_CONTEXT=alpha"), "DOCKER_CONTEXT wins over currentContext")
	assert.Equal(t, "default", show("DOCKER_HOST=unix:///x.sock"), "DOCKER_HOST wins over currentContext")
	inspect := func(name string) (string, int) {
		return run([]string{"DOCKER_CONFIG=" + store}, "context", "inspect", name, "--format", "{{json .Endpoints.docker.Host}}")
	}
	out, code := inspect("alpha")
	assert.Equal(t, 0, code)
	assert.Equal(t, `"unix:///alpha.sock"`, out)
	out, code = inspect("beta")
	assert.Equal(t, `"tcp://beta.invalid:2376"`, out)
	assert.Equal(t, 0, code)
	_, code = inspect("nosuch")
	assert.NotEqual(t, 0, code, "a nonexistent context is an error")
	out, code = inspect("default")
	assert.Equal(t, 0, code)
	assert.Equal(t, `"unix:///var/run/docker.sock"`, out, "the default context without DOCKER_HOST")
}

// The parser contract (daemon-free): each operation's exact argv gets through the CLI's flag
// parsing and dials the PINNED socket. A selector string after the image is the container's data.
func TestDockerCLIParserContract(t *testing.T) {
	client := trustedClient(t)
	dir := trustedDir(t)
	nosock := filepath.Join(dir, "nosock")
	empty := filepath.Join(dir, "cfg")
	require.NoError(t, os.Mkdir(empty, 0o700))
	prog := `
client, nosock, empty = sys.argv[2:5]
ep = ms.DockerEndpoint(client=client, socket=nosock, ident=(0, 0), sock_uid=0, store=empty, guarantee=False,
                       trace=[], deadline=None, policy="contract")
spec = ms.RunSpec(name="n", cidfile=Path(empty) / "c.cid", owner_token="0" * 32, network="none", pids=10,
                  memory="64m", cpus="1", user=(1, 1), workdir="/", mounts=(), env=(), image="img", command=("true",))
import dataclasses
argvs = {"run": list(ep.run_container(spec)._argv)}
for s in ["--host", "-H", "--host=tcp://x", "--context", "--context=c", "-c", "--config", "--config=/x"]:
    argvs["after-image " + s] = list(ep.run_container(dataclasses.replace(spec, command=(s,)))._argv)
argvs["inspect"] = list(ep.inspect_owner("n")._argv)
argvs["running"] = list(ep.inspect_running("n")._argv)
argvs["rm"] = list(ep.rm_force("n")._argv)
argvs["image"] = list(ep.image_config("img")._argv)
argvs["info"] = list(ms.PreparedRead(ep, ep._argv("info", "--format", ms.TEMPLATE_INFO), ms.parse_info)._argv)
argvs["pull"] = list(ep.pull_image("ghcr.io/x/y@sha256:" + "c" * 64, Path(empty))._call._argv)
r = list(argvs["run"]); r.insert(r.index("img"), "--no-such-flag")
argvs["control"] = r
print(json.dumps(argvs))
`
	var argvs map[string][]string
	require.NoError(t, json.Unmarshal([]byte(py(t, nil, prog, client, nosock, empty)), &argvs))
	exec1 := func(argv []string) string {
		cmd := exec.Command(argv[0], argv[1:]...)
		cmd.Env = []string{"PATH=/usr/bin:/bin", "HOME=" + empty, "DOCKER_CONFIG=" + empty}
		out, err := cmd.CombinedOutput()
		require.Error(t, err, "nothing listens on %s", nosock)
		return string(out)
	}
	control := exec1(argvs["control"])
	assert.Contains(t, control, "unknown flag: --no-such-flag", "the CLI parses options before it dials")
	assert.NotContains(t, control, nosock)
	for name, argv := range argvs {
		if name == "control" {
			continue
		}
		t.Run(name, func(t *testing.T) {
			out := exec1(argv)
			assert.Contains(t, out, nosock, "it dialed the pinned socket")
			assert.NotContains(t, out, "unknown flag")
			assert.NotContains(t, out, "tcp://x")
		})
	}
}
