// Copyright (C) 2026 TXE
// SPDX-License-Identifier: GPL-3.0-or-later

//go:build !windows

package i5harness_test

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func write(t *testing.T, path, body string) string {
	t.Helper()
	require.NoError(t, os.MkdirAll(filepath.Dir(path), 0o755))
	require.NoError(t, os.WriteFile(path, []byte(body), 0o644))
	return path
}

const goodConfig = `host: 127.0.0.1
port: 28980
auth:
  mode: builtin
  builtin:
    initial_admin:
      username: synth-owner
coordinator:
  host: "[::1]"
  advertise: 127.0.0.1
  port: 28255
`

// The rendered hub config must bind the coordinator where the relay is not and
// register the relay's address. Each broken variant is one way the cut would
// silently stop proving anything.
func TestPreflightConfig(t *testing.T) {
	check := func(body string) (string, int) {
		f := write(t, filepath.Join(t.TempDir(), "config.yaml"), body)
		return tool(t, "preflight.py", "config", "--hub-config", f, "--relay-coord", "127.0.0.1:28255", "--relay-front", "127.0.0.1:28981")
	}
	out, code := check(goodConfig)
	require.Equal(t, 0, code, out)

	for name, tc := range map[string]struct{ from, to, want string }{
		"bound where the relay is":   {`host: "[::1]"`, `host: 127.0.0.1`, "must bind [::1]"},
		"advertises another host":    {`advertise: 127.0.0.1`, `advertise: localhost`, "must be the relay host"},
		"report 25's split ports":    {`port: 28255`, `port: 28055`, "must equal the relay's coordinator port"},
		"live coordinator port":      {`port: 28255`, `port: 50055`, "shared-installation port"},
		"live frontend port":         {`port: 28980`, `port: 18080`, "shared-installation port"},
		"frontend on the relay port": {`port: 28980`, `port: 28981`, "the relay must sit in front of it"},
		"frontend off loopback":      {`host: 127.0.0.1`, `host: 0.0.0.0`, "must be 127.0.0.1"},
	} {
		out, code := check(strings.Replace(goodConfig, tc.from, tc.to, 1))
		assert.Equal(t, 2, code, "%s: %s", name, out)
		assert.Contains(t, out, tc.want, name)
	}
}

const goodHubLog = `time=2026-11-17T01:00:00.000Z level=INFO msg="Coordinator initialization" bind-address=[::1] advertise-address=127.0.0.1 port=28255 instance-id=h@28255
time=2026-11-17T01:00:00.010Z level=INFO msg="Starting service registry" service=scheduler service-id=s host=h port=8090 status=inactive
time=2026-11-17T01:00:00.020Z level=INFO msg="Starting service registry" service=coordinator service-id=h@28255 host=127.0.0.1 port=28255 status=active
`

func TestPreflightHubLog(t *testing.T) {
	check := func(body string) (string, int) {
		f := write(t, filepath.Join(t.TempDir(), "hub.log"), body)
		return tool(t, "preflight.py", "hub-log", "--log", f, "--relay-coord", "127.0.0.1:28255")
	}
	out, code := check(goodHubLog)
	require.Equal(t, 0, code, out)

	for name, tc := range map[string]struct{ from, to, want string }{
		"bound on IPv4":         {"bind-address=[::1]", "bind-address=127.0.0.1", "not '[::1]'"},
		"advertises a hostname": {"advertise-address=127.0.0.1", "advertise-address=cwang.lan", "not the relay host"},
		"registered elsewhere":  {"host=127.0.0.1 port=28255 status=active", "host=127.0.0.1 port=38055 status=active", "not the relay"},
		"no init line":          {`msg="Coordinator initialization"`, `msg="something else"`, "no 'Coordinator initialization'"},
		"no registry line":      {"service=coordinator", "service=other", "no coordinator 'Starting service registry'"},
	} {
		out, code := check(strings.Replace(goodHubLog, tc.from, tc.to, 1))
		assert.Equal(t, 2, code, "%s: %s", name, out)
		assert.Contains(t, out, tc.want, name)
	}
}

// The registry file is what workers actually read: a registration anywhere but
// the relay sends owner calls (RunHeartbeat, ReportStatus) around the cut.
func TestPreflightRegistry(t *testing.T) {
	dir := t.TempDir()
	out, code := tool(t, "preflight.py", "registry", "--dir", dir, "--relay-coord", "127.0.0.1:28255")
	assert.Equal(t, 2, code, out)
	assert.Contains(t, out, "no coordinator registration")

	write(t, filepath.Join(dir, "a.json"), `{"id":"h@28255","host":"127.0.0.1","port":28255,"pid":1,"status":0}`)
	out, code = tool(t, "preflight.py", "registry", "--dir", dir, "--relay-coord", "127.0.0.1:28255")
	require.Equal(t, 0, code, out)

	write(t, filepath.Join(dir, "b.json"), `{"id":"h@28055","host":"127.0.0.1","port":28055,"pid":2,"status":0}`)
	out, code = tool(t, "preflight.py", "registry", "--dir", dir, "--relay-coord", "127.0.0.1:28255")
	assert.Equal(t, 2, code, out)
	assert.Contains(t, out, "b.json registers 127.0.0.1:28055")

	write(t, filepath.Join(dir, "b.json"), `not json`)
	out, code = tool(t, "preflight.py", "registry", "--dir", dir, "--relay-coord", "127.0.0.1:28255")
	assert.Equal(t, 2, code, out)
	assert.Contains(t, out, "unreadable")
}

func TestPreflightConnections(t *testing.T) {
	lsof := func(body string) string { return write(t, filepath.Join(t.TempDir(), "lsof.txt"), body) }
	allow := "127.0.0.1:28255,127.0.0.1:28981"
	good := lsof("p123\nf7\nn127.0.0.1:50001->127.0.0.1:28255\nf8\nn127.0.0.1:50002->127.0.0.1:28981\n")
	out, code := tool(t, "preflight.py", "conns", "--pid", "123", "--allow", allow, "--require", "127.0.0.1:28255", "--lsof-output", good)
	require.Equal(t, 0, code, out)

	live := lsof("p123\nf7\nn127.0.0.1:50001->127.0.0.1:28255\nf9\nn127.0.0.1:50003->127.0.0.1:50055\n")
	out, code = tool(t, "preflight.py", "conns", "--pid", "123", "--allow", allow, "--require", "127.0.0.1:28255", "--lsof-output", live)
	assert.Equal(t, 2, code, out)
	assert.Contains(t, out, "connected to 127.0.0.1:50055")

	bypass := lsof("p123\nf7\nn[::1]:50001->[::1]:28255\n")
	out, code = tool(t, "preflight.py", "conns", "--pid", "123", "--allow", allow, "--require", "127.0.0.1:28255", "--lsof-output", bypass)
	assert.Equal(t, 2, code, out)
	assert.Contains(t, out, "[::1]:28255", "a direct connection to the coordinator bypasses the relay")
	assert.Contains(t, out, "no connection to 127.0.0.1:28255")
}

func TestPreflightLogsAndPorts(t *testing.T) {
	dir := t.TempDir()
	clean := write(t, filepath.Join(dir, "clean.log"), "coordinator=127.0.0.1:28255 port=150055 id=180800\n")
	out, code := tool(t, "preflight.py", "logs", clean)
	require.Equal(t, 0, code, out)
	dirty := write(t, filepath.Join(dir, "dirty.log"), "ok\nAckTaskClaim owner=127.0.0.1:50055 rejected\n")
	out, code = tool(t, "preflight.py", "logs", clean, dirty)
	assert.Equal(t, 2, code, out)
	assert.Contains(t, out, "dirty.log:2 mentions port 50055")

	ln, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	defer func() { _ = ln.Close() }()
	busy := ln.Addr().(*net.TCPAddr).Port
	out, code = tool(t, "preflight.py", "ports", "--free", strconv.Itoa(busy))
	assert.Equal(t, 2, code, out)
	assert.Contains(t, out, "in use")
	out, code = tool(t, "preflight.py", "ports", "--free", "50055")
	assert.Equal(t, 2, code, out)
	assert.Contains(t, out, "shared-installation port")
	out, code = tool(t, "preflight.py", "ports", "--free", strconv.Itoa(freePort(t)))
	assert.Equal(t, 0, code, out)
}

func sha(t *testing.T, path string) string {
	t.Helper()
	b, err := os.ReadFile(path)
	require.NoError(t, err)
	s := sha256.Sum256(b)
	return hex.EncodeToString(s[:])
}

func TestPreflightPins(t *testing.T) {
	dir := t.TempDir()
	bin := write(t, filepath.Join(dir, "dagu"), "binary bytes")
	manifest := func(m map[string]any) string {
		b, _ := json.Marshal(m)
		return write(t, filepath.Join(t.TempDir(), "manifest.json"), string(b))
	}
	good := manifest(map[string]any{"binaries": map[string]any{"W/C": map[string]string{"path": bin, "sha256": sha(t, bin)}}})
	out, code := tool(t, "preflight.py", "pins", "--manifest", good)
	require.Equal(t, 0, code, out)

	require.NoError(t, os.WriteFile(bin, []byte("swapped"), 0o644))
	out, code = tool(t, "preflight.py", "pins", "--manifest", good)
	assert.Equal(t, 2, code, out)
	assert.Contains(t, out, "does not hash")

	out, code = tool(t, "preflight.py", "pins", "--manifest", manifest(map[string]any{}))
	assert.Equal(t, 2, code, out)
	assert.Contains(t, out, "pins nothing")
}

// A run directory as `artifacts begin` and `seal` leave it.
func sealedRun(t *testing.T) (seals, runDir string) {
	t.Helper()
	runDir = t.TempDir()
	body := `{"run_id":"r1","ordinal":1}` + "\n"
	write(t, filepath.Join(runDir, "executions", "a1-e1", "result.json"), body)
	require.NoError(t, os.MkdirAll(filepath.Join(runDir, "attempts"), 0o755))
	s := sha256.Sum256([]byte(body))
	seals = write(t, filepath.Join(runDir, "seals.json"), `{"schema":1,"begun":[{"attempt_id":"a1"}],"seals":[{"attempt_id":"a1","execution":"a1-e1","files":[{"path":"result.json","sha256":"sha256:`+hex.EncodeToString(s[:])+`","bytes":28}]}]}`)
	return seals, runDir
}

func TestCheckSeal(t *testing.T) {
	seals, run := sealedRun(t)
	out, code := tool(t, "check_seal.py", seals, run)
	require.Equal(t, 0, code, out)
	assert.Contains(t, out, `"execution": "a1-e1"`)

	require.NoError(t, os.WriteFile(filepath.Join(run, "executions", "a1-e1", "result.json"), []byte("changed"), 0o644))
	out, code = tool(t, "check_seal.py", seals, run)
	assert.Equal(t, 2, code, out)
	assert.Contains(t, out, "DIFF")

	seals, run = sealedRun(t)
	require.NoError(t, os.MkdirAll(filepath.Join(run, "attempts", "a2"), 0o755))
	out, code = tool(t, "check_seal.py", seals, run)
	assert.Equal(t, 2, code, out)
	assert.Contains(t, out, "attempts/ holds")
}

func TestPinCopyInstalledIsReadOnlyAndHashChecked(t *testing.T) {
	dir := t.TempDir()
	src := write(t, filepath.Join(dir, "installed", "dagu-2.18.2-txe.18"), "installed bytes")
	require.NoError(t, os.Chmod(src, 0o555))
	info, err := os.Stat(src)
	require.NoError(t, err)
	want := sha(t, src)

	dest, rec := filepath.Join(dir, "rig", "bin", "dagu-wc"), filepath.Join(dir, "wc.json")
	out, code := tool(t, "pin.py", "copy-installed", "--src", src, "--dest", dest, "--expect-sha", strings.Repeat("0", 64), "--record", rec)
	assert.NotEqual(t, 0, code, out)
	assert.NoFileExists(t, dest, "a hash mismatch copies nothing")

	out, code = tool(t, "pin.py", "copy-installed", "--src", src, "--dest", dest, "--expect-sha", want, "--record", rec)
	require.Equal(t, 0, code, out)
	assert.Equal(t, want, sha(t, dest))
	after, err := os.Stat(src)
	require.NoError(t, err)
	assert.Equal(t, info.ModTime(), after.ModTime(), "the installed file is not written")
	assert.Equal(t, info.Mode(), after.Mode())
	var r map[string]any
	raw, _ := os.ReadFile(rec)
	require.NoError(t, json.Unmarshal(raw, &r))
	assert.Equal(t, want, r["sha256"])
	assert.Equal(t, want, r["receipt_sha256"])

	out, code = tool(t, "pin.py", "copy-installed", "--src", src, "--dest", dest, "--expect-sha", want, "--record", rec)
	assert.NotEqual(t, 0, code, "the harness bin is written once: %s", out)
}

// gitRepo is a tiny Go module: cmd imports internal/txe/review and other.
type miniRepo struct{ dir, base, reviewOnly, outside string }

func gitRepo(t *testing.T) miniRepo {
	t.Helper()
	dir := t.TempDir()
	git := func(args ...string) string {
		cmd := exec.Command("git", append([]string{"-C", dir, "-c", "user.name=t", "-c", "user.email=t@example.invalid", "-c", "commit.gpgsign=false"}, args...)...)
		out, err := cmd.CombinedOutput()
		require.NoError(t, err, string(out))
		return strings.TrimSpace(string(out))
	}
	git("init", "-q")
	write(t, filepath.Join(dir, "go.mod"), "module example.com/m\n\ngo 1.22\n")
	write(t, filepath.Join(dir, "cmd", "main.go"), "package main\n\nimport (\n\t\"example.com/m/internal/txe/review\"\n\t\"example.com/m/other\"\n)\n\nvar version = \"dev\"\n\nfunc main() { println(review.Name(), other.Name(), version) }\n")
	write(t, filepath.Join(dir, "internal", "txe", "review", "review.go"), "package review\n\nfunc Name() string { return \"review\" }\n")
	write(t, filepath.Join(dir, "other", "other.go"), "package other\n\nfunc Name() string { return \"other\" }\n")
	git("add", "-A")
	git("commit", "-qm", "base")
	base := git("rev-parse", "HEAD")
	write(t, filepath.Join(dir, "internal", "txe", "review", "review.go"), "package review\n\nfunc Name() string { return \"review+A\" }\n")
	write(t, filepath.Join(dir, "internal", "txe", "review", "review_test.go"), "package review\n")
	git("commit", "-qam", "A: review only")
	git("add", "-A")
	git("commit", "-qm", "A: review test", "--allow-empty")
	reviewOnly := git("rev-parse", "HEAD~1")
	write(t, filepath.Join(dir, "other", "other.go"), "package other\n\nfunc Name() string { return \"other+A\" }\n")
	git("commit", "-qam", "A: touches other")
	outside := git("rev-parse", "HEAD")
	return miniRepo{dir, base, reviewOnly, outside}
}

// The closure report never widens the tuple by itself: it lists what changed
// and flags anything outside the reviewer package for assessment (root, D2).
func TestPinClosureFlagsChangesOutsideTheReviewer(t *testing.T) {
	if _, err := exec.LookPath("go"); err != nil {
		t.Skip("go is not on PATH")
	}
	g := gitRepo(t)
	repo, base, reviewOnly, outside := g.dir, g.base, g.reviewOnly, g.outside
	report := func(picks ...string) map[string]any {
		work, rec := t.TempDir(), filepath.Join(t.TempDir(), "closure.json")
		args := []string{"closure", "--repo", repo, "--base", base, "--workdir", filepath.Join(work, "w"), "--record", rec}
		for _, p := range picks {
			args = append(args, "--pick", p)
		}
		out, code := tool(t, "pin.py", args...)
		require.Equal(t, 0, code, out)
		var m map[string]any
		raw, _ := os.ReadFile(rec)
		require.NoError(t, json.Unmarshal(raw, &m))
		return m
	}
	m := report(reviewOnly)
	assert.Equal(t, false, m["assessment_required"])
	assert.Empty(t, m["outside_reviewer_package"])

	m = report(reviewOnly, outside)
	assert.Equal(t, true, m["assessment_required"])
	assert.Equal(t, []any{"other/other.go"}, m["outside_reviewer_package"])
	rows := map[string]map[string]any{}
	for _, r := range m["changed"].([]any) {
		row := r.(map[string]any)
		rows[row["file"].(string)] = row
	}
	assert.Equal(t, true, rows["internal/txe/review/review.go"]["in_reviewer_closure"])
	assert.Equal(t, "example.com/m/internal/txe/review", rows["internal/txe/review/review.go"]["package"])
	assert.Equal(t, false, rows["other/other.go"]["in_reviewer_closure"])
	assert.Equal(t, true, rows["other/other.go"]["in_binary"])
}

func TestPinBuildRecordsSourceAndBinary(t *testing.T) {
	if _, err := exec.LookPath("go"); err != nil {
		t.Skip("go is not on PATH")
	}
	g := gitRepo(t)
	repo, base, reviewOnly := g.dir, g.base, g.reviewOnly
	work, rec := t.TempDir(), filepath.Join(t.TempDir(), "r.json")
	out := filepath.Join(work, "dagu-r")
	o, code := tool(t, "pin.py", "build", "--repo", repo, "--base", base, "--pick", reviewOnly, "--version", "2.18.2-txe.18+a",
		"--workdir", filepath.Join(work, "w"), "--out", out, "--record", rec)
	require.Equal(t, 0, code, o)
	run, err := exec.Command(out).CombinedOutput()
	require.NoError(t, err)
	assert.Equal(t, "review+A other 2.18.2-txe.18+a\n", string(run), "the pick is applied and the version stamped")
	var r map[string]any
	raw, _ := os.ReadFile(rec)
	require.NoError(t, json.Unmarshal(raw, &r))
	assert.Equal(t, base, r["base_commit"])
	assert.Equal(t, []any{reviewOnly}, r["picks"])
	assert.Equal(t, sha(t, out), r["sha256"])
	assert.Regexp(t, regexp.MustCompile(`^[0-9a-f]{64}$`), r["source_tree_sha256"])
	assert.Contains(t, r["build_info"], "example.com/m")
}

// toolEnv is tool with extra environment, such as a PATH whose `go` is a stub.
func toolEnv(t *testing.T, env []string, name string, args ...string) (string, int) {
	t.Helper()
	cmd := exec.Command(python(t), append([]string{"-I", name}, args...)...)
	cmd.Env = append(os.Environ(), env...)
	out, err := cmd.CombinedOutput()
	if err != nil {
		var exit *exec.ExitError
		require.ErrorAs(t, err, &exit, "%s: %s", name, out)
		return string(out), exit.ExitCode()
	}
	return string(out), 0
}

// releases is a repository with two release tags: -18 carries the base
// reviewer prompt and -21 carries A's.
type releases struct{ dir, c18, c21 string }

func releaseRepo(t *testing.T) releases {
	t.Helper()
	dir := t.TempDir()
	git := func(args ...string) string {
		cmd := exec.Command("git", append([]string{"-C", dir, "-c", "user.name=t", "-c", "user.email=t@example.invalid", "-c", "commit.gpgsign=false", "-c", "tag.gpgsign=false"}, args...)...)
		out, err := cmd.CombinedOutput()
		require.NoError(t, err, string(out))
		return strings.TrimSpace(string(out))
	}
	git("init", "-q")
	write(t, filepath.Join(dir, "txe", "reviewer", "prompt.md"), "the base prompt\n")
	git("add", "-A")
	git("commit", "-qm", "-18")
	git("tag", "txe-v2.18.2-18")
	write(t, filepath.Join(dir, "txe", "reviewer", "prompt.md"), "A's prompt\n")
	git("commit", "-qam", "-21: A picked")
	git("tag", "txe-v2.18.2-21")
	return releases{dir, git("rev-parse", "txe-v2.18.2-18^{commit}"), git("rev-parse", "txe-v2.18.2-21^{commit}")}
}

// fakeGo is a PATH entry whose `go version -m` prints buildInfo, for stub binaries.
func fakeGo(t *testing.T, buildInfo string) []string {
	t.Helper()
	dir := t.TempDir()
	info := write(t, filepath.Join(dir, "info"), buildInfo)
	write(t, filepath.Join(dir, "go"), "#!/bin/sh\n[ \"$1\" = version ] && [ \"$2\" = -m ] || exit 3\ncat '"+info+"'\n")
	require.NoError(t, os.Chmod(filepath.Join(dir, "go"), 0o755))
	return []string{"PATH=" + dir + ":" + os.Getenv("PATH")}
}

func buildInfo(ldflags string, extra ...string) string {
	s := "dagu: go1.27.4\n\tpath\tgithub.com/dagu-org/dagu/cmd\n\tbuild\t-ldflags=" + ldflags + "\n"
	for _, e := range extra {
		s += "\tbuild\t" + e + "\n"
	}
	return s
}

func receipt(t *testing.T, tag, commit, version, digest string) string {
	t.Helper()
	b, _ := json.Marshal(map[string]string{"tag": tag, "commit": commit, "version": version, "sha256": digest})
	return write(t, filepath.Join(t.TempDir(), "receipt.json"), string(b))
}

// TXE-9486: a role other than W/C is pinned only with a trusted install receipt,
// and the receipt is checked against the bytes, the repository's tag and the
// binary's own version flag; it is never merely attached.
func TestCopyInstalledReceipt(t *testing.T) {
	rel := releaseRepo(t)
	src := write(t, filepath.Join(t.TempDir(), "dagu-2.18.2-txe.21"), "release bytes")
	digest := sha(t, src)
	flagged := fakeGo(t, buildInfo(`"-X 'main.version=2.18.2-txe.21'"`))
	copyAs := func(env []string, extra ...string) (map[string]any, string, int, string) {
		dir := t.TempDir()
		dest, rec := filepath.Join(dir, "bin", "dagu-h"), filepath.Join(dir, "h.json")
		out, code := toolEnv(t, env, "pin.py", append([]string{"copy-installed", "--src", src, "--dest", dest,
			"--expect-sha", digest, "--record", rec}, extra...)...)
		m := map[string]any{}
		if raw, err := os.ReadFile(rec); err == nil {
			require.NoError(t, json.Unmarshal(raw, &m))
		}
		return m, out, code, dest
	}
	good := receipt(t, "txe-v2.18.2-21", rel.c21, "2.18.2-txe.21", digest)

	for name, tc := range map[string]struct {
		env  []string
		args []string
		want string
	}{
		"no receipt for H": {flagged, []string{"--role", "H"}, "role H needs --receipt"},
		"receipt names other bytes": {flagged, []string{"--role", "H", "--repo", rel.dir, "--receipt",
			receipt(t, "txe-v2.18.2-21", rel.c21, "2.18.2-txe.21", strings.Repeat("0", 64))}, "names sha256 " + strings.Repeat("0", 64)},
		"tag is another commit": {flagged, []string{"--role", "H", "--repo", rel.dir, "--receipt",
			receipt(t, "txe-v2.18.2-21", rel.c18, "2.18.2-txe.21", digest)}, "tag txe-v2.18.2-21 is " + rel.c21[:12]},
		"tag and version disagree": {flagged, []string{"--role", "H", "--repo", rel.dir, "--receipt",
			receipt(t, "txe-v2.18.2-21", rel.c21, "2.18.2-txe.18", digest)}, "means version 2.18.2-txe.21, not 2.18.2-txe.18"},
		"same suffix, other version": {flagged, []string{"--role", "H", "--repo", rel.dir, "--receipt",
			receipt(t, "txe-v2.18.2-21", rel.c21, "9.99.9-txe.21", digest)}, "means version 2.18.2-txe.21, not 9.99.9-txe.21"},
		"no version flag": {fakeGo(t, buildInfo(`"-s -w"`)), []string{"--role", "H", "--repo", rel.dir, "--receipt", good},
			"records no -X main.version=2.18.2-txe.21"},
		"version flag of a longer version": {fakeGo(t, buildInfo(`"-X 'main.version=2.18.2-txe.210'"`)),
			[]string{"--role", "H", "--repo", rel.dir, "--receipt", good}, "records no -X main.version=2.18.2-txe.21"},
		"vcs.revision is another commit": {fakeGo(t, buildInfo(`"-X main.version=2.18.2-txe.21"`, "vcs.revision="+rel.c18)),
			[]string{"--role", "H", "--repo", rel.dir, "--receipt", good}, "vcs.revision " + rel.c18[:12] + " is not the receipt's commit"},
	} {
		_, out, code, dest := copyAs(tc.env, tc.args...)
		assert.NotEqual(t, 0, code, "%s: %s", name, out)
		assert.Contains(t, out, tc.want, name)
		assert.NoFileExists(t, dest, "%s: nothing is copied", name)
	}

	m, out, code, dest := copyAs(flagged, "--role", "H", "--repo", rel.dir, "--receipt", good)
	require.Equal(t, 0, code, out)
	assert.Equal(t, digest, sha(t, dest))
	assert.Equal(t, "H", m["role"])
	assert.Equal(t, map[string]any{"path": good, "sha256": sha(t, good), "tag": "txe-v2.18.2-21", "commit": rel.c21,
		"version": "2.18.2-txe.21"}, m["receipt"])
	assert.Equal(t, "-X 'main.version=2.18.2-txe.21'", m["version_flag"])
	assert.Nil(t, m["vcs_revision"])
	assert.Equal(t, "receipt+tag", m["commit_evidence"], "with no vcs.revision the commit rests on the receipt and the tag")

	m, out, code, _ = copyAs(fakeGo(t, buildInfo(`"-X main.version=2.18.2-txe.21"`, "vcs.revision="+rel.c21)),
		"--role", "C0", "--repo", rel.dir, "--receipt", good)
	require.Equal(t, 0, code, out)
	assert.Equal(t, "C0", m["role"])
	assert.Equal(t, rel.c21, m["vcs_revision"])
	assert.Equal(t, "vcs+receipt+tag", m["commit_evidence"])

	m, out, code, _ = copyAs(nil)
	require.Equal(t, 0, code, out)
	assert.Equal(t, "W/C", m["role"], "W/C without a receipt is pinned as before")
	assert.Nil(t, m["receipt"])
}
