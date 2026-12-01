//go:build !windows

// Copyright (C) 2026 TXE
// SPDX-License-Identifier: GPL-3.0-or-later

package mutate_test

// TXE-9350: the guard reads txe's mutant-consumer registry (ops/ci/mutant-consumers.json).
//
// On 2026-12-01 `rx bash ops/ci/test-apply-prod-alertmanager.sh`, a registered code consumer
// (suite alertmanager-apply), ran on remote-dev outside the sandbox: the guard did not know rx, and
// judged a script only by its name. These tests feed the guard hook input (the tool-call JSON, with
// the session's cwd) as data. Nothing they judge is executed: every consumer file in the fixture
// worktrees is a tripwire that would create a file if run, and each world asserts at cleanup that
// none did. HOME is the world's own directory, so no real ~/Projects/txe or ~/.coding_global is
// read. The registry fixture is txe main's plus TXE-9233's runner-mutated entry (txe PR 6251).
//
// HOW EACH CASE IS JUDGED. Starting one python3 per case made the first local run take 200 s.
// - Process-level (TestGuardRegistryHookProcess): the hook path itself. A real `python3 -I -B
//   guard-hook.py` process reads the JSON on stdin, with a HOME of its own (one world each), for
//   the exact 18:37Z refusal, one allowed mutate-sandboxed form and one broken-registry refusal.
// - In-process (every other test): one `python3 -I -B` process per batch loads guard-hook.py and
//   calls its main() once per case, with sys.stdin set to that case's JSON and stderr captured. The
//   module's only per-call state, REG, is reset before each call, and main() rebuilds it from the
//   case's cwd and the process's HOME (the world's). The verdict and message are main()'s, as in
//   the hook process; only the interpreter start is shared. Nothing asserted is weaker for it.

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

const (
	exactIncident = "rx bash ops/ci/test-apply-prod-alertmanager.sh"
	testImage     = "sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
	wrapperPath   = "~/.coding_global/bin/mutate-sandboxed"
)

type regWorld struct {
	tmp, home, wt, wt2, canonical, other, plain, trip string
}

// fixtureRegistry is the registry fixture as a generic document.
func fixtureRegistry(t *testing.T) map[string]any {
	t.Helper()
	raw, err := os.ReadFile(filepath.Join("testdata", "registry", "mutant-consumers.json"))
	require.NoError(t, err)
	var reg map[string]any
	require.NoError(t, json.Unmarshal(raw, &reg))
	return reg
}

func consumers(reg map[string]any) []map[string]any {
	var out []map[string]any
	for _, c := range reg["consumers"].([]any) {
		out = append(out, c.(map[string]any))
	}
	return out
}

func newRegWorld(t *testing.T) *regWorld {
	t.Helper()
	tmp := t.TempDir()
	w := &regWorld{tmp: tmp, home: filepath.Join(tmp, "home"), trip: filepath.Join(tmp, "tripwire"),
		other: filepath.Join(tmp, "other-repo"), plain: filepath.Join(tmp, "plain")}
	require.NoError(t, os.MkdirAll(w.trip, 0o755))
	require.NoError(t, os.MkdirAll(filepath.Join(w.other, ".git"), 0o755))
	require.NoError(t, os.MkdirAll(w.plain, 0o755))
	w.wt = w.worktree(t, filepath.Join(tmp, "wt"), nil)
	w.wt2 = w.worktree(t, filepath.Join(tmp, "wt2"), nil)
	w.canonical = w.worktree(t, filepath.Join(w.home, "Projects", "txe"), nil)
	t.Cleanup(func() {
		entries, err := os.ReadDir(w.trip)
		assert.NoError(t, err)
		assert.Empty(t, entries, "a fixture consumer was executed")
	})
	return w
}

// worktree writes a txe-shaped tree: a .git marker directory (no git runs there), every consumer
// file as a tripwire, and the registry with each data entry pinned to its tripwire's sha256. edit,
// when set, changes the registry document before it is written.
func (w *regWorld) worktree(t *testing.T, root string, edit func(map[string]any)) string {
	t.Helper()
	require.NoError(t, os.MkdirAll(filepath.Join(root, ".git"), 0o755))
	reg := fixtureRegistry(t)
	files := []string{"ops/ci/mutant_sandbox.py", "ops/ci/test-unregistered.sh"}
	for _, c := range consumers(reg) {
		files = append(files, c["file"].(string))
	}
	for _, rel := range files {
		w.tripwire(t, root, rel)
	}
	for _, c := range consumers(reg) {
		if c["kind"] == "data" {
			c["sha256"] = fileSHA(t, filepath.Join(root, c["file"].(string)))
		}
	}
	if edit != nil {
		edit(reg)
	}
	raw, err := json.MarshalIndent(reg, "", " ")
	require.NoError(t, err)
	require.NoError(t, os.WriteFile(filepath.Join(root, "ops/ci/mutant-consumers.json"), raw, 0o644))
	return root
}

func (w *regWorld) tripwire(t *testing.T, root, rel string) {
	t.Helper()
	p := filepath.Join(root, rel)
	require.NoError(t, os.MkdirAll(filepath.Dir(p), 0o755))
	marker := filepath.Join(w.trip, strings.ReplaceAll(rel, "/", "_"))
	body := "#!/bin/sh\n: > '" + marker + "'\n"
	if strings.HasSuffix(rel, ".py") {
		body = "open(" + jsonString(t, marker) + ", 'w').close()\n"
	}
	require.NoError(t, os.WriteFile(p, []byte(body), 0o755))
}

func jsonString(t *testing.T, s string) string {
	t.Helper()
	raw, err := json.Marshal(s)
	require.NoError(t, err)
	return string(raw)
}

func fileSHA(t *testing.T, p string) string {
	t.Helper()
	raw, err := os.ReadFile(p)
	require.NoError(t, err)
	sum := sha256.Sum256(raw)
	return hex.EncodeToString(sum[:])
}

func (w *regWorld) env() []string {
	return []string{"HOME=" + w.home, "PATH=" + os.Getenv("PATH"), "LC_ALL=C"}
}

func hookJSON(t *testing.T, command, cwd string) []byte {
	t.Helper()
	raw, err := json.Marshal(map[string]any{"tool_name": "Bash", "tool_input": map[string]any{"command": command}, "cwd": cwd})
	require.NoError(t, err)
	return raw
}

// hookProcess runs the guard as the hook runs it: a python3 -I -B process reading one Bash call's
// JSON on stdin.
func (w *regWorld) hookProcess(t *testing.T, command, cwd string) (int, string) {
	t.Helper()
	cmd := exec.Command(python(t), "-I", "-B", script(t, "guard-hook.py"))
	cmd.Dir = cwd
	cmd.Env = w.env()
	cmd.Stdin = bytes.NewReader(hookJSON(t, command, cwd))
	var out, errb bytes.Buffer
	cmd.Stdout, cmd.Stderr = &out, &errb
	err := cmd.Run()
	assert.Empty(t, out.String(), command)
	if ee, ok := err.(*exec.ExitError); ok {
		return ee.ExitCode(), errb.String()
	}
	require.NoError(t, err)
	return 0, errb.String()
}

// guardDriver loads guard-hook.py (argv[1]) and runs its main() once per case in argv[2], a JSON
// list of hook inputs, printing a JSON list of {code, stderr, stdout}. REG, the module's per-call
// state, is reset before each call; main() rebuilds it from the input's cwd and HOME.
const guardDriver = `
import contextlib, importlib.util, io, json, sys
spec = importlib.util.spec_from_file_location("guard", sys.argv[1])
g = importlib.util.module_from_spec(spec); spec.loader.exec_module(g)
real_stdout, results = sys.stdout, []
for case in json.load(open(sys.argv[2], encoding="utf-8")):
    g.REG = None
    err, out = io.StringIO(), io.StringIO()
    sys.stdin = io.StringIO(json.dumps(case))
    with contextlib.redirect_stderr(err), contextlib.redirect_stdout(out):
        code = g.main()
    results.append({"code": code, "stderr": err.getvalue(), "stdout": out.getvalue()})
json.dump(results, real_stdout)
`

type judgeCase struct{ cmd, cwd string }

type verdict struct {
	Code   int    `json:"code"`
	Stderr string `json:"stderr"`
	Stdout string `json:"stdout"`
}

// judgeAll runs every case through main() in one python3 process (see the file comment).
func (w *regWorld) judgeAll(t *testing.T, cases []judgeCase) []verdict {
	t.Helper()
	inputs := make([]json.RawMessage, len(cases))
	for i, c := range cases {
		inputs[i] = hookJSON(t, c.cmd, c.cwd)
	}
	raw, err := json.Marshal(inputs)
	require.NoError(t, err)
	f := filepath.Join(t.TempDir(), "cases.json")
	require.NoError(t, os.WriteFile(f, raw, 0o644))
	cmd := exec.Command(python(t), "-I", "-B", "-c", guardDriver, script(t, "guard-hook.py"), f)
	cmd.Env = w.env()
	var out, errb bytes.Buffer
	cmd.Stdout, cmd.Stderr = &out, &errb
	require.NoError(t, cmd.Run(), errb.String())
	var got []verdict
	require.NoError(t, json.Unmarshal(out.Bytes(), &got))
	require.Len(t, got, len(cases))
	for i, v := range got {
		assert.Empty(t, v.Stdout, cases[i].cmd)
	}
	return got
}

func (w *regWorld) judge(t *testing.T, command, cwd string) (int, string) {
	t.Helper()
	v := w.judgeAll(t, []judgeCase{{command, cwd}})[0]
	return v.Code, v.Stderr
}

func (w *regWorld) expect(t *testing.T, cwd string, code int, cmds ...string) {
	t.Helper()
	cases := make([]judgeCase, len(cmds))
	for i, c := range cmds {
		cases[i] = judgeCase{c, cwd}
	}
	for i, v := range w.judgeAll(t, cases) {
		assert.Equal(t, code, v.Code, "%s (%s)", cmds[i], v.Stderr)
		if code == 2 {
			assert.Contains(t, v.Stderr, "Refused", cmds[i])
		} else {
			assert.Empty(t, v.Stderr, cmds[i])
		}
	}
}

func (w *regWorld) refused(t *testing.T, cwd string, cmds ...string) {
	t.Helper()
	w.expect(t, cwd, 2, cmds...)
}

func (w *regWorld) allowed(t *testing.T, cwd string, cmds ...string) {
	t.Helper()
	w.expect(t, cwd, 0, cmds...)
}

// The hook path itself, end to end: a real hook process per case, each with a HOME of its own.
func TestGuardRegistryHookProcess(t *testing.T) {
	t.Parallel()
	w := newRegWorld(t)
	code, stderr := w.hookProcess(t, exactIncident, w.wt)
	assert.Equal(t, 2, code)
	assert.Contains(t, stderr, "suite alertmanager-apply")

	allowedWorld := newRegWorld(t)
	code, stderr = allowedWorld.hookProcess(t, wrapperPath+" --diagnostic --tree . --image "+testImage+
		" -- bash ops/ci/test-apply-prod-alertmanager.sh", allowedWorld.wt)
	assert.Equal(t, 0, code, stderr)
	assert.Empty(t, stderr)

	broken := newRegWorld(t)
	require.NoError(t, os.WriteFile(filepath.Join(broken.wt, "ops/ci/mutant-consumers.json"), []byte("{ not json"), 0o644))
	code, stderr = broken.hookProcess(t, "bash ops/ci/test-unregistered.sh", broken.wt)
	assert.Equal(t, 2, code)
	assert.Contains(t, stderr, "cannot be read")
	code, stderr = broken.hookProcess(t, "git status", broken.wt)
	assert.Equal(t, 0, code, stderr)
}

func TestGuardRegistryExactIncident(t *testing.T) {
	t.Parallel()
	w := newRegWorld(t)
	code, stderr := w.judge(t, exactIncident, w.wt)
	assert.Equal(t, 2, code)
	assert.Contains(t, stderr, "ops/ci/test-apply-prod-alertmanager.sh (code consumer, runner suite, suite alertmanager-apply")
	assert.Contains(t, stderr, "which CI runs through its own launcher, in CI")
	assert.Contains(t, stderr, "here only `~/.coding_global/bin/mutate-sandboxed --diagnostic --tree <worktree> "+
		"--image sha256:<local image id> -- bash ops/ci/test-apply-prod-alertmanager.sh`")
	assert.Contains(t, stderr, filepath.Join(w.wt, "ops/ci/mutant-consumers.json"))
	assert.Contains(t, stderr, "heuristic")
	assert.NotContains(t, stderr, "mutant_sandbox.py", "the CI launcher is not advice for a host")
}

// Every way the 18:37Z run could have been typed, and the other registered consumers.
var registryRefused = []string{
	exactIncident,
	"bash ops/ci/test-apply-prod-alertmanager.sh",
	"sh ops/ci/test-apply-prod-alertmanager.sh",
	"./ops/ci/test-apply-prod-alertmanager.sh",
	"ops/ci/test-apply-prod-alertmanager.sh",
	"rx 'bash ops/ci/test-apply-prod-alertmanager.sh'",
	"rx -n bash ops/ci/test-apply-prod-alertmanager.sh",
	"rx -i -- bash ops/ci/test-apply-prod-alertmanager.sh",
	"rx -n -i ./ops/ci/test-apply-prod-alertmanager.sh",
	"~/.coding_global/bin/rx bash ops/ci/test-apply-prod-alertmanager.sh",
	"rx 'cd ops/ci && bash test-apply-prod-alertmanager.sh'",
	"rx bash -c 'bash ops/ci/test-apply-prod-alertmanager.sh'",
	"rx env FOO=1 timeout 600 bash ops/ci/test-apply-prod-alertmanager.sh",
	`rx "$(echo x)"; rx bash ops/ci/test-apply-prod-alertmanager.sh`,
	"bash -c 'bash ops/ci/test-apply-prod-alertmanager.sh'",
	"sh -c 'rx bash ops/ci/test-apply-prod-alertmanager.sh'",
	`bash -lc "cd ops/ci && ./test-apply-prod-alertmanager.sh"`,
	"env FOO=1 bash ops/ci/test-apply-prod-alertmanager.sh",
	"timeout 600 bash ops/ci/test-apply-prod-alertmanager.sh",
	"nohup bash ops/ci/test-apply-prod-alertmanager.sh > /tmp/log 2>&1",
	"time bash ops/ci/test-apply-prod-alertmanager.sh",
	"cd ops/ci && bash test-apply-prod-alertmanager.sh",
	"cd ops/ci; ./test-apply-prod-alertmanager.sh | tail -5",
	"bash < ops/ci/test-apply-prod-alertmanager.sh",
	"cat ops/ci/test-apply-prod-alertmanager.sh | bash",
	"git show HEAD:ops/ci/test-apply-prod-alertmanager.sh | bash -s",
	"bash <(cat ops/ci/test-apply-prod-alertmanager.sh)",
	"source ops/ci/test-apply-prod-alertmanager.sh",
	". ops/ci/test-apply-prod-alertmanager.sh",
	"eval 'bash ops/ci/test-apply-prod-alertmanager.sh'",
	"out=$(bash ops/ci/test-apply-prod-alertmanager.sh)",
	`python3 -c 'import subprocess; subprocess.run(["bash", "ops/ci/test-apply-prod-alertmanager.sh"])'`,
	`python3 -I -c 'import os; os.system("bash ops/ci/test-apply-prod-alertmanager.sh")'`,
	"ssh remote-dev 'cd /work/src/x && bash ops/ci/test-apply-prod-alertmanager.sh'",
	"ssh -o BatchMode=yes -p 22 remote-dev bash /work/src/x/ops/ci/test-apply-prod-alertmanager.sh",
	`find ops/ci -maxdepth 0 -exec bash ops/ci/test-apply-prod-alertmanager.sh \;`,
	"CI=true GITHUB_ACTIONS=true rx bash ops/ci/test-apply-prod-alertmanager.sh",
	"rx bash ops/ci/test-merge-pr.sh --groups 12",
	"rx bash ops/ci/test-check-protection-drift.sh",
	"bash ops/ci/test-check-ruleset-drift.sh",
	"rx bash ops/ci/test-validate-prod-delivery-coverage.sh",
	"bash docs/specs/tokun-rebrand/mutate-measure.sh",
	"rx python3 ops/ci/mutate-migrate-dropcolumn-barrier.py",
	// a pytest consumer run as a script skips the conftest fence
	"python3 tests/scripts/test_prod_release.py",
	"rx python3 -I deploy/gitops/tests/test_ceph_fstrim.py",
}

func TestGuardRegistryNestedForms(t *testing.T) {
	t.Parallel()
	w := newRegWorld(t)
	w.refused(t, w.wt, registryRefused...)
	abs := "bash " + filepath.Join(w.wt, "ops/ci/test-apply-prod-alertmanager.sh")
	for _, c := range []struct{ cmd, cwd string }{
		{abs, w.wt}, {abs, w.plain}, {abs, w.other},
		{"cd " + w.wt2 + " && rx bash ops/ci/test-apply-prod-alertmanager.sh", w.other},
		{"rx bash " + filepath.Join(w.wt2, "ops/ci/test-apply-prod-alertmanager.sh"), w.wt},
	} {
		code, stderr := w.judge(t, c.cmd, c.cwd)
		assert.Equal(t, 2, code, c.cmd)
		assert.Contains(t, stderr, "suite alertmanager-apply", c.cmd)
	}
	// Outside any worktree the canonical clone's registry is read, and the refusal says so.
	code, stderr := w.judge(t, "bash ./test-apply-prod-alertmanager.sh", w.plain)
	assert.Equal(t, 2, code)
	assert.Contains(t, stderr, "is in no git worktree")
	assert.Contains(t, stderr, filepath.Join(w.canonical, "ops/ci/mutant-consumers.json"))
	// A repository without the registry machinery is not judged by any txe registry.
	w.allowed(t, w.other, "bash test-apply-prod-alertmanager.sh", "bash ops/ci/test-merge-pr.sh")
}

// The only local entry point is the installed wrapper, written as its path, in its run form.
func TestGuardRegistryEntryPoints(t *testing.T) {
	t.Parallel()
	w := newRegWorld(t)
	run := " --diagnostic --tree . --image " + testImage + " -- bash ops/ci/test-apply-prod-alertmanager.sh"
	w.allowed(t, w.wt,
		wrapperPath+run,
		wrapperPath+" --mutants m.json --tree . --image "+testImage+" -- bash ops/ci/test-apply-prod-alertmanager.sh",
		"$HOME/.coding_global/bin/mutate-sandboxed --diagnostic --tree=. --image="+testImage+" --no-seed -- bash ops/ci/test-merge-pr.sh --groups 12",
		"${HOME}/.coding_global/bin/mutate-sandboxed"+run,
		filepath.Join(w.home, ".coding_global/bin/mutate-sandboxed")+run,
		"bash "+wrapperPath+run,
		"timeout 900 "+wrapperPath+run,
		// naming no consumer, a launcher keeps the allowance it had
		"mutate-sandboxed --ro-manifest /abs/view",
		"mutate-sandboxed --mutants mutants.json --tree . --image "+testImage+" -- go test ./internal/x/...",
	)
	w.refused(t, w.wt,
		"mutate-sandboxed"+run, // the bare name on PATH is not the installed wrapper's proof
		wrapperPath+" -- bash ops/ci/test-apply-prod-alertmanager.sh",
		wrapperPath+" --tree . --image latest -- bash ops/ci/test-apply-prod-alertmanager.sh",
		wrapperPath+" --tree . --image "+testImage+" bash ops/ci/test-apply-prod-alertmanager.sh",
		wrapperPath+" --mutants ops/ci/test-apply-prod-alertmanager.sh --tree . --image "+testImage+" -- true",
		// CI's launcher is not an entry point on a host, through rx or ssh, whatever the environment says
		"python3 -I ops/ci/mutant_sandbox.py --suite alertmanager-apply",
		"python3 -I ops/ci/mutant_sandbox.py --suite alertmanager-apply --pull",
		"rx python3 -I ops/ci/mutant_sandbox.py --suite alertmanager-apply",
		"rx 'python3 -I ops/ci/mutant_sandbox.py --suite pytest-mutants'",
		"ssh remote-dev python3 -I ops/ci/mutant_sandbox.py --suite alertmanager-apply",
		"GITHUB_ACTIONS=true CI=true python3 -I ops/ci/mutant_sandbox.py --suite alertmanager-apply",
	)
	code, stderr := w.judge(t, "mutate-sandboxed"+run, w.wt)
	assert.Equal(t, 2, code)
	assert.Contains(t, stderr, "not the installed wrapper written as its path")
	assert.Contains(t, stderr, "--image sha256:<local image id> -- <command>")
}

func TestGuardRegistrySpoofing(t *testing.T) {
	t.Parallel()
	w := newRegWorld(t)
	run := " --diagnostic --tree . --image " + testImage + " -- bash ops/ci/test-apply-prod-alertmanager.sh"
	w.refused(t, w.wt,
		"echo mutate-sandboxed; rx bash ops/ci/test-apply-prod-alertmanager.sh",
		"echo mutate-sandboxed && bash ops/ci/test-apply-prod-alertmanager.sh",
		"echo mutate-sandboxed | bash ops/ci/test-apply-prod-alertmanager.sh",
		"# mutate-sandboxed\nrx bash ops/ci/test-apply-prod-alertmanager.sh",
		"rx bash ops/ci/test-apply-prod-alertmanager.sh # mutate-sandboxed --tree . --image x --",
		"MS=mutate-sandboxed rx bash ops/ci/test-apply-prod-alertmanager.sh",
		"rx bash ops/ci/test-apply-prod-alertmanager.sh mutate-sandboxed",
		"./mutate-sandboxed"+run,
		"/tmp/x/mutate-sandboxed"+run,
		"bash mutate-sandboxed"+run,
		"python3 /tmp/x/mutate-sandboxed.py"+run,
		"python3 /tmp/x/mutate-sandboxed.py bash ops/ci/test-apply-prod-alertmanager.sh",
		"PATH=/tmp/x:$PATH mutate-sandboxed"+run,
		"rx mutate-sandboxed-x --tree . --image "+testImage+" -- x; rx bash ops/ci/test-apply-prod-alertmanager.sh",
		wrapperPath+run+"; bash ops/ci/test-apply-prod-alertmanager.sh",
	)
}

// MUTATE_SANDBOXED: an execution-time assignment is refused, a read, quote or message is data.
func TestGuardRegistrySandboxFlag(t *testing.T) {
	t.Parallel()
	w := newRegWorld(t)
	set := []string{
		"MUTATE_SANDBOXED=1 python3 -m pytest tests/scripts/test_prod_release.py",
		"rx env MUTATE_SANDBOXED=1 pytest tests/scripts/test_alert_remedies.py",
		"export MUTATE_SANDBOXED=1; pytest deploy/gitops/tests/test_ceph_fstrim.py",
		"declare -x MUTATE_SANDBOXED=1",
		"rx 'MUTATE_SANDBOXED=1 TMPDIR=/work/sandbox/x pytest tests/scripts/test_alert_execute.py'",
		"ssh remote-dev 'MUTATE_SANDBOXED=1 pytest x.py'",
		"sudo MUTATE_SANDBOXED=1 pytest x.py",
		`python3 -c 'import os, subprocess; os.environ["MUTATE_SANDBOXED"] = "1"; subprocess.run(["pytest"])'`,
		`python3 -c 'import subprocess; subprocess.run(["pytest"], env={"MUTATE_SANDBOXED": "1"})'`,
		`python3 -c 'import os; os.putenv("MUTATE_SANDBOXED", "1")'`,
		`node -e 'process.env.MUTATE_SANDBOXED = "1"; require("child_process").execSync("pytest")'`,
		`perl -e '$ENV{MUTATE_SANDBOXED}=1; system("pytest")'`,
		"python3 - <<'EOF'\nimport os\nos.environ.setdefault('MUTATE_SANDBOXED', '1')\nEOF",
	}
	cases := make([]judgeCase, len(set))
	for i, c := range set {
		cases[i] = judgeCase{c, w.wt}
	}
	for i, v := range w.judgeAll(t, cases) {
		assert.Equal(t, 2, v.Code, set[i])
		assert.Contains(t, v.Stderr, "sets MUTATE_SANDBOXED", set[i])
	}
	w.allowed(t, w.wt,
		"echo MUTATE_SANDBOXED is set only by the runner",
		"echo 'export MUTATE_SANDBOXED=1'",
		`printf '%s\n' "MUTATE_SANDBOXED=1"`,
		"grep -rn 'MUTATE_SANDBOXED=' conftest.py",
		"git commit -m 'never set MUTATE_SANDBOXED=1 by hand'",
		"orca orchestration send --body 'MUTATE_SANDBOXED=1 is refused'",
		`gh pr comment 1 --body "export MUTATE_SANDBOXED=1"`,
		`python3 -I -c 'import os; print(os.environ.get("MUTATE_SANDBOXED"))'`,
		`python3 -I -c 'import os; print(os.environ.get("MUTATE_SANDBOXED") == "1")'`,
		"cat > notes.md <<'EOF'\nexport MUTATE_SANDBOXED=1\nEOF",
	)
}

func TestGuardRegistryNotOverBlocked(t *testing.T) {
	t.Parallel()
	w := newRegWorld(t)
	w.allowed(t, w.wt,
		// data consumers whose bytes match their reviewed sha256
		"bash ops/ci/test-validate-coversion-manifests.sh",
		"rx bash ops/ci/test-validate-cronjob-timezone.sh",
		"rx 'bash ops/ci/test-validate-orphan-gc-args.sh'",
		"rx python3 -m pytest -q tests/scripts/test_go_cache_contract.py",
		// pytest consumers under pytest: the conftest and builder fences hold there
		"rx python3 -m pytest tests/scripts/test_prod_release.py",
		"pytest -q deploy/gitops/tests/test_ceph_fstrim.py",
		// reading, editing and reviewing a consumer
		"cat ops/ci/test-apply-prod-alertmanager.sh",
		"grep -n ARM ops/ci/test-apply-prod-alertmanager.sh",
		"sed -n 340,360p ops/ci/test-apply-prod-alertmanager.sh",
		"git diff -- ops/ci/test-apply-prod-alertmanager.sh",
		"git add ops/ci/test-apply-prod-alertmanager.sh && git commit -m 'x'",
		"shasum -a 256 ops/ci/test-apply-prod-alertmanager.sh",
		"shellcheck ops/ci/test-apply-prod-alertmanager.sh",
		"rx shellcheck ops/ci/test-merge-pr.sh",
		`python3 -I -c 'import json,sys; print(json.load(open(sys.argv[1]))["suites"])' ops/ci/mutant-consumers.json`,
		// unregistered scripts, rx's own subcommands, messages
		"rx bash ops/ci/test-unregistered.sh",
		"bash ops/ci/test-unregistered.sh",
		"rx sync", "rx status", "rx where", "rx gc --dry-run",
		"git status", "ls ops/ci",
		"ssh remote-dev uptime",
		"orca orchestration send --body 'do not run rx bash ops/ci/test-apply-prod-alertmanager.sh'",
		// a runner-mutated entry (TXE-9233) neither authorizes nor refuses: judged as unregistered
		"rx python3 -m pytest tests/scripts/test_hivelocity_pgcopy.py",
	)
}

// A data classification exempts nothing unless the file's bytes match its reviewed sha256.
func TestGuardRegistryDataPin(t *testing.T) {
	t.Parallel()
	w := newRegWorld(t)
	stale := filepath.Join(w.wt, "ops/ci/test-validate-cronjob-timezone.sh")
	require.NoError(t, os.WriteFile(stale, []byte("#!/bin/sh\n# edited after review\n"), 0o755))
	code, stderr := w.judge(t, "rx bash ops/ci/test-validate-cronjob-timezone.sh", w.wt)
	assert.Equal(t, 2, code)
	assert.Contains(t, stderr, "registered as data, but its classification is UNVERIFIED: its bytes hash to")

	require.NoError(t, os.Remove(filepath.Join(w.wt, "ops/ci/test-validate-orphan-gc-args.sh")))
	code, stderr = w.judge(t, "bash ops/ci/test-validate-orphan-gc-args.sh", w.wt)
	assert.Equal(t, 2, code)
	assert.Contains(t, stderr, "it cannot be read")

	unreadable := filepath.Join(w.wt, "ops/ci/test-validate-coversion-manifests.sh")
	require.NoError(t, os.Chmod(unreadable, 0))
	t.Cleanup(func() { _ = os.Chmod(unreadable, 0o755) })
	if f, err := os.Open(unreadable); err == nil {
		_ = f.Close()
	} else {
		code, stderr = w.judge(t, "bash ops/ci/test-validate-coversion-manifests.sh", w.wt)
		assert.Equal(t, 2, code)
		assert.Contains(t, stderr, "it cannot be read")
	}
	// Reading the stale file stays data, and the other data consumers still pass.
	w.allowed(t, w.wt, "cat ops/ci/test-validate-cronjob-timezone.sh", "python3 -m pytest tests/scripts/test_go_cache_contract.py")
}

// The registry only adds refusals: a weakened copy leaves the name rules, and the clone's copy.
func TestGuardRegistryWeakened(t *testing.T) {
	t.Parallel()
	w := newRegWorld(t)
	drop := func(file string) func(map[string]any) {
		return func(reg map[string]any) {
			var keep []any
			for _, c := range consumers(reg) {
				if c["file"] != file {
					keep = append(keep, c)
				}
			}
			reg["consumers"] = keep
		}
	}
	// A branch that drops the entry is still judged by the canonical clone's copy.
	dropped := w.worktree(t, filepath.Join(w.tmp, "dropped"), drop("ops/ci/test-apply-prod-alertmanager.sh"))
	code, stderr := w.judge(t, exactIncident, dropped)
	assert.Equal(t, 2, code)
	assert.Contains(t, stderr, filepath.Join(w.canonical, "ops/ci/mutant-consumers.json"))

	// Reclassified as data with a matching sha256: the clone's copy still says code.
	recl := filepath.Join(w.tmp, "reclassified")
	w.worktree(t, recl, func(reg map[string]any) {
		for _, c := range consumers(reg) {
			if c["file"] == "ops/ci/test-apply-prod-alertmanager.sh" {
				c["kind"], c["runner"] = "data", "suite"
				delete(c, "suite")
				c["sha256"] = fileSHA(t, filepath.Join(recl, "ops/ci/test-apply-prod-alertmanager.sh"))
			}
		}
	})
	code, stderr = w.judge(t, exactIncident, recl)
	assert.Equal(t, 2, code)
	assert.Contains(t, stderr, filepath.Join(w.canonical, "ops/ci/mutant-consumers.json"))

	// A mutant-named file registered as data (with a matching sha256), or as runner-mutated, is
	// still refused by its name: the registry cannot allow what the name rules refuse.
	named := filepath.Join(w.tmp, "named")
	w.worktree(t, named, func(reg map[string]any) {
		for _, rel := range []string{"docs/x/mutants.py", "scripts/run-mutations.sh", "tests/scripts/test_mutants_rm.py"} {
			w.tripwire(t, named, rel)
		}
		reg["consumers"] = append(reg["consumers"].([]any),
			map[string]any{"file": "docs/x/mutants.py", "kind": "data", "runner": "suite",
				"sha256": fileSHA(t, filepath.Join(named, "docs/x/mutants.py"))},
			map[string]any{"file": "scripts/run-mutations.sh", "kind": "data", "runner": "suite",
				"sha256": fileSHA(t, filepath.Join(named, "scripts/run-mutations.sh"))},
			map[string]any{"file": "tests/scripts/test_mutants_rm.py", "kind": "runner-mutated", "runner": "mutate-sandboxed",
				"nodes": []any{"tests/scripts/test_mutants_rm.py::test_x"}, "subjects": []any{"ops/x"},
				"sha256": strings.Repeat("0", 64)})
	})
	w.allowed(t, named, "git status") // the registry parses: the refusals below are the name rules
	w.refused(t, named, "python3 docs/x/mutants.py", "bash scripts/run-mutations.sh", "rx python3 tests/scripts/test_mutants_rm.py")

	// The stated limit: a registry weakened in EVERY copy read is not caught. The guard is a
	// heuristic over a mutable registry, not enforcement; CI's mutant-consumers-check is the backstop.
	alone := newRegWorld(t)
	weak := alone.worktree(t, filepath.Join(alone.tmp, "weak"), drop("ops/ci/test-apply-prod-alertmanager.sh"))
	alone.worktree(t, alone.canonical, drop("ops/ci/test-apply-prod-alertmanager.sh"))
	alone.allowed(t, weak, exactIncident)
}

// A registry that cannot be read refuses every script execution; commands that run no script pass.
func TestGuardRegistryBroken(t *testing.T) {
	t.Parallel()
	w := newRegWorld(t)
	original, err := os.ReadFile(filepath.Join("testdata", "registry", "mutant-consumers.json"))
	require.NoError(t, err)
	edits := map[string]func(map[string]any){
		"version 2":                 func(r map[string]any) { r["version"] = 2 },
		"no consumers":              func(r map[string]any) { r["consumers"] = []any{} },
		"no suites":                 func(r map[string]any) { r["suites"] = map[string]any{} },
		"unknown kind":              func(r map[string]any) { consumers(r)[0]["kind"] = "future-kind" },
		"runner-mutated bad runner": func(r map[string]any) { last(r)["runner"] = "suite" },
		"runner-mutated bad node":   func(r map[string]any) { last(r)["nodes"] = []any{"other.py::test_x"} },
		"runner-mutated dup node": func(r map[string]any) {
			n := last(r)["nodes"].([]any)[0]
			last(r)["nodes"] = []any{n, n}
		},
		"runner-mutated abs subject": func(r map[string]any) { last(r)["subjects"] = []any{"/etc"} },
		"runner-mutated no sha":      func(r map[string]any) { delete(last(r), "sha256") },
		"suite missing":              func(r map[string]any) { delete(r["suites"].(map[string]any), "alertmanager-apply") },
		"escaping path":              func(r map[string]any) { consumers(r)[0]["file"] = "../x.sh" },
		"repeated file":              func(r map[string]any) { r["consumers"] = append(r["consumers"].([]any), consumers(r)[0]) },
		"data without sha": func(r map[string]any) {
			for _, c := range consumers(r) {
				if c["kind"] == "data" {
					delete(c, "sha256")
				}
			}
		},
	}
	raws := map[string]string{
		"not json":      "{ not json",
		"empty":         "",
		"duplicate key": strings.Replace(string(original), `"version": 1,`, `"version": 1, "version": 1,`, 1),
	}
	// Every broken root is judged in one batch: per root, four script executions are refused, the
	// unregistered script's refusal names the unreadable registry, and three non-script commands pass.
	type want struct {
		name, cmd string
		code      int
		contains  string
	}
	var wants []want
	var cases []judgeCase
	add := func(name, root string) {
		for _, c := range []string{exactIncident, "bash ops/ci/test-unregistered.sh", "rx python3 x.py", "./run.sh"} {
			wants = append(wants, want{name, c, 2, "Refused"})
			cases = append(cases, judgeCase{c, root})
		}
		wants = append(wants, want{name, "bash ops/ci/test-unregistered.sh", 2, "cannot be read"})
		cases = append(cases, judgeCase{"bash ops/ci/test-unregistered.sh", root})
		for _, c := range []string{"git status", "cat ops/ci/mutant-consumers.json", "git restore ops/ci/mutant-consumers.json"} {
			wants = append(wants, want{name, c, 0, ""})
			cases = append(cases, judgeCase{c, root})
		}
	}
	for name, edit := range edits {
		add(name, w.worktree(t, filepath.Join(w.tmp, "broken-edit", strings.ReplaceAll(name, " ", "-")), edit))
	}
	for name, text := range raws {
		root := w.worktree(t, filepath.Join(w.tmp, "broken-raw", strings.ReplaceAll(name, " ", "-")), nil)
		require.NoError(t, os.WriteFile(filepath.Join(root, "ops/ci/mutant-consumers.json"), []byte(text), 0o644))
		add(name, root)
	}
	missing := w.worktree(t, filepath.Join(w.tmp, "broken-missing"), nil)
	require.NoError(t, os.Remove(filepath.Join(missing, "ops/ci/mutant-consumers.json")))
	add("missing with the machinery present", missing)
	require.Len(t, wants, 8*(len(edits)+len(raws)+1))
	for i, v := range w.judgeAll(t, cases) {
		assert.Equal(t, wants[i].code, v.Code, "%s: %s (%s)", wants[i].name, wants[i].cmd, v.Stderr)
		if wants[i].code == 0 {
			assert.Empty(t, v.Stderr, "%s: %s", wants[i].name, wants[i].cmd)
		} else {
			assert.Contains(t, v.Stderr, wants[i].contains, "%s: %s", wants[i].name, wants[i].cmd)
		}
	}

	// TXE-9233's valid runner-mutated entry is in every fixture registry: it breaks nothing.
	w.allowed(t, w.wt, "bash ops/ci/test-unregistered.sh", "rx bash ops/ci/test-validate-cronjob-timezone.sh")
}

func last(reg map[string]any) map[string]any {
	cs := consumers(reg)
	for i := len(cs) - 1; i >= 0; i-- {
		if cs[i]["kind"] == "runner-mutated" {
			return cs[i]
		}
	}
	panic("the fixture has no runner-mutated entry")
}

// Inside a txe worktree the guard is never laxer than before: every case the pinned guard's tables
// refuse is still refused there.
func TestGuardRegistryNeverLaxerInsideTxe(t *testing.T) {
	t.Parallel()
	w := newRegWorld(t)
	for _, table := range [][]string{guardRefused, dataWordsRefused} {
		w.refused(t, w.wt, table...)
	}
}
