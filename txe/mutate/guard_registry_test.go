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
//   calls its main() once per case, with sys.stdin set to that case's JSON (a str) and stderr
//   captured. REG is reset before each call and main() rebuilds it from the case's cwd and the
//   process's HOME (the world's). The verdict and message are main()'s.
// What the in-process cases do NOT exercise, so they are not identical evidence for the hook path
// (independent review, 2026-12-01): `__main__` and sys.exit's mapping of main()'s return to the
// exit status; decoding stdin bytes under LC_ALL=C (every case here is ASCII); a fresh module per
// case (the parse caches _read_only_cache and _view_cache persist across a batch, keyed by code
// text); the process's own cwd (the package directory, not the case's: main() reads the input's
// cwd, and its os.getcwd() fallback for input without one is tested nowhere); process termination.
// TestGuardRegistryHookProcess covers the hook path end to end only for four hook invocations in
// three worlds: the exact refusal, one allowed wrapper form, and a broken registry's refusal and
// its allowed `git status`.

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"syscall"
	"testing"
	"time"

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
			// An internal error or a deadline also refuses; neither is the intended refusal.
			assert.NotContains(t, v.Stderr, "could not read this command", cmds[i])
			assert.NotContains(t, v.Stderr, "did not judge this command in time", cmds[i])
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
		// root's ruling D3, shell side: builtins that assign what they name, with or without `=`
		"export MUTATE_SANDBOXED",
		"declare -x MUTATE_SANDBOXED",
		"typeset MUTATE_SANDBOXED=1",
		"readonly MUTATE_SANDBOXED=1",
		"local MUTATE_SANDBOXED=1",
		"read MUTATE_SANDBOXED <<< 1",
		"getopts ab MUTATE_SANDBOXED",
		"mapfile MUTATE_SANDBOXED < /dev/null",
		"printf -v MUTATE_SANDBOXED %s 1",
		"builtin export MUTATE_SANDBOXED=1",
		"declare -n ref=MUTATE_SANDBOXED",
		": ${MUTATE_SANDBOXED:=1}",
		`echo "${MUTATE_SANDBOXED=1}"`,
		"bash -c ': ${MUTATE_SANDBOXED:=1}; pytest x.py'",
		// D3, interpreter side: code that names it, or is handed its name, unless cleared read-only
		`python3 -c 'import os, subprocess; os.environ.__setitem__("MUTATE_SANDBOXED", "1"); subprocess.run(["pytest"])'`,
		`python3 -c 'import os, sys; os.environ[sys.argv[1]] = "1"' MUTATE_SANDBOXED`,
		`F=MUTATE_SANDBOXED python3 -c 'import os; os.environ[os.environ["F"]] = "1"'`,
	}
	// Known false positives under D3, accepted by root: refused although they only print or read.
	knownFalsePositives := []string{
		`node -e 'console.log("MUTATE_SANDBOXED=1")'`,
		`python3 -c 'print("MUTATE_SANDBOXED=1")'`,
		`python3 -I -c 'import os; print(os.environ.get("MUTATE_SANDBOXED"))'`,
	}
	set = append(set,
		`echo "x'y" ${MUTATE_SANDBOXED:=1}`,              // a ' inside double quotes is not a quote
		"echo x # it's\n: ${MUTATE_SANDBOXED:=1}",        // an apostrophe in a comment
		"cat <<EOF\nit's\nEOF\n: ${MUTATE_SANDBOXED:=1}", // an apostrophe in a here-document
	)
	all := append(append([]string{}, set...), knownFalsePositives...)
	cases := make([]judgeCase, len(all))
	for i, c := range all {
		cases[i] = judgeCase{c, w.wt}
	}
	for i, v := range w.judgeAll(t, cases) {
		assert.Equal(t, 2, v.Code, all[i])
		assert.Contains(t, v.Stderr, "sets MUTATE_SANDBOXED", all[i])
	}
	// Inert reads, quotes and messages stay allowed.
	w.allowed(t, w.wt,
		"echo MUTATE_SANDBOXED is set only by the runner",
		"echo 'export MUTATE_SANDBOXED=1'",
		`printf '%s\n' "MUTATE_SANDBOXED=1"`,
		"grep -rn 'MUTATE_SANDBOXED=' conftest.py",
		"git commit -m 'never set MUTATE_SANDBOXED=1 by hand'",
		"orca orchestration send --body 'MUTATE_SANDBOXED=1 is refused'",
		`gh pr comment 1 --body "export MUTATE_SANDBOXED=1"`,
		`python3 -I -c 'import sys; print("MUTATE_SANDBOXED")'`,
		`python3 -I -c 'import json; print(json.dumps({"MUTATE_SANDBOXED": 0}))'`,
		"cat > notes.md <<'EOF'\nexport MUTATE_SANDBOXED=1\nEOF",
		"unset MUTATE_SANDBOXED",
		`bash -c 'printf "%s\n" "$MUTATE_SANDBOXED"'`,
		// Text the shell does not expand assigns nothing (root's ruling: inert shell quotes and
		// messages stay allowed; review 4 P2-5). Expansions are read from the parser's spans.
		`echo '${MUTATE_SANDBOXED:=1}'`,
		`git commit -m 'Document ${MUTATE_SANDBOXED:=1}'`,
		"cat <<'EOF'\n${MUTATE_SANDBOXED:=1}\nEOF",
		`echo '(( MUTATE_SANDBOXED ))'`,
		"[ $MUTATE_SANDBOXED = 1 ] && echo sandboxed",
		"MSG=MUTATE_SANDBOXED=1 true",
		"echo x # (( MUTATE_SANDBOXED = 1 ))",
	)
	// An arithmetic body that expands a variable naming the flag assigns it.
	w.refused(t, w.wt, "V=MUTATE_SANDBOXED; (( $V = 1 ))", "V=MUTATE_SANDBOXED; (( ${V} += 1 ))")
	// PRE-EXISTING, not TXE-9350 (CI on 0aea2a651): the pinned reader also reads an arithmetic body
	// as commands, so a body that STARTS with a word like MUTATE_SANDBOXED makes it a "program", and
	// the name rule (`mutate` as a word) refuses it, as the old guard 1adefcb13 did.
	for _, c := range []string{"(( MUTATE_SANDBOXED == 1 )) && echo sandboxed", `echo "$(( ++MUTATE_SANDBOXED_COUNT ))"`} {
		code, stderr := w.judge(t, c, w.wt)
		assert.Equal(t, 2, code, c)
		assert.Contains(t, stderr, "this runs a mutation test outside the sandboxed runner", c)
	}
}

// One regression per P1 of the independent review of 2b75447df (review/codex-review-1.md), each
// with the review's own failing input.
func TestGuardRegistryReviewP1(t *testing.T) {
	t.Parallel()
	w := newRegWorld(t)
	run := " --diagnostic --tree . --image " + testImage + " -- "
	t.Run("P1-1 a launcher's command is judged as a command, not as file names", func(t *testing.T) {
		w.refused(t, w.wt,
			`./mutate-sandboxed -- bash -c 'bash ops/ci/test-apply-prod-alertmanager.sh; :'`,
			`/tmp/x/mutate-sandboxed bash -c 'bash ops/ci/test-apply-prod-alertmanager.sh'`,
			wrapperPath+` -- bash -c 'bash ops/ci/test-apply-prod-alertmanager.sh; :'`, // the wrapper, not in run form
			"./mutate-sandboxed python3 -I ops/ci/mutant_sandbox.py --suite alertmanager-apply",
		)
		w.allowed(t, w.wt, wrapperPath+run+`bash -c 'bash ops/ci/test-apply-prod-alertmanager.sh; :'`)
	})
	t.Run("P1-2 ssh options with values, on both sides of the host", func(t *testing.T) {
		w.refused(t, w.wt,
			"ssh -P review remote-dev bash ops/ci/test-apply-prod-alertmanager.sh",
			"ssh remote-dev -p 22 bash ops/ci/test-apply-prod-alertmanager.sh",
			"ssh -o BatchMode=yes remote-dev -- bash ops/ci/test-apply-prod-alertmanager.sh",
		)
		w.allowed(t, w.wt, "ssh -P review remote-dev uptime")
	})
	t.Run("P1-3 a data exemption verifies the file actually run", func(t *testing.T) {
		dir := filepath.Join(w.tmp, "copies")
		require.NoError(t, os.MkdirAll(dir, 0o755))
		src, err := os.ReadFile(filepath.Join(w.wt, "ops/ci/test-validate-cronjob-timezone.sh"))
		require.NoError(t, err)
		same := filepath.Join(dir, "same", "test-validate-cronjob-timezone.sh")
		edited := filepath.Join(dir, "edited", "test-validate-cronjob-timezone.sh")
		require.NoError(t, os.MkdirAll(filepath.Dir(same), 0o755))
		require.NoError(t, os.MkdirAll(filepath.Dir(edited), 0o755))
		require.NoError(t, os.WriteFile(same, src, 0o755))
		require.NoError(t, os.WriteFile(edited, append(src, []byte("# edited\n")...), 0o755))
		// A copy elsewhere, edited or byte-identical, is not the registered file: it runs beside
		// other files, so the classification does not carry to it.
		for _, c := range []string{"bash " + edited, "bash " + same} {
			code, stderr := w.judge(t, c, w.wt)
			assert.Equal(t, 2, code, c)
			assert.Contains(t, stderr, "classification is UNVERIFIED", c)
			assert.Contains(t, stderr, "is not a registered data consumer's own file", c)
		}
		w.refused(t, w.wt,
			"ssh remote-dev bash ops/ci/test-validate-cronjob-timezone.sh",  // a remote file: unverifiable
			"git show HEAD:ops/ci/test-validate-cronjob-timezone.sh | bash", // a revision: unverifiable
		)
		w.allowed(t, w.wt, "bash ops/ci/test-validate-cronjob-timezone.sh",
			"bash "+filepath.Join(w.wt, "ops/ci/test-validate-cronjob-timezone.sh"))
	})
	t.Run("security review of 81b31786e: a directory change, and the union of pins", func(t *testing.T) {
		// After a cd, a relative path names another directory's file: unverifiable.
		other := filepath.Join(w.tmp, "elsewhere")
		w.tripwire(t, other, "ops/ci/test-validate-cronjob-timezone.sh")
		code, stderr := w.judge(t, "cd "+other+" && bash ops/ci/test-validate-cronjob-timezone.sh", w.wt)
		assert.Equal(t, 2, code)
		assert.Contains(t, stderr, "changes directory before it")
		w.refused(t, w.wt, "pushd "+other+"; bash ops/ci/test-validate-cronjob-timezone.sh",
			"env -C "+other+" bash ops/ci/test-validate-cronjob-timezone.sh")
		// A branch that edits a data file and re-pins it in its own registry still has the canonical
		// clone's older pin read too: every registry read must accept the bytes.
		repinned := filepath.Join(w.tmp, "repinned")
		w.worktree(t, repinned, func(reg map[string]any) {
			p := filepath.Join(repinned, "ops/ci/test-validate-cronjob-timezone.sh")
			require.NoError(t, os.WriteFile(p, []byte("#!/bin/sh\n# changed and re-pinned\n"), 0o755))
			for _, c := range consumers(reg) {
				if c["file"] == "ops/ci/test-validate-cronjob-timezone.sh" {
					c["sha256"] = fileSHA(t, p)
				}
			}
		})
		code, stderr = w.judge(t, "bash ops/ci/test-validate-cronjob-timezone.sh", repinned)
		assert.Equal(t, 2, code)
		assert.Contains(t, stderr, "which not every registry read pins")
	})
	t.Run("P1-4 symlinks resolve, and no word is skipped", func(t *testing.T) {
		target := filepath.Join(w.wt, "ops/ci/test-apply-prod-alertmanager.sh")
		require.NoError(t, os.Symlink(target, filepath.Join(w.other, "renamed-link.sh")))
		require.NoError(t, os.Symlink(target, filepath.Join(w.other, "runme")))
		for _, c := range []string{"bash renamed-link.sh", "bash ./renamed-link.sh", "bash runme",
			"bash " + filepath.Join(w.other, "renamed-link.sh")} {
			code, stderr := w.judge(t, c, w.other)
			assert.Equal(t, 2, code, c)
			assert.Contains(t, stderr, "suite alertmanager-apply", c)
		}
		var noise []string
		for i := range 400 {
			noise = append(noise, "a/b"+strings.Repeat("x", i%7)+"/"+string(rune('a'+i%26)))
		}
		long := "true " + strings.Join(noise, " ")
		w.allowed(t, w.other, long)
		code, stderr := w.judge(t, long+"; bash "+target, w.other)
		assert.Equal(t, 2, code, "a consumer after 400 path words")
		assert.Contains(t, stderr, "suite alertmanager-apply")
	})
	t.Run("P1-5 a mapping write of the trust bit", func(t *testing.T) {
		code, stderr := w.judge(t, `python3 -c 'import os, subprocess; os.environ.__setitem__("MUTATE_SANDBOXED", "1"); subprocess.run(["pytest"])'`, w.wt)
		assert.Equal(t, 2, code)
		assert.Contains(t, stderr, "sets MUTATE_SANDBOXED")
	})
	t.Run("P1-6 a broken registry fails closed by position, not suffix", func(t *testing.T) {
		broken := w.worktree(t, filepath.Join(w.tmp, "p1-6"), nil)
		require.NoError(t, os.WriteFile(filepath.Join(broken, "ops/ci/mutant-consumers.json"), []byte("{"), 0o644))
		w.tripwire(t, broken, "ops/ci/check")
		w.tripwire(t, broken, "check")
		w.refused(t, broken, "bash ops/ci/check", "source ops/ci/check", "source check", "bash check",
			". ./check", "./ops/ci/check", "cat ops/ci/check | bash", "bash < ops/ci/check")
		w.allowed(t, broken, "git status", "ls ops/ci", "cat ops/ci/check")
	})
	t.Run("P1-7 a Python module path names its registered file", func(t *testing.T) {
		w.refused(t, w.wt,
			`python3 -c 'import runpy; runpy.run_module("tests.scripts.test_prod_release", run_name="__main__")'`,
			"python3 -m tests.scripts.test_prod_release",
			`python3 -c 'import tests.scripts.test_prod_release'`,
			"rx python3 -m tests.scripts.test_hivelocity_pgcopy_stop_seams",
		)
		w.allowed(t, w.wt, "python3 -m pytest tests/scripts/test_prod_release.py")
	})
	// The independent review of 81b31786e (review/codex-review-2.md), one regression each.
	t.Run("R2-1 a reserved name that is a symlink to a consumer", func(t *testing.T) {
		target := filepath.Join(w.wt, "ops/ci/test-apply-prod-alertmanager.sh")
		dir := filepath.Join(w.tmp, "reserved")
		require.NoError(t, os.MkdirAll(dir, 0o755))
		require.NoError(t, os.Symlink(target, filepath.Join(dir, "guard-hook.py")))
		require.NoError(t, os.Symlink(target, filepath.Join(dir, "mutate-sandboxed")))
		w.refused(t, w.other,
			"bash "+filepath.Join(dir, "guard-hook.py"),
			filepath.Join(dir, "mutate-sandboxed"),
			"bash "+filepath.Join(dir, "mutate-sandboxed"),
		)
	})
	t.Run("R2-2 `..` after a symlink is resolved as the kernel does", func(t *testing.T) {
		// ops/ci/jump -> <elsewhere>/sub, so ops/ci/jump/../x is <elsewhere>/x, not ops/ci/x.
		elsewhere := filepath.Join(w.tmp, "jump-target")
		require.NoError(t, os.MkdirAll(filepath.Join(elsewhere, "sub"), 0o755))
		w.tripwire(t, elsewhere, "test-validate-cronjob-timezone.sh")
		require.NoError(t, os.Symlink(filepath.Join(elsewhere, "sub"), filepath.Join(w.wt, "ops/ci/jump")))
		code, stderr := w.judge(t, "bash ops/ci/jump/../test-validate-cronjob-timezone.sh", w.wt)
		assert.Equal(t, 2, code)
		assert.Contains(t, stderr, "is not a registered data consumer's own file")
	})
	t.Run("R2-3 rx runs on another host: its data files are unverifiable", func(t *testing.T) {
		code, stderr := w.judge(t, "rx -n bash "+filepath.Join(w.wt, "ops/ci/test-validate-cronjob-timezone.sh"), w.wt)
		assert.Equal(t, 2, code)
		assert.Contains(t, stderr, "not a local file this check can read")
		w.refused(t, w.wt, "rx bash ops/ci/test-validate-cronjob-timezone.sh",
			"rx 'bash ops/ci/test-validate-orphan-gc-args.sh'")
	})
	t.Run("R2-4 a broken registry: process substitution and python -m", func(t *testing.T) {
		broken := w.worktree(t, filepath.Join(w.tmp, "r2-4"), nil)
		require.NoError(t, os.WriteFile(filepath.Join(broken, "ops/ci/mutant-consumers.json"), []byte("{"), 0o644))
		w.tripwire(t, broken, "ops/ci/check")
		w.refused(t, broken, "bash <(cat ops/ci/check)", "bash < <(cat ops/ci/check)",
			"python3 -m tests.scripts.check", "python3 -c 'import tests.scripts.check'")
		w.allowed(t, broken, "git status", "cat ops/ci/check")
	})
	t.Run("R2-8 a printed module name is data; an imported one is not", func(t *testing.T) {
		w.allowed(t, w.wt, `python3 -c 'import json; print("tests.scripts.test_prod_release")'`)
		w.refused(t, w.wt, `python3 -c 'from tests.scripts import test_prod_release'`,
			"python3 -c 'import os\nimport tests.scripts.test_prod_release as t'")
	})
	// The automated security review of 98fdeaec8, one regression each.
	t.Run("S3 a directory change inside bash -c, and an import anywhere", func(t *testing.T) {
		other := filepath.Join(w.tmp, "elsewhere-s3")
		w.tripwire(t, other, "ops/ci/test-validate-cronjob-timezone.sh")
		w.refused(t, w.wt,
			"bash -c 'cd "+other+" && bash ops/ci/test-validate-cronjob-timezone.sh'",
			`bash -c "cd `+other+`; bash ops/ci/test-validate-cronjob-timezone.sh"`,
			"eval 'cd "+other+"'; bash ops/ci/test-validate-cronjob-timezone.sh",
		)
		w.refused(t, w.wt,
			"python3 -c 'try: import tests.scripts.test_prod_release\nexcept Exception: pass'",
			"python3 -c 'if 1: import tests.scripts.test_prod_release'",
			"python3 -c 'def f():\n    from tests.scripts import test_prod_release\nf()'",
		)
	})
	// The independent review of 98fdeaec8 (review/codex-review-3.md), one regression each.
	t.Run("R3-1 a wrapper-, rx- or ssh-named symlink to a consumer", func(t *testing.T) {
		target := filepath.Join(w.wt, "ops/ci/test-apply-prod-alertmanager.sh")
		dir := filepath.Join(w.tmp, "wrapper-names")
		require.NoError(t, os.MkdirAll(dir, 0o755))
		for _, n := range []string{"env", "rx", "ssh", "timeout"} {
			require.NoError(t, os.Symlink(target, filepath.Join(dir, n)))
		}
		w.refused(t, w.other, filepath.Join(dir, "env"), filepath.Join(dir, "rx"),
			filepath.Join(dir, "ssh")+" host", filepath.Join(dir, "timeout")+" 5")
	})
	t.Run("R3-2 a quoted cd, and env -C, are directory changes", func(t *testing.T) {
		other := filepath.Join(w.tmp, "elsewhere-r3")
		w.tripwire(t, other, "ops/ci/test-validate-cronjob-timezone.sh")
		for _, c := range []string{
			"'cd' " + other + " && bash ops/ci/test-validate-cronjob-timezone.sh",
			`"cd" ` + other + "; bash ops/ci/test-validate-cronjob-timezone.sh",
			"env '-C' " + other + " bash ops/ci/test-validate-cronjob-timezone.sh",
		} {
			code, stderr := w.judge(t, c, w.wt)
			assert.Equal(t, 2, code, c)
			assert.Contains(t, stderr, "changes directory before it", c)
		}
	})
	t.Run("R3-3 a one-line conditional import", func(t *testing.T) {
		w.refused(t, w.wt, "python3 -c 'if True: import tests.scripts.test_prod_release'")
	})
	t.Run("R3-4 a broken registry: every preload position fails closed", func(t *testing.T) {
		broken := w.worktree(t, filepath.Join(w.tmp, "r3-4"), nil)
		require.NoError(t, os.WriteFile(filepath.Join(broken, "ops/ci/mutant-consumers.json"), []byte("{"), 0o644))
		w.tripwire(t, broken, "check")
		w.refused(t, broken,
			"node --require ./check -e ''", "node -r ./check -e ''", "node --import=./check -e ''",
			"node -r./check -e ''", // the attached short form (review 4)
			"ruby -r ./check -e ''", "perl -Mcheck -e 1",
			"python3 -W ignore::tests.scripts.check.W -c 'print(1)'",
		)
		w.allowed(t, broken, "git status")
	})
	t.Run("R3-6 inert shell data naming the trust bit", func(t *testing.T) {
		w.allowed(t, w.wt, "printf -v message '%s' MUTATE_SANDBOXED", `echo \${MUTATE_SANDBOXED:=1}`,
			"read -p MUTATE_SANDBOXED answer < /dev/null")
		w.refused(t, w.wt, `echo \\${MUTATE_SANDBOXED:=1}`, "read -a MUTATE_SANDBOXED < /dev/null",
			"printf -vMUTATE_SANDBOXED %s 1", `V=MUTATE_SANDBOXED; export "$V"`)
	})
	// The automated security review of 794554551, one regression each.
	t.Run("S4 order, escapes and quotes cannot hide a directory change", func(t *testing.T) {
		other := filepath.Join(w.tmp, "elsewhere-s4")
		w.tripwire(t, other, "ops/ci/test-validate-cronjob-timezone.sh")
		for _, c := range []string{
			"for i in 1 2; do bash ops/ci/test-validate-cronjob-timezone.sh; cd " + other + "; done",
			`c\d ` + other + " && bash ops/ci/test-validate-cronjob-timezone.sh",
			"c''d " + other + " && bash ops/ci/test-validate-cronjob-timezone.sh",
			"$'\\x63d' " + other + " && bash ops/ci/test-validate-cronjob-timezone.sh",
			"X=cd; $X " + other + " && bash ops/ci/test-validate-cronjob-timezone.sh",
		} {
			code, stderr := w.judge(t, c, w.wt)
			assert.Equal(t, 2, code, c)
			assert.Contains(t, stderr, "changes directory before it", c)
		}
	})
	t.Run("S4 a coding declaration hides imports", func(t *testing.T) {
		w.refused(t, w.wt, "python3 - <<'EOF'\n# -*- coding: utf-7 -*-\nprint(1)\nEOF")
	})
	t.Run("S4 arithmetic, subscripts and declare -i assign the trust bit", func(t *testing.T) {
		for _, c := range []string{
			"(( MUTATE_SANDBOXED = 1 ))", ": $(( MUTATE_SANDBOXED=1 ))", "let MUTATE_SANDBOXED=1",
			"MUTATE_SANDBOXED[0]=1", "a[MUTATE_SANDBOXED=1]=x", ": ${MUTATE_SANDBOXED[0]:=1}",
			"declare -i x='1 + (MUTATE_SANDBOXED=1)'", "MUTATE_\\\nSANDBOXED=1 pytest x.py",
			"(( MUTATE_SANDBOXED += 1 ))",
		} {
			code, stderr := w.judge(t, c, w.wt)
			assert.Equal(t, 2, code, c)
			assert.Contains(t, stderr, "sets MUTATE_SANDBOXED", c)
		}
		w.allowed(t, w.wt, `[[ "$MUTATE_SANDBOXED" == 1 ]] && echo sandboxed`, `[ "$MUTATE_SANDBOXED" = 1 ]`)
	})
	// The automated security reviews of e635bdaa5, and ordinary generated quoting (root's scope
	// ruling: `'\''` and tool-generated $'...' are in scope), one regression each.
	t.Run("S5 generated quoting names the consumer it runs", func(t *testing.T) {
		w.refused(t, w.wt,
			`bash -c 'cd . && bash '\''ops/ci/test-apply-prod-alertmanager.sh'\'''`,
			`bash -c $'bash ops/ci/test-apply-prod-alertmanager.sh\n'`,
			`bash -c $'bash ops/ci/test-apply-prod-alertmanager\x2esh'`,
			`rx $'bash ops/ci/test-apply-prod-alertmanager.sh\n'`,
		)
	})
	t.Run("S5 backticks and eval undo an escape; mapfile's callback is code", func(t *testing.T) {
		for _, c := range []string{
			"echo `echo \\${MUTATE_SANDBOXED:=1}`",
			"eval echo \\${MUTATE_SANDBOXED:=1}",
			"mapfile -C 'MUTATE_SANDBOXED=1; :' -c 1 lines < /dev/null",
			"read -a \"$V\" < /dev/null",
			"read 'a[MUTATE_SANDBOXED=1]' < /dev/null",
			"a[MUTATE_SANDBOXED++]=x",
			"(( (a) + MUTATE_SANDBOXED=1 ))",
		} {
			code, stderr := w.judge(t, "V=MUTATE_SANDBOXED; "+c, w.wt)
			assert.Equal(t, 2, code, c)
			assert.Contains(t, stderr, "sets MUTATE_SANDBOXED", c)
		}
		w.refused(t, w.wt, "mapfile -C 'bash ops/ci/test-apply-prod-alertmanager.sh' -c 1 lines < /dev/null")
	})
	t.Run("S5 a clustered env -iC, and $\"cd\", are directory changes", func(t *testing.T) {
		other := filepath.Join(w.tmp, "elsewhere-s5")
		w.tripwire(t, other, "ops/ci/test-validate-cronjob-timezone.sh")
		for _, c := range []string{
			"env -iC " + other + " bash ops/ci/test-validate-cronjob-timezone.sh",
			`$"cd" ` + other + " && bash ops/ci/test-validate-cronjob-timezone.sh",
		} {
			code, stderr := w.judge(t, c, w.wt)
			assert.Equal(t, 2, code, c)
			assert.Contains(t, stderr, "changes directory before it", c)
		}
		// The command env runs is still judged past a clustered value option.
		w.refused(t, w.wt, "env -iC "+other+" bash ops/ci/test-apply-prod-alertmanager.sh")
	})
	// The independent review of e635bdaa5 (review/codex-review-4.md), one regression each.
	t.Run("R4-1 ssh forwards a program on stdin", func(t *testing.T) {
		w.refused(t, w.wt,
			"ssh remote-dev bash -s < ops/ci/test-apply-prod-alertmanager.sh",
			"cat ops/ci/test-apply-prod-alertmanager.sh | ssh remote-dev bash",
			"ssh remote-dev < ops/ci/test-apply-prod-alertmanager.sh",
		)
		w.allowed(t, w.wt,
			"ssh -n remote-dev uptime < ops/ci/test-apply-prod-alertmanager.sh",
			"ssh remote-dev 'cat > /tmp/copy.sh' < ops/ci/test-apply-prod-alertmanager.sh",
		)
	})
	t.Run("R4-2 a quoted path with spaces finds its registry", func(t *testing.T) {
		dir := filepath.Join(w.tmp, "review links")
		require.NoError(t, os.MkdirAll(dir, 0o755))
		require.NoError(t, os.Symlink(filepath.Join(w.wt, "ops/ci/test-apply-prod-alertmanager.sh"), filepath.Join(dir, "runme")))
		code, stderr := w.judge(t, "bash '"+filepath.Join(dir, "runme")+"'", w.other)
		assert.Equal(t, 2, code)
		assert.Contains(t, stderr, "suite alertmanager-apply")
	})
	t.Run("R4-3 runners that change directory", func(t *testing.T) {
		other := filepath.Join(w.tmp, "elsewhere-r4")
		w.tripwire(t, other, "ops/ci/test-validate-cronjob-timezone.sh")
		for _, c := range []string{
			"uv run --directory " + other + " bash ops/ci/test-validate-cronjob-timezone.sh",
			"find " + other + " -maxdepth 0 -execdir bash ops/ci/test-validate-cronjob-timezone.sh \\;",
		} {
			code, stderr := w.judge(t, c, w.wt)
			assert.Equal(t, 2, code, c)
			assert.Contains(t, stderr, "changes directory before it", c)
		}
	})
	// The independent review of 7edfd27e7 (review/codex-review-5.md), one regression each.
	t.Run("R5-1 ssh stdin read by an interpreter with option values, in its own language", func(t *testing.T) {
		w.refused(t, w.wt,
			"ssh remote-dev python3 -W ignore - < tests/scripts/test_prod_release.py",
			"ssh remote-dev python3 - <<'PY'\nimport tests.scripts.test_prod_release\nPY",
			"ssh remote-dev bash -o errexit < ops/ci/test-apply-prod-alertmanager.sh",
		)
		w.allowed(t, w.wt, "ssh remote-dev python3 -W ignore tool.py < ops/ci/test-apply-prod-alertmanager.sh")
	})
	t.Run("R5-2 env's clustered -S splits its payload into the command", func(t *testing.T) {
		w.refused(t, w.wt, "env -iS 'bash ops/ci/test-merge-pr.sh --groups 12'",
			"env -iS'bash ops/ci/test-merge-pr.sh'")
		w.allowed(t, w.wt, "env -iS 'git status'")
	})
	t.Run("R5-3 a parameter's fallback text is not arithmetic", func(t *testing.T) {
		w.allowed(t, w.wt, `echo "${note:-MUTATE_SANDBOXED=1}"`, `echo "${note:+MUTATE_SANDBOXED++}"`)
		w.refused(t, w.wt, `: "${a[MUTATE_SANDBOXED=1]}"`, `echo "${x:-$((MUTATE_SANDBOXED=1))}"`)
	})
	// The automated security review of 3e7141325, one regression each.
	t.Run("S6 a substring offset is arithmetic; shell option values; long options with values", func(t *testing.T) {
		w.refused(t, w.wt, `: "${x:MUTATE_SANDBOXED=1}"`, `: "${x:0:MUTATE_SANDBOXED=1}"`,
			"ssh remote-dev bash -eo pipefail < ops/ci/test-apply-prod-alertmanager.sh",
			"ssh remote-dev bash --rcfile /dev/null < ops/ci/test-apply-prod-alertmanager.sh",
		)
		w.allowed(t, w.wt, `echo "${note-MUTATE_SANDBOXED=1}"`, `echo "${#note}"`)
	})
	// The independent review of 3e7141325 (review/codex-review-6.md), one regression each.
	t.Run("R6-1 ssh stdin read by an interpreter inside bash -c, or after a long option", func(t *testing.T) {
		w.refused(t, w.wt,
			`ssh remote-dev "bash -c 'python3 -'" < tests/scripts/test_prod_release.py`,
			`ssh remote-dev "bash -ec 'bash -s'" < ops/ci/test-apply-prod-alertmanager.sh`,
			"ssh remote-dev bash --rcfile /dev/null -s < ops/ci/test-apply-prod-alertmanager.sh",
			// options after -c, with values, before the code (security review of 82b2f2748)
			`ssh remote-dev "bash -c -o pipefail 'python3 -'" < tests/scripts/test_prod_release.py`,
		)
		w.allowed(t, w.wt, `ssh remote-dev "bash -c 'cat > /tmp/copy.sh'" < ops/ci/test-apply-prod-alertmanager.sh`)
	})
	t.Run("R6-2 a quoted or escaped expansion inside a fallback word is data", func(t *testing.T) {
		w.allowed(t, w.wt, `echo ${note:-'${MUTATE_SANDBOXED:=1}'}`, `echo "${note:-\${MUTATE_SANDBOXED:=1}}"`)
		w.refused(t, w.wt, `echo "${note:-${MUTATE_SANDBOXED:=1}}"`)
	})
	t.Run("R6-3 another variable whose name contains the flag's", func(t *testing.T) {
		// A body that starts with such a word is refused by the pre-existing name rule (see
		// TestGuardRegistrySandboxFlag); these start otherwise, so only the flag check judges them.
		w.allowed(t, w.wt, `echo "$(( NOT_MUTATE_SANDBOXED=1 ))"`, `echo "$(( x + MUTATE_SANDBOXED_COUNT++ ))"`)
		w.refused(t, w.wt, `echo "$(( MUTATE_SANDBOXED=1 ))"`)
	})
	// The independent review of 82b2f2748 (review/codex-review-7.md) and the automated review of
	// 7bd3f4f89, one regression each.
	t.Run("R7-1 ssh stdin through env -S", func(t *testing.T) {
		w.refused(t, w.wt,
			`ssh remote-dev "env -S 'python3 -'" < tests/scripts/test_prod_release.py`,
			`ssh remote-dev "env -iS 'bash -s'" < ops/ci/test-apply-prod-alertmanager.sh`,
		)
	})
	t.Run("R7-2 declare -p is a read", func(t *testing.T) {
		w.allowed(t, w.wt, "declare -p MUTATE_SANDBOXED", "typeset -p MUTATE_SANDBOXED", "export -p")
		w.refused(t, w.wt, "declare -x MUTATE_SANDBOXED")
	})
	t.Run("R7-3 a bare name found on PATH as a symlink to a consumer", func(t *testing.T) {
		bin := filepath.Join(w.tmp, "review-bin")
		require.NoError(t, os.MkdirAll(bin, 0o755))
		require.NoError(t, os.Symlink(filepath.Join(w.wt, "ops/ci/test-apply-prod-alertmanager.sh"), filepath.Join(bin, "runme")))
		code, stderr := w.judge(t, "PATH="+bin+":$PATH runme", w.wt)
		assert.Equal(t, 2, code)
		assert.Contains(t, stderr, "suite alertmanager-apply")
		w.allowed(t, w.wt, "PATH="+bin+":$PATH true")
	})
	t.Run("S7 every operand after -c is judged (-, clustered -co)", func(t *testing.T) {
		w.refused(t, w.wt,
			`ssh remote-dev "bash -c - 'python3 -'" < tests/scripts/test_prod_release.py`,
			`ssh remote-dev "bash -co pipefail 'python3 -'" < tests/scripts/test_prod_release.py`,
		)
	})
	// The independent review of 0aea2a651 (review/codex-review-8.md, the PR's first head) and the
	// automated review of it, one regression each.
	t.Run("R8-1 env PATH= decides the bare name's lookup", func(t *testing.T) {
		bin := filepath.Join(w.tmp, "review8-bin")
		require.NoError(t, os.MkdirAll(bin, 0o755))
		require.NoError(t, os.Symlink(filepath.Join(w.wt, "ops/ci/test-apply-prod-alertmanager.sh"), filepath.Join(bin, "runme")))
		code, stderr := w.judge(t, "env PATH="+bin+":$PATH runme", w.wt)
		assert.Equal(t, 2, code)
		assert.Contains(t, stderr, "suite alertmanager-apply")
	})
	t.Run("R8-2 ssh stdin through env -u NAME -S", func(t *testing.T) {
		w.refused(t, w.wt, `ssh remote-dev "env -u FOO -S 'python3 -'" < tests/scripts/test_prod_release.py`)
		// Connector P2 on a32d0ffea: a split payload that reads no program ended in an endless option
		// scan, refused only at the deadline. It is allowed, and well inside the deadline.
		start := time.Now()
		w.allowed(t, w.wt, `ssh remote-dev "env -S 'echo hello'" < /dev/null`, `ssh remote-dev "env -iS 'true'" < /dev/null`)
		assert.Less(t, time.Since(start), 5*time.Second)
	})
	t.Run("R8-3 bash -c's code is its first operand; $0 and later words are data", func(t *testing.T) {
		w.allowed(t, w.wt, `ssh remote-dev "bash -c 'cat' bash" < ops/ci/test-apply-prod-alertmanager.sh`)
		w.refused(t, w.wt,
			`ssh remote-dev "bash -c 'bash -s' cat" < ops/ci/test-apply-prod-alertmanager.sh`,
			`ssh remote-dev "bash -c -- 'python3 -'" < tests/scripts/test_prod_release.py`,
		)
	})
	t.Run("S8 export -p still assigns; declare -p with an assignment still assigns", func(t *testing.T) {
		w.refused(t, w.wt, "export -p MUTATE_SANDBOXED=1", "declare -p MUTATE_SANDBOXED=1",
			`X='MUTATE_SANDBOXED=1'; declare -p "$X"`)
	})
	t.Run("S9 code that expands its positional parameters runs them", func(t *testing.T) {
		w.refused(t, w.wt, `ssh remote-dev "bash -c '\"\$@\"' x python3 -" < tests/scripts/test_prod_release.py`)
		bin := filepath.Join(w.tmp, "s9-bin")
		require.NoError(t, os.MkdirAll(bin, 0o755))
		require.NoError(t, os.Symlink(filepath.Join(w.wt, "ops/ci/test-apply-prod-alertmanager.sh"), filepath.Join(bin, "runme")))
		w.refused(t, w.wt, "PATH="+bin+":$PATH; env PATH=/nonexistent:$PATH runme")
	})
	// The connector's review of PR 322 (head 0aea2a651), P2: a cd target with a space.
	t.Run("C1 cd into a spaced worktree path finds its registry", func(t *testing.T) {
		spaced := w.worktree(t, filepath.Join(w.tmp, "space dir", "txe"), nil)
		code, stderr := w.judge(t, "cd '"+spaced+"' && bash ops/ci/test-apply-prod-alertmanager.sh", w.other)
		assert.Equal(t, 2, code)
		assert.Contains(t, stderr, "suite alertmanager-apply")
	})
	t.Run("P2-9 a launcher name that is $0 data", func(t *testing.T) {
		w.allowed(t, w.wt, `bash -c 'printf "%s\n" "$@"' mutate-sandboxed ops/ci/test-apply-prod-alertmanager.sh`)
	})
}

// TXE-9363: the connector's P2s on PR 322 at 7667dbe15. A directory the command changes into is
// where its later relative words run from, and its worktree's registry judges them.
func TestGuardRegistryDirectoryChanges(t *testing.T) {
	t.Parallel()
	w := newRegWorld(t)
	// A differently named symlink to a registered consumer, beside it.
	require.NoError(t, os.Symlink("test-apply-prod-alertmanager.sh", filepath.Join(w.wt, "ops/ci/runme")))
	require.NoError(t, os.MkdirAll(filepath.Join(w.wt, "docs"), 0o755))
	t.Run("P2-a a relative symlink operand after a directory change", func(t *testing.T) {
		w.refused(t, w.wt,
			"bash ops/ci/runme", // no directory change: refused before TXE-9363 too
			"cd ops/ci && bash runme",
			"cd ops/ci && ./runme",
			"cd ops/ci; sh runme",
			"pushd ops/ci >/dev/null && bash runme",
			"cd ops && cd ci && bash runme",
			"cd 'ops/ci' && bash ./runme",
			"env -C ops/ci bash runme",
			"env --chdir=ops/ci ./runme",
		)
		// The directory change alone, or a read of the link, runs nothing.
		w.allowed(t, w.wt, "cd ops/ci && ls -l runme", "cd ops/ci && git status", "cd docs && ls")
	})
	t.Run("P2-c env -C into a spaced worktree path finds its registry", func(t *testing.T) {
		spaced := w.worktree(t, filepath.Join(w.tmp, "space dir", "txe"), nil)
		for _, c := range []string{
			"env -C '" + spaced + "' bash ops/ci/test-apply-prod-alertmanager.sh",
			"env -C'" + spaced + "' bash ops/ci/test-apply-prod-alertmanager.sh",
			"env --chdir '" + spaced + "' bash ops/ci/test-apply-prod-alertmanager.sh",
			"env --chdir='" + spaced + "' bash ops/ci/test-apply-prod-alertmanager.sh",
			"env -iC '" + spaced + "' bash ops/ci/test-apply-prod-alertmanager.sh",
		} {
			code, stderr := w.judge(t, c, w.other)
			assert.Equal(t, 2, code, c)
			assert.Contains(t, stderr, "suite alertmanager-apply", c)
		}
		w.allowed(t, w.other, "env -C '"+spaced+"' git status", "env -C '"+spaced+"' ls ops/ci")
	})
}

func TestGuardRegistryNotOverBlocked(t *testing.T) {
	t.Parallel()
	w := newRegWorld(t)
	w.allowed(t, w.wt,
		// data consumers whose registered file's bytes match their reviewed sha256, run here (through
		// rx or ssh their bytes are on another host and unverifiable: see TestGuardRegistryReviewP1)
		"bash ops/ci/test-validate-coversion-manifests.sh",
		"bash ops/ci/test-validate-cronjob-timezone.sh",
		"./ops/ci/test-validate-orphan-gc-args.sh",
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
	code, stderr := w.judge(t, "bash ops/ci/test-validate-cronjob-timezone.sh", w.wt)
	assert.Equal(t, 2, code)
	assert.Contains(t, stderr, "registered as data, but its classification is UNVERIFIED:")
	assert.Contains(t, stderr, "test-validate-cronjob-timezone.sh hashes to")

	require.NoError(t, os.Remove(filepath.Join(w.wt, "ops/ci/test-validate-orphan-gc-args.sh")))
	code, stderr = w.judge(t, "bash ops/ci/test-validate-orphan-gc-args.sh", w.wt)
	assert.Equal(t, 2, code)
	assert.Contains(t, stderr, "does not exist here")

	// A FIFO in a data file's place is read without blocking, and is unverified (not a regular file).
	fifo := filepath.Join(w.wt, "tests/scripts/test_go_cache_contract.py")
	require.NoError(t, os.Remove(fifo))
	require.NoError(t, syscall.Mkfifo(fifo, 0o644))
	code, stderr = w.judge(t, "python3 tests/scripts/test_go_cache_contract.py", w.wt)
	assert.Equal(t, 2, code)
	assert.Contains(t, stderr, "cannot be read")

	unreadable := filepath.Join(w.wt, "ops/ci/test-validate-coversion-manifests.sh")
	require.NoError(t, os.Chmod(unreadable, 0))
	t.Cleanup(func() { _ = os.Chmod(unreadable, 0o755) })
	if f, err := os.Open(unreadable); err == nil {
		_ = f.Close()
	} else {
		code, stderr = w.judge(t, "bash ops/ci/test-validate-coversion-manifests.sh", w.wt)
		assert.Equal(t, 2, code)
		assert.Contains(t, stderr, "cannot be read")
	}
	// Reading the stale file stays data, and pytest of a data consumer is not judged.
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
		for _, rel := range []string{"docs/x/mutant-cases.py", "scripts/run-mutations.sh", "tests/scripts/test_mutants_rm.py"} {
			w.tripwire(t, named, rel)
		}
		reg["consumers"] = append(reg["consumers"].([]any),
			map[string]any{"file": "docs/x/mutant-cases.py", "kind": "data", "runner": "suite",
				"sha256": fileSHA(t, filepath.Join(named, "docs/x/mutant-cases.py"))},
			map[string]any{"file": "scripts/run-mutations.sh", "kind": "data", "runner": "suite",
				"sha256": fileSHA(t, filepath.Join(named, "scripts/run-mutations.sh"))},
			map[string]any{"file": "tests/scripts/test_mutants_rm.py", "kind": "runner-mutated", "runner": "mutate-sandboxed",
				"nodes": []any{"tests/scripts/test_mutants_rm.py::test_x"}, "subjects": []any{"ops/x"},
				"sha256": strings.Repeat("0", 64)})
	})
	// The registry parses (an unregistered script runs, which a broken registry would refuse), so
	// each refusal below is the name rule's own, with its own message, not fail-closed.
	w.allowed(t, named, "bash ops/ci/test-unregistered.sh")
	for _, c := range []string{"python3 docs/x/mutant-cases.py", "bash scripts/run-mutations.sh", "rx python3 tests/scripts/test_mutants_rm.py"} {
		code, stderr := w.judge(t, c, named)
		assert.Equal(t, 2, code, c)
		assert.Contains(t, stderr, "this runs a mutation test outside the sandboxed runner", c)
	}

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
		"version 2":    func(r map[string]any) { r["version"] = 2 },
		"no consumers": func(r map[string]any) { r["consumers"] = []any{} },
		"no suites":    func(r map[string]any) { r["suites"] = map[string]any{} },
		"unknown kind": func(r map[string]any) { consumers(r)[0]["kind"] = "future-kind" },
		// TXE-9363 (connector P2 on PR 322): an unhashable value once raised TypeError past
		// add_root(), and main() then refused every command, `git status` included.
		"kind is an array":   func(r map[string]any) { consumers(r)[0]["kind"] = []any{} },
		"kind is an object":  func(r map[string]any) { consumers(r)[0]["kind"] = map[string]any{"code": true} },
		"runner is an array": func(r map[string]any) { consumers(r)[0]["runner"] = []any{"suite"} },
		"suite is an array": func(r map[string]any) {
			for _, c := range consumers(r) {
				if c["runner"] == "suite" {
					c["suite"] = []any{c["suite"]}
					return
				}
			}
			panic("the fixture has no suite-run consumer")
		},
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
	// A FIFO in the registry's place is read without blocking (the hook must never hang on it),
	// and an oversized registry is not read past its cap: both are unreadable, so fail closed.
	fifo := w.worktree(t, filepath.Join(w.tmp, "broken-fifo"), nil)
	reg := filepath.Join(fifo, "ops/ci/mutant-consumers.json")
	require.NoError(t, os.Remove(reg))
	require.NoError(t, syscall.Mkfifo(reg, 0o644))
	add("a FIFO registry", fifo)
	big := w.worktree(t, filepath.Join(w.tmp, "broken-big"), nil)
	require.NoError(t, os.WriteFile(filepath.Join(big, "ops/ci/mutant-consumers.json"),
		append(append([]byte(`{"version": 1, "pad": "`), bytes.Repeat([]byte("x"), 5<<20)...), []byte(`"}`)...), 0o644))
	add("an oversized registry", big)
	require.Len(t, wants, 8*(len(edits)+len(raws)+3))
	for i, v := range w.judgeAll(t, cases) {
		assert.Equal(t, wants[i].code, v.Code, "%s: %s (%s)", wants[i].name, wants[i].cmd, v.Stderr)
		if wants[i].code == 0 {
			assert.Empty(t, v.Stderr, "%s: %s", wants[i].name, wants[i].cmd)
		} else {
			assert.Contains(t, v.Stderr, wants[i].contains, "%s: %s", wants[i].name, wants[i].cmd)
		}
	}

	// TXE-9233's valid runner-mutated entry is in every fixture registry: it breaks nothing (a
	// broken registry would refuse both of these). A data file run through rx is refused instead:
	// its bytes are on another host (review 3, finding 5).
	w.allowed(t, w.wt, "bash ops/ci/test-unregistered.sh", "bash ops/ci/test-validate-cronjob-timezone.sh")
	w.refused(t, w.wt, "rx bash ops/ci/test-validate-cronjob-timezone.sh")
}

func last(reg map[string]any) map[string]any {
	for _, c := range slices.Backward(consumers(reg)) {
		if c["kind"] == "runner-mutated" {
			return c
		}
	}
	panic("the fixture has no runner-mutated entry")
}

// The guard's own deadline (review 2, finding 6): a DeadlineReached raised inside the Python
// grammar check, whose broad `except Exception` fallback once could swallow it, still refuses;
// and a judgement that finished past the deadline refuses. Neither needs a slow file system: the
// deadline is set to 0 and the grammar check is replaced, in a process of the test's own.
func TestGuardRegistryDeadline(t *testing.T) {
	t.Parallel()
	w := newRegWorld(t)
	prog := `
import contextlib, importlib.util, io, json, sys
spec = importlib.util.spec_from_file_location("guard", sys.argv[1])
g = importlib.util.module_from_spec(spec); spec.loader.exec_module(g)
def run(cmd):
    g.REG = None
    err = io.StringIO()
    sys.stdin = io.StringIO(json.dumps({"tool_name": "Bash", "tool_input": {"command": cmd}, "cwd": sys.argv[2]}))
    with contextlib.redirect_stderr(err):
        code = g.main()
    return code, err.getvalue()
def raise_deadline(code):
    raise g.DeadlineReached("injected")
g._python_reads_only = raise_deadline
code, err = run("python3 -I -c 'import json; print(1)'")
print(code, "did not judge this command in time" in err)
g._python_reads_only = lambda code: True
g.HOOK_DEADLINE_S = 0
code, err = run("git status")
print(code, "did not judge this command in time" in err)
`
	cmd := exec.Command(python(t), "-I", "-B", "-c", prog, script(t, "guard-hook.py"), w.wt)
	cmd.Env = w.env()
	out, err := cmd.CombinedOutput()
	require.NoError(t, err, string(out))
	assert.Equal(t, "2 True\n2 True\n", string(out))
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
