//go:build !windows

// Copyright (C) 2026 TXE
// SPDX-License-Identifier: GPL-3.0-or-later

package mutate_test

// TXE-9373: mention versus execute. After TXE-9350 the guard refused commands that only NAME a
// registered consumer: a `bash -n` syntax check, and Python that reads the registry. Root's ruling
// (2026-12-02): no parser-wide allowance; two exact controlled entries that provably run nothing
// (A: the parse entry, B: the registry query), each only as the WHOLE tool call; every execution
// refusal kept; the python3 -I grammar unchanged. Most cases use the TXE-9350 worlds
// (guard_registry_test.go): hook input is judged as data, and every consumer file is a tripwire
// that would leave a file if it ran. TestGuardMentionParseEntryNoExecution runs the installed
// /bin/bash, on test-owned tripwire fixtures only, to check the startup and noexec facts the parse
// entry relies on. Not covered, and stated (TXE-9375): a script operand held in a variable
// (`bash "$V"`) and an env assignment whose name is not an identifier.

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

const (
	mergePR    = "ops/ci/test-merge-pr.sh"
	inertParse = "/usr/bin/env -i /bin/bash --norc --noprofile -n -- "
	queryHook  = "~/.coding_global/hooks/mutant-run-guard"
)

// brokenWorld is a world whose worktree registry cannot be read: there the ordinary rules refuse
// any program given as a path, so a query lookalike that gets no allowance is visibly refused.
func brokenWorld(t *testing.T) *regWorld {
	t.Helper()
	w := newRegWorld(t)
	require.NoError(t, os.WriteFile(filepath.Join(w.wt, "ops/ci/mutant-consumers.json"), []byte("{ not json"), 0o644))
	return w
}

// The observed refusals (DESIGN.md §0), as hook input. Root: no retry or reroute of a refused
// command, so each verbatim text stays refused; its sanctioned replacement is separate calls.
func TestGuardMentionObservedRefusals(t *testing.T) {
	t.Parallel()
	w := newRegWorld(t)
	for _, rel := range []string{"ops/merge-pr.sh", "docs/workflow/merge-holds.md"} {
		w.tripwire(t, w.wt, rel)
	}
	// 1. TXE-9278's worker (msg_2a0b9c06b01b). The reporter abbreviated the grep pattern.
	refusal1 := "grep -c '^<<<<<<<' docs/workflow/merge-holds.md ops/merge-pr.sh ops/ci/test-merge-pr.sh; " +
		"bash -n ops/merge-pr.sh && bash -n ops/ci/test-merge-pr.sh && echo syntax-ok; " +
		"git add docs/workflow/merge-holds.md ops/merge-pr.sh ops/ci/test-merge-pr.sh && GIT_EDITOR=true git rebase --continue"
	code, stderr := w.judge(t, refusal1, w.wt)
	assert.Equal(t, 2, code)
	assert.Contains(t, stderr, "Refused (TXE-9350): this runs a registered mutant consumer outside the sandbox: "+
		"ops/ci/test-merge-pr.sh (code consumer, runner suite, suite merge-pr")
	w.allowed(t, w.wt,
		"grep -c '^<<<<<<<' docs/workflow/merge-holds.md ops/merge-pr.sh ops/ci/test-merge-pr.sh; "+
			"bash -n ops/merge-pr.sh && echo syntax-ok; "+
			"git add docs/workflow/merge-holds.md ops/merge-pr.sh ops/ci/test-merge-pr.sh && GIT_EDITOR=true git rebase --continue",
		inertParse+mergePR)

	// 2. cc3 (msg_e07f6058c6b4). The code was not kept; the reporter described json.load(sys.stdin),
	// json.dumps to a string, and a REGISTERED / not registered print for 5 paths. RECONSTRUCTED in
	// a loop shape and a comprehension shape: both stay refused (root struck the grammar change).
	show := "cd /x && git show origin/main:ops/ci/mutant-consumers.json | python3 -I -c "
	for _, code := range []string{
		`'import json,sys
txt = json.dumps(json.load(sys.stdin))
for f in ["` + mergePR + `", "ops/flux/pre-adoption-check.py"]:
    print(f, "REGISTERED" if f in txt else "not registered")'`,
		`'import json,sys; txt = json.dumps(json.load(sys.stdin)); ` +
			`[print(f, "REGISTERED" if f in txt else "not registered") for f in ["` + mergePR + `", "ops/flux/pre-adoption-check.py"]]'`,
	} {
		c, stderr := w.judge(t, show+code, w.wt)
		assert.Equal(t, 2, c, code)
		assert.Contains(t, stderr, "Refused (TXE-9350): this runs a registered mutant consumer outside the sandbox: "+mergePR, code)
	}

	// 3. The TXE-9346 worker's first refusal (cc4, msg_edc8da135d1a), verbatim: the NAME rule.
	refusal3 := `ls tests/scripts | grep -i "adoption\|merge_pr" ; ls ops/flux/tests 2>/dev/null | head; ` +
		`grep -rln "pre-adoption-check\|pre_adoption" ops/ci tests suites 2>/dev/null | head -20; python3 -c "` + "\n" +
		`import json;d=json.load(open('ops/ci/mutant-consumers.json'));print(json.dumps(d,indent=0)[:3000])"`
	code, stderr = w.judge(t, refusal3, w.wt)
	assert.Equal(t, 2, code)
	assert.Contains(t, stderr, "Refused: this runs a mutation test outside the sandboxed runner")
	// The same read in the python3 -I form was already cleared by the existing grammar (unchanged).
	w.allowed(t, w.wt, strings.Replace(refusal3, `python3 -c "`, `python3 -I -c "`, 1))

	// 3a. Its second refusal, verbatim but for the worktree path: bare `bash -n` on the suite,
	// matched in BOTH registries read (the worktree's and the canonical clone's).
	reads := `grep -n "^READ_FAILED_TAG=" ops/merge-pr.sh; sed -n 7850,7870p ops/ci/test-merge-pr.sh | grep -n "txe9252" ; ` +
		`grep -n "PART_WEIGHTS\|part_txe9252 3\|^    part_txe" ops/ci/test-merge-pr.sh | head -5; `
	code, stderr = w.judge(t, "cd "+w.wt+" && "+reads+"bash -n ops/ci/test-merge-pr.sh && echo syntax-ok", w.wt)
	assert.Equal(t, 2, code)
	assert.Contains(t, stderr, "registry "+filepath.Join(w.wt, "ops/ci/mutant-consumers.json"))
	assert.Contains(t, stderr, "registry "+filepath.Join(w.canonical, "ops/ci/mutant-consumers.json"))
	// The reporter's passing control (the reads alone), and the entry as a call of its own. The
	// entry inside the original call is not the whole call, so it gets no allowance.
	w.allowed(t, w.wt, "cd "+w.wt+" && "+reads+"echo reads-ok", inertParse+mergePR)
	w.refused(t, w.wt, "cd "+w.wt+" && "+reads+inertParse+mergePR+" && echo syntax-ok")

	// 4. This worker's own (cc7): an uncleared python3 -c read of mutant-consumers.json. With
	// -I it is still refused: its list comprehension is outside the unchanged grammar.
	read := `'import json;d=json.load(open("testdata/registry/mutant-consumers.json"));print([(c["file"],c["kind"]) for c in d["consumers"]][:40])'`
	for _, cmd := range []string{"python3 -c " + read, "python3 -I -c " + read} {
		code, stderr = w.judge(t, cmd, w.wt)
		assert.Equal(t, 2, code, cmd)
		assert.Contains(t, stderr, "Refused: this runs a mutation test outside the sandboxed runner", cmd)
	}
	// The sanctioned replacement for 2, 3 and 4.
	w.allowed(t, w.wt, queryHook+" --query -- "+mergePR+" ops/flux/pre-adoption-check.py")

	// 5. The coordinator's (cc1, msg_07698eac4168). The code was not kept; RECONSTRUCTED from the
	// reporter's description: `python3 - "<dagu worktree>"` with an unquoted here-document that reads
	// txe/mutate/guard-hook.py and runs `git show 9d755d7c:txe/mutate/guard-hook.py` through
	// subprocess. Stdin Python outside the python3 -I grammar that calls subprocess and names a path
	// with the word "mutate": the NAME rule, triggered by CODE_RUNS (`subprocess`) together with
	// MUTANT_FILE's `mutates?` matching the `mutate` path segment (review D4: keep both terms in this
	// text, or the case stops saying anything about refusal 5's class). It stays refused (C struck);
	// the comparison it wanted is a plain git read, allowed as always.
	refusal5 := `python3 - "` + w.wt + `" <<PY
import subprocess, sys
root = sys.argv[1]
work = open(root + "/txe/mutate/guard-hook.py").read()
base = subprocess.run(["git", "-C", root, "show", "9d755d7c:txe/mutate/guard-hook.py"],
                      capture_output=True, text=True).stdout
print(work == base)
PY`
	code, stderr = w.judge(t, refusal5, w.wt)
	assert.Equal(t, 2, code)
	assert.Contains(t, stderr, "Refused: this runs a mutation test outside the sandboxed runner")
	w.allowed(t, w.wt,
		"git show 9d755d7c:txe/mutate/guard-hook.py | head",
		"git diff 9d755d7c -- txe/mutate/guard-hook.py")
}

// A and B, each as the whole call, naming a consumer; and the mention forms that were already
// allowed.
func TestGuardMentionAllowed(t *testing.T) {
	t.Parallel()
	w := newRegWorld(t)
	w.allowed(t, w.wt,
		inertParse+mergePR,
		inertParse+"'"+mergePR+"'",
		"  "+inertParse+mergePR+"  ",
		inertParse+filepath.Join(w.wt, mergePR),
		inertParse+"ops/ci/test-apply-prod-alertmanager.sh",
		inertParse+"tests/scripts/test_prod_release.py",
		queryHook+" --query -- "+mergePR,
		queryHook+" --query -- "+mergePR+" ops/ci/test-apply-prod-alertmanager.sh tests/scripts/test_prod_release.py",
		queryHook+" --query --ref origin/main -- "+mergePR,
		queryHook+" --query --ref 9d755d7c8 -- "+mergePR,
		filepath.Join(w.home, ".coding_global/hooks/mutant-run-guard")+" --query -- "+mergePR,
		// already allowed before TXE-9373, kept
		"git add "+mergePR,
		"git show origin/main:"+mergePR+" | head",
		"git diff -- "+mergePR,
		"grep -n mutant "+mergePR,
		"sed -n 380,440p "+mergePR,
		"cat "+mergePR,
		"shellcheck "+mergePR,
		"echo "+mergePR,
	)
	// While the registry cannot be read: the query is what reports it, and the parse entry runs
	// nothing; executing a consumer stays refused.
	broken := brokenWorld(t)
	broken.allowed(t, broken.wt, queryHook+" --query -- "+mergePR, inertParse+mergePR)
	broken.refused(t, broken.wt, "bash "+mergePR)
}

// Every form that executes a consumer stays refused, with the registry's message.
func TestGuardMentionExecutionRefused(t *testing.T) {
	t.Parallel()
	w := newRegWorld(t)
	executing := []string{
		"bash " + mergePR, "sh " + mergePR, "zsh " + mergePR, "/bin/bash " + mergePR, "./" + mergePR,
		"python3 tests/scripts/test_prod_release.py", "python3 -I tests/scripts/test_prod_release.py",
		"rx bash " + mergePR, "rx 'bash " + mergePR + "'", "ssh remote-dev bash /work/src/x/" + mergePR,
		"bash -c 'bash " + mergePR + "'", `bash -c "bash -c 'bash ` + mergePR + `'"`,
		"source " + mergePR, ". " + mergePR, "eval 'bash " + mergePR + "'",
		"V=" + mergePR + "; $V",
		"env bash " + mergePR, "nice bash " + mergePR, "timeout 5 bash " + mergePR,
		"command bash " + mergePR, "exec bash " + mergePR, "nohup bash " + mergePR,
		"cat " + mergePR + " | bash", "bash < " + mergePR, "bash <(cat " + mergePR + ")",
		"echo $(bash " + mergePR + ")",
	}
	w.refused(t, w.wt, executing...)
	for _, c := range executing {
		_, stderr := w.judge(t, c, w.wt)
		assert.Contains(t, stderr, "Refused (TXE-9350)", c)
	}
}

// `bash -n` outside the exact controlled form, or not the whole call, stays refused: startup
// injection, options, clusters, wrappers, nesting, neighbouring and later commands, groups,
// redirections, here-strings and dynamic operands (root's list, 2026-12-02).
func TestGuardMentionParseEntryNarrow(t *testing.T) {
	t.Parallel()
	w := newRegWorld(t)
	w.refused(t, w.wt,
		// bare and near-miss forms
		"bash -n "+mergePR,
		"bash -n -- "+mergePR,
		"/bin/bash -n "+mergePR,
		"sh -n "+mergePR,
		"zsh -n "+mergePR,
		"/bin/bash --norc --noprofile -n -- "+mergePR,
		"env -i /bin/bash --norc --noprofile -n -- "+mergePR,
		"/usr/bin/env -i bash --norc --noprofile -n -- "+mergePR,
		"/usr/bin/env /bin/bash --norc --noprofile -n -- "+mergePR,
		"/usr/bin/env -i /bin/bash -n -- "+mergePR,
		"/usr/bin/env -i /bin/bash --noprofile --norc -n -- "+mergePR, // fixed order only
		"/usr/bin/env -i /bin/bash --norc --noprofile -n "+mergePR,
		"/usr/bin/env -i -- /bin/bash --norc --noprofile -n -- "+mergePR,
		inertParse+mergePR+" extra-arg",
		// startup injection
		"BASH_ENV=/tmp/x "+inertParse+mergePR,
		"/usr/bin/env -i BASH_ENV=/tmp/x /bin/bash --norc --noprofile -n -- "+mergePR,
		"/usr/bin/env -i ENV=/tmp/x /bin/bash --norc --noprofile -n -- "+mergePR,
		"/usr/bin/env -i SHELLOPTS=xtrace /bin/bash --norc --noprofile -n -- "+mergePR,
		"export BASH_ENV=/tmp/x; /usr/bin/env BASH_ENV=$BASH_ENV /bin/bash --norc --noprofile -n -- "+mergePR,
		// -c, options and clusters
		"/usr/bin/env -i /bin/bash --norc --noprofile -n -c "+mergePR,
		"/usr/bin/env -i /bin/bash --norc --noprofile -nc "+mergePR,
		"/usr/bin/env -i /bin/bash --norc --noprofile -cn "+mergePR,
		"/usr/bin/env -i /bin/bash --norc --noprofile -xn -- "+mergePR,
		"/usr/bin/env -i /bin/bash --norc --noprofile -n -x -- "+mergePR,
		"/usr/bin/env -i /bin/bash --norc --noprofile -n -i -- "+mergePR,
		"/usr/bin/env -i /bin/bash --norc --noprofile -n -o xtrace -- "+mergePR,
		"/usr/bin/env -i /bin/bash --norc --noprofile -n -O extglob -- "+mergePR,
		"/usr/bin/env -i /bin/bash --norc --noprofile --rcfile "+mergePR+" -n -- /dev/null",
		"/usr/bin/env -i /bin/bash --login --noprofile -n -- "+mergePR,
		// wrappers and nesting
		"nice "+inertParse+mergePR,
		"timeout 5 "+inertParse+mergePR,
		"command "+inertParse+mergePR,
		"exec "+inertParse+mergePR,
		"nohup "+inertParse+mergePR,
		"env "+inertParse+mergePR,
		"bash -c '"+inertParse+mergePR+"'",
		"eval '"+inertParse+mergePR+"'",
		"rx "+inertParse+mergePR,
		"ssh remote-dev "+inertParse+mergePR,
		"find . -maxdepth 0 -exec "+inertParse+mergePR+" \\;",
		// not the whole call: neighbouring commands, groups, background, comments, lines
		"git add "+mergePR+" && "+inertParse+mergePR,
		inertParse+mergePR+" && git add "+mergePR,
		inertParse+mergePR+"; echo ok",
		"true; "+inertParse+mergePR,
		"( "+inertParse+mergePR+" )",
		"{ "+inertParse+mergePR+"; }",
		inertParse+mergePR+" &",
		inertParse+mergePR+" # check",
		inertParse+mergePR+"\necho next",
		"echo $("+inertParse+mergePR+")",
		// later execution in the same call
		inertParse+mergePR+"; bash "+mergePR,
		inertParse+mergePR+" && /bin/bash "+mergePR,
		inertParse+mergePR+" || source "+mergePR,
		inertParse+mergePR+" | bash "+mergePR,
		inertParse+mergePR+" & bash "+mergePR,
		// redirections, here-strings, here-documents, descriptors, dynamic operands
		inertParse+mergePR+" <<< x",
		"/usr/bin/env -i /bin/bash --norc --noprofile -n <<< "+mergePR,
		inertParse+mergePR+" < "+mergePR,
		inertParse+mergePR+" <<EOF\nx\nEOF",
		inertParse+mergePR+" > /tmp/out",
		inertParse+"/dev/stdin < "+mergePR,
		inertParse+"<(cat "+mergePR+")",
		"B=/bin/bash; /usr/bin/env -i $B --norc --noprofile -n -- "+mergePR,
		"echo x | "+inertParse+mergePR,
		// unparseable or ambiguous: no allowance, the ordinary judgement refuses
		inertParse+"'"+mergePR,
		strings.Repeat("eval ", 30)+inertParse+mergePR,
	)
}

// B is exact too: no query word, wrapper name or neighbouring command is authorised by it.
func TestGuardMentionQueryEntryNarrow(t *testing.T) {
	t.Parallel()
	w := newRegWorld(t)
	w.refused(t, w.wt,
		queryHook+" --query -- "+mergePR+"; bash "+mergePR,
		queryHook+" --query -- "+mergePR+" && source "+mergePR,
		queryHook+" --query -- "+mergePR+" | bash",
		queryHook+" --query -- "+mergePR+" & bash "+mergePR,
		queryHook+" --query --ref \"$(bash "+mergePR+")\" -- x",
		"echo mutant-run-guard --query -- "+mergePR+"; bash "+mergePR,
		"x=--query; bash "+mergePR,
		"HOME=/tmp/x; "+queryHook+" --query -- "+mergePR+"; bash "+mergePR,
	)
	broken := brokenWorld(t)
	broken.refused(t, broken.wt,
		queryHook+" --query "+mergePR,
		queryHook+" --query -- "+mergePR+" > /tmp/out",
		queryHook+" --query --ref -x -- "+mergePR,
		queryHook+" --query --ref a:b -- "+mergePR,
		queryHook+" --query --",
		queryHook+" --query -- "+mergePR+"; true",
		"true; "+queryHook+" --query -- "+mergePR,
		"( "+queryHook+" --query -- "+mergePR+" )",
		queryHook+" --query -- "+mergePR+" &",
		"HOME=/tmp/x "+queryHook+" --query -- "+mergePR,
		// A quoted or escaped tilde does not expand: bash runs ./~/.coding_global/... in the
		// working directory, an unpinned program (connector P2 on dab7b9d5). The reader removes
		// the quotes, so the raw text decides.
		"'"+queryHook+"' --query -- "+mergePR,
		`\`+queryHook+" --query -- "+mergePR,
		`"~"`+strings.TrimPrefix(queryHook, "~")+" --query -- "+mergePR,
		`~"`+strings.TrimPrefix(queryHook, "~")+`" --query -- `+mergePR,
		"/tmp/x/.coding_global/hooks/mutant-run-guard --query -- "+mergePR,
		"timeout 5 "+queryHook+" --query -- "+mergePR,
		"bash -c '"+queryHook+" --query -- "+mergePR+"'",
	)
}

// inertParseWords reads INERT_PARSE, the words the guard allows before FILE, from guard-hook.py,
// so the execution test below runs exactly the entry the guard allows (TXE-9429).
func inertParseWords(t *testing.T) []string {
	t.Helper()
	src, err := os.ReadFile(script(t, "guard-hook.py"))
	require.NoError(t, err)
	defs := regexp.MustCompile(`(?m)^INERT_PARSE = \(([^()\n]*)\)$`).FindAllSubmatch(src, -1)
	require.Len(t, defs, 1, "guard-hook.py must define INERT_PARSE once, as a one-line tuple of string literals")
	literal := regexp.MustCompile(`^"([^"\\]*)"$`)
	var words []string
	for item := range strings.SplitSeq(strings.TrimSuffix(strings.TrimSpace(string(defs[0][1])), ","), ",") {
		m := literal.FindStringSubmatch(strings.TrimSpace(item))
		require.NotNil(t, m, "INERT_PARSE item %q is not a plain string literal", item)
		words = append(words, m[1])
	}
	require.GreaterOrEqual(t, len(words), 3, "INERT_PARSE %q is too short to be the parse entry", words)
	require.Equal(t, "--", words[len(words)-1], "INERT_PARSE %q must end with --", words)
	return words
}

// The shells this test runs, on test-owned tripwire fixtures only, never a registered consumer: in
// CI, ubuntu's bash 5 and GNU env; on the Mac, Apple's /bin/bash 3.2 (PROJECT bash-144) and BSD env,
// checked by running this test before the pin is installed. The test logs the sha256 of the
// binaries it runs and of the system startup files a control may read, so every run names them.
//
// What it shows, and no more: none of the execution tripwires below fires when the tested commands
// run. That is not a sandbox guarantee, and an execution mark that did not fire does not prove a
// file was never opened or parsed. The tripwires: the four dotfiles, BASH_ENV as a file and as a
// value holding a command substitution, ENV, an exported function, and five kinds of execution in
// the script.
//
// Every tripwire has a positive control that fires it when bash runs without the protection that
// stops it, so a fixture that could never fire cannot pass silently. A control owns its inputs:
// the binary (/bin/bash, by absolute path), argv[0], the arguments, the whole environment and the
// working directory, never the test process's. Every run must complete with the exit status it
// expects, keeping its output for the message, so a shell error or a signal never passes as
// "nothing fired". A control asserts the EXACT set of marks: on a host whose bash takes another
// startup path it fails and names what fired; a different mark never stands in (TXE-9429).
//
// Host dependency, stated, not removed: a login control reads the system profile before the owned
// dotfiles (Apple: its managed profile if present, else /etc/profile), and an interactive bash
// control reads a compiled-in system bashrc where the build defines one (Debian and ubuntu:
// /etc/bash.bashrc; Apple's bash-144 defines none). bash has no option that skips those and keeps
// the owned dotfile. The test logs their identities, a control fails if one changes the outcome
// (exact marks, exit 0), and it logs any top-level entry added to the owned HOME; other side
// effects of system startup code are not recorded. The entry itself is non-interactive and
// non-login, so it reads none of them (run_startup_files returns first).
//
// Child custody (custody_test.go): every run is its own process group, recorded at launch and
// required to be empty after the run on every path. Past the 60 s bound the group is killed. A
// descendant that outlives a successful run is listed, killed and fails the run. SIGTERM, SIGINT
// and SIGHUP to the test kill every group still open. After a SIGKILL, the caller cleans up from
// the custody record named by TXE_MUTATE_CUSTODY_FILE, and only from it.
//
// The bash facts the controls rest on, read in both sources (shell.c, run_startup_files):
//   - An interactive shell invoked with the name sh reads ENV, on GNU bash and on Apple's bash 3.2
//     alike, and reads no other startup file. `bash --posix -i` is NOT portable: Apple's bash-144
//     shadows posixly_correct with a local 0 in the interactive branch (its "Solaris 10" block), so
//     it reads ~/.bashrc and never ENV, although its own bash(1) says posix mode reads ENV. The
//     Mac run in TXE-9429 saw exactly that: ["bashrc"].
//   - POSIXLY_CORRECT in the environment puts bash in posix mode before the startup files, and a
//     non-interactive shell in posix mode never reads BASH_ENV. The combined hostile environment
//     sets it, so that run alone cannot show BASH_ENV being stopped by anything the entry does.
//   - Under -n a non-interactive bash executes nothing it parses (builtins/evalstring.c:
//     parse_and_execute skips execution while read_but_dont_execute is set), BASH_ENV's file and a
//     command substitution in its value included. -n alone would therefore stop every env-borne
//     tripwire, and the full entry would still run nothing with env -i removed.
//
// So each protection against an env-borne tripwire is run on its own, against a twin that differs
// by exactly that one word: env -i without -n (twin: neither), and -n without env -i (twin:
// neither). Removing env -i or -n from INERT_PARSE then fails a run that completed and fired its
// own mark: a behavioural failure, not a setup one. --norc, --noprofile and -- are structural only:
// for this non-interactive, non-login invocation with an owned absolute FILE they change nothing a
// tripwire can see, so only the parity and shape checks catch their removal.
func TestGuardMentionParseEntryNoExecution(t *testing.T) {
	t.Parallel()
	for _, p := range []string{"/usr/bin/env", "/bin/bash"} {
		if _, err := os.Stat(p); err != nil {
			t.Skipf("%s is not installed here: %v", p, err)
		}
	}
	entry := inertParseWords(t)
	t.Logf("entry (guard-hook.py INERT_PARSE): %q", entry)
	// Every process group a run starts is recorded at launch and settled after it (custody_test.go).
	custody := newGroupCustody(t)
	for _, p := range []string{"/bin/bash", "/usr/bin/env"} {
		t.Logf("binary %s", fileIdentity(p))
	}
	// The system startup files a login or interactive control may read (see the comment above).
	systemStartup := []string{
		"/etc/profile", "/private/var/db/ManagedConfigurationFiles/com.apple.bash/etc/profile",
		"/etc/bash.bashrc", "/etc/bashrc",
	}
	for _, p := range systemStartup {
		t.Logf("system startup file %s", fileIdentity(p))
	}
	// drop is the guard's entry with the named words taken out: protections removed. A word that is
	// absent is simply not there to remove, so a mutated INERT_PARSE reaches the behavioural runs
	// instead of failing here; the parity subtest is what pins the words.
	drop := func(words ...string) []string {
		return slices.DeleteFunc(slices.Clone(entry), func(w string) bool { return slices.Contains(words, w) })
	}
	type fixture struct{ dir, marks, home, script, probe, bashEnv, posixEnv string }
	scriptMarks := []string{"after-set-plus-n", "arithmetic", "heredoc", "script", "substitution"}
	setup := func(t *testing.T) fixture {
		t.Helper()
		f := fixture{dir: t.TempDir()}
		f.marks = filepath.Join(f.dir, "marks")
		f.home = filepath.Join(f.dir, "home")
		require.NoError(t, os.MkdirAll(f.marks, 0o755))
		require.NoError(t, os.MkdirAll(f.home, 0o755))
		mark := func(name string) string { return ": > '" + filepath.Join(f.marks, name) + "'\n" }
		for name, body := range map[string]string{
			".bashrc": mark("bashrc"), ".bash_profile": mark("bash_profile"), ".bash_login": mark("bash_login"),
			".profile": mark("profile"),
		} {
			require.NoError(t, os.WriteFile(filepath.Join(f.home, name), []byte(body), 0o644))
		}
		f.bashEnv = filepath.Join(f.dir, "bash-env.sh")
		require.NoError(t, os.WriteFile(f.bashEnv, []byte(mark("bash_env")), 0o644))
		f.posixEnv = filepath.Join(f.dir, "posix-env.sh")
		require.NoError(t, os.WriteFile(f.posixEnv, []byte(mark("env")), 0o644))
		f.script = filepath.Join(f.dir, "owned-script.sh")
		body := "#!/bin/bash\n" + mark("script") +
			"x=$(" + strings.TrimSuffix(mark("substitution"), "\n") + ")\n" +
			"y=$(( $(" + strings.TrimSuffix(mark("arithmetic"), "\n") + ") + 1 ))\n" +
			"cat <<EOF\n$(" + strings.TrimSuffix(mark("heredoc"), "\n") + ")\nEOF\n" +
			"set +n\n" + mark("after-set-plus-n")
		require.NoError(t, os.WriteFile(f.script, []byte(body), 0o755))
		// The probe runs only where -n is taken away. It calls cat, so an imported function named
		// cat would fire; it writes nothing itself. It sets its own PATH first: under env -i bash
		// falls back to a compiled default PATH that can include /usr/local/bin and ".". A function
		// is found before PATH is searched, so the assignment does not hide the tripwire.
		f.probe = filepath.Join(f.dir, "owned-probe.sh")
		require.NoError(t, os.WriteFile(f.probe, []byte("PATH=/usr/bin:/bin\ncat </dev/null\n"), 0o755))
		return f
	}
	ownedDotfiles := []string{".bash_login", ".bash_profile", ".bashrc", ".profile"}
	// residue logs any top-level entry a run added to the owned HOME besides the owned dotfiles.
	// That is all it observes: other side effects of system startup code are not recorded.
	residue := func(t *testing.T, f fixture) {
		t.Helper()
		entries, err := os.ReadDir(f.home)
		require.NoError(t, err)
		for _, e := range entries {
			if !slices.Contains(ownedDotfiles, e.Name()) {
				t.Logf("residue in the owned HOME: %s", e.Name())
			}
		}
	}
	marks := func(t *testing.T, f fixture) []string {
		t.Helper()
		entries, err := os.ReadDir(f.marks)
		require.NoError(t, err)
		var out []string
		for _, e := range entries {
			out = append(out, e.Name())
		}
		return out
	}
	// run executes path with exactly argv (argv[0] included) and exactly env, in the fixture's own
	// directory: a nil env is refused, so nothing is inherited from the test process. It returns
	// the exit code (-1 for a signal) and the combined output, which every assertion message keeps.
	// Each run is bounded: past runBound its whole process group is killed and the run fails as
	// not completed.
	const runBound = 60 * time.Second
	run := func(t *testing.T, f fixture, env []string, path string, argv ...string) (int, string) {
		t.Helper()
		require.NotNil(t, env, "every run states its whole environment")
		ctx, cancel := context.WithTimeout(context.Background(), runBound)
		defer cancel()
		cmd := exec.CommandContext(ctx, path)
		cmd.Args = argv
		cmd.Env = env
		cmd.Dir = f.dir
		cmd.Stdin = strings.NewReader("")
		// Its own session, with no controlling terminal (review D2): an interactive control then
		// cannot open /dev/tty, take the terminal's foreground, or SIGTTIN-stop the test process
		// group when run from a terminal (the Mac activation run), exactly as on CI. The session
		// leader's pid is also its process group's id, so the bound kills the group, not only bash.
		cmd.SysProcAttr = &syscall.SysProcAttr{Setsid: true}
		cmd.Cancel = func() error { return syscall.Kill(-cmd.Process.Pid, syscall.SIGKILL) }
		cmd.WaitDelay = 5 * time.Second
		var out bytes.Buffer
		cmd.Stdout, cmd.Stderr = &out, &out
		require.NoError(t, cmd.Start())
		// Recorded before Wait can reap the leader, and settled after Wait on every path: a
		// background descendant that outlives a successful bash is found and killed here, not
		// left behind (cmd.Cancel covers only the bound, and WaitDelay only the pipes).
		custody.launched(t, cmd.Process.Pid)
		err := cmd.Wait()
		custody.settle(t, cmd.Process.Pid)
		if ctx.Err() != nil {
			return -1, out.String() + "\n[killed: the run passed its " + runBound.String() + " bound]"
		}
		if ee, ok := err.(*exec.ExitError); ok {
			return ee.ExitCode(), out.String() + "\n[" + ee.Error() + "]"
		}
		require.NoError(t, err, out.String())
		return 0, out.String()
	}
	// completed requires a run to have exited 0: a shell error or a signal that left no mark must
	// fail, never read as a protection that held.
	completed := func(t *testing.T, what string, code int, out string) {
		t.Helper()
		assert.Equal(t, 0, code, "%s did not complete (exit %d), so its marks prove nothing; output:\n%s", what, code, out)
	}
	// The post-Shellshock export format (bash 4.3 patch 27, bash32-054). If this control fails on
	// the Mac at activation, re-derive Apple's format before treating it as a bash defect (D3).
	funcExport := func(f fixture) string {
		return "BASH_FUNC_cat%%=() { : > '" + filepath.Join(f.marks, "function") + "'; }"
	}
	expanding := func(f fixture) string {
		return "$(: > '" + filepath.Join(f.marks, "bash_env_expansion") + "')"
	}
	hostile := func(f fixture, bashEnv string) []string {
		return []string{"HOME=" + f.home, "PATH=/usr/bin:/bin", "BASH_ENV=" + bashEnv, "ENV=" + f.posixEnv,
			"SHELLOPTS=xtrace", "POSIXLY_CORRECT=1", funcExport(f)}
	}
	base := func(f fixture, extra ...string) []string {
		return append([]string{"HOME=" + f.home, "PATH=/usr/bin:/bin"}, extra...)
	}

	// parse runs the guard's entry, or the entry with protections removed, on file.
	parse := func(t *testing.T, f fixture, env []string, words []string, file string) (int, string) {
		t.Helper()
		return run(t, f, env, words[0], append(slices.Clone(words), file)...)
	}

	t.Run("the entry is the one the grammar tests allow", func(t *testing.T) {
		t.Parallel()
		// Structural: this, and the shape checks in inertParseWords, are what catch a removed
		// --norc, --noprofile or --, which no tripwire here can see.
		assert.Equal(t, inertParse, strings.Join(entry, " ")+" ")
	})
	t.Run("the entry runs nothing", func(t *testing.T) {
		t.Parallel()
		for _, which := range []string{"none", "file", "expansion"} {
			f := setup(t)
			value := map[string]string{"none": "", "file": f.bashEnv, "expansion": expanding(f)}[which]
			code, out := parse(t, f, hostile(f, value), entry, f.script)
			completed(t, "the entry in the combined hostile environment (BASH_ENV: "+which+")", code, out)
			assert.Empty(t, marks(t, f), "the controlled parse entry executed something (BASH_ENV: %s)", which)
		}
	})
	t.Run("it does parse: a syntax error is reported", func(t *testing.T) {
		t.Parallel()
		f := setup(t)
		bad := filepath.Join(f.dir, "bad.sh")
		require.NoError(t, os.WriteFile(bad, []byte("if then fi (\n"), 0o644))
		code, out := parse(t, f, base(f), entry, bad)
		assert.Positive(t, code, "a syntax error must exit non-zero, and not by a signal; output:\n%s", out)
		assert.Empty(t, marks(t, f))
	})
	// Positive controls: one per tripwire, each with bash run WITHOUT the protection that stops it.
	// envBorne marks a tripwire carried by the environment, which env -i removes; its negative runs
	// below use the control's own env function, so the two cannot drift apart. layers marks the
	// env-borne tripwires a NON-interactive shell can fire, so a single-protection run can show
	// them; ENV is read only by an interactive shell, so its layer runs would prove nothing.
	// system marks a control that reads host system startup files first (see the function comment).
	controls := []struct {
		name, want       string
		envBorne, layers bool
		system           bool
		prep             func(t *testing.T, f fixture) // removes earlier profile files, so a later one is read
		env              func(f fixture) []string
		argv             func(f fixture) []string // argv[0] first; the binary is always /bin/bash
	}{
		{
			name: "without -n the script runs",
			want: strings.Join(scriptMarks, ","),
			env:  func(f fixture) []string { return base(f) },
			argv: func(f fixture) []string { return []string{"bash", "--norc", "--noprofile", "--", f.script} },
		},
		{
			name:   "without --norc an interactive shell reads .bashrc",
			want:   "bashrc",
			system: true,
			env:    func(f fixture) []string { return base(f) },
			argv:   func(_ fixture) []string { return []string{"bash", "-i", "-c", ":"} },
		},
		{
			name:   "without --noprofile a login shell reads .bash_profile",
			want:   "bash_profile",
			system: true,
			env:    func(f fixture) []string { return base(f) },
			argv:   func(_ fixture) []string { return []string{"bash", "-l", "-c", ":"} },
		},
		{
			name:   "a login shell reads .bash_login when there is no .bash_profile",
			want:   "bash_login",
			system: true,
			prep: func(t *testing.T, f fixture) {
				require.NoError(t, os.Remove(filepath.Join(f.home, ".bash_profile")))
			},
			env:  func(f fixture) []string { return base(f) },
			argv: func(_ fixture) []string { return []string{"bash", "-l", "-c", ":"} },
		},
		{
			name:   "a login shell reads .profile when there is neither",
			want:   "profile",
			system: true,
			prep: func(t *testing.T, f fixture) {
				require.NoError(t, os.Remove(filepath.Join(f.home, ".bash_profile")))
				require.NoError(t, os.Remove(filepath.Join(f.home, ".bash_login")))
			},
			env:  func(f fixture) []string { return base(f) },
			argv: func(_ fixture) []string { return []string{"bash", "-l", "-c", ":"} },
		},
		{
			name:     "without env -i BASH_ENV runs",
			want:     "bash_env",
			envBorne: true, layers: true,
			env:  func(f fixture) []string { return base(f, "BASH_ENV="+f.bashEnv) },
			argv: func(_ fixture) []string { return []string{"bash", "-c", ":"} },
		},
		{
			name:     "without env -i BASH_ENV's value is expanded",
			want:     "bash_env_expansion",
			envBorne: true, layers: true,
			env:  func(f fixture) []string { return base(f, "BASH_ENV="+expanding(f)) },
			argv: func(_ fixture) []string { return []string{"bash", "-c", ":"} },
		},
		{
			// argv[0] "sh", not --posix: see the function comment (Apple's bash-144 reads .bashrc
			// for `bash --posix -i`). Invoked as sh, the interactive shell reads ENV and nothing else.
			name:     "without env -i an interactive shell invoked as sh reads ENV",
			want:     "env",
			envBorne: true,
			env:      func(f fixture) []string { return base(f, "ENV="+f.posixEnv) },
			argv:     func(_ fixture) []string { return []string{"sh", "-i", "-c", ":"} },
		},
		{
			name:     "without env -i an exported function is imported",
			want:     "function",
			envBorne: true, layers: true,
			env:  func(f fixture) []string { return base(f, funcExport(f)) },
			argv: func(_ fixture) []string { return []string{"bash", "-c", "cat"} },
		},
	}
	for _, c := range controls {
		t.Run("positive control: "+c.name, func(t *testing.T) {
			t.Parallel()
			f := setup(t)
			if c.prep != nil {
				c.prep(t, f)
			}
			code, out := run(t, f, c.env(f), "/bin/bash", c.argv(f)...)
			if c.system {
				t.Logf("this control reads the host's system startup files first; their identities are logged above")
			}
			residue(t, f)
			completed(t, "the control", code, out)
			assert.ElementsMatch(t, strings.Split(c.want, ","), marks(t, f),
				"the control must fire exactly its own tripwire; otherwise its negative case proves nothing; output:\n%s", out)
		})
		if !c.envBorne {
			continue
		}
		t.Run("the entry runs nothing in the environment where "+c.want+" fires", func(t *testing.T) {
			t.Parallel()
			f := setup(t)
			code, out := parse(t, f, c.env(f), entry, f.script)
			completed(t, "the entry", code, out)
			assert.Empty(t, marks(t, f), "output:\n%s", out)
		})
		if !c.layers {
			continue
		}
		// Each protection on its own, in the control's environment, beside a twin that differs from
		// it by exactly that protection's word. The twin must complete and fire exactly its own
		// marks, so the protected run's empty marks are an observable difference, not a failed start.
		// If INERT_PARSE loses that word, the protected run becomes its twin and fails here.
		layer := func(name, protection string, rest []string, file string, twinMarks []string) {
			t.Run(name+" stops "+c.want, func(t *testing.T) {
				t.Parallel()
				f := setup(t)
				fileFor := map[string]string{"probe": f.probe, "script": f.script}[file]
				code, out := parse(t, f, c.env(f), drop(rest...), fileFor)
				completed(t, "the run with only "+protection, code, out)
				assert.Empty(t, marks(t, f), "the %s tripwire fired with only %s protecting: that protection did not hold; output:\n%s",
					c.want, protection, out)
			})
			t.Run(name+" twin, without "+protection+" too, fires "+c.want, func(t *testing.T) {
				t.Parallel()
				f := setup(t)
				fileFor := map[string]string{"probe": f.probe, "script": f.script}[file]
				code, out := parse(t, f, c.env(f), drop(append(slices.Clone(rest), protection)...), fileFor)
				completed(t, "the twin", code, out)
				assert.ElementsMatch(t, twinMarks, marks(t, f), "output:\n%s", out)
			})
		}
		// env -i alone: -n is taken away, so the owned probe (it writes nothing) runs instead of the
		// script. -n alone: env's -i is taken away, on the script; its twin runs the script, so it
		// fires the script's marks as well as the tripwire.
		layer("env -i alone, without -n,", "-i", []string{"-n"}, "probe", []string{c.want})
		layer("-n alone, without env -i,", "-n", []string{"-i"}, "script", append(slices.Clone(scriptMarks), c.want))
	}
}

var appleBashProject = regexp.MustCompile(`PROJECT:bash-[0-9.]+`)

// fileIdentity names a file by its sha256, and for a bash binary by Apple's PROJECT tag when the
// binary carries one, so a run's log says exactly what it exercised. A missing file is "absent".
func fileIdentity(path string) string {
	data, err := os.ReadFile(path)
	if os.IsNotExist(err) {
		return path + ": absent"
	}
	if err != nil {
		return path + ": unreadable: " + err.Error()
	}
	id := fmt.Sprintf("%s: sha256 %x, %d bytes", path, sha256.Sum256(data), len(data))
	if tag := appleBashProject.Find(data); tag != nil {
		id += ", " + string(tag)
	}
	return id
}

// queryResult is --query's JSON document.
type queryResult struct {
	Query               int               `json:"query"`
	AuthorizesExecution *bool             `json:"authorizes_execution"`
	Error               string            `json:"error"`
	Provenance          map[string]any    `json:"provenance"`
	Registries          []map[string]any  `json:"registries"`
	Results             []queryPathResult `json:"results"`
}

type queryPathResult struct {
	Path    string           `json:"path"`
	Verdict string           `json:"verdict"`
	Why     string           `json:"why"`
	Entries []map[string]any `json:"entries"`
}

func (q queryResult) verdict(path string) queryPathResult {
	for _, r := range q.Results {
		if r.Path == path {
			return r
		}
	}
	return queryPathResult{}
}

// query runs guard-hook.py --query as the installed wrapper will (python3 -I, the world's HOME),
// with any extra environment, and parses its JSON.
func (w *regWorld) query(t *testing.T, cwd string, extraEnv []string, args ...string) (int, queryResult) {
	t.Helper()
	cmd := exec.Command(python(t), append([]string{"-I", "-B", script(t, "guard-hook.py"), "--query"}, args...)...)
	cmd.Dir = cwd
	cmd.Env = append(w.env(), extraEnv...)
	var out, errb bytes.Buffer
	cmd.Stdout, cmd.Stderr = &out, &errb
	err := cmd.Run()
	code := 0
	if ee, ok := err.(*exec.ExitError); ok {
		code = ee.ExitCode()
	} else {
		require.NoError(t, err, errb.String())
	}
	assert.Empty(t, errb.String())
	var q queryResult
	require.NoError(t, json.Unmarshal(out.Bytes(), &q), out.String())
	require.NotNil(t, q.AuthorizesExecution, out.String())
	assert.False(t, *q.AuthorizesExecution, "a query answer is never permission")
	assert.Equal(t, 1, q.Query)
	return code, q
}

// The working-tree query: the guard's own registries and classification.
func TestGuardMentionQueryMode(t *testing.T) {
	t.Parallel()
	w := newRegWorld(t)
	code, q := w.query(t, w.wt, nil, "--", mergePR, "ops/ci/test-unregistered.sh",
		"ops/ci/test-validate-cronjob-timezone.sh", "some/other/test-merge-pr.sh")
	require.Equal(t, 0, code, q.Error)
	assert.Equal(t, "worktree", q.Provenance["source"])
	assert.Nil(t, q.Provenance["ref"])
	var regs []string
	for _, r := range q.Registries {
		assert.Equal(t, "ok", r["state"])
		regs = append(regs, r["registry"].(string))
	}
	// The process's own cwd is the kernel's path (/private/var/... on macOS); HOME is as given.
	assert.Contains(t, regs, filepath.Join(realPath(t, w.wt), "ops/ci/mutant-consumers.json"))
	assert.Contains(t, regs, filepath.Join(w.canonical, "ops/ci/mutant-consumers.json"))
	m := q.verdict(mergePR)
	assert.Equal(t, "consumer", m.Verdict)
	require.NotEmpty(t, m.Entries)
	assert.Equal(t, mergePR, m.Entries[0]["file"])
	assert.Equal(t, "merge-pr", m.Entries[0]["suite"])
	assert.Equal(t, "path", m.Entries[0]["match"])
	assert.Equal(t, "not-registered", q.verdict("ops/ci/test-unregistered.sh").Verdict)
	assert.Equal(t, "data-verified", q.verdict("ops/ci/test-validate-cronjob-timezone.sh").Verdict)
	other := q.verdict("some/other/test-merge-pr.sh")
	assert.Equal(t, "consumer", other.Verdict, "the guard matches by basename")
	assert.Equal(t, "basename", other.Entries[0]["match"])

	// Usage, option and path confusion: refused with no verdict.
	for _, args := range [][]string{
		{mergePR}, {"--"}, {"--ref", "-x", "--", mergePR}, {"--ref", "HEAD:x", "--", mergePR},
		{"--", "-n"}, {"--", "HEAD:" + mergePR}, {"--", "a\nb"}, {"--", ""},
	} {
		code, q := w.query(t, w.wt, nil, args...)
		assert.Equal(t, 64, code, "%q", args)
		assert.NotEmpty(t, q.Error, "%q", args)
		for _, r := range q.Results {
			assert.Equal(t, "invalid", r.Verdict, "%q", args)
		}
	}

	// An unreadable registry: every path unknown, exit 3.
	broken := brokenWorld(t)
	code, q = broken.query(t, broken.wt, nil, "--", mergePR)
	assert.Equal(t, 3, code)
	assert.Equal(t, "unknown", q.verdict(mergePR).Verdict)
}

// The query agrees with the hook where the connector found it did not (P2s on dab7b9d5):
// a registry discovered only through a queried path still makes the answer unknown, and a path
// matching two data basenames (its own and its symlink target's) is unverified if either is.
func TestGuardMentionQueryAgreesWithHook(t *testing.T) {
	t.Parallel()
	w := newRegWorld(t)

	// A worktree whose path holds a space, with an unreadable registry, queried by absolute path
	// from another worktree.
	spaced := w.worktree(t, filepath.Join(w.tmp, "spaced wt"), nil)
	require.NoError(t, os.WriteFile(filepath.Join(spaced, "ops/ci/mutant-consumers.json"), []byte("{ not json"), 0o644))
	target := filepath.Join(spaced, mergePR)
	code, q := w.query(t, w.wt, nil, "--", target)
	assert.Equal(t, 3, code, q.Error)
	assert.Equal(t, "unknown", q.verdict(target).Verdict)
	var unreadable []string
	for _, r := range q.Registries {
		if r["state"] == "unreadable" {
			unreadable = append(unreadable, r["registry"].(string))
		}
	}
	assert.NotEmpty(t, unreadable, "the spaced worktree's unreadable registry must be listed")
	w.refused(t, w.wt, "bash '"+target+"'")

	// test-a.sh is a symlink to test-z.sh; both are registered data consumers. test-a.sh's pin
	// matches the bytes, test-z.sh's does not, so the file is unverified, as the hook judges it.
	root := w.worktree(t, filepath.Join(w.tmp, "two-names"), func(reg map[string]any) {
		w.tripwire(t, filepath.Join(w.tmp, "two-names"), "ops/ci/test-z.sh")
		dir := filepath.Join(w.tmp, "two-names", "ops/ci")
		require.NoError(t, os.Symlink("test-z.sh", filepath.Join(dir, "test-a.sh")))
		reg["consumers"] = append(reg["consumers"].([]any),
			map[string]any{"file": "ops/ci/test-a.sh", "kind": "data", "runner": "suite",
				"sha256": fileSHA(t, filepath.Join(dir, "test-z.sh")), "evidence": "fixture: pin matches"},
			map[string]any{"file": "ops/ci/test-z.sh", "kind": "data", "runner": "suite",
				"sha256": strings.Repeat("0", 64), "evidence": "fixture: pin does not match"})
	})
	code, q = w.query(t, root, nil, "--", "ops/ci/test-a.sh")
	require.Equal(t, 0, code, q.Error)
	assert.Equal(t, "data-unverified", q.verdict("ops/ci/test-a.sh").Verdict)
	w.refused(t, root, "bash ops/ci/test-a.sh")
}

// --ref reads the registry as a bounded git blob at one commit of THIS repository, reports where
// the answer came from, and is never permission: the hook still judges the working tree.
func TestGuardMentionQueryRef(t *testing.T) {
	t.Parallel()
	w := newRegWorld(t)
	repo := filepath.Join(w.tmp, "gitrepo")
	require.NoError(t, os.MkdirAll(repo, 0o755))
	w.git(t, repo, "init", "-q")
	// HEAD's registry does NOT list test-merge-pr.sh; the working tree's does.
	w.worktree(t, repo, func(reg map[string]any) {
		var kept []any
		for _, c := range reg["consumers"].([]any) {
			if c.(map[string]any)["file"] != mergePR {
				kept = append(kept, c)
			}
		}
		reg["consumers"] = kept
	})
	w.git(t, repo, "add", "ops/ci/mutant-consumers.json")
	w.commit(t, repo, "registry without merge-pr")
	w.worktree(t, repo, nil)

	// GIT_DIR in the caller's environment must not redirect the read to another repository.
	code, q := w.query(t, repo, []string{"GIT_DIR=" + filepath.Join(w.tmp, "nowhere")}, "--ref", "HEAD", "--", mergePR)
	require.Equal(t, 0, code, q.Error)
	assert.Equal(t, "ref", q.Provenance["source"])
	assert.Equal(t, "HEAD", q.Provenance["ref"])
	assert.Regexp(t, `^[0-9a-f]{40}$`, q.Provenance["commit"])
	assert.Regexp(t, `^[0-9a-f]{40}$`, q.Provenance["blob"])
	assert.Equal(t, realPath(t, repo), realPath(t, q.Provenance["repository"].(string)))
	assert.Equal(t, "not-registered", q.verdict(mergePR).Verdict)
	// ...and that answer authorises nothing: the hook judges the working tree, which lists it.
	code, stderr := w.judge(t, "bash "+mergePR, repo)
	assert.Equal(t, 2, code)
	assert.Contains(t, stderr, "suite merge-pr")
	// The working-tree query agrees with the hook.
	code, q = w.query(t, repo, nil, "--", mergePR)
	require.Equal(t, 0, code, q.Error)
	assert.Equal(t, "consumer", q.verdict(mergePR).Verdict)

	// A path outside the repository is refused with --ref (another registry would judge it).
	code, q = w.query(t, repo, nil, "--ref", "HEAD", "--", "../wt/"+mergePR)
	assert.Equal(t, 64, code)
	assert.Equal(t, "invalid", q.verdict("../wt/"+mergePR).Verdict)
	// An unknown revision: fail closed, no verdict.
	code, q = w.query(t, repo, nil, "--ref", "no-such-ref", "--", mergePR)
	assert.Equal(t, 3, code)
	assert.NotEmpty(t, q.Error)
	assert.Empty(t, q.Results)

	// A registry blob over the 4 MiB cap: refused before it is read whole.
	w.worktree(t, repo, func(reg map[string]any) {
		reg["about"] = strings.Repeat("x", 4<<20)
	})
	w.git(t, repo, "add", "ops/ci/mutant-consumers.json")
	w.commit(t, repo, "oversized registry")
	code, q = w.query(t, repo, nil, "--ref", "HEAD", "--", mergePR)
	assert.Equal(t, 3, code)
	assert.Contains(t, q.Error, "cap")
	assert.Empty(t, q.Results)

	// A git repository without the registry machinery is not a repository this query answers for.
	plainRepo := filepath.Join(w.tmp, "plain-git")
	require.NoError(t, os.MkdirAll(plainRepo, 0o755))
	w.git(t, plainRepo, "init", "-q")
	require.NoError(t, os.WriteFile(filepath.Join(plainRepo, "README"), []byte("x\n"), 0o644))
	w.git(t, plainRepo, "add", "README")
	w.commit(t, plainRepo, "plain")
	code, q = w.query(t, plainRepo, nil, "--ref", "HEAD", "--", mergePR)
	assert.Equal(t, 3, code)
	assert.Contains(t, q.Error, "registry machinery")
}

// --ref never starts a transport (review F5, root's negative fixture): in a partial clone whose
// registry blob is missing, git would lazily fetch it from the promisor remote. That remote's
// upload-pack is an owned tripwire. The positive control shows an ordinary git read does run it;
// the query must fail closed (exit 3, no results) and leave the tripwire untouched.
func TestGuardMentionQueryRefNoTransport(t *testing.T) {
	t.Parallel()
	w := newRegWorld(t)
	origin := filepath.Join(w.tmp, "origin")
	require.NoError(t, os.MkdirAll(origin, 0o755))
	w.git(t, origin, "init", "-q")
	w.worktree(t, origin, nil)
	w.git(t, origin, "add", "ops/ci/mutant-consumers.json")
	w.commit(t, origin, "registry")
	w.git(t, origin, "config", "uploadpack.allowFilter", "true")
	w.git(t, origin, "config", "uploadpack.allowAnySHA1InWant", "true")

	partial := filepath.Join(w.tmp, "partial")
	w.git(t, w.tmp, "clone", "-q", "--no-checkout", "--filter=blob:none", "file://"+origin, partial)
	// The registry machinery on disk (the query's identity check), without checking out the blob.
	require.NoError(t, os.MkdirAll(filepath.Join(partial, "ops/ci"), 0o755))
	require.NoError(t, os.WriteFile(filepath.Join(partial, "ops/ci/mutant_sandbox.py"), nil, 0o644))

	mark := filepath.Join(w.tmp, "transport-ran")
	tripwire := filepath.Join(w.tmp, "tripwire-upload-pack")
	require.NoError(t, os.WriteFile(tripwire, []byte("#!/bin/sh\n: > '"+mark+"'\nexit 1\n"), 0o755))
	w.git(t, partial, "config", "remote.origin.url", origin)
	w.git(t, partial, "config", "remote.origin.uploadpack", tripwire)

	// Each variant adds repository config that would re-allow the transport (review D1): a
	// per-protocol key outranks protocol.allow in git's lookup, so only the query's own per-key
	// denials and --no-lazy-fetch keep the tripwire untouched.
	for _, variant := range [][]string{
		nil,
		{"protocol.file.allow", "always"},
		{"protocol.allow", "always"},
	} {
		if variant != nil {
			w.git(t, partial, "config", variant[0], variant[1])
		}
		// Positive control: an ordinary read of the missing blob starts the lazy fetch, which runs
		// the tripwire. Without it, a fixture whose fetch never happened would pass silently.
		ctl := exec.Command("git", "-C", partial, "cat-file", "-t", "HEAD:ops/ci/mutant-consumers.json")
		ctl.Env = append(w.env(), "GIT_CONFIG_NOSYSTEM=1", "GIT_CONFIG_GLOBAL=/dev/null")
		out, err := ctl.CombinedOutput()
		require.Error(t, err, "%q: the blob should be missing and its fetch should fail: %s", variant, out)
		_, statErr := os.Stat(mark)
		require.NoError(t, statErr, "%q: positive control: the lazy fetch did not run the tripwire, so the negative case proves nothing (%s)", variant, out)
		require.NoError(t, os.Remove(mark))

		code, q := w.query(t, partial, nil, "--ref", "HEAD", "--", mergePR)
		assert.Equal(t, 3, code, "%q", variant)
		assert.NotEmpty(t, q.Error, "%q", variant)
		assert.Empty(t, q.Results, "%q", variant)
		_, statErr = os.Stat(mark)
		assert.True(t, os.IsNotExist(statErr), "%q: --query started a transport (the tripwire ran)", variant)
	}
}

func realPath(t *testing.T, p string) string {
	t.Helper()
	r, err := filepath.EvalSymlinks(p)
	require.NoError(t, err)
	return r
}

func (w *regWorld) git(t *testing.T, dir string, args ...string) {
	t.Helper()
	cmd := exec.Command("git", append([]string{"-C", dir}, args...)...)
	cmd.Env = append(w.env(), "GIT_CONFIG_NOSYSTEM=1", "GIT_CONFIG_GLOBAL=/dev/null")
	out, err := cmd.CombinedOutput()
	require.NoError(t, err, string(out))
}

func (w *regWorld) commit(t *testing.T, dir, msg string) {
	t.Helper()
	w.git(t, dir, "-c", "user.name=t", "-c", "user.email=t@example.invalid", "-c", "commit.gpgsign=false",
		"commit", "-q", "-m", msg)
}
