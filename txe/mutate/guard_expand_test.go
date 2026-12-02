//go:build !windows

// Copyright (C) 2026 TXE
// SPDX-License-Identifier: GPL-3.0-or-later

package mutate_test

// TXE-9375 (scope S3, root's ruling): exactly two forms ran a registered consumer and were allowed,
// a script operand held in a variable (`V=<consumer>; bash "$V"`) and an env assignment whose name
// is not an identifier (`env 'BASH_FUNC_x%%=() { :; }' bash <consumer>`), which env took for the
// program. This change closes those two forms and claims nothing more:
//   - a script operand the shell expands is refused as UNKNOWN while a mutant-consumer registry is
//     involved (nothing is resolved), and a change into a directory the shell expands makes every
//     relative file run after it unknown;
//   - env and sudo words that may be assignments, env options this guard does not read, and words
//     the shell expands are judged as every reading of them (an exported function's body as code,
//     every later start of the command), and then read as before.
// The literal judgement is a floor: TestGuardExpandFloor runs today's refused tables under this
// change. Every other review counterexample is listed, with its status, in TXE-9375-COVERAGE.md.
// Every case is hook input judged as data in the TXE-9350 worlds (guard_registry_test.go), whose
// consumer files are tripwires.

import (
	"bytes"
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

const (
	pyConsumer   = "tests/scripts/test_prod_release.py"
	unregistered = "ops/ci/test-unregistered.sh"
)

const (
	registryRefusal = "Refused (TXE-9350): this runs a registered mutant consumer outside the sandbox: "
	unknownRefusal  = "Refused (TXE-9375): this command runs a script whose name the guard cannot resolve"
)

// expectMessage judges each command in cwd and asserts a refusal whose message holds `contains`.
func (w *regWorld) expectMessage(t *testing.T, cwd, contains string, cmds ...string) {
	t.Helper()
	cases := make([]judgeCase, len(cmds))
	for i, c := range cmds {
		cases[i] = judgeCase{c, cwd}
	}
	for i, v := range w.judgeAll(t, cases) {
		assert.Equal(t, 2, v.Code, "%s (%s)", cmds[i], v.Stderr)
		assert.Contains(t, v.Stderr, contains, cmds[i])
		assert.NotContains(t, v.Stderr, "could not read this command", cmds[i])
		assert.NotContains(t, v.Stderr, "did not judge this command in time", cmds[i])
	}
}

// twoPath judges every refused row in the txe worktree a second time from a worktree whose registry
// is malformed: each claim is checked on the normal path and on the registry-error path.
type twoPath struct {
	*regWorld
	broken string
}

func withBrokenRegistry(t *testing.T, w *regWorld) twoPath {
	t.Helper()
	root := w.worktree(t, filepath.Join(w.tmp, "s3-malformed"), nil)
	assert.NoError(t, os.WriteFile(filepath.Join(root, "ops/ci/mutant-consumers.json"), []byte("{ not json"), 0o644))
	return twoPath{w, root}
}

func (p twoPath) expectMessage(t *testing.T, cwd, contains string, cmds ...string) {
	t.Helper()
	p.regWorld.expectMessage(t, cwd, contains, cmds...)
	if cwd == p.wt {
		p.regWorld.refused(t, p.broken, cmds...)
	}
}

func (p twoPath) refused(t *testing.T, cwd string, cmds ...string) {
	t.Helper()
	p.regWorld.refused(t, cwd, cmds...)
	if cwd == p.wt {
		p.regWorld.refused(t, p.broken, cmds...)
	}
}

// Ticket form 1: a script operand the shell expands is UNKNOWN in a registry context, in every
// script position, through wrappers, rx and nested literal code, and whatever its value.
func TestGuardExpandOperandUnknown(t *testing.T) {
	t.Parallel()
	w := withBrokenRegistry(t, newRegWorld(t))
	v := "V=" + mergePR + "; "
	w.expectMessage(t, w.wt, unknownRefusal,
		v+`bash "$V"`, v+`bash $V`, v+`bash "${V}"`, v+`sh "$V"`, v+`zsh "$V"`, v+`/bin/bash "$V"`,
		v+`bash -n "$V"`, v+`bash -x -- "$V"`, v+`bash "$V" arg1`, v+`source "$V"`, v+`. "$V"`,
		v+`bash --rcfile "$V" -i`, v+`bash --rcfile="$V" -i`,
		`V='`+mergePR+`'; bash "$V"`, `V=$'`+mergePR+`'; bash "$V"`, "export "+v+`bash "$V"`,
		v+`env bash "$V"`, v+`timeout 5 bash "$V"`, v+`nice bash "$V"`, v+`nohup bash "$V"`, v+`command bash "$V"`,
		v+`exec bash "$V"`, v+`sudo bash "$V"`, v+`env -i bash "$V"`, v+`rx bash "$V"`,
		"V="+mergePR+` bash -c 'bash "$V"'`, `bash -c "V=`+mergePR+`; bash \"\$V\""`, `eval 'V=`+mergePR+`; bash "$V"'`,
		"P="+pyConsumer+`; python3 "$P"`, "P="+pyConsumer+`; python3 -I "$P"`, `node "$U"`, `perl "$U"`, `ruby "$U"`,
		`go run "$U"`, `bash "$1"`, `bash "$@"`, `bash "$(echo x)"`, "bash \"`echo x`\"", `bash ops/ci/*.sh`,
		`bash "$HOME/x.sh"`, `V=`+unregistered+`; bash "$V"`, `bash $'`+mergePR+`\0x'`,
		// F1: a tilde the hook cannot resolve from its own HOME stays UNKNOWN: HOME changed or
		// unset before it, ~user/~+/~-, a tilde with any other expansion, a quoted tilde with one
		`HOME=/tmp; bash ~/x.sh`, `unset HOME; bash ~/x.sh`, `export HOME=/tmp; bash ~/x.sh`,
		`read HOME <<< /tmp; bash ~/x.sh`, `declare "$N=/tmp"; bash ~/x.sh`, `printf -v "$N" /tmp; bash ~/x.sh`,
		`source f; bash ~/x.sh`, `. f; bash ~/x.sh`, `eval true; bash ~/x.sh`, `: ${HOME:=/tmp}; bash ~/x.sh`,
		`(( $N = 1 )); bash ~/x.sh`, `for HOME in /tmp; do bash ~/x.sh; done`, `declare -n h=HOME; bash ~/x.sh`,
		// code stored or loaded for later, never read unquoted (plugin on 5a49d6fd)
		`trap 'export HO""ME=/tmp' DEBUG; bash ~/x.sh`, `alias h='HO""ME=/tmp'; bash ~/x.sh`,
		`wait -p "$N"; bash ~/x.sh`,
		// eval behind a keyword, a program word the shell expands (it may be eval, source or
		// declare), a HOME assignment in the same command, a function or a loop (plugin on 5a49d6fd)
		`if eval 'HO""ME=/x'; then bash ~/x.sh; fi`, `! eval true; bash ~/x.sh`, `{ eval true; }; bash ~/x.sh`,
		`time eval true; bash ~/x.sh`, `command eval true; bash ~/x.sh`, `$E 'HO""ME=/x'; bash ~/x.sh`,
		`"$E" f; bash ~/x.sh`, `env HOME=/x bash ~/y.sh`, `f() { true; }; bash ~/x.sh`,
		`function f { true; }; bash ~/x.sh`, `while true; do bash ~/x.sh; done`, `bash ~; true`,
		// a wrapper's option hiding the program, a mapfile callback, a nofork substitution (plugin on b224cb28)
		`command -p eval 'HO""ME=/x'; bash ~/x.sh`, `exec -a n eval true; bash ~/x.sh`,
		`mapfile -C 'HO""ME=/x' -c 1 < /dev/null; bash ~/x.sh`, `echo ${ HO""ME=/x; }; bash ~/x.sh`,
		`echo ${| HO""ME=/x; }; bash ~/x.sh`,
		// F1 allowlist (round 10, root): code the check never reads, a construct, a changed
		// HOME, BASH_ENV, ENV or PATH, an unlisted program before the tilde, or a nested tilde
		`{ . cfg; }; bash ~/x.sh`, `f() { . cfg; }; f; bash ~/x.sh`, `command -p . cfg; bash ~/x.sh`,
		`BASH_ENV=/tmp/startup bash -c 'bash ~/x.sh'`, `ENV=/tmp/startup bash -c 'bash ~/x.sh'`,
		`PATH=/tmp/bin:/usr/bin; bash ~/x.sh`, `export PATH=/usr/bin; bash ~/x.sh`, `bash ~/x.sh; HOME=/tmp`,
		`npm test; bash ~/x.sh`, `X=$(date); bash ~/x.sh`, `echo "$(bash ~/x.sh)"`, `cat <(bash ~/x.sh)`,
		`(bash ~/x.sh)`, `[[ -n x ]] && bash ~/x.sh`, `test -v 'a[$N]'; bash ~/x.sh`,
		`printf -v x y; bash ~/x.sh`, `env A=1 true; bash ~/x.sh`,
		// printf assigns through %n with or without -v (round 11 P1), so it is not on the list
		`N=HO; printf '%n' "${N}ME"; bash ~/x.sh`, `printf '%s\n' x; bash ~/x.sh`,
		// a child shell's startup code or environment is not the hook's (round 11 P1)
		`bash --rcfile cfg -ic 'bash ~/x.sh'`, `ZDOTDIR=/tmp/z zsh -c 'bash ~/x.sh'`,
		`exec bash --login; bash ~/x.sh`,
		// arithmetic that may assign through an expansion or a subscript (round 11 P2, the other side)
		`echo $(( $N )); bash ~/x.sh`, `echo $(( x[1] )); bash ~/x.sh`, `echo $(( HOME )); bash ~/x.sh`,
		// a name in arithmetic is evaluated recursively (plugin on 18826dcf): X may hold `HOME=5`
		`A=HO; B=ME; X="$A$B=5"; echo $((X)); bash ~/x.sh`, `(( X )); bash ~/x.sh`, `a[X]=1; bash ~/x.sh`,
		`echo "${a[X]}"; bash ~/x.sh`, `echo "${V:X}"; bash ~/x.sh`, `echo $[X]; bash ~/x.sh`,
		// a substring offset is arithmetic too (round 12 P1, through param_arithmetic)
		`N=HO; s=x; : "${s:(${N}ME=0)}"; bash ~/x.sh`, `cat <<< "${s:(${N}ME=0)}"; bash ~/x.sh`,
		// indirect expansion: N's value names a parameter whose subscript is arithmetic (plugin on bcc6e95b)
		`N='a[X]'; X=1; echo "${!N}"; bash ~/x.sh`, `echo "${!P*}"; bash ~/x.sh`,
		// the exact numeric grammar (root's condition on (g)): no base notation, hex, quote or name
		`echo $(("1" + 1)); bash ~/x.sh`, `echo $((1.5)); bash ~/x.sh`, `echo $((_)); bash ~/x.sh`,
		`echo $((16#ff + x)); bash ~/x.sh`, `echo $((a16#ff)); bash ~/x.sh`, `echo $((0xfg)); bash ~/x.sh`,
		// implicit arithmetic: an assignment to RANDOM or SECONDS is evaluated (round 13 P1), and
		// other special names, a subscript in a value, or a compound array assignment
		`a=x; N=HO; RANDOM='a[${N}ME=0]'; bash ~/x.sh`, `SECONDS='a[X]'; bash ~/x.sh`, `RANDOM=1; bash ~/x.sh`,
		`IFS=:; bash ~/x.sh`, `BASH_XTRACEFD=1; bash ~/x.sh`, `X='a[1]'; bash ~/x.sh`, `a=([X]=1); bash ~/x.sh`,
		// integer-attributed variables, and every BASH* name (plugin on 3b7e75f5)
		`BASHPID='a[X]'; bash ~/x.sh`, `HISTSIZE=1; bash ~/x.sh`, `PPID=1; bash ~/x.sh`, `X=~/a; bash ~/x.sh`,
		// a parameter transform re-reads the value, and a backslash may decode to `$` (plugin on 3b7e75f5)
		`X='\044{HO\115E:=/x}'; echo "${X@P}"; bash ~/x.sh`, `echo "${X@Q}"; bash ~/x.sh`,
		`echo "${a[0]@P}"; bash ~/x.sh`, `echo "${@@Q}"; bash ~/x.sh`,
		// a backslash-newline is removed before bash parses anything (plugin on 08a44187)
		"echo \"${X\\\n@P}\"; bash ~/x.sh", "echo \"${a[0]\\\n@P}\"; bash ~/x.sh", "echo \"${X@\\\nP}\"; bash ~/x.sh",
		": ${HO\\\nME:=/x}; bash ~/x.sh", "echo $((x\\\n)); bash ~/x.sh",
		// a continuation splitting `${` or a `{X}>` redirection, which the parse never sees, and
		// any other backslash-newline in the call, quoted or not (round 17)
		"echo \"$\\\n{X@P}\"; bash ~/x.sh", "echo hi {X}\\\n>/tmp/out; bash ~/x.sh",
		"echo a \\\n b; bash ~/x.sh", "echo 'a\\\nb'; bash ~/x.sh",
		// rule (d), one row per construct the parser opens (step 1 on 67b0ceb8: a bare subshell was
		// never appended): subshell, arithmetic command, group, [[ ]], coproc, negation, and a
		// substitution, a backtick or a process substitution at command position
		`(true); bash ~/x.sh`, `(( 1 )); bash ~/x.sh`, `{ true; }; bash ~/x.sh`, `[[ 1 ]]; bash ~/x.sh`,
		`coproc true; bash ~/x.sh`, `! true; bash ~/x.sh`, `$(true); bash ~/x.sh`, "`true`; bash ~/x.sh",
		`<(true); bash ~/x.sh`,
		// evidence is recorded where the parser recognises it (round 19): a later close does not
		// erase a {X} assignment, and a real $( ) inside arithmetic keeps its flags
		`{X}>/tmp/out {X}>&-; bash ~/x.sh`, `echo hi {X}>/tmp/out {X}>&-; bash ~/x.sh`,
		`echo $(( $( (bash ~/x.sh) ) )); bash ~/x.sh`,
		// deliberate rules (round 20, root's ruling): a parenthesis in an arithmetic body, and any
		// {NAME} descriptor redirection, a close included
		`echo $(( (1) + 2 )); bash ~/x.sh`, `echo $(( (1 + 2) )); bash ~/x.sh`, `echo $(( 1 + (2) )); bash ~/x.sh`,
		`X=1; : {X}>&-; bash ~/x.sh`,
		`X='a\b'; bash ~/x.sh`, `MSG='café'; bash ~/x.sh`, "X='a\nb'; bash ~/x.sh",
		// a {NAME} redirection assigns NAME; nested code is expanded by a shell whose HOME a
		// wrapper may have reset (plugin on ceab8896)
		`echo hi {HOME}>/tmp/x; bash ~/x.sh`, `echo hi {X}>/tmp/x; bash ~/x.sh`,
		`echo hi {X}>>/tmp/x; bash ~/x.sh`, `echo hi {X}<&0; bash ~/x.sh`, `echo hi {X}<>/tmp/x; bash ~/x.sh`,
		`sudo -H bash -c 'bash ~/x.sh'`, `env -i bash -c 'bash ~/x.sh'`, `bash -c 'bash ~/x.sh'`,
		`env -S 'bash ~/x.sh'`,
		`bash ~root/x.sh`, `bash ~+/x.sh`, `bash ~-/x.sh`, `bash ~/x$Y.sh`, `bash ~/x*.sh`, `bash ~/{a,b}.sh`,
		`bash ~/"$X"`, `bash "~/$X"`, `bash \~/$X`, `bash ''~/x.sh`, `bash x~/y$Z`,
		// a descriptor path held in a variable (review r6-2)
		`F=/dev/fd/3; V=`+mergePR+`; bash 3< "$V" "$F"`,
		// the operand after source's option terminator (S3 review P1-2), and after -p PATH (bash 5.3)
		v+`source -- "$V"`, v+`. -- "$V"`, v+`source -p /tmp "$V"`, v+`source -p/tmp "$V"`,
		v+`source -p /tmp -- "$V"`, v+`. -p /tmp "$V"`, `source -p "$D" x.sh`, `source -x x.sh`,
		// code eval or bash -c reparses holds an expanded operand
		v+`eval "bash $V"`, v+`bash -c "bash $V"`,
		// TXE-9375-COVERAGE.md's NEWLY REFUSED rows, each concretely (S3 r5 P2): the value a
		// variable holds at run time is never resolved from earlier text
		"W="+mergePR+"; V="+unregistered+`; declare -n V=W; bash "$V"`,
		"N=V; V="+unregistered+`; printf -v "$N" '%s' `+mergePR+`; bash "$V"`,
		"V="+mergePR+` bash -c 'false && V=`+unregistered+`; bash "$V"'`,
		"W="+mergePR+"; V="+unregistered+`; builtin declare -n V=W; bash "$V"`,
		"V="+unregistered+"; eval 'V="+mergePR+`'; bash "$V"`, "V="+unregistered+`; source f; bash "$V"`,
		"V="+unregistered+`; for i in 1 2; do bash "$V"; V=`+mergePR+"; done",
		"REPLY="+unregistered+"; read <<< "+mergePR+`; bash "$REPLY"`, `(( V = 1 )); bash "$V"`,
		`declare -l V; bash "$V"`, "false && V="+unregistered+`; bash "$V"`,
		"trap 'V="+mergePR+"' DEBUG; V="+unregistered+`; bash "$V"`,
		// r1 P1-4's exact spelling: an ANSI-C assignment holding a NUL (S3 r6 P3)
		`V=$'`+mergePR+`\0x'; bash "$V"`)
	w.expectMessage(t, w.wt, registryRefusal+mergePR, "source -- "+mergePR, ". -- "+mergePR, "source -p /tmp "+mergePR)
	// From a directory in no worktree, the canonical clone's registry is involved.
	w.regWorld.expectMessage(t, w.plain, unknownRefusal, `bash "$U"`, `python3 "$U"`, `source "$U"`)
	// The literal judgement stays: a literal consumer operand keeps the registry's message.
	w.expectMessage(t, w.wt, registryRefusal+mergePR, "bash "+mergePR, "source "+mergePR, "bash --rcfile "+mergePR+" -i",
		// F3 (step 1 on e9525d77): main already refuses this by its basename, so its message stays
		"D=ops/ci; bash \"$D/test-merge-pr.sh\"")
	// F1: a word whose only expansion is a leading `~`, while the command cannot change HOME, is
	// the hook's home and keeps the literal judgement (main's must-allow rows, step 1 on e9525d77)
	w.allowed(t, w.wt, `bash ~/x.sh`, `cd ~/evidence && bash a.sh`, `cd ~/e && ./run.sh`,
		`cd ~/e && ~/.pyenv/bin/python3 -I -c 'print(1)'`, `echo "$X"; bash ~/x.sh`,
		`env -C ~/e ls`, `source ~/x.sh`, `python3 ~/x.py`,
		// only the commands BEFORE the tilde must be on the allowlist
		`bash ~/x.sh; eval true`, `cd ~/e && bash a.sh; $E g`, `git status; bash ~/x.sh`,
		`/usr/bin/git status && bash ~/x.sh`, `S=/tmp/scratch; ls; echo hi; bash ~/x.sh`,
		`env ls; bash ~/x.sh`, `test -f a && bash ~/x.sh`,
		// the calling shell expands the tilde before a wrapper runs, so the wrapper's HOME is moot
		`sudo bash ~/x.sh`, `env -i bash ~/x.sh`, `sudo -H bash ~/x.sh`, `sudo -i bash ~/x.sh`,
		// a substitution runs in a subshell and a plain arithmetic body assigns nothing, so neither
		// withdraws the exemption from a later command (round 11 P2)
		`echo $((1 + 2)); bash ~/x.sh`, `echo "$(npm v)"; bash ~/x.sh`, "echo `uname`; bash ~/x.sh",
		`echo "${V:0:2}"; bash ~/x.sh`, `echo "${V:-x}"; bash ~/x.sh`, `echo "${a[0]}"; bash ~/x.sh`,
		// numbers and operators only: a malformed body errors and assigns nothing; tab and newline
		"echo $((1 +)); bash ~/x.sh", "echo $((1\t+\n2)); bash ~/x.sh", `echo "${V: -1}"; bash ~/x.sh`,
		// integer constants written with letters name no variable (round 13 P2)
		`echo $((16#ff)); bash ~/x.sh`, `echo $((0x1f)); bash ~/x.sh`, `echo $((64#a@_ + 2#101)); bash ~/x.sh`,
		`echo $(( 1 + 2 )); bash ~/x.sh`,
		// a plain assignment to an ordinary name
		`X=1; bash ~/x.sh`, `MSG='hello world'; bash ~/x.sh`, `S=/tmp/scratch; bash ~/x.sh`, `X='~/a'; bash ~/x.sh`,
		// `@P` at the end of a fallback or pattern word is text, not a transform (round 15)
		`echo "${X:-mail@P}"; bash ~/x.sh`, `echo "${X%mail@P}"; bash ~/x.sh`, `echo "${X/a/b@Q}"; bash ~/x.sh`,
		// a nested parse restores the caller's flag exactly (round 12 P2): the launcher, in its run
		// form, reparses `true` nested, and its caller-expanded `~/` operand stays exempt
		"bash ~/.coding_global/bin/mutate-sandboxed --tree . --image "+testImage+" -- bash -c true",
		"bash ~/.coding_global/bin/mutate-sandboxed --tree . --image "+testImage+" -- bash -c true; bash ~/x.sh")
	// A bare `~` is not resolved to the home directory (Registries.resolve), so it is not exempt
	w.expectMessage(t, w.wt, "changes into a directory whose name the shell expands", `cd ~ && bash a.sh`)
	// Outside a registry context nothing changes (README "Documented limits").
	w.allowed(t, w.other, `bash "$U"`, `V=mutants.py; python3 "$V"`, `source "$U"`)
	// Reads and code arguments that name a consumer through a variable are not script operands.
	w.allowed(t, w.wt, v+`cat "$V"`, v+`grep -n x "$V"`, v+`git add "$V"`, v+`echo "$V"`, v+`sed -n 1,5p "$V"`,
		`python3 -I -c 'print(1)' "$U"`, `bash -c 'echo "$1"' _ "$U"`, "bash "+unregistered,
		`V=$(date); echo "$V"`, `for f in a b; do echo "$f"; done`, "source -- "+unregistered,
		"source -p /tmp "+unregistered, `source x.sh "$ARG"`)
}

// Root's condition 2: a registry that is missing, unreadable, malformed or a directory stays a
// refusal context, and a directory the shell expands is undiscoverable. Measured against main on
// the tests-first commit (PR #329, RED run): the per-registry subtests already pass at main, whose
// broken registry fails closed by position; the directory rows (`cd "$X" && bash ...`,
// `env -C "$X" ...`) are what main allows, and they are ruling A's class.
func TestGuardExpandBrokenRegistryStaysRefusal(t *testing.T) {
	t.Parallel()
	w := newRegWorld(t)
	missing := w.worktree(t, filepath.Join(w.tmp, "missing"), nil)
	assert.NoError(t, os.Remove(filepath.Join(missing, "ops/ci/mutant-consumers.json")))
	malformed := w.worktree(t, filepath.Join(w.tmp, "malformed"), nil)
	assert.NoError(t, os.WriteFile(filepath.Join(malformed, "ops/ci/mutant-consumers.json"), []byte("{ not json"), 0o644))
	dir := w.worktree(t, filepath.Join(w.tmp, "dir"), nil)
	assert.NoError(t, os.Remove(filepath.Join(dir, "ops/ci/mutant-consumers.json")))
	assert.NoError(t, os.Mkdir(filepath.Join(dir, "ops/ci/mutant-consumers.json"), 0o755))
	roots := map[string]string{"missing": missing, "malformed": malformed, "a directory": dir}
	if os.Geteuid() != 0 { // root reads a mode-000 file
		unreadable := w.worktree(t, filepath.Join(w.tmp, "unreadable"), nil)
		reg := filepath.Join(unreadable, "ops/ci/mutant-consumers.json")
		assert.NoError(t, os.Chmod(reg, 0))
		t.Cleanup(func() { _ = os.Chmod(reg, 0o644) })
		roots["unreadable"] = unreadable
	}
	for name, root := range roots {
		t.Run(name, func(t *testing.T) {
			w.expectMessage(t, root, "cannot be read",
				`bash "$U"`, `V=`+unregistered+`; bash "$V"`, `V=`+mergePR+`; bash "$V"`, `python3 "$U"`)
			w.allowed(t, root, "git status", `V=x; echo "$V"`, `cat "$U"`)
		})
	}
	for _, cwd := range []string{w.other, w.wt, w.plain} {
		w.expectMessage(t, cwd, "changes into a directory whose name the shell expands",
			`cd "$X" && bash `+unregistered, `cd "$(git rev-parse --show-toplevel)" && ./run.sh`,
			`cd $X; python3 x.py`, `pushd "$X"; bash a.sh`, `env -C "$X" bash a.sh`, `env --chdir "$X" bash a.sh`,
			`env -C"$X" bash a.sh`, `(cd "$X" && bash a.sh)`, `cd "$X" && source a.sh`)
		w.allowed(t, cwd, `cd "$X" && ls`, `cd "$X" && git status`, `cd "$X" && cat a.sh`,
			`cd "$X" && bash `+filepath.Join(w.wt, unregistered))
	}
	// Reaching into a txe tree from another repository makes its registry involved.
	w.expectMessage(t, w.other, unknownRefusal,
		"cd "+w.wt+` && bash "$U"`, "(cd "+w.wt+` && bash "$U")`, "pushd "+w.wt+`; python3 "$U"`,
		"env -C "+w.wt+` bash "$U"`)
	w.allowed(t, w.other, "cd "+w.wt+" && git status", "env -C "+w.wt+" ls")
}

// Ticket form 2: env and sudo take every word holding `=` before the program as an assignment;
// such a word, an env option this guard does not read, and a word the shell expands are judged
// as every reading of them, and an exported function's body as code.
func TestGuardExpandEnvWords(t *testing.T) {
	t.Parallel()
	w := withBrokenRegistry(t, newRegWorld(t))
	w.expectMessage(t, w.wt, registryRefusal+mergePR,
		`env 'BASH_FUNC_x%%=() { :; }' bash `+mergePR, `env 'A%%=1' sh `+mergePR, `env 'A.B=1' bash `+mergePR,
		`env -i 'BASH_FUNC_x%%=() { :; }' bash `+mergePR, `env -- 'A%%=1' bash `+mergePR,
		`env '=x' bash `+mergePR, `env 'A=1' 'B%%=2' C=3 bash `+mergePR, "env - bash "+mergePR,
		"env -i - bash "+mergePR, "env -a foo bash "+mergePR, "env --argv0 foo bash "+mergePR,
		"env -ia foo bash "+mergePR, `timeout 5 env 'A%%=1' bash `+mergePR, `nice env 'A%%=1' bash `+mergePR,
		`bash -c "env 'A%%=1' bash `+mergePR+`"`, `rx env 'A%%=1' bash `+mergePR, `sudo 'A%%=1' bash `+mergePR,
		`sudo -u root 'A%%=1' bash `+mergePR,
		// the exported function's body runs when a child bash calls it
		`env 'BASH_FUNC_x%%=() { bash `+mergePR+`; }' bash -c x`, `env 'BASH_FUNC_x()=() { bash `+mergePR+`; }' bash -c x`,
		// env options this guard does not read: every start is judged
		"env --weird bash "+mergePR, "env --weird=1 bash "+mergePR, "env --weird val bash "+mergePR,
		"env -X bash "+mergePR, "env -iX bash "+mergePR, "env -X val bash "+mergePR,
		// every exported function in a chain of assignments (S3 review P1-1)
		`env 'A%%=1' 'BASH_FUNC_x%%=() { bash `+mergePR+`; }' bash -c x`,
		`env -- 'A%%=1' 'BASH_FUNC_x%%=() { bash `+mergePR+`; }' bash -c x`,
		`env A=1 'B%%=2' 'BASH_FUNC_x%%=() { bash `+mergePR+`; }' bash -c x`,
		`env 'BASH_FUNC_y%%=() { :; }' 'BASH_FUNC_x%%=() { bash `+mergePR+`; }' bash -c x`,
		`timeout 5 env 'A%%=1' 'BASH_FUNC_x%%=() { bash `+mergePR+`; }' bash -c x`,
		`sudo 'A%%=1' 'BASH_FUNC_x%%=() { bash `+mergePR+`; }' bash -c x`)
	w.expectMessage(t, w.wt, unknownRefusal, `env --weird bash "$U"`, `env 'A%%=1' bash "$U"`,
		"V="+mergePR+`; env 'A%%=1' bash "$V"`, `env 'BASH_FUNC_x%%='"$C" bash -c x`, `env "$X" bash `+unregistered,
		`sudo "$X" bash `+unregistered, `env 'A%%=1' 'BASH_FUNC_x%%='"$C" bash -c x`,
		// an exported function through a later word the shell expands (S3 re-check P1)
		`F='BASH_FUNC_x%%=() { bash `+mergePR+`; }'; env 'A%%=1' "$F" bash -c x`,
		`F='BASH_FUNC_x%%=() { bash `+mergePR+`; }'; env -- 'A%%=1' "$F" bash -c x`,
		`F='BASH_FUNC_x%%=() { bash `+mergePR+`; }'; env A=1 "$F" bash -c x`,
		`F='BASH_FUNC_x%%=() { bash `+mergePR+`; }'; timeout 5 env 'A%%=1' "$F" bash -c x`,
		`F='BASH_FUNC_x%%=() { bash `+mergePR+`; }'; sudo 'A%%=1' "$F" bash -c x`,
		// ... and when the shell is behind a wrapper or payload word (S3 r3), or behind any program
		// (S3 r4, option A: every expanded env or sudo word is UNKNOWN, with no exception)
		`F='BASH_FUNC_x%%=() { bash `+mergePR+`; }'; env 'A%%=1' "$F" env -S 'bash -c x'`,
		`F='BASH_FUNC_x%%=() { bash `+mergePR+`; }'; env -- 'A%%=1' "$F" env -S 'bash -c x'`,
		`F='BASH_FUNC_x%%=() { bash `+mergePR+`; }'; env 'A%%=1' "$F" env -S'bash -c x'`,
		`F='BASH_FUNC_x%%=() { bash `+mergePR+`; }'; env "$F" env -S 'bash -c x'`,
		`F='BASH_FUNC_x%%=() { bash `+mergePR+`; }'; env 'A%%=1' "$F" timeout 5 bash -c x`,
		`F='BASH_FUNC_x%%=() { bash `+mergePR+`; }'; timeout 5 env 'A%%=1' "$F" env -S 'bash -c x'`,
		`F='BASH_FUNC_x%%=() { bash `+mergePR+`; }'; env 'A%%=1' "$F" nice bash -c x`,
		`F='BASH_FUNC_x%%=() { bash `+mergePR+`; }'; nice env "$F" env -S 'bash -c x'`,
		`F='BASH_FUNC_x%%=() { bash `+mergePR+`; }'; sudo "$F" env -S 'bash -c x'`,
		`env "$F" ./run.sh`, `env "$F" "$P"`, `env "$F" /bin/true`, `env "$F"`, `env "$F" xargs true`,
		`env "$F" true`, `env "$F" A=1 printenv A`, `env 'A%%=1' "$F" echo hi`, `env "$F" ls "$D"`,
		`env "$F" sort --compress-program=bash x`, `env PATH=/tmp/x "$F" ls`, `env -P /tmp/x "$F" ls`,
		// an option may take the next word as its value, so the scan does not stop there (plugin on
		// d35b5158): `true` is -a's value, and "$F" is still an env word
		`F='BASH_FUNC_x%%=() { bash `+mergePR+`; }'; env -a true "$F" bash -c x`,
		`env --weird val ls "$D"`,
		// the expanded word may itself be an option defining a function and starting a shell
		`X="-S 'BASH_FUNC_x%%=() { bash `+mergePR+`; }' bash -c x"; env "$X" true`,
		// the deliberate false positives the README names
		`env "$X" true`, `sudo "$X" true`, `env FOO="$X" ls`, `env PATH="$PATH:/x" make`,
		// every argument position, checked before it is read (S3 r5): after `--`, identifier
		// assignments, option values attached and separate, for env and sudo
		`env -- FOO="$X" true`, `env -- "$X" true`, `env -i "$X" true`, `sudo -- "$X" true`,
		`env -S "$X"`, `X='bash `+mergePR+`'; env -S "$X"`, `env -S"$X"`, `env --split-string="$X"`,
		`env -iS "$X"`, `env -u "$X" true`, `env -u"$X" true`, `env --unset="$X" true`, `env -P "$X" true`,
		`sudo -u "$X" true`, `sudo -u"$X" true`, `sudo --user="$X" true`, `sudo -g "$X" true`,
		`sudo -u root -- "$X" true`, `timeout 5 sudo -- "$X" true`,
		// r4-1, an UNCHANGED ALLOWANCE until S3 r5: the word after -S's value is an env word
		"V="+mergePR+`; env -S bash "$V"`,
		// every sudo value option, and a sudo letter the guard does not know, may take the next
		// word (plugin on 33a1eafe): the scan goes on past it
		`sudo -R /x "$X" true`, `sudo -R/x "$X" true`, `sudo -a t "$X" true`, `sudo -c c "$X" true`,
		`sudo -Z z "$X" true`, `sudo -iR /x "$X" true`)
	w.expectMessage(t, w.wt, "changes into a directory whose name the shell expands",
		`sudo -R "$X" true`, `sudo --chroot="$X" true`)
	// sudo's -D and env's -C with an expanded directory: UNKNOWN, naming the directory too
	w.expectMessage(t, w.wt, "changes into a directory whose name the shell expands",
		`sudo -D "$X" true`, `env -C "$X" true`, `env --chdir="$X" true`)
	// a literal exported function after `--`, for sudo as for env (S3 r5)
	w.expectMessage(t, w.wt, registryRefusal+mergePR,
		`sudo -- 'BASH_FUNC_x%%=() { bash `+mergePR+`; }' bash -c x`,
		`sudo -u root -- 'BASH_FUNC_x%%=() { bash `+mergePR+`; }' bash -c x`,
		`env -u HOME -- 'BASH_FUNC_x%%=() { bash `+mergePR+`; }' bash -c x`,
		`sudo -R /x -- 'BASH_FUNC_x%%=() { bash `+mergePR+`; }' bash -c x`,
		`sudo -R /x 'BASH_FUNC_x%%=() { bash `+mergePR+`; }' bash -c x`)
	w.allowed(t, w.wt, `env --weird true`, `env 'A%%=1' true`, `env A=1 printenv A`, `env - true`, `env -a foo true`,
		`env --weird val ls`, `sudo 'A%%=1' true`, `env 'BASH_FUNC_x%%=() { echo hi; }' bash -c x`,
		`env 'A%%=1' 'BASH_FUNC_x%%=() { echo hi; }' bash -c x`,
		// a prefix assignment without env is not an env word (the README's equivalent form for a
		// known ordinary variable)
		`FOO="$X" ls`,
		// the program env certainly runs ends the scan: its own arguments are not env words
		`env 'A%%=1' ls "$D"`, `env 'A%%=1' grep -r "$P" .`, `env A=1 ls "$D"`,
		// literal option values and terminators stay allowed
		`env -u HOME printenv`, `env -- A=1 true`, `sudo -u root true`, `sudo -- true`, `env -S 'echo hi'`,
		`sudo -u root ls "$D"`, `env -i -- ls "$D"`, `sudo -E -H ls "$D"`)
}

// The literal floor for env: every reading the guard made before TXE-9375 is still judged
// (reviews r1 P2-6, r2-4, r3-4).
func TestGuardExpandEnvFloor(t *testing.T) {
	t.Parallel()
	w := withBrokenRegistry(t, newRegWorld(t))
	w.refused(t, w.other, "env -a mutants.py true", "env --argv0 mutants.py true", "env -ia mutants.py true",
		`env -aS 'bash mutants.py'`, `env -a X=mutants.py python3 -c 'import os; exec(open(os.environ["X"]).read())'`)
	w.refused(t, w.wt, "env -aC ops/ci bash test-merge-pr.sh")
	bin := filepath.Join(w.tmp, "floor-bin")
	assert.NoError(t, os.MkdirAll(bin, 0o755))
	assert.NoError(t, os.Symlink(filepath.Join(w.wt, "ops/ci/test-apply-prod-alertmanager.sh"), filepath.Join(bin, "runme")))
	code, stderr := w.judge(t, "env -a PATH=/usr/bin PATH="+bin+" runme", w.wt)
	assert.Equal(t, 2, code)
	assert.Contains(t, stderr, "suite alertmanager-apply")
	// A speculative reading's `env PATH=...` never reaches main's -S reading (S3 r7 P1): main finds
	// runme through the command's own PATH and refuses it.
	for _, c := range []string{
		"PATH=" + bin + ":/usr/bin env -aS 'runme arg' env PATH=/usr/bin true",
		"PATH=" + bin + ":/usr/bin env -aS 'runme arg' env PATH=/usr/bin X=1 true",
		"PATH=" + bin + ":/usr/bin env -aS 'runme' cd /usr/bin",
		// ... nor does a REFUSING one, through a launcher in its run form that allows its clause
		// before the next is judged (S3 r8 P1)
		"PATH=" + bin + ":/usr/bin find . -exec " + wrapperPath + " --tree . --image " + testImage +
			` -- env -a foo env PATH=/usr/bin mutmut \; -exec runme \;`,
	} {
		code, stderr = w.judge(t, c, w.wt)
		assert.Equal(t, 2, code, c)
		assert.Contains(t, stderr, "suite alertmanager-apply", c)
	}
	w.allowed(t, w.other, "env -a foo true", "env --argv0 foo ls", "env -ia foo true", `env -a X=foo.txt python3 -c 'print(1)'`)
}

// What stays allowed: TXE-9373's five mention forms, and everything this change does not touch.
func TestGuardExpandAllowed(t *testing.T) {
	t.Parallel()
	w := newRegWorld(t)
	w.allowed(t, w.wt,
		inertParse+mergePR, inertParse+"'"+mergePR+"'", queryHook+" --query -- "+mergePR,
		queryHook+" --query --ref origin/main -- "+mergePR,
		filepath.Join(w.home, ".coding_global/hooks/mutant-run-guard")+" --query -- "+mergePR,
		`S=/tmp/x; cat "$S/`+mergePR+`"`, `printf -v V '%s' x; echo "$V"`, `V="echo hi"; $V`,
		`B=bash; $B -c 'echo hi'`, `"$HOME/bin/tool" --help`, `PY=python3; "$PY" -c 'print(1)'`)
}

// speculateDriver wraps Judge.speculate (S3 r7) and runs main() once per case in argv[2], like
// guardDriver. For each speculative reading it records whether the reading itself changed the
// Judge's or the registry's state, and whether, after a reading that did not refuse, any of that
// state differs from before it. It prints {"calls", "changed", "leaks"}.
const speculateDriver = `
import contextlib, importlib.util, io, json, sys
spec = importlib.util.spec_from_file_location("guard", sys.argv[1])
g = importlib.util.module_from_spec(spec); spec.loader.exec_module(g)
def norm(v):
    if isinstance(v, dict):
        return {repr(k): norm(x) for k, x in v.items()}
    if isinstance(v, (set, frozenset)):
        return sorted(json.dumps(norm(x), sort_keys=True) for x in v)
    if isinstance(v, (list, tuple)):
        return [norm(x) for x in v]
    if v is None or isinstance(v, (str, int, float, bool)):
        return v
    if hasattr(v, "__dict__"):
        return {"<" + type(v).__name__ + ">": norm(vars(v))}
    return repr(v)
RECORDS = ("hits", "unresolved", "launcher_problems", "errors", "added", "flag_set", "dir_unknown", "cwd_changes")
def state(judge, records=True):
    reg = None
    if g.REG is not None:
        reg = {k: v for k, v in vars(g.REG).items() if records or k not in RECORDS}
    return json.dumps([norm(vars(judge)), norm(reg)], sort_keys=True)
seen = {"calls": 0, "changed": 0, "refused": 0, "leaks": []}
original = g.Judge.speculate
def checked(self, reading):
    before, before_rest = state(self), state(self, records=False)
    def inner():
        verdict = reading()
        if state(self, records=False) != before_rest:
            seen["changed"] += 1
        return verdict
    verdict = original(self, inner)
    seen["calls"] += 1
    # Not refused: everything as before. Refused: everything but the refusal's own records.
    if (state(self) if not verdict else state(self, records=False)) != (before if not verdict else before_rest):
        seen["leaks"].append(self.raw_command or "<nested>")
    seen["refused"] += bool(verdict)
    return verdict
g.Judge.speculate = checked
real_stdout = sys.stdout
for case in json.load(open(sys.argv[2], encoding="utf-8")):
    g.REG = None
    sys.stdin = io.StringIO(json.dumps(case))
    with contextlib.redirect_stderr(io.StringIO()), contextlib.redirect_stdout(io.StringIO()):
        g.main()
json.dump(seen, real_stdout)
`

// Every speculative reading that does not refuse leaves the Judge's and the registry's state
// exactly as it found it (S3 r7): the readings below assign (`env PATH=...`), change directory
// and load registries, and the test also checks that some of them really did change state before
// the restore, so the check is not vacuous.
func TestGuardExpandSpeculationLeavesNoTrace(t *testing.T) {
	t.Parallel()
	w := newRegWorld(t)
	cmds := []string{
		"env -aS 'runme arg' env PATH=/usr/bin true",
		"env -aS 'runme arg' env PATH=/usr/bin X=1 true",
		"env 'A%%=1' env PATH=/usr/bin true",
		"env 'A%%=1' cd /tmp",
		"env 'A%%=1' cd " + w.other,
		"env --weird val env FOO=1 true",
		"sudo 'A%%=1' env PATH=/usr/bin true",
		"env 'BASH_FUNC_x%%=() { cd /tmp; export PATH=/usr/bin; }' true",
		"env -u HOME -- 'BASH_FUNC_x%%=() { cd /tmp; }' true",
		// readings that refuse after changing directory or assigning (S3 r8): only the refusal's
		// records may stay
		"env 'A%%=1' cd /tmp X python3 mutants.py",
		"env 'A%%=1' env PATH=/usr/bin python3 mutants.py",
		"env 'BASH_FUNC_x%%=() { cd " + w.other + "; python3 mutants.py; }' true",
	}
	inputs := make([]json.RawMessage, 0, 2*len(cmds))
	for _, c := range cmds {
		inputs = append(inputs, hookJSON(t, c, w.wt), hookJSON(t, c, w.other))
	}
	raw, err := json.Marshal(inputs)
	require.NoError(t, err)
	f := filepath.Join(t.TempDir(), "cases.json")
	require.NoError(t, os.WriteFile(f, raw, 0o644))
	cmd := exec.Command(python(t), "-I", "-B", "-c", speculateDriver, script(t, "guard-hook.py"), f)
	cmd.Env = w.env()
	var out, errb bytes.Buffer
	cmd.Stdout, cmd.Stderr = &out, &errb
	require.NoError(t, cmd.Run(), errb.String())
	var got struct {
		Calls   int      `json:"calls"`
		Changed int      `json:"changed"`
		Refused int      `json:"refused"`
		Leaks   []string `json:"leaks"`
	}
	require.NoError(t, json.Unmarshal(out.Bytes(), &got), out.String())
	assert.Positive(t, got.Calls, "no speculative reading ran")
	assert.Positive(t, got.Changed, "no speculative reading changed state, so the restore was not exercised")
	assert.Positive(t, got.Refused, "no speculative reading refused, so the kept-records path was not exercised")
	assert.Empty(t, got.Leaks, "a speculative reading left state behind beyond its refusal's own records")
}

// txe9375CdVariableRow is main's must-allow row "Observed false positive 3" (mutate_test.go) as it
// was recorded, before TXE-9375.
const txe9375CdVariableRow = "D=/home/u/briefs; GUARD='The mutant-run guard (TXE-7549) is live. Any mutant check runs ONLY through ~/.coding_global/bin/mutate-sandboxed: never python3 mutants.py on the host.'\n{ printf '%s\\n' \"Your ticket: TXE-7641.\" \"Repo: txehq/dagu: txe/mutate/guard-hook.py and its tests. Run bash scripts/run-mutations.sh only through mutate-sandboxed.\" \"$GUARD\"; } >| $D/spec-TXE-7641.md\ncd $D; bash launch.sh 7641 guard-exec-only 14"

// The intended behaviour changes against main's must-allow corpus (root's ruling A, step 1 on
// e9525d77): a relative script run after a cd into a directory the shell expands is UNKNOWN in
// any repository, since the registry there cannot be found. Main allowed main's recorded row;
// it is refused now, and the remedy (the directory written literally) is allowed.
func TestGuardExpandIntentionalChanges(t *testing.T) {
	t.Parallel()
	w := newRegWorld(t)
	for _, cwd := range []string{w.wt, w.other, w.plain} {
		w.expectMessage(t, cwd, "changes into a directory whose name the shell expands", txe9375CdVariableRow,
			"D=/home/u/briefs; cd $D; bash launch.sh")
		w.allowed(t, cwd, "cd /home/u/briefs; bash launch.sh 7641 guard-exec-only 14")
	}
	// The README's final list, one row per accepted class (round 20). Correction: round 20's claim
	// that every new refusal was listed was false; the RED run on PR #329's tests-first commit found
	// three launcher rows main allows (TestGuardExpandLauncherRefusalSurvives), now listed too.
	// Each was allowed at main; in a registry context each is UNKNOWN now.
	finalList := map[string][]string{
		"(a) a command outside the allowlist first": {`npm test; bash ~/x.sh`, `printf 'x\n'; bash ~/x.sh`},
		"(b) an assignment that is not plain":       {`X=$(date); bash ~/x.sh`, `IFS=:; bash ~/x.sh`, `X='a[1]'; bash ~/x.sh`},
		"(c) inside a substitution":                 {`echo "$(bash ~/x.sh)"`},
		"(d) a subshell, group or compound":         {`(bash ~/x.sh)`, `(( 1 )); bash ~/x.sh`, `[[ -n x ]] && bash ~/x.sh`},
		"(e) HOME, BASH_ENV, ENV or PATH changed":   {`export PATH=/usr/bin; bash ~/x.sh`},
		"(f) nested shell code, a {NAME} redirection": {`bash -c 'bash ~/x.sh'`, `echo hi {X}>/tmp/x; bash ~/x.sh`,
			`X=1; : {X}>&-; bash ~/x.sh`},
		"(g) arithmetic, expansions, continuations": {`n=$((i+1)); bash ~/x.sh`, `echo $(( (1) + 2 )); bash ~/x.sh`,
			`echo "${X@P}"; bash ~/x.sh`, "echo a \\\n b; bash ~/x.sh"},
	}
	for class, rows := range finalList {
		t.Run(class, func(t *testing.T) {
			w.expectMessage(t, w.wt, unknownRefusal, rows...)
		})
	}
}

// The installed launcher keeps every run-form refusal main makes (S3 r6 P1). A refusal this change
// adds ends the judgement of the launcher's command before a later literal consumer records its
// hit; launcher_refuses counts it as a consumer, so the missing --tree/--image is still refused.
// One row for every path that refuses early: an expanded operand, an rcfile, a source option, a
// directory the shell expands, every env and sudo argument position, and exported-function bodies.
// Measured against main (PR #329, RED run): the `single` rows are refused at main too. Three of the
// `double` rows (`sudo --`, `env -u HOME --` and plain `env` before a BASH_FUNC body) are ALLOWED at
// main and newly refused here. They are examples of the README's "Launcher" class: outside its run
// form, any UNKNOWN or added refusal in the launcher's command counts as a consumer. Another
// example, traced by review round 23 and not asserted here (executable bytes unchanged):
// `~/.coding_global/bin/mutate-sandboxed -- env -a mutmut true`, which main allows.
func TestGuardExpandLauncherRefusalSurvives(t *testing.T) {
	t.Parallel()
	w := withBrokenRegistry(t, newRegWorld(t))
	tail := "; bash " + mergePR + "; true"
	single := func(early string) string { return wrapperPath + " -- bash -c '" + early + tail + "'" }
	double := func(early string) string { return wrapperPath + ` -- bash -c "` + early + tail + `"` }
	w.expectMessage(t, w.wt, "the run form needs --tree <dir> and --image",
		single(`bash "$V"`), single(`python3 "$P"`), single(`bash --rcfile "$V" -i`), single(`source "$V"`),
		single(`source -x x.sh`), single(`source -p "$D" x.sh`), single(`cd "$X" && bash a.sh`),
		single(`env -- FOO="$X" true`), single(`env -S "$X"`), single(`env -u "$X" true`),
		single(`sudo -- "$X" true`), single(`sudo -R /x "$X" true`), single(`env "$F" true`),
		single(`env -C "$X" true`), single(`env --weird val ls "$D"`))
	// An exported function's body refused as code (a mutant name, no consumer hit of its own):
	// still not allowed, whichever refusal speaks. Not a floor row for the last three: main allows
	// them, because main's own refusal of the first command ends its judgement before the consumer
	// records a hit (a pre-existing short-circuit in main, recorded for the class follow-up).
	w.refused(t, w.wt,
		double(`env 'A%%=1' 'BASH_FUNC_x%%=() { python3 mutants.py; }' bash -c x`),
		double(`sudo -- 'BASH_FUNC_x%%=() { python3 mutants.py; }' true`),
		double(`env -u HOME -- 'BASH_FUNC_x%%=() { python3 mutants.py; }' true`),
		double(`env 'BASH_FUNC_x%%=() { python3 mutants.py; }' true`))
	// A speculative reading that refuses under a launcher in its run form is allowed there, and
	// the command after it is judged on: the reading's `cd` must not carry over (S3 r8).
	runForm := wrapperPath + " --tree=. --image=" + testImage
	w.regWorld.refused(t, w.wt,
		runForm+` -- bash -c "env 'A%%=1' cd `+w.other+` python3 mutants.py"; bash `+mergePR,
		runForm+` -- bash -c "env 'BASH_FUNC_x%%=() { cd `+w.other+`; python3 mutants.py; }' true"; bash `+mergePR)
}

// TXE-9375-COVERAGE.md's UNCHANGED rows, asserted against THIS guard only: rows listed as refused
// stay refused, and rows listed as still allowed are pinned as allowed, so the inventory cannot
// drift from the code. The verdicts at origin/main 2df086f9 are inspection-derived (CI's shallow
// checkout has no main blob to run); this test does not prove them. When the class follow-up
// (TXE-9432) closes an allowed row, the row moves.
func TestGuardExpandCoverageInventory(t *testing.T) {
	t.Parallel()
	w := newRegWorld(t)
	v := "V=" + mergePR + "; "
	// UNCHANGED REFUSALS: refused at origin/main 2df086f9 and still refused.
	w.refused(t, w.wt, "$X "+mergePR, `"$X" `+mergePR, `"$PY" -x `+mergePR, v+"$V", v+`"$V"`,
		`env --split-str 'bash `+mergePR+`'`, "env --weird bash "+mergePR, "env --weird=1 bash "+mergePR,
		"env -X bash "+mergePR, "env -iX bash "+mergePR)
	w.refused(t, w.other, "env -a mutants.py true", `env -aS 'bash mutants.py'`)
	// UNCHANGED ALLOWANCES: allowed at main, and still allowed (PRE-EXISTING, UNRESOLVED; TXE-9432).
	w.allowed(t, w.wt,
		v+`bash < "$V"`, v+`cat "$V" | bash`, v+`bash <(cat "$V")`, v+`source <(cat "$V")`,
		`C='bash `+mergePR+`'; bash <<< "$C"`, "exec 3< "+mergePR+"; cat <&3 | bash",
		`C='bash `+mergePR+`'; rx "$C"`, v+`bash -c "$V"`,
		`M=cProfile; P=`+pyConsumer+`; python3 -m "$M" "$P"`, `python3 -W "$W" -c pass`, `node --require "$U" -e ''`,
		`go test -exec "$(printf ./`+mergePR+`)" ./...`,
		`export BASH_ENV; printf -v BASH_ENV '%s' `+mergePR+`; bash -c true`,
		`trap 'bash `+mergePR+`' EXIT`, `set -o history; history -s 'bash `+mergePR+`'; fc -s`, `ls | xargs bash`,
		"W="+mergePR+`; declare -n V=W; "$V"`)
}

// The floor: every row refused before TXE-9375 is still refused under this change, outside a
// registry context, in a txe worktree, from a directory in no worktree, and after an assignment.
func TestGuardExpandFloor(t *testing.T) {
	t.Parallel()
	w := newRegWorld(t)
	for _, table := range [][]string{guardRefused, dataWordsRefused} {
		w.refused(t, w.other, table...)
		w.refused(t, w.wt, table...)
		w.refused(t, w.plain, table...)
		prefixed := make([]string, len(table))
		for i, c := range table {
			prefixed[i] = "Q=1; " + c
		}
		w.refused(t, w.wt, prefixed...)
	}
}
