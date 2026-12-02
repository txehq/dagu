#!/usr/bin/env python3
"""PreToolUse hook (TXE-7549, TXE-7641): a mutation run outside mutate-sandboxed is refused.

A mutant breaks a guard on purpose, so it may only run where it cannot reach host state: through
txe/mutate/mutate-sandboxed.py, which runs each mutant in a container with no mount of the shared
caches, HOME or the Docker socket (postmortem TXE-7547). This hook is what makes forgetting that
loud: a shell command that runs a mutation script or a mutation tool any other way is denied.

It reads the hook input (Claude Code and Codex share the shape) on stdin, and for a refused
command exits 2 with the reason on stderr, which both harnesses feed back to the agent. It prints
nothing and exits 0 for anything else, including hook input that is not JSON or carries no shell
command, and a call from a file-edit tool named exactly in FILE_EDIT_TOOLS by the harness (Codex's
apply_patch; TXE-8344), whose payload is file content. A command it cannot judge fails closed:
nesting deeper than MAX_DEPTH levels, or an internal error, is refused.

The command is read the way a shell reads it (quotes, escapes, pipelines, lists, subshells,
command and process substitution, redirections and here-documents), and only what a shell would
EXECUTE is judged. A command is a mutation run when, past assignments, keywords and wrappers
(env, timeout, nohup, xargs, ...), its program is:
- a mutation tool (mutmut, go-mutesting, gremlins, cosmic-ray, ...), or a file whose name says
  mutant/mutation (`./mutants.py`, `run-mutations.sh`), run directly or with `source`/`.`;
- an interpreter (python, bash, node, ...) whose script operand is such a file, also as a process
  substitution (`python3 -I <(git show x:mutants.py)`), a module (`python3 -m mutmut`), a file fed
  on stdin (`python3 - < mutants.py`, `cat mutants.py | python3`), or `go run` of one;
- a runner (`uv run`, `uvx`, `poetry run`, `find -exec`, ...) whose command is one of the above;
- a shell given shell code (`bash -c '...'`, `eval '...'`, a here-document to `bash`): that code
  is read the same way;
- a non-shell interpreter given code (`python3 -c`, `node -e`, `perl -e`, a here-document on
  python3's stdin) that imports a mutant module, or names a mutant script or mutation tool and
  calls something that runs a file or a process (runpy, exec, subprocess, os.system, require,
  child_process, ...). Python code is also parsed (TXE-8183): in one supported form (isolated
  `python3 -I -c` or `-I` with stdin, not interactive, top level, no PYTHON* variable), code
  proven within a small grammar to only read, parse and print data (json.load, ast.parse, open
  in a read mode, print) is data whatever its arguments name; other Python code that may run
  something is refused when any input it is given names a mutant in any path component, whatever
  the extension (`exec(open("mutants.json").read())`, a file under a mutate-sandboxed work
  directory). With -i, the stdin read after the code is judged as a program. Whether Python code
  may run something is read from its code, never from its string literals or comments (TXE-8351):
  a backtick or `system` in replacement text an editing script writes is data. That holds only
  for code Python runs exactly as written (no shell expansion, no flag such as -x that changes the
  source), that imports only text-handling modules (sys only through a few attributes) and that
  has no construct which can turn a string into a call (a dunder, a frame attribute, help(),
  sys.modules); anything else is judged on its full text, strings included.
One command is also a mutation run when it does what TXE-7547's hand runner did: it writes .go, .py
or .sh source (an output redirection, tee, sed -i/perl -i, or interpreter code that writes a file
it names), runs go test, pytest, python -m pytest or bazel test, and names a mutant or a mutation
anywhere in its text (TXE-8351).
Words that are only data are never judged: a grep or sed pattern, an echo/printf argument, a
`--body` or `--text` message, a path given to cat or shasum, the body of a here-document written
to a file, a comment, and code that only mentions the names (prints them, edits text containing
them). A command whose program is mutate-sandboxed itself is allowed, whatever it names, except
that a registered mutant consumer may be named only through the reviewed launcher in its run form.

TXE-9350: a file txe's ops/ci/mutant-consumers.json lists as a code or seam consumer (or as data
whose reviewed sha256 no longer matches) is judged as a mutant script whatever it is called; rx and
ssh run their command words, so those are judged too; a registry that cannot be read refuses every
script execution; and a command that sets MUTATE_SANDBOXED is refused. The registry only adds
refusals and is a heuristic input, not authentication. See "Registered mutant consumers" below.

It is a heuristic, and a determined agent can get past it: a renamed script, a program or file
name assembled at run time, a mutation run inside a script the command calls, or one started by a
tool it does not know. It is defence in depth that catches the habit that caused the incident; the
AGENTS.md rule is the policy.
"""
import ast
import builtins
import copy
import hashlib
import io
import json
import os
import re
import shlex
import signal
import stat
import sys
import time
import tokenize
import unicodedata

TOOLS = re.compile(r"^(?:mutmut|go-mutesting|gremlins|cosmic-ray|mull-runner|mull-cxx|stryker|"
                   r"mutatest|mutpy|pitest|ooze)$", re.I)
# A file named for mutation testing: mutant(s), mutation(s), mutate(s), mutmut, as a word in the name.
MUTANT_FILE = re.compile(r"(?:^|[^A-Za-z0-9])(?:mutants?|mutations?|mutates?|mutmut)(?:[^A-Za-z0-9]|$)", re.I)
SCRIPT_EXT = re.compile(r"\.(?:py|sh|bash|zsh|go|js|mjs|ts|rb|pl)$", re.I)
ALLOWED = re.compile(r"^mutate-sandboxed(?:\.py)?$")
# The guard's own files: running them tests the guard, it is not a mutation run.
GUARD_FILES = {"mutant-run-guard", "guard-hook.py"}
# Harness-supplied tool names of file-edit tools: their payload is file content and runs nothing
# (TXE-8344). Codex sends a patch as {"tool_name": "apply_patch", "tool_input": {"command":
# "<patch>"}} (openai/codex rust-v0.171.0: core/src/tools/hook_names.rs, where Write and Edit are
# matcher aliases only, and core/src/tools/handlers/apply_patch.rs). Matched exactly, never by
# payload text: a shell or exec tool, an unknown, missing or non-string name, or a case variant
# is judged as a command.
FILE_EDIT_TOOLS = frozenset({"apply_patch"})
ASSIGN = re.compile(r"^[A-Za-z_][A-Za-z0-9_]*(?:\[[^]]*\])?\+?=")
VARIABLE = re.compile(r"^\$(?:\{([A-Za-z_][A-Za-z0-9_]*)\}|([A-Za-z_][A-Za-z0-9_]*))$")

SHELLS = re.compile(r"^(?:bash|sh|zsh|dash|ksh|mksh|ash|fish)$")
PYTHONS = re.compile(r"^(?:python[0-9.]*|pypy[0-9.]*)$")
OTHER_INTERPRETERS = {"node", "nodejs", "deno", "bun", "ruby", "perl", "tsx", "ts-node", "php", "Rscript"}
KEYWORDS = {"if", "then", "else", "elif", "do", "while", "until", "!", "{", "}", "time", "coproc"}
# Their words are data: a loop's or case's own commands come after `do`, `;` or `)`, which start a
# new command here. `function NAME` is skipped instead, so its body is judged.
DATA_KEYWORDS = {"for", "select", "case", "fi", "done", "esac", "in", "[[", "]]"}
# Python modules and tools that run a script given as a later argument.
SCRIPT_RUNNER_MODULES = {"runpy", "pdb", "cProfile", "profile", "trace", "coverage", "debugpy", "pyinstrument",
                         "memray", "scalene", "viztracer", "line_profiler", "kernprof", "py_spy"}
SCRIPT_RUNNER_TOOLS = {"coverage", "pdb", "pyinstrument", "memray", "scalene", "viztracer", "kernprof", "py-spy"}
# Shell long options whose value is the next word (bash --rcfile FILE, --init-file FILE).
SHELL_LONG_VALUE = {"--rcfile", "--init-file"}
PRELOAD_OPTS = {"-r", "--require", "--import", "--loader", "--experimental-loader", "--preload"}
NODE_VALUE_OPTS = {"-C", "--conditions", "--title", "--input-type", "--env-file", "--inspect-port",
                   "--cwd", "--config", "--tsconfig-override", "--define", "--loader-type"}
# perl and ruby switch clusters: code switches; switches whose value is attached or the next word;
# switches whose optional value can only be attached (the rest of the cluster).
PERL_CODE, PERL_VALUE, PERL_ATTACHED = "eE", "IMm", "ixDCV"
RUBY_CODE, RUBY_VALUE, RUBY_ATTACHED = "e", "rIEC", "x"
DIGIT_VALUE = "l0TW"
RUBY_LONG_VALUE = {"--encoding", "--external-encoding", "--internal-encoding", "--enable", "--disable",
                   "--dump", "--backtrace-limit", "--crash-report", "--parser"}
SWITCH_DIGITS = re.compile(r"x[0-9A-Fa-f]*|[0-9]*")
# env's long options this guard reads (TXE-9375): any other is unknown (Judge.env_option_unknown).
ENV_LONG = {"--ignore-environment", "--null", "--unset", "--chdir", "--split-string", "--debug", "--block-signal",
            "--default-signal", "--ignore-signal", "--list-signal-handling", "--help", "--version"}
# Wrapper commands run their arguments as a command. Value: options that take a separate value,
# and how many positional words come before the command (timeout's duration, chrt's priority).
WRAPPERS = {
    "env": ({"-u", "--unset", "-C", "--chdir", "-P", "-S", "--split-string"}, 0),
    "timeout": ({"-s", "--signal", "-k", "--kill-after"}, 1),
    "gtimeout": ({"-s", "--signal", "-k", "--kill-after"}, 1),
    "nice": ({"-n", "--adjustment"}, 0),
    "nohup": (set(), 0),
    "setsid": (set(), 0),
    "caffeinate": ({"-t", "-w"}, 0),
    "command": (set(), 0),
    "exec": ({"-a"}, 0),
    "builtin": (set(), 0),
    "time": ({"-f", "--format", "-o", "--output"}, 0),
    "sudo": ({"-u", "--user", "-g", "--group", "-C", "-D", "-h", "-p", "-r", "-t", "-U", "-T"}, 0),
    "doas": ({"-u", "-C"}, 0),
    "xargs": ({"-I", "-J", "-L", "-n", "-P", "-s", "-d", "-E", "-a", "-R", "-S"}, 0),
    "stdbuf": ({"-i", "-o", "-e"}, 0),
    "ionice": ({"-c", "-n", "-p", "-P", "-u"}, 0),
    "chrt": (set(), 1),
    "taskset": (set(), 1),
    "watch": ({"-n", "--interval", "-d"}, 0),
    "strace": ({"-o", "-e", "-p", "-s"}, 0),
    "arch": (set(), 0),
}
# Tools that run a command named after a subcommand (or directly, for the x-style ones).
RUNNERS = {"uv": "run", "poetry": "run", "pipenv": "run", "pdm": "run", "hatch": "run", "rye": "run",
           "pipx": "run", "npm": "exec", "pnpm": "exec", "yarn": "run", "conda": "run", "mamba": "run",
           "uvx": None, "npx": None, "bunx": None, "pnpx": None}
RUNNER_VALUE_OPTS = {"--with", "--python", "-p", "--project", "--directory", "--from", "--env-file",
                     "--group", "--extra", "--package", "-n", "--name", "--prefix", "-e", "--env",
                     "--spec", "--index", "--index-url"}
FIND_EXEC = {"-exec", "-execdir", "-ok", "-okdir"}
GO_VALUE_FLAGS = {"-C", "-o", "-p", "-tags", "-ldflags", "-gcflags", "-asmflags", "-exec", "-mod",
                  "-modfile", "-overlay", "-pkgdir", "-toolexec", "-pgo", "-covermode", "-coverpkg"}
MAX_DEPTH = 24
# go's flags that name a program go runs, alone (value in the next word) or with =value, also
# inside a GOFLAGS=... word.
DECLARERS = {"export", "declare", "typeset", "readonly", "local"}
GO_EXEC_FLAG = re.compile(r"(?:^|=)--?(?:exec|toolexec|vettool)(?:=(.*))?$")
# Code given to a non-shell interpreter (`python3 -c`, `node -e`, a here-document on python3's
# stdin) runs a mutant when it imports one, or when it names a mutant script or tool AND calls
# something that runs a file or a process.
CODE_RUNS = re.compile(r"runpy|\bexec(?:file)?\s*\(|subprocess|\bos\s*\.\s*(?:system|exec\w*|spawn\w*|popen|posix_spawn\w*)"
                       r"|Popen|import_module|__import__|SourceFileLoader|spec_from_file_location|child_process"
                       r"|\b(?:execSync|execFile\w*|spawnSync|fork)\b|\brequire\b|\bimport\s*\(|\bsystem\b"
                       r"|\bload\b|\bdo\s*\(?\s*['\"$]|\beval\b|\bexec\b|`|%x|\bpty\s*\.\s*spawn")
CODE_IMPORTS_MUTANT = re.compile(r"(?:^|[\s;:])(?:import|from)\s+(?:[\w.]*\.)?(?:mutants?|mutations?|mutmut)\b")
CODE_STRING_OR_COMMENT = re.compile(r"#[^\n]*|//[^\n]*|'(?:\\.|[^'\\\n])*'|\"(?:\\.|[^\"\\\n])*\"")
CODE_TOKEN = re.compile(r"[^\s'\"(),\[\]{};=+<>]+")

REASON = ("Refused: this runs a mutation test outside the sandboxed runner. A mutant breaks a guard on "
          "purpose and must not run against this host's shared caches, HOME or worktree (TXE-7547). "
          "Run it through mutate-sandboxed: `mutate-sandboxed --mutants <list.json> --tree <dir> "
          "--image sha256:<local image id> -- <test cmd>` (~/.coding_global/bin/mutate-sandboxed runs the "
          "reviewed txehq/dagu txe/mutate/mutate-sandboxed.py its launcher pins by commit and sha256). "
          "If this is not a mutation run, do not rename anything to get past this check: ask your "
          "coordinator, since this hook is a heuristic over command text.")


# ------------------------------------------- Registered mutant consumers (TXE-9350)
# txe keeps ops/ci/mutant-consumers.json: every test that builds and runs an executable mutant,
# whatever its file is called. On 2026-12-01 `rx bash ops/ci/test-apply-prod-alertmanager.sh`
# (suite alertmanager-apply) ran on remote-dev outside the sandbox: its name says nothing about
# mutants, and rx was not a wrapper this guard knew. So a file the registry lists as a code or seam
# consumer is judged exactly like a mutant-named script, in every place this guard judges a script
# that EXECUTES (a program, an interpreter's script operand, `source`, a shell's stdin, a process
# substitution, code that may run a file). Reading one (cat, grep, git diff, shasum) stays data.
#
# SCOPE (root's ruling, 2026-12-01): prevent ACCIDENTAL plain execution of a registered consumer
# through the ordinary shell, wrapper and path forms agents type, including the quoting tools
# generate ('\'' and $'...'). This is NOT an adversarial security boundary: dynamic or
# obfuscated forms are documented limits in README.md ("txe's mutant-consumer registry").
#
# THE REGISTRY IS A HEURISTIC INPUT, NOT AUTHENTICATED ENFORCEMENT. It is a mutable file in the
# worktree being judged, and consumers are matched by basename. A branch can drop or reclassify an
# entry; a renamed copy matches nothing. It only ever ADDS refusals: nothing in it can allow a
# command that the name rules above refuse, so a weakened registry leaves those rules as they were.
#
# Which registries: the one in the git worktree that holds the command's working directory (the
# hook input's `cwd`); the worktree of every path-like word in the command (another worktree's
# script named by its absolute path, a `cd` target); and, whenever any of those is a txe worktree
# or the working directory is in no git worktree at all, the canonical clone's ($HOME/Projects/txe),
# so a branch that drops an entry is still judged by the clone's copy. Their union is used: an
# entry that refuses in any of them refuses. A repository without the registry machinery (the
# registry, ops/ci/mutant_sandbox.py or ops/ci/mutant-consumers-check.py) is never judged by it.
# Every distinct word of the command is resolved as a possible file, with no cap: a path, and a
# symlink's target (so a link from another repository to a txe consumer finds txe's registry).
# A consumer is matched by the BASENAME of the word or of its symlink target, so `cd ops/ci && bash
# test-x.sh`, a `rev:path`, a same-named copy and a link are caught; a renamed copy is not.
#
# Fail closed: a worktree with the machinery whose registry is missing, unreadable (or not a regular
# file, or over 4 MiB: read without blocking or following a symlink), not JSON, has a duplicate key,
# has a kind this guard does not know, or fails the shape check below refuses every command that
# RUNS a script: by position (an interpreter's operand, a `source` operand, a file or pipe on a
# shell's stdin, a program given as a path), whatever the file is called. Commands that run no
# script (git, cat, ls) still pass, so the registry can be restored. The whole judgement runs
# under the hook's own deadline (HOOK_DEADLINE_S): one that has not finished is refused, so a hung
# stat cannot leave the harness to time the hook out open.
#
# Kinds (ops/ci/mutant-consumers-check.py's docstring is their definition):
# - "code" and "seam" build and run an executable mutant. Executing one is refused, whatever its
#   runner ("suite", "pytest" or "none"), unless the command is the local entry point below. A
#   "pytest" consumer is not judged under pytest (`pytest x.py`, `python3 -m pytest x.py`): that
#   is CI's ordinary python-tests run, where the root conftest deselects its mutant tests and each
#   builder refuses without MUTATE_SANDBOXED=1. Running the file as a script is refused.
# - "data" feeds the real, unedited validator inert copies of data, and its entry pins the file's
#   reviewed sha256. Before that classification is used, THE FILE THE WORD RUNS (resolved from the
#   hook's cwd, through symlinks) is hashed and compared: a stale, missing or unreadable file, a
#   `rev:path`, and any path inside an ssh command (a remote file nothing here can read) are
#   UNVERIFIED and refused like a code consumer. `cd ops/ci && bash test-x.sh` resolves against the
#   hook's cwd, not the cd target, so it is unverified too: a known false positive.
# - A Python module path whose last component is a code or seam consumer's `<name>.py` is that
#   consumer (`python3 -m tests.scripts.test_prod_release`, `runpy.run_module(...)`, an import).
# - "runner-mutated" (TXE-9233) names exact pytest nodes that build no mutant: the sandbox runner
#   mutates their `subjects`. It is read and validated so that its arrival does not fail every
#   script closed, and it authorizes nothing: such a file is judged as if it were not registered
#   (its name, and every other rule). Whether a host run of it is allowed is not this guard's call.
#
# The local entry point: the installed, pinned wrapper ~/.coding_global/bin/mutate-sandboxed,
# written as that path (`~/`, `$HOME/` or `${HOME}/`, or the absolute path under HOME), as the
# program or as bash's script operand, with --tree, --image sha256:<64 hex> and the consumer only
# after `--`. The bare name on PATH, any other file of that name (./mutate-sandboxed,
# /tmp/x/mutate-sandboxed.py) and a launcher name anywhere else (`echo mutate-sandboxed; rx bash
# ...`, a comment, an argument) authorize nothing: each simple command is judged on its own
# program. CI's repository launcher (`python3 -I ops/ci/mutant_sandbox.py --suite <id>`) is CI's
# own entry and is not an entry point here, on any host or through rx or ssh; its file name keeps
# it refused by the name rule, as before. Nothing in the environment (GITHUB_ACTIONS, CI) is read
# as proof of CI.
#
# MUTATE_SANDBOXED is the pinned runner's trust bit, set inside its container. A command that may
# set it at execution time is refused (root's ruling D3):
# - shell: an assignment (`VAR=`, `NAME[i]=`, `env`, `sudo`); any of export, declare, typeset,
#   readonly, local, read, getopts, mapfile or `printf -v` whose DESTINATION is it (a nameref value,
#   a declare -i value or a subscript naming it too); a `${MUTATE_SANDBOXED=...}`/`:=` expansion or
#   an arithmetic assignment ((( )), $(( )), let, a subscript) in text the shell EXPANDS, as the
#   parser reads it (not single quotes, a comment or a quoted here-document); also inside bash -c,
#   eval, a backtick body, rx or ssh;
# - interpreter code (python -c, node -e, perl -e, a here-document on stdin) that names it at all,
#   or is given its name as an argument or variable value, unless python3 -I's read-only grammar
#   clears the code. Enumerating mapping writes (`__setitem__`, `update`, ...) failed open, so
#   `node -e 'console.log("MUTATE_SANDBOXED")'` is refused too: a known false positive.
# Reading, quoting or mentioning it as data (`grep`, `echo`, `printf` without -v, a commit or
# message body, a here-document to cat) stays allowed.
#
# Limits, stated: a script name built at run time ("ops/ci/test-$X.sh"), an alias or shell
# function, a renamed or copied-and-renamed script, a consumer run from inside another script or
# Makefile, an unknown program that runs its arguments (`mytool bash ops/ci/x.sh`), a registry
# that is wrong in every copy read, `orca terminal send`, `tmux send-keys`, docker exec and kubectl
# exec are not seen. `bash -n x.sh` (a syntax check) is refused, as `bash -n mutants.sh` already
# is; only the controlled parse entry below (TXE-9373) is allowed.
#
# ------------------------------------------- Inert entries (TXE-9373)
# Two exact forms are allowed although they name a consumer, because they provably run none of it
# (root's ruling, 2026-12-02: a reviewed controlled entry, never a parser-wide allowance):
# - the parse entry `/usr/bin/env -i /bin/bash --norc --noprofile -n -- FILE`. env -i empties the
#   environment, so BASH_ENV, ENV, SHELLOPTS, BASHOPTS and exported functions do not exist; --norc
#   and --noprofile, with no -i or -l, leave no startup file; -n parses and executes nothing; both
#   programs are absolute paths, so no PATH, function or alias picks another;
# - the registry query `~/.coding_global/hooks/mutant-run-guard --query [--ref REV] -- PATH...`,
#   this file's own read-only mode (query_main), run from the pinned bytes the wrapper verifies.
#   Its answer is classification, never permission (authorizes_execution is always false).
# Either must be the WHOLE TOOL CALL: one simple command, every word literal, in fixed order,
# whose words equal shlex's tokens of the entire text with operators split out (so no list,
# pipeline, group, subshell, redirection, background `&`, comment, here-document or second line
# around it). Anything else, bare `bash -n FILE` and every wrapper, prefix, option, cluster,
# nesting or neighbouring command included, is judged by the rules above.
#
# ------------------------------------------- TXE-9375 (scope S3, root's ruling)
# Two forms ran a registered consumer and were allowed; this change closes exactly those, and adds
# no allowance (the literal judgement is a floor: nothing refused before is allowed now):
# 1. a script operand the shell expands (`V=<c>; bash "$V"`, `python3 "$(x)"`, `--rcfile="$X"`,
#    `source "$V"`, go run's files) is refused as UNKNOWN while a mutant-consumer registry is
#    involved (Judge.operand). Nothing is resolved: no value is guessed, so none can be guessed
#    wrong. A change into a directory the shell expands (`cd "$X"`, `env -C "$X"`) makes every
#    relative file run after it unknown (Registries.dir_unknown);
# 2. env and sudo take every word holding `=` before the program as an assignment, whatever its
#    name: such a word, an env option this guard does not read, or a word the shell expands is
#    judged by Judge.env_word_runs (an exported function's body as code, and every later start of
#    the command), and then read as before.
# Everything else the reviews found stays as it was, recorded in TXE-9375-COVERAGE.md and tracked
# by TXE-9432.
REGISTRY_REL = "ops/ci/mutant-consumers.json"
REGISTRY_MARKERS = (REGISTRY_REL, "ops/ci/mutant_sandbox.py", "ops/ci/mutant-consumers-check.py")
EXEC_KINDS = frozenset({"code", "seam"})
# Each known kind and the runners its entries may name.
KIND_RUNNERS = {"code": {"suite", "pytest", "none"}, "seam": {"suite", "pytest", "none"},
                "data": {"suite", "pytest", "none"}, "runner-mutated": {"mutate-sandboxed"}}
SHA256_HEX = re.compile(r"^[0-9a-f]{64}$")
SANDBOX_FLAG = "MUTATE_SANDBOXED"
# Raw-text superset: also after a quote (`bash -c 'cd x && ...'`). The parser flags cd, pushd and
# popd as programs at every nesting depth as well (Judge._program).
# `$` in the prefix: locale quoting `$"cd"` normalizes to `$cd`. env's clustered `-iC DIR` too.
# Runner options that run the command elsewhere count too (review 4): uv/poetry/pnpm `--directory`,
# `--dir`, `--cwd`, `--workdir`, and find's `-execdir`/`-okdir`.
CWD_CHANGE = re.compile(r"(?:^|[\s;&|(`{=$])(?:cd|pushd|popd)(?=$|[\s;&|)`}])"
                        r"|(?:^|\s)(?:-C|--chdir|--directory|--dir|--cwd|--workdir|--work-dir|-execdir|-okdir)(?=$|[\s=])"
                        r"|\benv\b[^;&|\n]*\s-[A-Za-z]*C")
# A Python name or dotted module path, as code may import or run one.
PY_DOTTED = re.compile(r"[A-Za-z_]\w*(?:\.[A-Za-z_]\w*)*")
RX_NO_RUN = {"-h", "--help", "where", "sync", "status", "stop", "gc"}  # rx's own subcommands
# ssh(1)'s options that take a value (macOS 26 /usr/share/man/man1/ssh.1 SYNOPSIS, OpenSSH):
# -B -b -c -D -E -e -F -I -i -J -L -l -m -O -o -P -p -Q -R -S -W -w.
SSH_VALUE_OPTS = set("BbcDEeFIiJLlmOoPpQRSWw")
# Shell builtins that assign the variables they name (TXE-9350 D3): any of them naming the trust bit
# sets it, with or without `=` (`export MUTATE_SANDBOXED` after an earlier plain assignment).
FLAG_SETTERS = {"export", "declare", "typeset", "readonly", "local", "read", "getopts", "mapfile", "readarray"}
# ${MUTATE_SANDBOXED=x} and ${MUTATE_SANDBOXED:=x} (also with a subscript) assign at expansion time,
# in any word.
SANDBOX_EXPANSION_SET = re.compile(r"\$\{\s*MUTATE_SANDBOXED\s*(?:\[[^\]]*\])?\s*:?=")
# Arithmetic that assigns the flag: `X = 1`, `X += 1`, `X <<= 1`, `X[i] = 1`, `X++`, `--X`; not a
# comparison (==, !=, <=, >=). Read in arithmetic the shell performs ((( )), $(( )), let, a
# subscript, declare -i's value), never in raw text.
PARAM_HEAD = re.compile(r"\$\{[!#]?(?:[A-Za-z_][A-Za-z0-9_]*|[0-9]+|[@*#?$!-])(?:\[([^\]]*)\])?")


def param_arithmetic(span: str) -> list:
    """The parts of a ${...} expansion bash evaluates as ARITHMETIC: its subscript, and a substring
    offset and length (`${x:OFFSET:LENGTH}`). Not the word of `:-`, `:=`, `:?`, `:+` (or without
    the colon), which is text (`${note:-MUTATE_SANDBOXED=1}` is a literal; review 5), nor a
    `#`/`%`/`/`/`^`/`,` pattern. A nested `$((...))` or `${...}` in any part is recorded on its own."""
    m = PARAM_HEAD.match(span)
    if not m:
        return [span]  # not understood: all of it counts (fail closed)
    out = [m.group(1)] if m.group(1) else []
    rest = span[m.end():-1] if span.endswith("}") else span[m.end():]
    if rest.startswith(":") and rest[1:2] not in ("-", "=", "?", "+"):
        out.append(rest[1:])  # :OFFSET or :OFFSET:LENGTH
    return out
# The flag as a whole identifier: not NOT_MUTATE_SANDBOXED or MUTATE_SANDBOXED_COUNT (review 6).
_FLAG_ID = r"(?<![A-Za-z0-9_])MUTATE_SANDBOXED(?![A-Za-z0-9_])"
ARITH_SET = re.compile(_FLAG_ID + r"\s*(?:\[[^\]]*\])?\s*(?:[-+*/%&|^]|<<|>>)?=(?!=)"
                       r"|" + _FLAG_ID + r"\s*(?:\+\+|--)|(?:\+\+|--)\s*" + _FLAG_ID)
SUITE_ID = re.compile(r"^[a-z0-9][a-z0-9-]*$")
SHA256_IMAGE = re.compile(r"^sha256:[0-9a-f]{64}$")
LOCAL_FORM = ("~/.coding_global/bin/mutate-sandboxed [--mutants <list.json> | --diagnostic] --tree <dir> "
              "--image sha256:<local image id> -- <command>")


class RegistryError(Exception):
    pass


def _no_duplicates(pairs):
    seen = {}
    for k, v in pairs:
        if k in seen:
            raise RegistryError(f"duplicate key {k!r}")
        seen[k] = v
    return seen


REGISTRY_MAX_BYTES = 4 << 20
DATA_MAX_BYTES = 16 << 20
# The hook's own deadline, well inside the harness's 10 s hook timeout: a judgement that has not
# finished by then (a stat on a hung mount, say) is refused, never left to time out open.
HOOK_DEADLINE_S = 7


def read_capped(path: str, cap: int) -> bytes:
    """A regular file's bytes, read without following a final symlink and without blocking on a
    FIFO or device; OSError for anything else or anything over `cap` bytes."""
    fd = os.open(path, os.O_RDONLY | os.O_NONBLOCK | getattr(os, "O_NOFOLLOW", 0))
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode):
            raise OSError(f"{path} is not a regular file")
        if st.st_size > cap:
            raise OSError(f"{path} is larger than {cap} bytes")
        chunks, left = [], cap + 1
        while left > 0:
            b = os.read(fd, min(left, 1 << 20))
            if not b:
                break
            chunks.append(b)
            left -= len(b)
        data = b"".join(chunks)
        if len(data) > cap:
            raise OSError(f"{path} grew past {cap} bytes while being read")
        return data
    finally:
        os.close(fd)


def load_registry(path: str) -> dict:
    """The registry's suites and consumers, or RegistryError. It is read, never executed."""
    try:
        raw = read_capped(path, REGISTRY_MAX_BYTES)
    except OSError as e:
        raise RegistryError(f"{type(e).__name__}: {e}") from None
    return parse_registry(path, raw)


def parse_registry(path: str, raw: bytes) -> dict:
    """A registry's bytes (a file's, or a git blob's for --query --ref) as load_registry judges
    them: RegistryError for anything the shape check refuses."""
    if len(raw) > REGISTRY_MAX_BYTES:
        raise RegistryError(f"larger than {REGISTRY_MAX_BYTES} bytes")
    try:
        data = json.loads(raw.decode("utf-8"), object_pairs_hook=_no_duplicates)
    except RegistryError:
        raise
    except (OSError, ValueError, UnicodeDecodeError) as e:
        raise RegistryError(f"{type(e).__name__}: {e}") from None
    try:
        return _validated(path, data)
    except (TypeError, AttributeError, KeyError, ValueError) as e:
        # TXE-9363 (connector P2 on PR 322): a malformed value that a check below did not foresee is
        # a registry that cannot be read, judged as one (script runs refused, `git status` allowed),
        # never an exception that reaches main() and refuses every command in the worktree.
        raise RegistryError(f"malformed ({type(e).__name__}: {e})") from None


def _validated(path: str, data) -> dict:
    if not isinstance(data, dict) or data.get("version") != 1:
        raise RegistryError("not an object with version 1")
    suites, consumers = data.get("suites"), data.get("consumers")
    if not isinstance(suites, dict) or not suites:
        raise RegistryError("no suites")
    for sid, s in suites.items():
        cmd = s.get("command") if isinstance(s, dict) else None
        if not SUITE_ID.match(sid) or not isinstance(cmd, list) or not cmd or not all(isinstance(c, str) for c in cmd):
            raise RegistryError(f"suite {sid!r} is malformed")
    if not isinstance(consumers, list) or not consumers:
        raise RegistryError("no consumers")
    files = set()
    for c in consumers:
        f = c.get("file") if isinstance(c, dict) else None
        if not isinstance(f, str) or not f or f.startswith("/") or ".." in f.split("/") or f in files:
            raise RegistryError(f"consumer {f!r}: missing, absolute, escaping or repeated file")
        files.add(f)
        # Strings first: an array or object is unhashable, and a membership test on it would raise.
        kind, runner, suite = c.get("kind"), c.get("runner"), c.get("suite")
        if (not isinstance(kind, str) or not isinstance(runner, str)
                or kind not in KIND_RUNNERS or runner not in KIND_RUNNERS[kind]):
            raise RegistryError(f"consumer {f}: kind {kind!r} with runner {runner!r} is not one this guard knows")
        if kind in EXEC_KINDS and runner in ("suite", "pytest") and (not isinstance(suite, str) or suite not in suites):
            raise RegistryError(f"consumer {f}: suite {suite!r} is not in suites")
        if kind in ("data", "runner-mutated") and not SHA256_HEX.match(str(c.get("sha256", ""))):
            raise RegistryError(f"consumer {f}: a {kind} entry without its reviewed sha256")
        if kind == "runner-mutated":
            nodes, subjects = c.get("nodes"), c.get("subjects")
            if (not isinstance(nodes, list) or not nodes or len(set(map(str, nodes))) != len(nodes)
                    or not all(isinstance(n, str) and n.startswith(f + "::") and len(n) > len(f) + 2 for n in nodes)):
                raise RegistryError(f"consumer {f}: runner-mutated nodes must be distinct `{f}::<test>` ids")
            if (not isinstance(subjects, list) or not subjects
                    or not all(isinstance(s, str) and s and not s.startswith("/") and ".." not in s.split("/")
                               for s in subjects)):
                raise RegistryError(f"consumer {f}: runner-mutated subjects must be relative paths")
    return {"path": path, "suites": dict(suites), "consumers": consumers}


def env_chdir_value(t: str, words: list, i: int) -> str:
    """The DIR an env option word words[i] (text t) changes into: `--chdir DIR`, `--chdir=DIR`,
    `-C DIR`, `-CDIR`, or a cluster whose first value-taking letter is C (`-iC DIR`, `-iCDIR`);
    "" when it sets none (`-uC` takes C as -u's NAME)."""
    def following() -> str:
        return words[i + 1].text if i + 1 < len(words) else ""
    if t == "--chdir":
        return following()
    if t.startswith("--chdir="):
        return t.split("=", 1)[1]
    if not t.startswith("-") or t.startswith("--"):
        return ""
    k = next((n for n in range(1, len(t)) if t[n] in "uCPS"), None)
    if k is None or t[k] != "C":
        return ""
    return following() if k == len(t) - 1 else t[k + 1:]


def worktree_root(path: str):
    """The nearest directory at or above `path` that holds a .git entry, or None. Reads the file
    system only; runs no git."""
    p = os.path.abspath(path)
    for _ in range(128):
        if os.path.lexists(os.path.join(p, ".git")):
            return p
        parent = os.path.dirname(p)
        if parent == p:
            return None
        p = parent
    return None


class Registries:
    """The registries a command is judged against, and what the judging found (for the message)."""

    PATHLIKE = re.compile(r"[^\s'\"`;&|()<>]+")

    def __init__(self, cwd: str, command: str):
        self.cwd = cwd
        self.loaded = {}  # worktree root -> registry
        self.errors = []  # (registry path, reason)
        self.hits = []  # (word, consumer entry, registry path)
        self.launcher_problems = []
        self.unresolved = []  # TXE-9375: run operands the shell expands (Judge.unresolved)
        self.added = 0  # TXE-9375: refusals this change adds, beyond main's (Judge.added)
        self.home_ok = True  # TXE-9375 (F1): a leading `~/` here is the hook's home (home_exempt)
        # TXE-9375: the command changed into a directory whose name the shell expands (`cd "$X"`), so
        # a relative file run after it, and that directory's registry, cannot be found.
        self.dir_unknown = False
        self.flag_set = False
        self.note = ""
        self.dirs = []  # directories the command changes into (cd, pushd, env -C), as parsed: chdir()
        home = os.path.expanduser("~")
        cwd_root = worktree_root(cwd)
        roots = [cwd_root] if cwd_root else []
        self.home = home
        # A command that may change directory before a word runs (cd, pushd, popd, env -C, a -C or
        # --chdir option anywhere): a relative data path in it cannot be identified (over-broad on
        # purpose: `git -C` counts too, and only data exemptions depend on it).
        # Decided BEFORE judging, over the whole text, so order and loops cannot matter (security
        # review of 794554551): quotes and backslashes are removed first (`'cd'`, `c\d`, `c''d`),
        # and an ANSI-C quote ($'...'), whose escapes can spell anything, counts as a change.
        normalized = re.sub(r"['\"\\]", "", command.replace("\\\n", ""))
        self.cwd_changes = bool(CWD_CHANGE.search(normalized)) or "$'" in command
        # Every distinct word is resolved as a possible file, with no cap and no word skipped (a bare
        # name may be a symlink in cwd). The cost is a few stat calls a word; the hook's own deadline
        # (HOOK_DEADLINE_S) refuses a judgement that does not finish, so this cannot time out open.
        root_of = {}  # directory -> its worktree root, for this call
        for tok in dict.fromkeys(self.PATHLIKE.findall(command)):
            path = self.resolve(tok)
            if path is None:
                path = self.resolve(tok.rsplit(":", 1)[-1])  # rev:path names the worktree it is in
            if path is None:
                continue
            dirs = [os.path.realpath(path)]  # resolved as the kernel would: symlinks before `..`
            if os.path.lexists(path):
                dirs.append(os.path.dirname(os.path.realpath(path)))  # a symlink's target worktree
            for d in dirs:
                while d and not os.path.isdir(d):
                    nxt = os.path.dirname(d)
                    if nxt == d:
                        break
                    d = nxt
                if d not in root_of:
                    root_of[d] = worktree_root(d) if d else None
                r = root_of[d]
                if r and r not in roots:
                    roots.append(r)
        canonical = os.path.join(home, "Projects", "txe")
        has_txe = any(any(os.path.lexists(os.path.join(r, m)) for m in REGISTRY_MARKERS) for r in roots)
        if (cwd_root is None or has_txe) and canonical not in roots:
            roots.append(canonical)
        if cwd_root is None:
            self.note = (f" The working directory {cwd} is in no git worktree, so the canonical clone's "
                         f"registry ({os.path.join(canonical, REGISTRY_REL)}) was read as well.")
        # basename -> [(entry, worktree root, registry path)]
        self.exec_index, self.data_index = {}, {}
        self._verified = {}
        self.seen_roots = set()
        self.canonical = canonical
        for r in roots:
            self.add_root(r)

    def add_root(self, r: str):
        """Read worktree r's registry, once, if it has the registry machinery, and index it."""
        if r in self.seen_roots:
            return
        self.seen_roots.add(r)
        if not any(os.path.lexists(os.path.join(r, m)) for m in REGISTRY_MARKERS):
            return  # not a repository with the registry machinery
        reg_path = os.path.join(r, REGISTRY_REL)
        try:
            reg = load_registry(reg_path)
        except RegistryError as e:
            self.errors.append((reg_path, str(e)))
            return
        self.index(r, reg)
        self.add_root(self.canonical)  # a txe worktree is involved: the clone's copy is read too

    def index(self, r: str, reg: dict):
        """Record worktree r's validated registry and index its consumers by basename."""
        self.loaded[r] = reg
        for c in reg["consumers"]:
            name = os.path.basename(c["file"])
            if c["kind"] in EXEC_KINDS:
                self.exec_index.setdefault(name, []).append((c, r, reg["path"]))
            elif c["kind"] == "data":
                self.data_index.setdefault(name, []).append((c, r, reg["path"]))
            # runner-mutated: validated above, authorizes and refuses nothing here

    @classmethod
    def empty(cls, cwd: str) -> "Registries":
        """No registry read yet: for --query --ref, which indexes one git blob (TXE-9373)."""
        self = cls.__new__(cls)
        self.cwd, self.home = cwd, os.path.expanduser("~")
        self.loaded, self.errors, self.hits, self.launcher_problems, self.dirs = {}, [], [], [], []
        self.unresolved, self.dir_unknown, self.added, self.home_ok = [], False, 0, True
        self.flag_set, self.note, self.cwd_changes = False, "", False
        self.exec_index, self.data_index, self._verified = {}, {}, {}
        self.seen_roots, self.canonical = set(), os.path.join(self.home, "Projects", "txe")
        return self

    def discover(self, real: str):
        """TXE-9350 review 4: the worktree of a file a JUDGED word resolves to (after quote removal,
        through symlinks), read when the raw-text pass missed it (`bash '/tmp/a b/runme'`)."""
        d = os.path.dirname(real)
        r = worktree_root(d) if d else None
        if r:
            self.add_root(r)

    def resolve(self, text: str, within: str = ""):
        """The local path a word names (a relative one from `within`, by default the hook's cwd), or
        None when its bytes are not a local file this hook can read: a `rev:path`, or any word judged
        inside an ssh command (a remote path)."""
        if REMOTE_DEPTH[0] > 0 or not text:
            return None
        if re.match(r"^[\w.^~/-]*[^/]:", text) and not text.startswith(("/", "./", "../", "~/")):
            return None  # rev:path
        t = self.home + text[1:] if text.startswith("~/") else text
        t = re.sub(r"^\$\{?HOME\}?/", self.home + "/", t)
        # NOT normpath: `jump/../x` must follow the symlink `jump` before `..`, as the kernel does.
        # os.path.realpath (in target()) resolves component by component.
        return t if os.path.isabs(t) else os.path.join(within or self.cwd, t)

    def elsewhere(self, text: str) -> list:
        """The other paths a relative word may name once the command has changed directory: the
        word resolved from each directory chdir() recorded. Empty for an absolute word."""
        path = self.resolve(text)
        if path is None:
            return []
        return [p for p in dict.fromkeys(self.resolve(text, d) for d in self.dirs) if p and p != path]

    def chdir(self, target: str):
        """The command changes into `target` (a quote-removed `cd`/`pushd` operand or `env -C`
        value). A relative data path after this cannot be identified; the directory's worktree
        registry is read; and later relative words are also resolved from it (TXE-9363, connector
        P2s on PR 322: `cd ops/ci && bash runme`, `env -C '/tmp/a b/txe' bash ops/ci/t.sh`). The
        directory is judged as named, from the hook's cwd and from every directory recorded before
        it (`cd ops && cd ci`), so the record over-approximates and never narrows."""
        self.cwd_changes = True
        if not target or target == "-":
            return
        path = self.resolve(target)
        for p in ([path] if path else []) + self.elsewhere(target):
            if os.path.isdir(p):
                real = os.path.realpath(p)
                if real not in self.dirs:
                    self.dirs.append(real)
                self.discover(os.path.join(real, "."))

    def target(self, text: str):
        """(names, path, real): the basenames a word may run under (its own, and its symlink
        target's, from the hook's cwd and from every directory the command changed into), its
        resolved local path from the hook's cwd (None when unknown) and that path's realpath (None
        when no such local file)."""
        names, path = {base(text)}, self.resolve(text)
        real = os.path.realpath(path) if path and os.path.lexists(path) else None
        if real:
            names.add(os.path.basename(real))
            self.discover(real)
        for alt in self.elsewhere(text):
            if os.path.lexists(alt):
                alt_real = os.path.realpath(alt)
                names.add(os.path.basename(alt_real))
                self.discover(alt_real)
        return names, path, real

    def data_unverified(self, name: str, text: str, path, real) -> list:
        """The data entries of this basename that do not verify for THE FILE THIS WORD RUNS:
        [(entry, registry path, why)]. All of these must hold, or every entry is unverified:
        - the file is local and identifiable: not a remote or revision path, and not a relative
          path in a command that changes directory first (`cd x && bash ops/ci/t.sh` runs x's copy);
        - it IS a registered entry's own file (its realpath is that entry's root/file realpath): a
          same-bytes copy elsewhere runs beside other files, so its classification does not carry;
        - its bytes hash to the pin of EVERY data entry of this basename in every registry read (the
          union refuses if any refuses: a registry pulled in by one path word cannot relax another);
        - it is readable as a regular file under the size cap."""
        entries = self.data_index.get(name, [])
        if path is None:
            why = "the bytes it would run are not a local file this check can read (a remote or revision path)"
        elif self.cwd_changes and not os.path.isabs(text) and not text.startswith(("~/", "$HOME/", "${HOME}/")):
            why = "the command changes directory before it, so which file a relative path runs is not known"
        elif real is None:
            why = f"the file it runs, {path}, does not exist here"
        elif not any(os.path.realpath(os.path.join(root, c["file"])) == real for c, root, _ in entries):
            why = f"{real} is not a registered data consumer's own file (a copy elsewhere)"
        else:
            if real not in self._verified:
                try:
                    self._verified[real] = hashlib.sha256(read_capped(real, DATA_MAX_BYTES)).hexdigest()
                except OSError as e:
                    self._verified[real] = OSError(f"{real} cannot be read ({type(e).__name__})")
            digest = self._verified[real]
            if isinstance(digest, OSError):
                why = str(digest)
            elif all(c["sha256"] == digest for c, _, _ in entries):
                return []
            else:
                why = f"{real} hashes to {digest[:12]}..., which not every registry read pins"
        return [(c, reg_path, why) for c, _, reg_path in entries]

    def executable(self, text: str, record: bool = True) -> bool:
        """Whether a word, as a file something may run, names a registered code or seam consumer
        (by its basename or its symlink target's), or a data consumer whose run file does not verify,
        or a script file while a registry this command depends on cannot be read (fail closed)."""
        names, path, real = self.target(text)
        for name in sorted(names):
            if name in self.exec_index:
                if record:
                    self.hits.extend((text, c, p, None) for c, _, p in self.exec_index[name])
                return True
        for name in sorted(names):
            if name in self.data_index:
                unverified = self.data_unverified(name, text, path, real)
                if unverified:
                    if record:
                        self.hits.extend((text, c, p, why) for c, p, why in unverified)
                    return True
        if self.errors and SCRIPT_EXT.search(base(text)):
            if record:
                self.hits.append((text, None, None, None))
            return True
        return False

    def unjudgeable(self, text: str) -> bool:
        """With a registry that cannot be read, a word in a position that RUNS it as a script (an
        interpreter's operand, a `source` operand, a shell's stdin file, a program given as a path) is
        refused whatever its name or extension (fail closed by position, not by suffix)."""
        if self.errors and text not in ("", "-", "/dev/stdin"):
            self.hits.append((text, None, None, None))
            return True
        if self.dir_unknown and text not in ("", "-", "/dev/stdin") and not text.startswith("/"):
            # TXE-9375: run after a change into a directory the shell expands, a relative file and its
            # registry cannot be found: refused as UNKNOWN, whether or not a registry was read.
            self.unresolved.append(text)
            return True
        return False

    def module(self, dotted: str) -> bool:
        """A Python module path (`tests.scripts.test_prod_release`) judged as the file it names,
        `tests/scripts/test_prod_release.py` from the hook's cwd: a code or seam consumer by its
        basename, or a data consumer whose file does not verify (Registries.executable)."""
        if not dotted or dotted.startswith(".") or dotted.endswith("."):
            return False
        return self.executable(dotted.replace(".", "/") + ".py")

    def message(self) -> str:
        tail = (" This check is a heuristic over command text and a mutable registry, not enforcement; do "
                "not rename, copy or reroute anything to get past it: ask your coordinator." + self.note)
        if self.launcher_problems:
            return ("Refused (TXE-9350): this command names a registered mutant consumer, but not through the "
                    "installed pinned wrapper in its run form: " + "; ".join(dict.fromkeys(self.launcher_problems))
                    + f". On this host the only approved entry is `{LOCAL_FORM}`." + tail)
        if self.flag_set:
            return ("Refused (TXE-9350): this command sets MUTATE_SANDBOXED. Only the pinned sandbox runner "
                    "sets it, inside its container, and the mutant tests and builders believe it. On this host "
                    f"run mutant tests only through `{LOCAL_FORM}`." + tail)
        named = [(c, p, why) for _, c, p, why in self.hits if c is not None]
        if named:
            parts = []
            for c, p, why in named:
                if why is not None:
                    parts.append(f"{c['file']} (registered as data, but its classification is UNVERIFIED: {why}, "
                                 f"not the reviewed sha256 {c['sha256'][:12]}...; registry {p}). Have the "
                                 "classification reviewed again and its sha256 updated")
                    continue
                suite = c.get("suite")
                how = f"{c['kind']} consumer, runner {c['runner']}"
                if c["runner"] != "none" and suite:
                    cmd = " ".join(shlex.quote(x) for x in self._suite_cmd(p, suite))
                    how += (f", suite {suite}, which CI runs through its own launcher, in CI; here only "
                            f"`~/.coding_global/bin/mutate-sandboxed --diagnostic --tree <worktree> "
                            f"--image sha256:<local image id> -- {cmd}`")
                else:
                    how += f", a hand-run tool: here only `{LOCAL_FORM}`"
                parts.append(f"{c['file']} ({how}; registry {p})")
            return ("Refused (TXE-9350): this runs a registered mutant consumer outside the sandbox: "
                    + " | ".join(dict.fromkeys(parts)) + ". Its mutants are executable code broken on purpose; "
                    "a plain run (also through rx, bash -c or ssh) runs them against this host or remote-dev, "
                    "outside the boundary." + tail)
        if self.errors:
            return ("Refused (TXE-9350): the mutant-consumer registry this command depends on cannot be read, "
                    "so no script it runs can be judged: " + "; ".join(f"{p}: {e}" for p, e in self.errors)
                    + ". Commands that run no script (git, cat) still pass: restore the registry first (git "
                    "restore, or git show origin/main:" + REGISTRY_REL + "), then run again." + tail)
        if self.unresolved:
            return ("Refused (TXE-9375): this command runs a script whose name the guard cannot resolve from the "
                    "command text: " + ", ".join(f"`{u}`" for u in dict.fromkeys(self.unresolved)) + ". A script "
                    "operand the shell expands (a variable, a positional parameter, a command substitution, a "
                    "pattern, `~`) can name a registered mutant consumer, and a mutant-consumer registry is "
                    "involved here"
                    + (", or the command first changes into a directory whose name the shell expands, so the file "
                       "it runs and that directory's registry cannot be found" if self.dir_unknown else "")
                    + ". Write the script's path and any directory literally, or ask your coordinator." + tail)
        return ""

    def _suite_cmd(self, reg_path: str, suite: str) -> list:
        for reg in self.loaded.values():
            if reg["path"] == reg_path and suite in reg["suites"]:
                return reg["suites"][suite]["command"]
        return ["<suite command>"]


REG: "Registries | None" = None  # set by main() for one hook call
# How many ssh or rx commands the word being judged is nested in. Inside one, a path names a file
# on another host: nothing local can verify its bytes (Registries.resolve returns None).
REMOTE_DEPTH = [0]


class Word:
    """One shell word after quote removal. A substitution contributes nothing to the text (its
    command is judged on its own); a word that is a process substitution keeps its commands."""

    def __init__(self):
        self.text = ""
        self.procsub: "list[Cmd] | None" = None  # when the word is <(...) or >(...)
        # Whether the shell expands anything in it ($VAR, ${...}, $(...), $((...)), backticks, and
        # unquoted * ? [ { ~), so that `text` is not what the program receives (TXE-8183: such
        # code is never cleared; TXE-8351: its strings are never blanked).
        self.expanded = False
        # TXE-9375 (F1): its ONLY expansion is an unquoted `~/` that starts the word: the shell's
        # home-directory expansion, which the hook resolves (Registries.resolve) while HOME is the
        # hook's own (Registries.home_ok, Judge.home_word). `expanded` stays True.
        self.home_tilde = False


class Cmd:
    """A simple command: its words, what each of its descriptors is redirected to, and the
    command piped into it."""

    def __init__(self):
        self.words: list[Word] = []
        # Descriptor ("0" is stdin, "3", "{name}") -> ("file", path) | ("procsub", cmds) |
        # ("text"|"text-expanding", here-string) | ["text"|"text-expanding", here-document body]
        # ("text-expanding" when the shell expands it first; a list, filled in when the body
        # is read at the next newline, so a duplication made before then shares it) |
        # ("unknown", descriptor) for a duplication of a descriptor this command does not set.
        self.fds: dict = {}
        self.piped_from: "Cmd | None" = None
        self.nested = False  # TXE-9375 (F1): read inside a command or process substitution
        self.group: "list[Cmd] | None" = None  # the commands of a `( ... )` this command is

    def source(self, key: str):
        """What descriptor `key` reads, as (kind, value), or None when the command does not set it."""
        return self.fds.get(key)

    def set_source(self, key: str, src):
        self.fds[key] = src

    def duplicate(self, key: str, other: str):
        """`key<&other`: key reads what `other` holds NOW (redirections apply left to right, so a
        later change to `other` does not change key)."""
        self.fds[key] = self.fds.get(other) or ("unknown", other)


REDIRECT = re.compile(r"(?:\d+|\{[A-Za-z_][A-Za-z0-9_]*\})?(?:<<<|<<-|<<|<>|<&|>&|>>|>\||&>>|&>|<|>)")
WORD_END = set(" \t\n;&|()<>")
# Unquoted characters a shell expands into other text: pathname (* ? [), brace ({) and tilde (~).
UNQUOTED_EXPANDING = set("*?[{~")


class Parser:
    """A small reader of POSIX/bash command syntax. It never fails: unterminated quotes run to the
    end, and constructs it does not know are read as words."""

    def __init__(self, src: str, depth: int = 0):
        self.s, self.i, self.depth = src, 0, depth
        self.cmds = []  # every simple command found, nested ones included
        self.heredocs = []  # (cmd, delimiter, strip_tabs, quoted) waiting for the next newline
        self.too_deep = False  # nesting past MAX_DEPTH was not read: the caller refuses
        self.braces = []  # where each open `{ ...` group starts in self.cmds
        self.expansions = 0  # how many expansions have been read (Word.expanded compares counts)
        self.writes = []  # files output redirections write (`> x.go`, `>> x.py`, `&> x.sh`)
        # TXE-9350: the text of every ${...} parameter expansion and (( ))/$(( )) arithmetic body
        # this reader reads where the shell expands it (unquoted, double-quoted, an unquoted
        # here-document, a backtick body), never inside single quotes, a comment or a quoted
        # here-document. The trust-bit check reads these, not the raw command text.
        self.params = []
        self.ariths = []
        self.functions = False  # TXE-9375 (F1): a function definition's `()` was read
        self.compounds = False  # TXE-9375 (F1): a `( ... )` subshell or `(( ... ))` command was opened
        self.fd_assign = False  # TXE-9375 (F1): a `{NAME}` redirection was read (it assigns NAME)
        # TXE-9375 (round 20, a deliberate rule): an arithmetic body holding `(` was read
        self.ariths_paren = False
        # TXE-9375 (round 19): this reader is the arithmetic fallback (an arithmetic body read as
        # commands), where `(` is numeric grouping, not a subshell or a function definition.
        self.arith_mode = False

    def record(self, src: str, i: int):
        """At `${` in src: record the expansion's text up to its matching `}`."""
        depth, j = 0, i + 1
        while j < len(src):
            if src[j] == "{":
                depth += 1
            elif src[j] == "}":
                depth -= 1
                if depth == 0:
                    break
            j += 1
        self.params.append(src[i:j + 1])

    def adopt(self, p: "Parser"):
        """Take a nested reader's findings."""
        for c in p.cmds:
            c.nested = True  # TXE-9375 (F1): inside a substitution, never a home-exempt command
        self.cmds.extend(p.cmds)
        self.writes.extend(p.writes)
        self.params.extend(p.params)
        self.ariths.extend(p.ariths)
        self.too_deep = self.too_deep or p.too_deep
        self.functions = self.functions or p.functions
        self.compounds = self.compounds or p.compounds
        self.fd_assign = self.fd_assign or p.fd_assign
        self.ariths_paren = self.ariths_paren or p.ariths_paren

    def parse(self) -> list:
        self.seq(None)
        return self.cmds

    def deeper(self) -> bool:
        """Whether one more level of nesting may be read; records it when not."""
        if self.depth < MAX_DEPTH:
            return True
        self.too_deep = True
        return False

    def sub(self, src: str, arith: bool = False) -> list:
        """Commands in shell code found inside this one (backticks, here-document substitutions;
        `arith` for an arithmetic body read as commands, TXE-9375 round 19)."""
        if not self.deeper():
            return []
        p = Parser(src, self.depth + 1)
        p.arith_mode = arith
        found = p.parse()
        self.adopt(p)
        return found

    def seq(self, end):
        """Read commands up to `end` (')' for a substitution or subshell, None for the end)."""
        s = self.s
        start = len(self.cmds)
        cur, prev = Cmd(), None

        def finish():
            nonlocal cur
            first = cur.words[0].text if cur.words else None
            group = cur.group
            if first == "{":
                self.braces.append(len(self.cmds))
            elif first == "}" and self.braces:
                group = self.cmds[self.braces.pop():]
            if group:
                # `(python3) < x.py`, `{ python3; } < x.py`, `cat x.py | (python3)`: the group's
                # redirections and pipe apply to every command inside it (an inner one wins).
                for c in group:
                    for k, v in cur.fds.items():
                        c.fds.setdefault(k, v)
                    if c.piped_from is None:
                        c.piped_from = cur.piped_from
            if cur.words or cur.fds:
                self.cmds.append(cur)
            done, cur = cur, Cmd()
            return done

        while self.i < len(s):
            c = s[self.i]
            if c in " \t":
                self.i += 1
            elif c == "\\" and s.startswith("\\\n", self.i):
                self.i += 2
            elif c == "\n":
                finish()
                prev = None
                self.i += 1
                self.read_heredocs()
            elif c == "#" and (self.i == 0 or s[self.i - 1] in " \t\n;&|()"):
                while self.i < len(s) and s[self.i] != "\n":
                    self.i += 1
            elif c == ")":
                self.i += 1
                finish()
                prev = None
                if end == ")":
                    return self.cmds[start:]
            elif c in ";&|" and not s.startswith("&>", self.i):
                op = next(o for o in ("||", "&&", ";;&", ";;", ";&", "|&", "|", ";", "&") if s.startswith(o, self.i))
                self.i += len(op)
                done = finish()
                prev = done if op in ("|", "|&") else None
                cur.piped_from = prev
            elif c == "(" and not cur.words:
                # TXE-9375 (F1, step 1 on 67b0ceb8): a `( ... )` subshell or a `(( ... ))` command
                # leaves a container that finish() does not append when it has no words or
                # redirections, so home_exempt could not see it; it is flagged where it opens.
                # Not in the arithmetic fallback, where `(` is grouping (round 19).
                if not self.arith_mode:
                    self.compounds = True
                if s.startswith("((", self.i):
                    self.arithmetic("((")
                else:
                    self.i += 1
                    if self.deeper():
                        self.depth += 1
                        cur.group = self.seq(")")
                        self.depth -= 1
            elif c == "(":
                self.i += 1  # a function definition's () or a stray bracket
                if not self.arith_mode:  # `$(( 1 + (2) ))` is grouping (round 19)
                    self.functions = True  # TXE-9375 (F1): code that may run later than its text
            elif s.startswith(("<(", ">("), self.i):
                cur.words.append(self.word())
            elif (m := REDIRECT.match(s, self.i)) and (m.group(0)[0] in "<>&{" or not self.at_word_tail()):
                self.redirect(cur, m.group(0))
            else:
                cur.words.append(self.word())
        finish()
        return self.cmds[start:]

    def at_word_tail(self) -> bool:
        return self.i > 0 and self.s[self.i - 1] not in " \t\n;&|()"

    def redirect(self, cur: Cmd, op: str):
        self.i += len(op)
        fd = op[:len(op) - len(op.lstrip("0123456789"))]
        op = op.lstrip("0123456789")
        if op.startswith("{"):
            fd, op = op[:op.index("}") + 1], op[op.index("}") + 1:]
            # TXE-9375 (round 19): recorded where it is recognised, since a later `{X}>&-` removes
            # the key from cur.fds; a `{NAME}` redirection assigns NAME in this shell.
            self.fd_assign = True
        # The descriptor this redirection sets, as a number ("00" is stdin), a {name}, or the
        # operator's default: 0 for input, 1 for output.
        key = str(int(fd)) if fd.isdigit() else (fd or ("0" if op.startswith("<") else "1"))
        while self.i < len(self.s) and self.s[self.i] in " \t":
            self.i += 1
        start = self.i
        target = self.word()
        src = ("procsub", target.procsub) if target.procsub is not None else ("file", target.text)
        if target.procsub is None and op in (">", ">>", ">|", "&>", "&>>", "<>", ">&"):
            self.writes.append(target.text)  # `>&2` names no file and matches no source extension
        if op in ("<<", "<<-"):
            raw = self.s[start:self.i]
            quoted = any(q in raw for q in "'\"\\")
            # An unquoted body is expanded by the shell ($VAR, $(...), backticks, backslashes), so
            # the text read here is not the text the program receives: "text-expanding" is never
            # cleared as data (TXE-8183).
            pending = ["text" if quoted else "text-expanding", ""]  # its body is read at the next newline
            cur.set_source(key, pending)
            self.heredocs.append((pending, target.text, op == "<<-", quoted))
        elif op == "<<<":
            cur.set_source(key, ("text-expanding" if target.expanded else "text", target.text))
        elif op in ("<&", ">&") and re.fullmatch(r"[0-9]+-?", target.text):
            cur.duplicate(key, str(int(target.text.rstrip("-"))))  # `<&3` or `<&3-` (move)
        elif op in ("<&", ">&") and target.text == "-":
            cur.fds.pop(key, None)  # closed
        elif op in ("&>", "&>>") or (op == ">&" and not fd):
            cur.set_source("1", src)
            cur.set_source("2", src)
        else:  # <, <>, >, >>, >| and a descriptor-less <& target: the file it opens
            fdp = fd_of_path(target.text) if target.procsub is None and op in ("<", "<>") else None
            if fdp == "0":
                src = cur.fds.get("0") or ("pipe", None)  # `< /dev/stdin`: what stdin holds now
            elif fdp == "?":
                src = ("unknown", "?")
            elif fdp is not None:
                src = cur.fds.get(fdp) or ("unknown", fdp)  # `< /dev/fd/3` reopens fd 3 as it is NOW
            cur.set_source(key, src)

    def read_heredocs(self):
        s = self.s
        for pending, delim, strip_tabs, quoted in self.heredocs:
            lines = []
            while self.i < len(s):
                nl = s.find("\n", self.i)
                line = s[self.i:] if nl < 0 else s[self.i:nl]
                self.i = len(s) if nl < 0 else nl + 1
                if (line.lstrip("\t") if strip_tabs else line) == delim:
                    break
                lines.append(line)
            body = "\n".join(lines)
            pending[1] = body
            if not quoted:  # an unquoted body expands $(...) and backticks: those commands run
                p = Parser(body, self.depth)
                p.dquote(None)
                self.adopt(p)
        self.heredocs = []

    def arithmetic(self, opener: str):
        """Read `((...))` or `$((...))` to its closing brackets. Bash reads `((cmd) )` as a nested
        subshell, not arithmetic, so the text inside is also read as commands: real arithmetic
        yields only harmless words."""
        s, start = self.s, self.i + len(opener)
        depth, j = 2, start
        while j < len(s) and depth:
            if s[j] == "(":
                depth += 1
            elif s[j] == ")":
                depth -= 1
            j += 1
        self.i = j
        inner = s[start:j]
        for _ in range(2):
            inner = inner.rstrip(" \t\n")
            inner = inner[:-1] if inner.endswith(")") else inner
        self.ariths.append(inner)
        if "(" in inner:
            # TXE-9375 (round 20, root's ruling): a parenthesis in an arithmetic body withdraws the
            # tilde exemption, deliberately: the fallback below reads it as a group, which this
            # check will not tell apart from a real one.
            self.ariths_paren = True
        self.sub(inner, arith=True)

    def word(self) -> Word:
        s, w = self.s, Word()
        if s.startswith(("<(", ">("), self.i):
            self.i += 2
            if self.deeper():
                self.depth += 1
                arith, self.arith_mode = self.arith_mode, False  # real shell code (round 19)
                try:
                    w.procsub = self.seq(")")
                finally:
                    self.arith_mode = arith
                self.depth -= 1
                for c in w.procsub:
                    c.nested = True  # TXE-9375 (F1): inside a process substitution
            return w
        start, begin, lead_tilde = self.expansions, self.i, False
        while self.i < len(s) and s[self.i] not in WORD_END:
            c = s[self.i]
            if c == "'":
                end = s.find("'", self.i + 1)
                end = len(s) if end < 0 else end
                w.text += s[self.i + 1:end]
                self.i = end + 1
            elif s.startswith("$'", self.i):
                # ANSI-C quoting, which tools generate (bash's printf %q, for a newline): its
                # escapes are decoded as bash decodes them (TXE-9350), so `bash -c $'x.sh\n'` names
                # x.sh. Still counted as an expansion, so Python code in it is never cleared.
                self.expansions += 1
                self.i += 2
                raw = ""
                while self.i < len(s) and s[self.i] != "'":
                    if s[self.i] == "\\" and self.i + 1 < len(s):
                        raw += s[self.i]
                        self.i += 1
                    raw += s[self.i]
                    self.i += 1
                self.i += 1
                w.text += ansi_c_decode(raw)
            elif c == '"':
                self.i += 1
                w.text += self.dquote('"')
            elif c == "\\":
                if self.i + 1 < len(s) and s[self.i + 1] != "\n":
                    w.text += s[self.i + 1]
                self.i += 2
            elif c in "$`":
                w.text += self.substitution()
            else:
                if c in UNQUOTED_EXPANDING:
                    # Pathname, brace or tilde expansion can replace the word (`python3 -c
                    # print\(\"x\ *\"\)` runs a file name as code), so it counts (TXE-8351 review).
                    self.expansions += 1
                    if c == "~" and self.i == begin:
                        # `~/`: not ~user, ~+, ~-, nor a bare `~`, which Registries.resolve does not
                        # resolve to the home directory (plugin on 5a49d6fd)
                        lead_tilde = s.startswith("~/", self.i)
                w.text += c
                self.i += 1
        w.expanded = self.expansions != start
        w.home_tilde = lead_tilde and self.expansions == start + 1
        return w

    def substitution(self) -> str:
        """At $ or a backtick: read a command substitution (its commands are recorded), an
        arithmetic expansion, or a plain $; return the text it adds to the word."""
        self.expansions += 1  # any $ or backtick, outside single quotes (TXE-8183)
        s = self.s
        if s.startswith("$((", self.i):
            self.arithmetic("$((")
            return ""
        if s.startswith("$(", self.i):
            self.i += 2
            if self.deeper():
                self.depth += 1
                # Real shell code, even inside an arithmetic body: its flags count (round 19).
                arith, self.arith_mode = self.arith_mode, False
                try:
                    for c in self.seq(")"):
                        c.nested = True  # TXE-9375 (F1): inside a command substitution (round 11)
                finally:
                    self.arith_mode = arith
                self.depth -= 1
            return ""
        if s[self.i] == "`":
            j, inner = self.i + 1, ""
            while j < len(s) and s[j] != "`":
                if s[j] == "\\" and j + 1 < len(s) and s[j + 1] in "`$\\":
                    j += 1
                inner += s[j]
                j += 1
            self.i = j + 1
            self.sub(inner)
            return ""
        if s.startswith("${", self.i):
            self.record(s, self.i)
        self.i += 1
        return "$"

    def dquote(self, stop) -> str:
        """Read double-quoted text (or an unquoted here-document body when stop is None)."""
        s, text = self.s, ""
        while self.i < len(s):
            c = s[self.i]
            if c == stop:
                self.i += 1
                return text
            if c == "\\" and self.i + 1 < len(s) and s[self.i + 1] in "$`\"\\\n":
                if s[self.i + 1] != "\n":
                    text += s[self.i + 1]
                self.i += 2
            elif c == "`" or s.startswith("$(", self.i):
                text += self.substitution()
            else:
                if c == "$":
                    # "$NAME", "${X}", "$1", "$@" are copied as text but the shell replaces them:
                    # every unescaped $ counts as an expansion (TXE-8183).
                    self.expansions += 1
                    if s.startswith("${", self.i):
                        self.record(s, self.i)
                text += c
                self.i += 1
        return text


ANSI_C_SIMPLE = {"a": "\a", "b": "\b", "e": "\x1b", "E": "\x1b", "f": "\f", "n": "\n", "r": "\r",
                 "t": "\t", "v": "\v", "\\": "\\", "'": "'", '"': '"', "?": "?"}


def ansi_c_decode(raw: str) -> str:
    """The text bash makes of a $'...' body: \\n \\t ... \\\\ \\' \\", \\NNN octal, \\xHH, \\uHHHH,
    \\UHHHHHHHH and \\cX. An unknown escape keeps its backslash, as bash does."""
    out, i, n = [], 0, len(raw)
    while i < n:
        c = raw[i]
        if c != "\\" or i + 1 >= n:
            out.append(c)
            i += 1
            continue
        e = raw[i + 1]
        if e in ANSI_C_SIMPLE:
            out.append(ANSI_C_SIMPLE[e])
            i += 2
        elif e in "01234567":
            m = re.match(r"[0-7]{1,3}", raw[i + 1:])
            out.append(chr(int(m.group(0), 8) & 0xFF))
            i += 1 + len(m.group(0))
        elif e in "xuU":
            width = {"x": 2, "u": 4, "U": 8}[e]
            m = re.match(r"[0-9A-Fa-f]{1,%d}" % width, raw[i + 2:])
            if m:
                code = int(m.group(0), 16)
                out.append(chr(code) if code <= 0x10FFFF else "�")
                i += 2 + len(m.group(0))
            else:
                out.append(raw[i:i + 2])
                i += 2
        elif e == "c" and i + 2 < n:
            out.append(chr(ord(raw[i + 2]) & 0x1F))
            i += 3
        else:
            out.append(raw[i:i + 2])
            i += 2
    return "".join(out)


def base(text: str) -> str:
    """The file a word names: a `rev:` prefix and directories removed."""
    return os.path.basename(text.rsplit(":", 1)[-1].rstrip("/"))


def mutant_named(text: str, need_ext: bool = False, registry: bool = True) -> bool:
    """A file named for mutation testing, or (TXE-9350, when `registry`) a file the registry makes
    executable-mutant: a code or seam consumer, by its basename or its symlink target's, or a data
    consumer whose run file does not verify. The name rule applies whatever the registry says."""
    name = base(text)
    # The registry first: a reserved name (guard-hook.py, mutate-sandboxed) that is a symlink to a
    # registered consumer is that consumer (TXE-9350 review 2).
    if registry and REG is not None and REG.executable(text):
        return True
    if ALLOWED.match(name) or name in GUARD_FILES:
        return False
    if not MUTANT_FILE.search(name):
        return False
    return bool(SCRIPT_EXT.search(name)) or not need_ext


def runs_unjudgeable(text: str) -> bool:
    """TXE-9350: with an unreadable registry, a word in a position that runs it as a script is
    refused whatever it is called (fail closed by position, not by file suffix)."""
    return REG is not None and REG.unjudgeable(text)


def names_mutant_script(words) -> bool:
    return any(mutant_named(w.text, need_ext=True) for w in words)


FD_DIR = re.compile(r"^/(?:dev/fd|proc/[^/]+/fd)(?:/|$)")
FD_PATH = re.compile(r"^/(?:dev/fd|proc/[^/]+/fd)/([0-9]+)$")
STD_PATHS = {"/dev/stdin": "0", "/dev/stdout": "1", "/dev/stderr": "2"}


def fd_of_path(text: str):
    """The descriptor a /dev/fd/N, /proc/<pid|self|thread-self>/fd/N or /dev/std{in,out,err} path
    names (after normalising `//`, `.` and `..`); "?" for any other path in a descriptor directory
    (a variable, `/dev/fd/$N`) or under /proc (`/proc/self/root/...`, `/proc/1/cwd/...`), which
    cannot be judged; None for any other path."""
    if not text.startswith("/"):
        return None
    p = os.path.normpath("/" + text.lstrip("/"))
    if p in STD_PATHS:
        return STD_PATHS[p]
    m = FD_PATH.match(p)
    if m:
        return str(int(m.group(1)))
    return "?" if FD_DIR.match(p) or p.startswith("/proc/") else None


def operand_is_mutant(w: Word, cmd=None, shell: bool = False, depth: int = 0, lang: str = "other") -> bool:
    """The script an interpreter runs: a file, the output of a process substitution, or a
    descriptor of the command (`python3 /dev/fd/3 3< mutants.py`). A descriptor path the command
    does not set (opened by an earlier `exec 3<`, say) cannot be judged and is refused."""
    if w.procsub is not None:
        return any(names_mutant_script(c.words) for c in w.procsub) or runs_unjudgeable("<a process substitution>")
    fd = fd_of_path(w.text)
    if fd == "0":
        return stdin_is_mutant(cmd, shell, depth, lang)
    if fd is not None:
        src = cmd.source(fd) if cmd is not None else None
        return True if src is None else source_runs_mutant(src, shell, depth, cmd, lang=lang)
    return mutant_named(w.text) or runs_unjudgeable(w.text)


def source_runs_mutant(src, shell: bool, depth: int, cmd=None, hops: int = 0, lang: str = "other") -> bool:
    """Whether an input source, read as a program, runs a mutant. A duplicated descriptor whose
    source is not set in this command is refused, and so is a file that is a descriptor path
    (`< /dev/fd/3`) the command does not set; `< /dev/stdin` reads the pipe."""
    if src is None:
        return False
    kind, value = src
    if kind == "unknown" or hops > 8:
        return True
    if kind == "pipe":
        return cmd is not None and piped_mutant(cmd)
    if kind == "file":
        # An input redirection from a descriptor path was resolved when it was read; one that is
        # still a path here (`3> /dev/fd/4`) cannot be judged.
        return True if fd_of_path(value) is not None else (mutant_named(value) or runs_unjudgeable(value))
    if kind == "procsub":
        return any(names_mutant_script(c.words) for c in value) or runs_unjudgeable("<a process substitution>")
    if kind == "text-expanding" and lang.startswith("python"):
        # The shell expands this text first: never cleared (TXE-8183), and judged on its full
        # text, since a string literal here is not the string Python receives (TXE-8351).
        lang = "python-expanded"
    return refuses(value, depth + 1) if shell else code_runs_mutant(value, lang)


def runs_evidence(code: str, lang: str) -> bool:
    """Whether code may run a file or a process. Python code that python_reads_only() could not
    clear is also judged by PY_EXTRA_RUNS, so the Python verdict is never laxer than before. Python
    code is judged on python_code_view() when it has one: its string literals and comments are
    data (TXE-8351), and constructs that can turn a string into a call count as run evidence."""
    view = python_code_view(code) if lang in ("python", "python-strict") else None
    if view is not None:
        return bool(CODE_RUNS.search(view) or PY_EXTRA_RUNS.search(view) or PY_RESOLVES.search(view))
    if lang.startswith("python"):
        code = unicodedata.normalize("NFKC", code)  # how Python reads identifiers
        return bool(CODE_RUNS.search(code) or PY_EXTRA_RUNS.search(code))
    return bool(CODE_RUNS.search(code))


def imports_mutant(code: str, lang: str) -> bool:
    """An import statement of a mutant module, not import text inside a string or a comment.
    Python code with a python_code_view() is read from that view, which knows Python's string
    syntax (a triple-quoted string holding "from mutations import x" is data)."""
    view = python_code_view(code) if lang in ("python", "python-strict") else None
    return bool(CODE_IMPORTS_MUTANT.search(view if view is not None else CODE_STRING_OR_COMMENT.sub(" ", code)))


def mutant_in_path(text: str) -> bool:
    """For Python code that may run something: the word names a mutant in any path component
    (`mutants.json`, `mutants`, `/tmp/mutate-sandboxed-x/report.json`), whatever its extension.
    A pathname alone proves neither execution nor its absence, so where the code may execute,
    any mutant-named input counts (TXE-8183)."""
    if mutant_named(text):
        return True
    # Components by the name rule only: the registry judges the whole word, the file it names.
    return any(mutant_named(p, registry=False) for p in text.rsplit(":", 1)[-1].split("/") if p)


def python_imported_modules(code: str, lang: str) -> list:
    """The module paths this code's import statements name, wherever they are (`try: import x`, in
    a def, after `if 1:`): `from a.b import c` gives a.b and a.b.c. Read with ast.parse, which
    builds a tree and runs nothing. Code that does not parse (shell-expanded text, a fragment)
    falls back to every dotted name in it whenever the word `import` appears outside its strings
    and comments: over-broad on purpose (security review of 98fdeaec8)."""
    try:
        tree = ast.parse(code)
    except Exception:  # noqa: BLE001 - SyntaxError, ValueError, RecursionError: the fallback
        stripped = CODE_STRING_OR_COMMENT.sub(" ", code)
        return PY_DOTTED.findall(code) if re.search(r"\bimport\b", stripped) else []
    out = []
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            out += [a.name for a in node.names]
        elif isinstance(node, ast.ImportFrom) and node.module and not node.level:
            out.append(node.module)
            out += [node.module + "." + a.name for a in node.names if a.name != "*"]
    return out


def code_runs_mutant(code: str, lang: str = "other") -> bool:
    """Whether code for a non-shell interpreter runs a mutant: it imports one, or it names a
    mutant script or a mutation tool and calls something that runs a file or a process. Code that
    only mentions the names (prints them, edits text that contains them) is data. Python code that
    python_reads_only() proves non-executing is data, whatever it names.
    TXE-9350: code that names MUTATE_SANDBOXED at all is refused unless python_reads_only() clears
    it (root's ruling D3: enumerating the ways to set a mapping entry fails open, so even
    `print("MUTATE_SANDBOXED=1")` outside the cleared form is refused: a known false positive). Python
    code that imports, or may run, a module whose last component is a registered consumer's
    `<name>.py` (`runpy.run_module("tests.scripts.test_prod_release")`) is refused too."""
    if lang == "python" and python_reads_only(code):
        return False
    if SANDBOX_FLAG in unicodedata.normalize("NFKC", code):
        if REG is not None:
            REG.flag_set = True
        return True
    if imports_mutant(code, lang):
        return True
    may_run = runs_evidence(code, lang)
    if lang.startswith("python") and REG is not None and (REG.loaded or REG.errors) and PY_CODING_COOKIE.search(code):
        # A coding declaration (or \r, a BOM) makes Python decode a program read as bytes
        # differently from the text read here: utf-7 can spell `import x` so that neither ast nor
        # a regex sees it (security review of 794554551). In a txe worktree such code is refused.
        REG.hits.append(("<Python code with a coding declaration>", None, None, None))
        return True
    if lang.startswith("python") and REG is not None:
        # Modules the code imports (import syntax outside strings and comments), and, only when it
        # may run something, every dotted name it holds (`runpy.run_module("a.b")`): a printed
        # module name is data (TXE-9350 review 2).
        candidates = python_imported_modules(code, lang) + (PY_DOTTED.findall(code) if may_run else [])
        if any(REG.module(t) for t in dict.fromkeys(candidates)):
            return True
    if not may_run:
        return False
    if lang.startswith("python"):
        return any(mutant_in_path(t) or TOOLS.match(base(t)) for t in CODE_TOKEN.findall(code))
    return any(mutant_named(t, need_ext=True) or TOOLS.match(base(t)) for t in CODE_TOKEN.findall(code))


# ------------------------------------------------- Python code proven not to execute (TXE-8183)
# A shared bare-word regex cannot tell `json.load(f)` (data) from `pickle.load(f)` or `exec(...)`
# (execution). Python code is therefore parsed (ast.parse only builds a tree; nothing runs) and
# cleared as data only in one supported form (Judge.python decides the form): an isolated
# interpreter (`-I`, optionally with -B/-u, and no other flag), not interactive, at the top level of
# the command or behind timeout/nice/nohup/command/env without -S, with no PYTHON* variable set.
# The code must then fit this deliberately small read/parse/print grammar, one module scope only:
# - statements: `import M[, M2]` of the modules below (no alias that shadows a builtin, a module or
#   another binding), `NAME = expr`, `with open(...) as NAME:` and expression statements;
# - expressions: constants, f-strings, tuples, lists, dicts, subscripts, comparisons and
#   arithmetic, names bound above, `module.attr` from the module's list, calls of the listed
#   builtins (open() in a literal read mode) and of the listed methods, with only the keywords
#   listed per callee;
# - nothing else: no def, lambda, class, comprehension, decorator, loop, del, global, attribute or
#   subscript assignment, rebinding of a module or builtin, *args/**kwargs, `_` name or attribute,
#   coding declaration, \r or BOM.
# Anything else, including code that does not parse, is not cleared and is judged by the run-call
# rule with the Python additions above. Trusted, not checked: the python3 found on PATH is CPython
# with an unmodified standard library, and its site-packages .pth files (which -I does not disable)
# are system state outside the command.
PY_READ_MODULES = {
    "json": {"load", "loads", "dumps"},
    # Parsing source is data: ast.parse builds a tree, and compile/exec are not in the grammar.
    "ast": {"parse", "dump", "literal_eval"},
    "sys": {"argv", "stdin", "stderr"},
}
PY_READ_BUILTINS = {"print", "len", "str", "int", "float", "bool", "repr", "list", "dict", "tuple",
                    "sorted", "min", "max", "sum", "any", "all", "open"}
PY_READ_METHODS = {"read", "get", "keys", "values", "items", "split", "strip", "splitlines",
                   "startswith", "endswith", "join", "count", "lower"}
# Keywords a cleared call may pass, per callee; none for any other call. No callable-taking keyword
# (key=, default=, object_hook=, cls=, opener=, ...).
PY_READ_KEYWORDS = {"print": {"sep", "end", "file"}, "open": {"mode", "encoding", "errors", "newline"},
                    "json.dumps": {"indent", "sort_keys", "ensure_ascii"}, "sorted": {"reverse"}}
# Every builtin name: none may be bound as a variable or used as an import alias.
BUILTIN_NAMES = set(dir(builtins))
# The flags of the supported isolated form.
PY_CLEAR_FLAGS = {"I", "B", "u"}
# Wrappers a cleared command may sit behind (env without -S: -S recurses and is not a clearance form).
PY_CLEAR_WRAPPERS = {"timeout", "gtimeout", "nice", "nohup", "command", "env"}
# Run evidence for Python code that was not cleared, on top of CODE_RUNS: dynamic access to
# builtins, executable deserialization (pickle.load is execution; json.load is not), loaders,
# interpreters and process pools.
PY_EXTRA_RUNS = re.compile(r"\b(?:getattr|setattr|__builtins__|builtins|globals|locals|vars|compile|breakpoint|"
                           r"pickle|cPickle|_pickle|marshal|shelve|dill|cloudpickle|joblib|ctypes|cffi|"
                           r"multiprocessing|pty|importlib|exec_module|load_module|run_path|run_module|"
                           r"startfile|create_subprocess_\w+|InteractiveInterpreter|InteractiveConsole|codeop|"
                           # os's process calls imported by name (`from os import execv, popen`).
                           r"exec[lv]\w*|spawn[lv]\w*|posix_spawnp?|popen\w*|"
                           # sys calls that resolve a callable by name or run a file (TXE-8351 review).
                           r"breakpointhook|remote_exec)\b"
                           r"|\bcode\s*\.\s*interact")
# A coding declaration on line 1 or 2 makes Python decode a program read as bytes (stdin, a
# here-document, a descriptor) differently from the text parsed here (utf-7 can hide code).
# Python's lines end at \r, \n or \r\n, str.splitlines() also splits at \f, \x1c-\x1e, \x85 and
# others, so "line 1 or 2" is not located here at all: a coding comment ANYWHERE, a \r, or a BOM
# keeps code from being cleared.
PY_CODING_COOKIE = re.compile(r"#.*?coding[:=]|\r|\ufeff")  # re reads \ufeff as U+FEFF (BOM)
_read_only_cache: dict = {}


def python_reads_only(code: str) -> bool:
    """Whether Python code is proven, within the supported grammar above, not to execute anything."""
    if code not in _read_only_cache:
        try:
            _read_only_cache[code] = _python_reads_only(code)
        except Exception:  # noqa: BLE001 - SyntaxError, RecursionError, ...: not cleared
            _read_only_cache[code] = False
    return _read_only_cache[code]


def _python_reads_only(code: str) -> bool:
    if PY_CODING_COOKIE.search(code):
        return False
    tree = ast.parse(code)
    if not isinstance(tree, ast.Module):
        return False
    # Bindings, in one module scope (the grammar has no def, lambda, class or comprehension).
    modules, variables = {}, set()

    def bind(name: str) -> bool:
        """A new or repeated plain variable; never a module or any builtin name (exec, open, print,
        ...), and never `_`-prefixed."""
        if name in modules or name in PY_READ_MODULES or name in BUILTIN_NAMES or name.startswith("_"):
            return False
        variables.add(name)
        return True

    for stmt in tree.body:
        if isinstance(stmt, ast.Import):
            for a in stmt.names:
                name = a.asname or a.name
                if a.name not in PY_READ_MODULES or name in BUILTIN_NAMES or name in variables \
                        or modules.get(name, a.name) != a.name or name.startswith("_"):
                    return False
                modules[name] = a.name
        elif isinstance(stmt, ast.Assign):
            if not all(isinstance(t, ast.Name) and bind(t.id) for t in stmt.targets):
                return False  # no attribute, subscript, tuple or starred target
        elif isinstance(stmt, ast.With):
            for item in stmt.items:
                ctx = item.context_expr
                if not (isinstance(ctx, ast.Call) and isinstance(ctx.func, ast.Name) and ctx.func.id == "open"):
                    return False
                if item.optional_vars is not None and not (
                        isinstance(item.optional_vars, ast.Name) and bind(item.optional_vars.id)):
                    return False
            if not all(isinstance(s, (ast.Expr, ast.Assign)) for s in stmt.body):
                return False
            for s in stmt.body:
                if isinstance(s, ast.Assign) and not all(isinstance(t, ast.Name) and bind(t.id) for t in s.targets):
                    return False
        elif not isinstance(stmt, ast.Expr):
            return False
    parents = {}
    for node in ast.walk(tree):
        for child in ast.iter_child_nodes(node):
            parents[child] = node
    allowed = (ast.Module, ast.Expr, ast.Assign, ast.With, ast.withitem, ast.Import, ast.alias, ast.Call,
               ast.keyword, ast.Name, ast.Attribute, ast.Subscript, ast.Slice, ast.Constant, ast.JoinedStr,
               ast.FormattedValue, ast.Tuple, ast.List, ast.Dict, ast.Compare, ast.BoolOp, ast.BinOp,
               ast.UnaryOp, ast.IfExp, ast.Load, ast.Store, ast.operator, ast.boolop, ast.cmpop, ast.unaryop)
    for node in ast.walk(tree):
        if not isinstance(node, allowed):
            return False  # def, lambda, comprehension, loop, del, global, starred, await, ...
        if isinstance(node, ast.Name):
            parent = parents.get(node)
            if isinstance(node.ctx, ast.Store):
                continue  # checked by bind() above
            if node.id in modules:
                if not isinstance(parent, ast.Attribute):
                    return False  # a module only as `module.attr`, never passed on
            elif node.id in PY_READ_BUILTINS:
                if not (isinstance(parent, ast.Call) and parent.func is node):
                    return False  # a builtin only called, never passed as a callback
            elif node.id not in variables:
                return False  # an unbound or unknown name
        elif isinstance(node, ast.Attribute):
            if not isinstance(node.ctx, ast.Load) or node.attr.startswith("_"):
                return False  # no attribute assignment or deletion (json.load = ...)
            parent = parents.get(node)
            if isinstance(node.value, ast.Name) and node.value.id in modules:
                if node.attr not in PY_READ_MODULES[modules[node.value.id]]:
                    return False
            elif not (isinstance(parent, ast.Call) and parent.func is node and node.attr in PY_READ_METHODS):
                return False  # any other attribute only as a listed method being called
        elif isinstance(node, (ast.Subscript, ast.Tuple, ast.List)) and not isinstance(node.ctx, ast.Load):
            return False
        elif isinstance(node, ast.Call):
            if any(isinstance(a, ast.Starred) for a in node.args):
                return False
            f = node.func
            if isinstance(f, ast.Name) and f.id in PY_READ_BUILTINS:
                callee = f.id
            elif isinstance(f, ast.Attribute) and isinstance(f.value, ast.Name) and f.value.id in modules:
                callee = modules[f.value.id] + "." + f.attr
            elif isinstance(f, ast.Attribute) and f.attr in PY_READ_METHODS:
                callee = "." + f.attr
            else:
                return False  # a call of a call's result, a subscript, a variable, ...: not judged
            if any(k.arg is None or k.arg not in PY_READ_KEYWORDS.get(callee, ()) for k in node.keywords):
                return False
            if callee == "open" and not _open_reads_only(node):
                return False
    return True


def _open_reads_only(node) -> bool:
    """open() with no mode, or a literal mode that neither writes, appends, creates nor updates,
    and no opener."""
    if len(node.args) > 2:
        return False  # buffering, encoding, ... and the opener only by keyword, if at all
    mode = node.args[1] if len(node.args) > 1 else None
    for k in node.keywords:
        if k.arg == "mode":
            mode = k.value
    if mode is None:
        return True
    return isinstance(mode, ast.Constant) and isinstance(mode.value, str) and not set(mode.value) & set("wax+")


# ------------------------------------------- Python string literals are data (TXE-8351)
# An editing script carries the text it writes as string literals: Markdown with `code spans`,
# TypeScript whose writes are called mutations. Searched as one text, those literals supplied both
# halves of the run-call rule (a backtick or `system` as the run call, `mutation` as the name),
# so a script that only replaced text was refused. The run call is therefore looked for in the
# code itself: python_code_view() is the source with every string literal and comment blanked out,
# positions kept (tokenize, which runs nothing, knows Python's string syntax: triple quotes,
# prefixes, f-strings). Names are still looked for in the full text, strings included, because a
# string is what names the file a real run call runs (`subprocess.run(["python3", "mutants.py"])`).
#
# The view exists only when blanking a string cannot hide how a string becomes a call; otherwise
# the code is judged on its full text, as before:
# - Python runs the text as written (not "python-expanded": shell expansion, or an interpreter flag
#   outside PY_VIEW_FLAGS, such as -x, which skips the first line, a PYTHON* variable, or code
#   nested in bash -c, eval, env -S or go -exec, whose text an outer shell expanded first), it
#   tokenizes and parses, and it
#   has no coding comment, \r or BOM (PY_CODING_COOKIE); the view is judged in NFKC form, the
#   form in which Python reads identifiers;
# - every import comes before any other statement, at module level;
# - every import is of a module in PY_TEXT_MODULES, absolute, and sys is used only as
#   `sys.<attr>` for an attribute in PY_SYS_ATTRS; no from-import of a private name or `*`;
# - in 3.11 and earlier an f-string is one STRING token, so a string with an f or t prefix is kept.
# On the view, PY_RESOLVES also counts as run evidence: a dunder, a private attribute, a frame or
# code attribute, help() (it imports a module by name) and sys.modules can each look up a callable
# by a name that only a string holds.
# Text-handling modules whose calls never turn a string into code or a process. os is one: each of
# its process calls is a name in the code, which CODE_RUNS or PY_EXTRA_RUNS sees.
PY_TEXT_MODULES = frozenset({"os", "sys", "re", "json", "pathlib", "io", "shutil", "textwrap", "difflib",
                             "glob", "fnmatch", "hashlib", "tempfile"})
# sys is a text module only through these attributes (TXE-8351 review): others resolve a callable
# from a string or the environment (breakpointhook reads PYTHONBREAKPOINT="os.system"), run a file
# (remote_exec) or reach other modules (modules, path, meta_path). The name sys may not be used any
# other way (passed on, rebound, aliased to something that is).
PY_SYS_ATTRS = frozenset({"argv", "stdin", "stdout", "stderr", "exit", "platform", "version",
                          "version_info", "maxsize", "byteorder", "getdefaultencoding",
                          "getfilesystemencoding"})
# Interpreter flags that leave the source Python runs as written and import nothing. Any other
# means the view is not built (TXE-8351 review): -x skips the first line, -W imports a warning
# category's module, and -X and -i are not modelled.
PY_VIEW_FLAGS = frozenset("BbdEIOPqRsSuv")
PY_RESOLVES = re.compile(r"\b__\w+|\.\s*_\w*|\.\s*(?:f|gi|cr|ag|tb|co)_\w+|\b(?:help|modules|_getframe)\b")
PY_BLANKED = {tokenize.COMMENT} | {getattr(tokenize, n) for n in ("FSTRING_MIDDLE", "TSTRING_MIDDLE")
                                   if hasattr(tokenize, n)}
_view_cache: dict = {}


def python_code_view(code: str):
    """Python code with its string literals and comments blanked, or None when that view is not
    sound for this code (see above)."""
    if code not in _view_cache:
        try:
            _view_cache[code] = _python_code_view(code)
        except Exception:  # noqa: BLE001 - SyntaxError, TokenError, RecursionError, ...: no view
            _view_cache[code] = None
    return _view_cache[code]


def _python_code_view(code: str):
    if PY_CODING_COOKIE.search(code):
        return None
    tree = ast.parse(code)
    # Every import runs before anything else (TXE-8351 review): an import after a statement could
    # load a module file that statement wrote (`open("json.py", "w").write(...); import json`).
    leading = 0
    while leading < len(tree.body) and (isinstance(tree.body[leading], (ast.Import, ast.ImportFrom)) or (
            leading == 0 and isinstance(tree.body[0], ast.Expr) and isinstance(tree.body[0].value, ast.Constant))):
        leading += 1
    if any(isinstance(n, (ast.Import, ast.ImportFrom)) for s in tree.body[leading:] for n in ast.walk(s)):
        return None
    sys_names = {"sys"}  # names bound to the sys module: `import sys`, `import sys as s`
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            modules = [a.name for a in node.names]
            sys_names.update(a.asname for a in node.names if a.asname and a.name.split(".")[0] == "sys")
        elif isinstance(node, ast.ImportFrom):
            if node.level or not node.module:
                return None  # a relative import names no module this list can judge
            modules = [node.module]
            if node.module == "sys" and any(a.name not in PY_SYS_ATTRS for a in node.names):
                return None
            if any(a.name.startswith("_") or a.name == "*" for a in node.names):
                return None  # a private name (`from os import _execvpe`) or `*` is not judged by name
        else:
            continue
        if any(m.split(".")[0] not in PY_TEXT_MODULES for m in modules):
            return None
    # A text module re-exports other modules (`pathlib.operator`, `pathlib.os`, `re.functools`):
    # an attribute or from-import naming a standard-library module reaches past the text list
    # (TXE-8351 review). os.path is not a top-level module name, so it stays.
    stdlib = getattr(sys, "stdlib_module_names", None)
    if stdlib is None:
        return None  # before Python 3.10 the list is not known: no view
    bound_modules = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            bound_modules.update((a.asname or a.name).split(".")[0] for a in node.names)
        elif isinstance(node, ast.ImportFrom) and any(a.name in stdlib for a in node.names):
            return None  # from pathlib import os
    for node in ast.walk(tree):
        if isinstance(node, ast.Attribute) and node.attr in stdlib:
            root = node.value
            while isinstance(root, ast.Attribute):
                root = root.value
            if isinstance(root, ast.Name) and (root.id in bound_modules or root.id in sys_names):
                return None  # pathlib.operator, shutil.os, os.path.genericpath.os, at any depth
    parents = {child: node for node in ast.walk(tree) for child in ast.iter_child_nodes(node)}
    for node in ast.walk(tree):
        if isinstance(node, ast.Name) and (node.id in sys_names or node.id in bound_modules):
            # A module only as `module.attr` (sys only through PY_SYS_ATTRS): never rebound, passed
            # on or held, so `p = pathlib; p.operator` cannot hide a module (local security review).
            parent = parents.get(node)
            if not (isinstance(parent, ast.Attribute) and parent.value is node
                    and (node.id not in sys_names or parent.attr in PY_SYS_ATTRS)):
                return None  # sys.breakpointhook, `m = sys`, `p = pathlib`, f(os), [os][0], ...
        if isinstance(node, ast.Attribute) and node.attr == "sys":
            return None  # os.sys is the sys module by another path
    line_starts = [0] + [i + 1 for i, ch in enumerate(code) if ch == "\n"]
    view = list(code)
    for tok in tokenize.generate_tokens(io.StringIO(code).readline):
        if tok.type == tokenize.ERRORTOKEN:
            return None
        prefix = re.match(r"[A-Za-z]*", tok.string).group(0).lower() if tok.type == tokenize.STRING else ""
        if tok.type in PY_BLANKED or (tok.type == tokenize.STRING and not set(prefix) & set("ft")):
            a = line_starts[tok.start[0] - 1] + tok.start[1]
            b = line_starts[tok.end[0] - 1] + tok.end[1]
            if code[a:b] != tok.string:
                return None  # positions that do not match the text (an escaped {{ in an f-string)
            for k in range(a, b):
                if view[k] != "\n":
                    view[k] = " "
    # Python reads identifiers in NFKC form, so a fullwidth `ｅｘｅｃ` is exec: judge that form.
    return unicodedata.normalize("NFKC", "".join(view))


def stdin_is_mutant(cmd, shell: bool, depth: int, lang: str = "other") -> bool:
    """An interpreter with no script reads its program from stdin."""
    if cmd is None:
        return False
    # A redirection of stdin wins over the pipe: a file, a process substitution
    # (python3 < <(cat mutants.py)), a here-document or here-string, or a duplicated descriptor.
    # A redirection from a descriptor path (`< /dev/stdin`, `< /dev/fd/3`) is followed.
    if cmd.source("0") is not None:
        return source_runs_mutant(cmd.source("0"), shell, depth, cmd, lang=lang)
    return piped_mutant(cmd)


def piped_mutant(cmd) -> bool:
    if cmd.piped_from is None:
        return False
    # TXE-9350: with an unreadable registry a script piped into an interpreter cannot be judged.
    return names_mutant_script(cmd.piped_from.words) or runs_unjudgeable("<a piped program>")


def code_and_args_run_mutant(code: str, rest: list, env=(), lang: str = "other") -> bool:
    """Code given on the command line, its arguments and the command's variable assignments: the
    code runs a mutant itself, or it calls something that runs a file or a process and an
    argument or an assigned value names a mutant (`python3 -c 'exec(open(sys.argv[1]).read())'
    mutants.py`, `M=mutants.py python3 -c '...os.environ["M"]...'`). Python code proven not to
    execute (python_reads_only) only reads its arguments, so they are data."""
    if lang == "python" and python_reads_only(code):
        return False
    if code_runs_mutant(code, lang):
        return True
    # TXE-9350 D3: the trust bit's name passed to code as an argument or a value it may read
    # (`os.environ[sys.argv[1]] = "1"` with MUTATE_SANDBOXED as argv[1]).
    if any(SANDBOX_FLAG in w.text for w in rest) or any(SANDBOX_FLAG in str(v) for v in env):
        if REG is not None:
            REG.flag_set = True
        return True
    if not runs_evidence(code, lang):
        return False
    named = mutant_in_path if lang.startswith("python") else mutant_named
    return any(named(w.text) for w in rest) or any(named(v) for v in env)


# ------------------------------------------- Inert entries (TXE-9373; see the comment above)
INERT_PARSE = ("/usr/bin/env", "-i", "/bin/bash", "--norc", "--noprofile", "-n", "--")
QUERY_HOOK = "/.coding_global/hooks/mutant-run-guard"
QUERY_REF = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._/@{}^~-]*$")


def sole_command_tokens(command: str):
    """The whole tool-call text as shlex reads it, with the shell's operator characters
    (; & | ( ) < >) split out as tokens of their own; None for text shlex cannot split (an
    unterminated quote, a trailing escape). An inert entry applies only when these tokens are
    exactly its words: so no list, pipeline, group, subshell, redirection, background `&`,
    comment or second line is around it, whatever the reader made of them."""
    try:
        lex = shlex.shlex(command, posix=True, punctuation_chars=True)
        lex.whitespace_split = True
        lex.commenters = ""  # a `#` stays a token, so a trailing comment is never stripped away
        return list(lex)
    except ValueError:
        return None


def _literal(w: Word) -> bool:
    return w.procsub is None and not w.expanded and w.text != ""


def _plain_command(words: list, cmd) -> bool:
    """One simple command with no redirection, pipe input or group, whose program word is not
    itself a registered consumer (by basename or symlink target)."""
    if cmd is None or cmd.fds or cmd.piped_from is not None or cmd.group is not None or not words:
        return False
    return REG is None or not REG.executable(words[0].text, record=False)


def inert_parse_entry(words: list, cmd) -> bool:
    """`/usr/bin/env -i /bin/bash --norc --noprofile -n -- FILE`, exactly, every word literal."""
    if len(words) != len(INERT_PARSE) + 1 or not all(_literal(w) for w in words):
        return False
    if tuple(w.text for w in words[:-1]) != INERT_PARSE or not _plain_command(words, cmd):
        return False
    if REG is not None and REG.executable(INERT_PARSE[2], record=False):
        return False
    target = words[-1].text
    return target != "-" and fd_of_path(target) is None


def inert_query_entry(words: list, cmd, home_named: bool, raw: str = "") -> bool:
    """`~/.coding_global/hooks/mutant-run-guard --query [--ref REV] -- PATH...` (or the absolute
    path under HOME), exactly. The program word resolves through HOME, so a command whose text
    names HOME anywhere (`HOME=/tmp/x; ~/...`, `export HOME`) gets no allowance. The reader removes
    quotes, so the `~` form is checked against the raw command text too: only an unquoted,
    unescaped leading `~/` expands (`'~/…'` or `\\~/…` runs `./~/…` in the working directory)."""
    home = os.path.expanduser("~")
    if not words or words[0].procsub is not None or words[0].text not in ("~" + QUERY_HOOK, home + QUERY_HOOK):
        return False
    if words[0].text == "~" + QUERY_HOOK and not re.match(r"[ \t]*~" + re.escape(QUERY_HOOK) + r"[ \t]", raw):
        return False
    if home_named or not all(_literal(w) for w in words[1:]) or not _plain_command(words, cmd):
        return False
    rest = [w.text for w in words[1:]]
    if rest[:1] != ["--query"]:
        return False
    rest = rest[1:]
    if rest[:1] == ["--ref"]:
        if len(rest) < 2 or not QUERY_REF.match(rest[1]):
            return False
        rest = rest[2:]
    return rest[:1] == ["--"] and len(rest) > 1


class Judge:
    def __init__(self, depth: int, outer=None):
        self.depth = depth
        self.vars = {}
        # Assignments of the command this one is nested in (eval, env -S, bash -c, go -exec): read
        # as values its code may see and for PYTHON* detection, never to resolve a program, since
        # an unexported variable is empty in a child shell.
        self.outer = dict(outer or {})
        self.env_assigned = []
        self.env_assigned_names = []
        self.via = []  # wrappers and runners the current command was reached through
        self.nest = 0
        self.pending = False  # TXE-9375 (F2): an UNKNOWN env or sudo word in this program() call
        # TXE-9373: set by refuses() at the top level of a tool call that the reader reads as ONE
        # simple command: shlex's tokens of the whole text (sole_command_tokens), which an inert
        # entry must equal word for word. None everywhere else.
        self.sole_tokens: "list | None" = None
        self.home_named = True
        self.raw_command = ""

    def env_values(self) -> list:
        """Values a command's code may read from its environment: shell assignments made so far
        (conservatively, exported or not), the enclosing command's, and this command's own
        `env NAME=value` assignments."""
        return list(self.vars.values()) + list(self.outer.values()) + self.env_assigned

    def context(self) -> dict:
        """Assignments a nested command inherits as values (see `outer`)."""
        ctx = {**self.outer, **self.vars}
        ctx.update(n.partition("=")[::2] for n in self.env_assigned_names)
        return ctx

    # ------------------------------------------- TXE-9375 (scope S3)
    @staticmethod
    def unresolved(w: Word) -> bool:
        """A word the shell expands, in a position that runs it: refused (UNKNOWN) while a
        mutant-consumer registry is involved in the call (one was read, one failed to read, or the
        command changed into a directory the shell expands); elsewhere the literal judgement it
        always had stays (README "Documented limits"). Nothing is resolved: no value is guessed.
        The one exception is the hook's own home (F1): a word whose only expansion is a leading `~`
        while the command cannot change HOME keeps the literal judgement, which resolves `~/`."""
        if REG is None or not (REG.loaded or REG.errors or REG.dir_unknown):
            return False
        if Judge.home_word(w):
            return False
        REG.unresolved.append(w.text or "<an expanded word>")
        return True

    @staticmethod
    def home_word(w: Word) -> bool:
        """TXE-9375 (F1): `~/x` in a command home_exempt grants (only home_safe_command commands
        before it, no construct, no HOME/BASH_ENV/ENV/PATH change, not nested). Not a
        bare `~` (Registries.resolve resolves only `~/`), `"~/x"` or `\\~/x` (no expansion),
        `~user`, `~+`, `~/x$Y` or `~/*` (more than the tilde), and not `$HOME/x` (a parameter
        expansion, never exempt)."""
        return getattr(w, "home_tilde", False) and w.procsub is None and REG is not None and REG.home_ok

    def operand(self, w: Word, cmd=None, shell: bool = False, lang: str = "other") -> bool:
        """An interpreter's script operand (also --rcfile, go run's files): today's judgement of its
        text (the floor), then, when the shell expands it (`bash "$V"`, `python3 "$(x)"`,
        `bash ~root/x`), UNKNOWN in a registry context (TXE-9375 decision A); `bash ~/x` while HOME
        is the hook's keeps the literal judgement (Judge.home_word). A process substitution keeps its own
        judgement (operand_is_mutant)."""
        return operand_is_mutant(w, cmd, shell, self.depth, lang) or (
            w.expanded and w.procsub is None and self.unresolved(w))

    def change_dir(self, w) -> None:
        """cd, pushd or env -C into a directory word the shell expands: the directory is unknown, so
        every relative file run after it, and its registry, is unknown (Registries.dir_unknown)."""
        if REG is not None and w is not None and (w.expanded or w.procsub is not None) and not self.home_word(w):
            REG.cwd_changes = True
            REG.dir_unknown = True

    def runs_mutation(self, cmd: Cmd) -> bool:
        self.env_assigned = []  # per command; never used to resolve a program
        self.env_assigned_names = []
        self.via = []
        words = list(cmd.words)
        # TXE-9373: the two inert entries, only when this command IS the whole tool call (nothing
        # before, after or around it). Checked before any assignment or program dispatch, so a
        # prefix (`BASH_ENV=x /usr/bin/env -i ...`) or a wrapper is never an inert entry.
        if (self.sole_tokens is not None and self.depth == 0 and self.nest == 0
                and [w.text for w in words] == self.sole_tokens
                and (inert_parse_entry(words, cmd) or inert_query_entry(words, cmd, self.home_named, self.raw_command))):
            return False
        if words and words[0].text in DECLARERS:  # export NAME=value, declare -x NAME=value, ...
            for w in words[1:]:
                if ASSIGN.match(w.text) and w.procsub is None:
                    k, _, v = w.text.partition("=")
                    self.vars[k.rstrip("+")] = v
                    if self.sets_sandbox_flag(w.text):
                        return True
        for w in words:  # a simple VAR=value before the command names a program later
            if ASSIGN.match(w.text) and w.procsub is None:
                k, _, v = w.text.partition("=")
                self.vars[k.rstrip("+")] = v
                if self.sets_sandbox_flag(w.text):
                    return True
            else:
                break
        return self.program(words, cmd)

    @staticmethod
    def sets_sandbox_flag(assignment: str) -> bool:
        """TXE-9350: only the pinned runner sets MUTATE_SANDBOXED, inside its container."""
        m = re.match(r"([A-Za-z_][A-Za-z0-9_]*)(?:\[([^\]]*)\])?", assignment)  # as ASSIGN reads it
        name, subscript = (m.group(1), m.group(2) or "") if m else ("", "")
        # NAME= and NAME[i]=, and an assignment inside another array's subscript (a[NAME=1]=x),
        # which is arithmetic.
        if name != SANDBOX_FLAG and not ARITH_SET.search(subscript):
            return False
        if REG is not None:
            REG.flag_set = True
        return True

    def program(self, words: list, cmd) -> bool:
        """Runners and find -exec recurse here; past MAX_DEPTH levels the command is refused, so
        a deep chain cannot exhaust the stack and fail open."""
        self.nest += 1
        outer_pending, self.pending = self.pending, False
        try:
            # TXE-9375 (F2): an UNKNOWN env or sudo word is recorded as pending while main's
            # reading of the same command runs to its end (so main's own hit, and its message,
            # come first), then joins the verdict here.
            return True if self.nest > MAX_DEPTH else (self._program(words, cmd) or self.pending)
        finally:
            self.nest -= 1
            self.pending = outer_pending

    def _program(self, words: list, cmd) -> bool:
        i = 0
        while i < len(words):
            t = words[i].text
            if ASSIGN.match(t) or t in KEYWORDS:
                if ASSIGN.match(t) and self.sets_sandbox_flag(t):
                    return True
                i += 1
                continue
            if t == "function":  # function NAME [()] { body }: the body is judged as commands
                i += 2
                continue
            if t in DATA_KEYWORDS:
                return False
            prog = base(t)
            var = VARIABLE.match(t)
            if var and (var.group(1) or var.group(2)) in self.vars:
                prog = base(self.vars[var.group(1) or var.group(2)].split(" ")[0])
            if "/" not in t and t and words[i].procsub is None and REG is not None and not VARIABLE.match(t):
                # A bare name runs the first executable of that name on PATH (the command's own
                # PATH= when it sets one): a symlink there to a consumer is that consumer (review 7).
                found = self.on_path(t)
                if found and REG.executable(found):
                    return True
            if "/" in t and words[i].procsub is None and REG is not None and (REG.executable(t) or runs_unjudgeable(t)):
                # A program given as a path is checked as a file BEFORE any wrapper or builtin
                # dispatch: /tmp/env, /tmp/rx or /tmp/ssh may be a symlink to a registered consumer
                # (TXE-9350 review 3). A bare name is looked up on PATH and judged by its name.
                return True
            if self.names_flag_target(prog, words[i + 1:]):
                return True
            if prog in ("cd", "pushd", "popd") and REG is not None:
                # The target, quote-removed (`cd '/tmp/a b/txe'`), names a worktree whose registry
                # judges what runs next, and the directory relative words run from (Registries.chdir).
                REG.chdir(next((w.text for w in words[i + 1:] if not w.text.startswith("-")), ""))
                # TXE-9375: a target the shell expands is an unknown directory (Judge.change_dir).
                self.change_dir(next((w for w in words[i + 1:] if w.expanded or not w.text.startswith("-")), None))
            if prog == "let" and any(ARITH_SET.search(a.text) for a in words[i + 1:]):
                if REG is not None:
                    REG.flag_set = True  # let evaluates its words as arithmetic
                return True
            if prog == "rx" and words[i].procsub is None:
                self.via.append("rx")
                return self.rx(words[i + 1:])
            if prog == "ssh" and words[i].procsub is None:
                self.via.append("ssh")
                return self.ssh(words[i + 1:], cmd)
            if prog in WRAPPERS:
                self.via.append(prog)
                nxt = self.past_wrapper(prog, words, i + 1, cmd)
                if isinstance(nxt, bool):
                    return nxt
                i = nxt
                continue
            return self.judge(prog, words[i], words[i + 1:], cmd)
        return False

    def on_path(self, name: str):
        """The file `name` runs as on PATH: the command's own PATH (a `PATH=...` assignment, its
        $PATH expanded from the environment) or the hook's, searched in order; None if none."""
        env_path = os.environ.get("PATH", "")
        # The effective PATH: an `env PATH=...` wrapper assignment wins over the shell's (review 8).
        assigned = dict(n.partition("=")[::2] for n in self.env_assigned_names)
        shell_path = {**self.outer, **self.vars}.get("PATH", env_path)
        shell_path = re.sub(r"\$\{?PATH\}?", lambda _: env_path, shell_path)
        # $PATH inside an env PATH= value is the shell's effective PATH, itself expanded.
        value = re.sub(r"\$\{?PATH\}?", lambda _: shell_path, assigned["PATH"]) if "PATH" in assigned else shell_path
        home = os.path.expanduser("~")
        value = re.sub(r"\$\{?HOME\}?", lambda _: home, value)
        for d in value.split(":"):
            d = os.path.expanduser(d) if d else "."
            if not os.path.isabs(d) and REG is not None:
                d = os.path.join(REG.cwd, d)
            cand = os.path.join(d, name)
            if os.path.isfile(cand) and os.access(cand, os.X_OK):
                return cand
        return None

    @staticmethod
    def env_option_unknown(t: str) -> bool:
        """An env option word this guard does not read (TXE-9375): `-` (env -i), `-a`/`--argv0`,
        an abbreviated or unknown long option, or a short cluster with a letter outside i, 0, v and
        the value letters u, C, P, S."""
        if t == "-":
            return True
        if t.startswith("--"):
            return t.split("=", 1)[0] not in ENV_LONG
        for ch in t[1:]:
            if ch in "uCPS":
                return False  # the rest of the cluster is its value
            if ch not in "i0v":
                return True
        return False

    def env_word_unknown(self, prog: str, w: Word) -> bool:
        """A word before the program that env or sudo may read as an assignment, or that this guard
        cannot read (TXE-9375): one the shell expands, a word holding `=` whose name is not an
        identifier (env and sudo take EVERY such word as an assignment: `env 'BASH_FUNC_x%%=...'`,
        `env 'A.B=1'`), or an env option this guard does not read."""
        t = w.text
        if w.expanded or w.procsub is not None:
            return True
        if "=" in t and not t.startswith("-") and not ASSIGN.match(t):
            return True
        return prog == "env" and t.startswith("-") and t != "--" and self.env_option_unknown(t)

    def env_word_runs(self, words: list, i: int, cmd) -> bool:
        """TXE-9375, for an env or sudo word env_word_unknown() names: refused when its value is an
        exported bash function (BASH_FUNC_<name>%% or BASH_FUNC_<name>()) whose body is refused as
        code, or whose body the shell expands (UNKNOWN in a registry context); when it, or any word
        after it up to the word env certainly runs, is a word the shell expands (UNKNOWN there, with
        no exception); or when the command started at any word from it on is refused (any_split),
        so every reading of it is judged. The reading before TXE-9375 continues after it (the floor)."""
        # Every exported function from this word on, not only this one (S3 review P1-1): env passes
        # a whole chain of assignments (`env 'A%%=1' 'BASH_FUNC_x%%=...' bash -c x`).
        for x in words[i:]:
            name, eq, value = x.text.partition("=")
            if eq and re.fullmatch(r"BASH_FUNC_.+(?:%%|\(\))", name):
                if (x.expanded or x.procsub is not None) and self.unresolved(x):
                    return True
                if refuses(value, self.depth + 1, self.context()):
                    return True
        # Every word from this one on that the shell expands is UNKNOWN in a registry context, with
        # no exception (S3 r3/r4, option A). It may be an exported function
        # (`F='BASH_FUNC_x%%=...'; env 'A%%=1' "$F" bash -c x`), or itself an option that defines
        # one and starts a shell (`X="-S 'BASH_FUNC_x%%=...' bash -c x"; env "$X" true`), so no
        # program after it can be established. The scan ends only at a word env certainly runs:
        # a literal word that is neither an option nor an assignment, with no option before it
        # from this word on (an option may take it as its value: `env -a true "$F" ...`).
        option = False
        for x in words[i:]:
            if x.expanded or x.procsub is not None:
                if self.unresolved(x):
                    return True
            elif x.text.startswith("-"):
                option = True
            elif "=" not in x.text and not option:
                break
        return self.any_split(words, i, cmd)

    def any_split(self, words: list, start: int, cmd) -> bool:
        """The command may start at any word from `start` on: refused when any start is refused."""
        return any(self.program(list(words[k:]), cmd) for k in range(start, len(words)))

    def speculate(self, reading) -> bool:
        """TXE-9375 (S3 r7): run a reading main never makes (every start of an env or sudo command,
        an exported function's body as code) so that, when it does not refuse, it leaves no trace:
        this Judge's state and the shared registry state are restored exactly as they were. A
        candidate reading may assign (`env PATH=...`), change directory or load a registry, and
        none of that may reach the reading main makes. Both are restored after a refusal too (S3
        r8): a refusal under an approved launcher in its run form is allowed, and the commands
        after it are judged on. Only the refusal's own records are kept, since the message and
        the launcher read them: new hits, UNKNOWNs, launcher problems, registry errors and the
        added count, and the flags that only make later judgement stricter (flag_set,
        dir_unknown, cwd_changes). Its directory, registries and assignments are dropped."""
        judge = copy.deepcopy(self.__dict__)
        reg = copy.deepcopy(REG.__dict__) if REG is not None else None
        verdict = reading()
        kept = None
        if verdict and REG is not None and reg is not None:
            kept = {name: getattr(REG, name)[len(reg[name]):]
                    for name in ("hits", "unresolved", "launcher_problems", "errors")}
            kept.update(added=REG.added, flag_set=REG.flag_set, dir_unknown=REG.dir_unknown,
                        cwd_changes=REG.cwd_changes)
        self.__dict__.clear()
        self.__dict__.update(judge)
        if REG is not None and reg is not None:
            REG.__dict__.clear()
            REG.__dict__.update(reg)
            if kept is not None:
                for name in ("hits", "unresolved", "launcher_problems", "errors"):
                    getattr(REG, name).extend(kept[name])
                REG.added = kept["added"]
                REG.flag_set = REG.flag_set or kept["flag_set"]
                REG.dir_unknown = REG.dir_unknown or kept["dir_unknown"]
                REG.cwd_changes = REG.cwd_changes or kept["cwd_changes"]
        return verdict

    @staticmethod
    def added(verdict: bool) -> bool:
        """TXE-9375 (S3 r6): count a refusal this change adds where main's reading would have gone
        on. Any refusal ends the judgement of a command early, so a later literal consumer records
        no hit; launcher_refuses() counts these (and every UNKNOWN) as a consumer, so no run-form
        refusal main makes is lost."""
        if verdict and REG is not None:
            REG.added += 1
        return verdict

    def env_args_unknown(self, prog: str, words: list, i: int) -> bool:
        """TXE-9375 (S3 r5): every argument position of env or sudo, checked before any is read, up
        to the word it certainly runs: options and their values (attached or separate), `--` and
        the words after it, and assignments. A word the shell expands is UNKNOWN in a registry
        context (an expanded `-C`/`--chdir`/sudo `-D` value first marks the directory unknown, as
        Judge.change_dir does); an exported function's literal body is judged as code. The
        reading before TXE-9375 continues afterwards (the floor)."""
        value_next = chdir_next = ended = False
        for x in words[i:]:
            t = x.text
            if x.expanded or x.procsub is not None:
                if self.unresolved(x):
                    if chdir_next or (not ended and self.chdir_option(prog, t)):
                        self.change_dir(x)  # so the refusal also names the unknown directory
                    return True
                value_next = chdir_next = False
                continue
            name, eq, value = t.partition("=")
            if eq and re.fullmatch(r"BASH_FUNC_.+(?:%%|\(\))", name) and self.speculate(
                    lambda body=value: refuses(body, self.depth + 1, self.context())):
                return True  # the body, read as code main never reads, leaves no trace unless refused
            if value_next:
                value_next = chdir_next = False
            elif t == "--" and not ended:
                ended = True
            elif not ended and t.startswith("-") and (len(t) > 1 or prog == "env"):
                value_next = self.option_takes_value(prog, t)
                chdir_next = value_next and self.chdir_option(prog, t)
            elif not eq:
                break  # the program: its own arguments are not env or sudo words
        return False

    # Short options that take a value (the rest of the cluster, or the next word), and the ones
    # known to take none, for env and sudo (TXE-9375). A letter in neither may take a value.
    VALUE_LETTERS = {"env": "uCPS", "sudo": "uaCcDghpRrtTU"}
    FLAG_LETTERS = {"env": "i0v", "sudo": "AbBEeHiKklnPSsVv"}

    @staticmethod
    def chdir_option(prog: str, t: str) -> bool:
        """env's -C/--chdir, or sudo's -D/--chdir and -R/--chroot, alone or in a short cluster."""
        if t.startswith("--"):
            return t.startswith("--chdir") or (prog == "sudo" and t.startswith("--chroot"))
        letters = Judge.VALUE_LETTERS[prog]
        k = next((n for n in range(1, len(t)) if t[n] in letters), None) if t.startswith("-") else None
        return k is not None and t[k] in ("C" if prog == "env" else "DR")

    @staticmethod
    def option_takes_value(prog: str, t: str) -> bool:
        """Whether option word `t` of env or sudo may take the next word as its value: a known
        value option ending its cluster, or an option this guard does not know (which may)."""
        if t.startswith("--"):
            if "=" in t:
                return False
            return t in ("--unset", "--chdir", "--split-string") or t not in ENV_LONG if prog == "env" else True
        if prog == "env" and t == "-":
            return False
        k = next((n for n in range(1, len(t)) if t[n] in Judge.VALUE_LETTERS[prog]), None)
        if k is not None:
            return k == len(t) - 1
        return any(c not in Judge.FLAG_LETTERS[prog] for c in t[1:])  # a letter it does not know

    def past_wrapper(self, prog: str, words: list, i: int, cmd=None) -> "int | bool":
        """Index of the wrapped command, or the verdict when the wrapper decides it: `command -v`
        runs nothing, and `env -S STRING` runs STRING split into words. A word env_word_unknown()
        names is also judged by env_word_runs() (TXE-9375) before it is read as before."""
        value_opts, positionals = WRAPPERS[prog]
        if prog in ("env", "sudo") and self.added(self.env_args_unknown(prog, words, i)):
            self.pending = True  # F2: refused, after main's reading below has run (Judge.program)
        while i < len(words):
            t = words[i].text
            if t == "--":
                i += 1
                # `env -- NAME=value cmd` still assigns NAME (TXE-8351 review): record them too.
                while prog == "env" and i < len(words) and ASSIGN.match(words[i].text):
                    if self.sets_sandbox_flag(words[i].text):
                        return True
                    self.env_assigned.append(words[i].text.partition("=")[2])
                    self.env_assigned_names.append(words[i].text)
                    i += 1
                if prog == "env" and i < len(words) and self.env_word_unknown(prog, words[i]) \
                        and not words[i].text.startswith("-") \
                        and self.added(self.speculate(lambda: self.env_word_runs(words, i, cmd))):
                    self.pending = True  # `env -- 'A%%=1' bash X`; refused after main's reading (F2)
                break
            if prog == "command" and t in ("-v", "-V"):
                return False
            if prog == "env" and REG is not None and (t == "--chdir" or t.startswith("--chdir=") or (
                    t.startswith("-") and not t.startswith("--") and "C" in t[1:])):  # -C, -iC DIR
                REG.cwd_changes = True  # env -C DIR: the wrapped command runs elsewhere (parsed form)
                REG.chdir(env_chdir_value(t, words, i))  # TXE-9363: its decoded DIR, as cd's
                # TXE-9375: a DIR the shell expands (its own word, or attached to this one) is unknown.
                kc = next((n for n in range(1, len(t)) if t[n] in "uCPS"), None) if not t.startswith("--") else None
                own = t == "--chdir" or (kc is not None and t[kc] == "C" and kc == len(t) - 1)
                self.change_dir(words[i + 1] if own and i + 1 < len(words) else words[i])
            if prog in ("env", "sudo") and self.env_word_unknown(prog, words[i]) \
                    and self.added(self.speculate(lambda: self.env_word_runs(words, i, cmd))):
                self.pending = True  # refused after main's reading of this command has run (F2)
            # env's short options, clustered or not, through one decoder (review 5): the first
            # value-taking letter (u, C, P, S) takes the rest of the cluster, or the next word.
            k = next((n for n in range(1, len(t)) if t[n] in "uCPS"), None) \
                if prog == "env" and t.startswith("-") and not t.startswith("--") else None
            if prog == "env" and (t == "--split-string" or t.startswith("--split-string=") or (k is not None and t[k] == "S")):
                # -S STRING, -SSTRING, -iS STRING or --split-string=STRING: STRING is split into the command
                if t == "--split-string" or (k is not None and k == len(t) - 1):
                    payload, after = (words[i + 1].text if i + 1 < len(words) else ""), i + 2
                else:
                    payload, after = t.split("=", 1)[1] if t.startswith("--") else t[k + 1:], i + 1
                rest = " ".join(shlex.quote(w.text) for w in words[after:])
                return refuses(payload + " " + rest, self.depth + 1, self.context())
            if prog == "env" and t.startswith("-") and not t.startswith("--") and len(t) > 2:
                # A clustered short option (`-iC DIR`, `-iu NAME`): the first value-taking letter
                # takes the rest of the word, or the next word when it ends the cluster.
                k = next((n for n in range(1, len(t)) if t[n] in "uCP"), None)
                i += 2 if k == len(t) - 1 else 1
            elif t.startswith("-") and len(t) > 1:
                i += 2 if t in value_opts else 1
            elif prog == "env" and ASSIGN.match(t):
                if self.sets_sandbox_flag(t):
                    return True
                self.env_assigned.append(t.partition("=")[2])  # env NAME=value cmd: this command sees it
                self.env_assigned_names.append(t)
                i += 1
            else:
                break
        return min(i + positionals, len(words))

    def names_flag_target(self, prog: str, args: list) -> bool:
        """TXE-9350 D3: a builtin that assigns the variables it names (export, declare, typeset,
        readonly, local, read, getopts, mapfile, readarray) or `printf -v` whose DESTINATION is
        MUTATE_SANDBOXED sets it, with or without `=`; a nameref (`declare -n r=MUTATE_SANDBOXED`)
        too. Only destinations count: `printf -v msg '%s' MUTATE_SANDBOXED` is data (review 3). A
        destination the shell expands (`export "$V"`) counts when any value this command can see
        names the flag."""
        if prog in ("mapfile", "readarray"):
            # -C CALLBACK is shell code mapfile evaluates: it may not name the flag at all.
            for j, a in enumerate(args):
                if a.text.startswith("-") and not a.text.startswith("--") and "C" in a.text[1:]:
                    rest = a.text[a.text.index("C", 1) + 1:]
                    callback = rest if rest else (args[j + 1].text if j + 1 < len(args) else "")
                    if SANDBOX_FLAG in callback:
                        if REG is not None:
                            REG.flag_set = True
                        return True
                    if callback and refuses(callback, self.depth + 1, self.context()):
                        return True  # the callback is judged as the command it is
        for w in self.flag_destinations(prog, args):
            target = w.text.partition("=")[0].rstrip("+")
            name, _, subscript = target.partition("[")
            # A subscript is arithmetic: `read 'a[MUTATE_SANDBOXED=1]'` assigns the flag too.
            if name == SANDBOX_FLAG or SANDBOX_FLAG in subscript or \
                    (w.expanded and any(SANDBOX_FLAG in str(v) for v in self.env_values())):
                if REG is not None:
                    REG.flag_set = True
                return True
        return False

    @staticmethod
    def flag_destinations(prog: str, args: list) -> list:
        """The words naming the variables a builtin assigns (see names_flag_target)."""
        def word(text: str, expanded: bool = False) -> Word:
            """A value split out of a word keeps that word's `expanded` (security review of
            e635bdaa5): `read -a"$V"` names whatever $V holds."""
            w = Word()
            w.text = text
            w.expanded = expanded
            return w

        def clusters(value_opts: str, dest_opts: str = ""):
            """Operands, and the values of `dest_opts`, of a short-option builtin."""
            out, j = [], 0
            while j < len(args):
                t = args[j].text
                if t == "--":
                    out += args[j + 1:]
                    break
                if t.startswith("-") and len(t) > 1:
                    for k in range(1, len(t)):
                        if t[k] in value_opts or t[k] in dest_opts:
                            if t[k] in dest_opts:
                                if t[k + 1:]:
                                    out.append(word(t[k + 1:], args[j].expanded))
                                elif j + 1 < len(args):
                                    out.append(args[j + 1])  # the value's own word, flags intact
                            j += 0 if t[k + 1:] else 1
                            break
                    j += 1
                    continue
                out.append(args[j])
                j += 1
            return out

        if prog in ("export", "declare", "typeset", "readonly", "local"):
            opts = [a.text for a in args if a.text[:1] in "-+" and not a.text.startswith("--")]
            if prog in ("declare", "typeset", "local") and any("p" in o[1:] for o in opts if o.startswith("-")) \
                    and not any("=" in a.text or a.expanded for a in args if a.text[:1] not in "-+"):
                # declare/typeset/local -p with no assignment only displays (`declare -p
                # MUTATE_SANDBOXED` is a read; review 7). export/readonly -p, -f and -F keep their
                # destinations (security review of 0aea2a651).
                return []
            dests = [a for a in args if a.text[:1] not in "-+"]
            values = [a.text.partition("=")[2] for a in dests if "=" in a.text]
            if any("n" in o[1:] for o in opts):  # a nameref: its value is the variable assigned
                dests += [word(a.text.partition("=")[2], a.expanded) for a in dests if "=" in a.text]
            if any("i" in o[1:] for o in opts) and any(SANDBOX_FLAG in v for v in values):
                # An integer's value is evaluated as arithmetic, which can assign anywhere in it
                # (`declare -i x='1 + (MUTATE_SANDBOXED=1)'`).
                dests.append(word(SANDBOX_FLAG))
            return dests
        if prog == "read":
            return clusters("dinNptu", "a")
        if prog in ("mapfile", "readarray"):
            return clusters("dnOsuCc")
        if prog == "getopts":
            operands = [a for a in args if not a.text.startswith("-")]
            return operands[1:2]
        if prog == "printf":
            out = []
            for j, a in enumerate(args):
                if a.text == "-v" and j + 1 < len(args):
                    out.append(args[j + 1])
                elif a.text.startswith("-v") and len(a.text) > 2:
                    out.append(word(a.text[2:], a.expanded))
                elif not a.text.startswith("-"):
                    break
            return out
        return []

    @staticmethod
    def script_operand(prog: str, args: list):
        """The index of the file an interpreter runs, or None when it runs code (`-c`, `-e`, `-m`)
        or stdin. Only that operand can be the launcher; a launcher name elsewhere (`bash -c '...'
        mutate-sandboxed`, where it is $0) is data."""
        shell, py = bool(SHELLS.match(prog)), bool(PYTHONS.match(prog))
        j = 0
        while j < len(args):
            t = args[j].text
            if t == "--":
                return j + 1 if j + 1 < len(args) else None
            if shell and (t in ("-o", "+o", "-O", "+O") or t in SHELL_LONG_VALUE):
                j += 2
                continue
            if len(t) > 1 and t[0] in "-+":
                flags = t[1:] if not t.startswith("--") else ""
                if (shell and "c" in flags) or (py and ("c" in flags or "m" in flags)) or \
                        (not shell and not py and t in ("-e", "-p", "--eval", "--print")):
                    return None
                j += 1
                continue
            return j
        return None

    def judge(self, prog: str, w0: Word, args: list, cmd) -> bool:
        if ALLOWED.match(prog):
            # The launcher is allowed whatever it names, unless (TXE-9350) a registered consumer is
            # named or run through it: then it must be the installed wrapper in its run form.
            return self.launcher_refuses(w0, args)
        if SHELLS.match(prog) or PYTHONS.match(prog) or prog in OTHER_INTERPRETERS:
            # `python3 /tmp/x/mutate-sandboxed.py bash ops/ci/x.sh`: a file named like the launcher,
            # run by an interpreter, authorizes nothing (mutant_named() skips launcher names).
            k = self.script_operand(prog, args)
            if k is not None and args[k].procsub is None and ALLOWED.match(base(args[k].text)):
                if self.launcher_refuses(args[k], args[k + 1:]):
                    return True
        if TOOLS.match(prog):
            return True
        if prog in ("source", "."):
            # The file it reads; one the shell expands is UNKNOWN in a registry context (TXE-9375).
            # `source [-p PATH] [--] FILE` (bash 5.3 adds -p): FILE is judged after the options (S3
            # review P1-2, plugin on d2d4b7bf). A -p value the shell expands, or any other option
            # word, is UNKNOWN in a registry context. The first word keeps the judgement it had.
            if not args:
                return False
            if mutant_named(args[0].text) or runs_unjudgeable(args[0].text):
                return True  # main's judgement first, so its hit and message lead (F2)
            ops, k = [args[0]], 0
            while k < len(args) and args[k].text.startswith("-") and args[k].text not in ("-", "--"):
                if args[k].text == "-p" or args[k].text.startswith("-p"):
                    value = args[k + 1] if args[k].text == "-p" and k + 1 < len(args) else args[k]
                    if value.expanded and value.procsub is None and self.unresolved(value):
                        return True
                    k += 2 if args[k].text == "-p" else 1
                elif self.unresolved(args[k]):
                    return True  # an option this guard does not read
                else:
                    k += 1
            if k < len(args) and args[k].text == "--":
                k += 1
            if 0 < k < len(args):
                ops.append(args[k])
            return self.added(any(mutant_named(a.text) or runs_unjudgeable(a.text) for a in ops[1:])) or any(
                a.expanded and a.procsub is None and self.unresolved(a) for a in ops)
        if prog == "eval":
            return refuses(" ".join(a.text for a in args), self.depth + 1, self.context())
        if w0.procsub is None:
            # The program word itself, by its full text so the registry resolves the file it names.
            if mutant_named(w0.text if base(w0.text) == prog else prog):
                return True
            if "/" in w0.text and runs_unjudgeable(w0.text):
                return True
        if SHELLS.match(prog):
            return self.shell(args, cmd)
        if PYTHONS.match(prog):
            return self.python(args, cmd)
        if prog in OTHER_INTERPRETERS:
            return self.other_interpreter(prog, args, cmd)
        if prog == "go":
            return self.go_run(args)
        if prog in RUNNERS:
            return self.runner(prog, args, cmd)
        if prog == "find":
            return self.find_exec(args)
        if prog in SCRIPT_RUNNER_TOOLS:  # coverage run x.py, pdb x.py, py-spy record -- python3 x.py
            return names_mutant_script(args)
        if VARIABLE.match(w0.text):  # an unknown program in a variable: judge it as an interpreter
            ops = [a for a in args if not a.text.startswith("-")]
            return bool(ops) and mutant_named(ops[0].text, need_ext=True)
        return False

    def launcher_refuses(self, w0: Word, args: list) -> bool:
        """TXE-9350, inside a txe worktree (a registry was read, or failed to read). The launcher's
        command is judged as a command, not as file names: the words after `--`, or, with no `--`,
        every word, so a consumer inside `bash -c '...'` is found too.
        - Any launcher-named file other than the installed wrapper written as its path
          (./mutate-sandboxed, /tmp/x/mutate-sandboxed.py, the bare name on PATH) authorizes
          nothing: it is refused when its command names a registered consumer or would be refused
          on its own.
        - The installed wrapper must be in its run form (--tree, --image sha256:<64 hex>, the
          command after `--`) when its command names or runs a registered consumer. Otherwise it
          keeps the allowance it had: the runner itself refuses a malformed invocation.
        Outside txe nothing changes."""
        if REG is None or not (REG.loaded or REG.errors):
            return False
        if w0.procsub is None and REG.executable(w0.text):
            # The launcher-named file itself is (a symlink to) a registered consumer.
            REG.launcher_problems.append(f"`{w0.text}` is itself a registered mutant consumer")
            return True
        home = os.path.expanduser("~")
        approved = {"~/.coding_global/bin/mutate-sandboxed", "$HOME/.coding_global/bin/mutate-sandboxed",
                    "${HOME}/.coding_global/bin/mutate-sandboxed", home + "/.coding_global/bin/mutate-sandboxed"}
        is_approved = w0.procsub is None and w0.text in approved
        texts = [a.text for a in args]
        dd = texts.index("--") if "--" in texts else None
        before, before_unknown, before_added = len(REG.hits), len(REG.unresolved), REG.added
        direct = any(REG.executable(a.text) for a in args if a.procsub is None)
        runs = self.program(list(args[dd + 1:] if dd is not None else args), None)
        if not runs and dd is None:
            # No `--`: the command may start at any word after the options.
            for k in range(1, len(args)):
                if self.program(list(args[k:]), None):
                    runs = True
                    break
        # A hit is recorded only for a consumer, an unverified data file, or (registry unreadable) an
        # unjudgeable target, so any new hit means the launcher's command involves one.
        # TXE-9375 (S3 r6): an UNKNOWN, or any other refusal this change adds (Judge.added), under
        # the launcher counts as a consumer. It ends the judgement of the launcher's command early,
        # before a later literal consumer could record its hit; counting it keeps every run-form
        # refusal main makes, and is stricter otherwise (the command may run one).
        consumer = direct or len(REG.hits) > before or len(REG.unresolved) > before_unknown \
            or REG.added > before_added
        problems = []
        if not is_approved:
            if not (consumer or runs):
                return False
            problems.append(f"`{w0.text or '<(...)'}` is not the installed wrapper written as its path, "
                            "~/.coding_global/bin/mutate-sandboxed")
        elif not consumer:
            return False
        if dd is None:
            problems.append("no `--` before the command the launcher runs")
        else:
            opts = texts[:dd]
            if any(REG.executable(t, record=False) for t in opts):
                problems.append("a registered consumer is passed as a launcher option, not after `--`")
            tree = any(t == "--tree" or t.startswith("--tree=") for t in opts)
            image = [opts[n + 1] for n, t in enumerate(opts[:-1]) if t == "--image"]
            image += [t.split("=", 1)[1] for t in opts if t.startswith("--image=")]
            if not tree or not image or not all(SHA256_IMAGE.match(v) for v in image):
                problems.append("the run form needs --tree <dir> and --image sha256:<64-hex local image id>")
        if not problems:
            return False
        REG.launcher_problems.extend(problems)
        return True

    def rx(self, args: list) -> bool:
        """~/.coding_global/bin/rx: `rx [-i|-n]... [--] cmd args` runs cmd args on remote-dev in
        this worktree's synced copy (same subdirectory); with exactly one word left it runs that
        word with bash -c. Its own subcommands run nothing. It forwards no stdin (it refuses, exit
        123, when stdin holds data), so the remote command's stdin is not judged."""
        if not args or args[0].text in RX_NO_RUN or args[0].text == "":
            return False
        j = 0
        while j < len(args) and args[j].text in ("-i", "-n"):
            j += 1
        if j < len(args) and args[j].text == "--":
            j += 1
        rest = args[j:]
        if not rest:
            return False
        # The command runs on remote-dev: no local file proves the bytes there (an absolute path
        # outside the synced worktree, `rx -n`'s skipped flush), so its data files are unverified
        # like ssh's (TXE-9350 review 2). Registered consumers are still matched by basename.
        REMOTE_DEPTH[0] += 1
        try:
            if len(rest) == 1 and rest[0].procsub is None:
                return refuses(rest[0].text, self.depth + 1, self.context())
            return self.program(rest, None)
        finally:
            REMOTE_DEPTH[0] -= 1

    def ssh(self, args: list, cmd=None) -> bool:
        """`ssh [options] host [options] [command...]`: OpenSSH reads options on both sides of the
        host, up to `--` or the first other word. The remote shell runs the remaining words joined
        by spaces, so they are judged as shell code. Paths there are remote paths; consumers are
        matched by basename. ssh forwards its stdin (unless -n): when the remote command reads its
        program from stdin (`bash -s`, a bare `bash` or `python3 -`, or no command at all: a login
        shell), this command's stdin (a file, a pipe, a here-document) is judged as that program
        (TXE-9350 review 4)."""
        flags = set()

        def options(j: int) -> int:
            while j < len(args):
                t = args[j].text
                if t == "--":
                    return j + 1
                if not (t.startswith("-") and len(t) > 1):
                    return j
                took_next = False
                for k in range(1, len(t)):
                    if t[k] in SSH_VALUE_OPTS:
                        took_next = k == len(t) - 1
                        break
                    flags.add(t[k])
                j += 2 if took_next else 1
            return j

        j = options(0)
        if j >= len(args):
            return False
        j = options(j + 1)  # past the host
        rest = args[j:]
        remote = " ".join(a.text for a in rest)
        # The forwarded stdin is a LOCAL file or pipe: judged before paths turn remote.
        if cmd is not None and "n" not in flags and (cmd.source("0") is not None or cmd.piped_from is not None):
            lang = remote_reads_stdin(remote)
            # Judged in the language that reads it: a Python here-document as Python (review 5).
            # Python from ssh's stdin is judged on its full text ("python-expanded"): the remote
            # interpreter's flags and environment are not known here, so no view or clearance.
            if lang is not None and stdin_is_mutant(cmd, lang == "shell", self.depth,
                                                    "python-expanded" if lang == "python" else "other"):
                return True
        if not rest:
            return False
        REMOTE_DEPTH[0] += 1  # paths in the remote command are remote files (Registries.resolve)
        try:
            return refuses(remote, self.depth + 1, self.context())
        finally:
            REMOTE_DEPTH[0] -= 1

    def shell(self, args: list, cmd) -> bool:
        j, code, from_stdin = 0, False, False
        while j < len(args):
            t = args[j].text
            if t == "--":
                j += 1
                break
            if t in SHELL_LONG_VALUE or t.split("=")[0] in SHELL_LONG_VALUE:
                # --rcfile FILE / --rcfile=FILE: an interactive shell runs FILE first, so it is
                # judged as a script operand (process substitution and /dev/fd paths included)
                if "=" in t:
                    value = Word()
                    value.text = t.split("=", 1)[1]
                    value.expanded = args[j].expanded  # `--rcfile="$X"` (TXE-9375)
                else:
                    value = args[j + 1] if j + 1 < len(args) else Word()
                if value.text or value.procsub is not None or value.expanded:
                    if self.operand(value, cmd, True):
                        return True
                j += 1 if "=" in t else 2
            elif t in ("-o", "+o", "-O", "+O"):
                j += 2
            elif len(t) > 1 and t[0] in "-+":
                code = code or (not t.startswith("--") and "c" in t[1:])
                from_stdin = from_stdin or (t[0] == "-" and not t.startswith("--") and "s" in t[1:])
                j += 1
            else:
                break
        if code:
            return j < len(args) and refuses(args[j].text, self.depth + 1, self.context())
        if from_stdin:  # bash -s [args]: the program is stdin, the words are its arguments
            return stdin_is_mutant(cmd, True, self.depth)
        if j < len(args) and args[j].text not in ("-", "/dev/stdin"):
            return self.operand(args[j], cmd, True)
        return stdin_is_mutant(cmd, True, self.depth)

    def python_names(self) -> list:
        """Variable names this command's interpreter may see: shell, enclosing and env ones."""
        return list(self.vars) + list(self.outer) + [n.partition("=")[0] for n in self.env_assigned_names]

    def view_allowed(self, flags: set) -> bool:
        """Whether this interpreter's code may be judged on python_code_view() (TXE-8351 review):
        only flags in PY_VIEW_FLAGS, no PYTHON* variable, and the top level of the command. Code
        inside bash -c, eval, env -S or go -exec was text of an outer command first, and an outer
        expansion (`bash -c "python3 -c 'print(\\"$X\\")'"`) can turn a Python string into code;
        the nested reader sees the words after quote removal, not what the outer shell expands.
        Wrappers and runners too: only PY_CLEAR_WRAPPERS exec their arguments unchanged; watch runs
        them through sh -c, xargs -I rewrites them, sudo -s starts a shell, and runners resolve."""
        return (not flags - PY_VIEW_FLAGS and self.depth == 0 and set(self.via) <= PY_CLEAR_WRAPPERS
                and not any(n.startswith("PYTHON") for n in self.python_names()))

    def python_lang(self, flags: set, unsupported: bool) -> str:
        """"python" when Python code here may be cleared by python_reads_only(), which is only in
        the supported form: isolated (-I, plus only -B/-u), at the top level of the command (not
        inside eval, env -S, bash -c or go -exec), reached directly or through PY_CLEAR_WRAPPERS
        only, with no PYTHON* variable set. Anything else is "python-strict": the Python run-call
        and path rules, never clearance (TXE-8183 review F1, F2). A flag that may change the source
        or import a module (-x, -W, ...), or a PYTHON* variable (PYTHONPATH, PYTHONWARNINGS), makes
        it "python-expanded": judged on its full text, strings included (TXE-8351 review)."""
        if not self.view_allowed(flags):
            return "python-expanded"
        if (unsupported or "I" not in flags or not flags <= PY_CLEAR_FLAGS or self.depth != 0
                or not set(self.via) <= PY_CLEAR_WRAPPERS
                or any(n.startswith("PYTHON") for n in self.python_names())):
            return "python-strict"
        return "python"

    def warnings_import_mutant(self, args: list) -> bool:
        """A warning filter's category is imported at startup (`-W ignore::mutants.Warning`,
        PYTHONWARNINGS=...): a category in a mutant-named module runs it (TXE-8351 review). Every
        -W value and every PYTHONWARNINGS the command shows is judged, isolated or not."""
        specs = [v for n, v in {**self.outer, **self.vars}.items() if n == "PYTHONWARNINGS"]
        specs += [n.partition("=")[2] for n in self.env_assigned_names if n.startswith("PYTHONWARNINGS=")]
        j = 0
        while j < len(args):
            t = args[j].text
            if t == "--" or t == "-" or not t.startswith("-"):
                break  # the options end at a script, `-` or `--`
            if t.startswith("--"):
                j += 2 if t == "--check-hash-based-pycs" else 1
                continue
            value_in_next = False
            for k in range(1, len(t)):
                if t[k] in "cm":
                    return self._category_mutant(specs)  # the rest is code or a module, and arguments
                if t[k] in "WX":
                    if t[k] == "W":
                        specs.append(t[k + 1:] or (args[j + 1].text if j + 1 < len(args) else ""))
                    value_in_next = not t[k + 1:]
                    break
            j += 2 if value_in_next else 1
        return self._category_mutant(specs)

    @staticmethod
    def _category_mutant(specs: list) -> bool:
        for spec in (s for v in specs for s in v.split(",")):
            fields = spec.split(":")
            category = fields[2].strip() if len(fields) > 2 else ""
            if category and any(mutant_named(p) for p in category.split(".")):
                return True
            if "." in category and REG is not None:
                # TXE-9350: the category's module is imported: a registered consumer, or anything
                # while the registry cannot be read.
                modpath = category.rsplit(".", 1)[0]
                if REG.module(modpath) or runs_unjudgeable(modpath):
                    return True
        return False

    def python(self, args: list, cmd) -> bool:
        if self.warnings_import_mutant(args):
            return True
        flags, unsupported = set(), False
        j = 0
        while j < len(args):
            t = args[j].text
            if t == "--":
                j += 1
                break
            if t.startswith("--"):
                unsupported = True  # a long option is not part of the supported form
                j += 2 if t == "--check-hash-based-pycs" else 1
                continue
            if not t.startswith("-") or t == "-":
                break
            for k in range(1, len(t)):
                ch = t[k]
                if ch == "c":
                    code = t[k + 1:] or (args[j + 1].text if j + 1 < len(args) else "")
                    lang = self.python_lang(flags, unsupported)
                    code_word = args[j] if t[k + 1:] else (args[j + 1] if j + 1 < len(args) else None)
                    if code_word is None or code_word.expanded:
                        lang = "python-expanded"  # "...$(cmd)..." or $'...': not the text Python gets
                    return (code_and_args_run_mutant(code, args[j + (1 if t[k + 1:] else 2):], self.env_values(), lang)
                            or self.interactive_stdin(flags, cmd))
                if ch == "m":
                    attached = bool(t[k + 1:])
                    mod = t[k + 1:] or (args[j + 1].text if j + 1 < len(args) else "")
                    if TOOLS.match(mod) or mutant_named(mod) or (REG is not None and REG.module(mod)) \
                            or runs_unjudgeable(mod):
                        return True
                    # python3 -m runpy|pdb|cProfile|coverage ... runs a script named later.
                    rest = args[j + (1 if attached else 2):]
                    return ((mod.split(".")[0] in SCRIPT_RUNNER_MODULES and names_mutant_script(rest))
                            or self.interactive_stdin(flags, cmd))
                flags.add(ch)
                if ch in "WXQ":
                    unsupported = True
                    j += 0 if t[k + 1:] else 1
                    break
            j += 1
        if j < len(args) and args[j].text not in ("-", "/dev/stdin"):
            # A script operand (or a descriptor holding the program) is never a clearance form.
            lang = "python-strict" if self.view_allowed(flags) else "python-expanded"
            return (self.operand(args[j], cmd, False, lang)
                    or self.interactive_stdin(flags, cmd))
        return stdin_is_mutant(cmd, False, self.depth, self.python_lang(flags, unsupported))

    def interactive_stdin(self, flags: set, cmd) -> bool:
        """-i (or PYTHONINSPECT in the command's variables) reads more program from stdin after the
        code, module or script: that stdin is judged as a program too (TXE-8183 review F1)."""
        if "i" not in flags and "PYTHONINSPECT" not in self.python_names():
            return False
        return stdin_is_mutant(cmd, False, self.depth, "python-strict" if self.view_allowed(flags) else "python-expanded")

    def other_interpreter(self, prog: str, args: list, cmd) -> bool:
        j = 0

        def code_at(n: int) -> bool:  # code at args[n], with the arguments after it
            return n < len(args) and code_and_args_run_mutant(args[n].text, args[n + 1:], self.env_values())

        if prog in ("perl", "ruby"):
            return self.perl_ruby(prog, args, cmd)
        if prog in ("deno", "bun") and args and args[0].text in ("run", "x"):
            j = 1
        elif prog == "deno" and args and args[0].text == "eval":
            return code_at(1)
        evaluated = False  # -e code runs instead of a script; preloads after it still load
        while j < len(args):
            t = args[j].text
            opt, eq, val = t.partition("=")
            if opt in PRELOAD_OPTS and t.startswith("--") and eq and (mutant_named(val) or runs_unjudgeable(val)):
                return True  # --require=./mutants.js, bun --preload=./mutants.js
            if t in PRELOAD_OPTS and j + 1 < len(args) and \
                    (mutant_named(args[j + 1].text) or runs_unjudgeable(args[j + 1].text)):
                return True  # node -r ./mutants.js: a preloaded module runs
            if t.startswith("-r") and len(t) > 2 and not t.startswith("--") and \
                    (mutant_named(t[2:]) or runs_unjudgeable(t[2:])):
                return True  # node -r./mutants.js: the attached short form (review 4)
            if opt in ("--eval", "--print") and eq:
                if code_and_args_run_mutant(val, args[j + 1:], self.env_values()):
                    return True  # node --eval='...'
                evaluated = True
                j += 1
            elif t in ("-e", "--eval", "-p", "--print") or t in PRELOAD_OPTS or t in NODE_VALUE_OPTS:
                if t in ("-e", "--eval", "-p", "--print"):
                    if code_at(j + 1):
                        return True
                    evaluated = True
                j += 2
            elif t.startswith("-") and t != "-":
                j += 1
            elif evaluated:
                j += 1  # an argument of the -e code: keep looking for options after it
            else:
                break
        if evaluated:
            return False
        if j < len(args) and args[j].text not in ("-", "/dev/stdin"):
            first = args[j]
            if first.procsub is None and not SCRIPT_EXT.search(base(first.text)) and "/" not in first.text:
                # Not a script file: a subcommand that runs one (node inspect, tsx watch, deno test,
                # bun test x.ts), or the value of an option this reader does not know
                # (`node --some-flag x mutants.js`), so a later word naming a mutant script is refused.
                if names_mutant_script(args[j + 1:]):
                    return True
            return self.operand(first, cmd, False)
        return stdin_is_mutant(cmd, False, self.depth)

    def perl_ruby(self, prog: str, args: list, cmd) -> bool:
        """Every word up to the last code payload is judged as code (-e may be given more than
        once, attached to any switch cluster, after switches this reader does not model): a word is
        refused only when it both names a mutant and calls something that runs one, so a pattern
        or a file name alone stays data. The words after the last payload are the code's
        arguments: refused when the code runs something and an argument names a mutant script.
        The switch clusters (`-lne'code'`) are then read a character at a time, only to skip switch
        values, catch a mutant preload (`-Mname`, `-r name`, `-d:name`) and find the script operand."""
        code_letters = "eE" if prog == "perl" else "e"
        last = max((n for n, a in enumerate(args) if a.text.startswith("-") and not a.text.startswith("--")
                    and any(c in a.text[1:] for c in code_letters)), default=-1)
        if last >= 0:
            end = last + (2 if args[last].text[-1] in code_letters else 1)
            payload, rest = args[:end], args[end:]
            if any(code_runs_mutant(a.text) for a in payload):
                return True
            # Where the switches end is not modelled exactly, so any word in the command counts
            # as a possible argument of code that runs something.
            if any(CODE_RUNS.search(a.text) for a in payload) and (
                    any(mutant_named(a.text) for a in args[:last] + rest) or any(mutant_named(v) for v in self.env_values())):
                return True
        elif any(code_runs_mutant(a.text) for a in args if a.text.startswith("-")):
            return True
        code_sw = PERL_CODE if prog == "perl" else RUBY_CODE
        either, attached_only = (PERL_VALUE, PERL_ATTACHED) if prog == "perl" else (RUBY_VALUE, RUBY_ATTACHED)
        code, j = False, 0
        while j < len(args):
            t = args[j].text
            if t == "--":
                j += 1
                break
            if not t.startswith("-") or t == "-":
                break
            if t.startswith("--"):
                j += 2 if prog == "ruby" and "=" not in t and t in RUBY_LONG_VALUE else 1
                continue
            k = 1
            while k < len(t):
                ch, rest = t[k], t[k + 1:]
                k += 1
                if ch in DIGIT_VALUE:  # -l, -0, -T, -W take only digits (-0x1F aside): skip them
                    if ch == "W" and rest.startswith(":"):
                        break  # ruby -W:no-deprecated
                    m = SWITCH_DIGITS.match(rest)
                    k += m.end() if m else 0
                    continue
                if prog == "ruby" and ch == "K":
                    k += 1  # -K takes exactly one character (-Ku)
                    continue
                if prog == "perl" and ch == "d":  # -d, -dt, -d:Module, -dt:Module=args
                    mod = rest[1:] if rest.startswith("t") else rest
                    if mod[:1] in (":", "="):
                        dmod = mod[1:].split("=")[0].split(",")[0]
                        if mutant_named(dmod) or runs_unjudgeable(dmod):
                            return True
                        break
                    k += 1 if rest.startswith("t") else 0
                    continue
                if ch in code_sw or ch in either:
                    if not rest and j + 1 < len(args):
                        j += 1
                        rest = args[j].text
                    if ch in code_sw:
                        code = True
                        if code_runs_mutant(rest):  # attached code (`-esystem(...)`) has no word boundary above
                            return True
                    elif ch in "Mmr" and (mutant_named(rest.split("=")[0]) or runs_unjudgeable(rest.split("=")[0])):
                        return True  # perl -Mmutants, ruby -r ./mutants.rb (any preload, registry unreadable)
                    break
                if ch in attached_only:
                    break
            j += 1
        if code:
            return False  # -e code runs instead of a script; the words after it are its arguments
        if j < len(args) and args[j].text not in ("-", "/dev/stdin"):
            return self.operand(args[j], cmd, False)
        return stdin_is_mutant(cmd, False, self.depth)

    def go_exec_runs_mutant(self, words: list, env: list) -> bool:
        """`-exec XPROG`, `-toolexec XPROG` and `-vettool XPROG` make go run XPROG, on any go
        subcommand and also through GOFLAGS (in the environment or `go env -w GOFLAGS=...`): each
        value is judged as a command. A variable in it is resolved from this command's assignments;
        one that cannot be resolved cannot be judged and is refused."""
        tokens = list(words) + [w for v in env for w in v.split()]  # GOFLAGS is split on spaces
        for n, tok in enumerate(tokens):
            m = GO_EXEC_FLAG.search(tok)
            if not m:
                continue
            value = m.group(1) if m.group(1) is not None else (tokens[n + 1] if n + 1 < len(tokens) else "")
            if "$" in value or "`" in value:
                return True  # a variable or substitution in the program go runs cannot be judged
            if refuses(value, self.depth + 1, self.context()) or mutant_named(value.split(" ")[0]):
                return True
        return False

    def go_run(self, args: list) -> bool:
        if "GOENV" in self.vars or any(v.startswith("GOENV=") for v in self.env_assigned_names):
            return True  # another go env file may set GOFLAGS=-exec=...: it cannot be judged
        if self.go_exec_runs_mutant([a.text for a in args], self.env_values()):
            return True
        if not args or args[0].text not in ("run", "test"):
            return False
        j, ops = 1, []
        while j < len(args):
            t = args[j].text
            if t == "--":
                j += 1
                continue
            if t.startswith("-"):
                j += 2 if t in GO_VALUE_FLAGS and "=" not in t else 1
                continue
            if args[0].text == "test":
                j += 1  # go test's packages are not scripts; only -exec matters here
                continue
            if ops and not t.endswith(".go"):
                break
            ops.append(args[j])
            j += 1
        return any(self.operand(o) for o in ops)

    def runner(self, prog: str, args: list, cmd) -> bool:
        self.via.append(prog)
        sub, j = RUNNERS[prog], 0
        if sub is not None:
            while j < len(args) and args[j].text != sub:
                if not args[j].text.startswith("-"):
                    return False  # another subcommand: not a run
                j += 2 if args[j].text in RUNNER_VALUE_OPTS else 1
            j += 1
        while j < len(args) and args[j].text.startswith("-"):
            j += 2 if args[j].text in RUNNER_VALUE_OPTS else 1
        if j < len(args) and prog == "hatch":
            args = list(args)
            w = Word()
            w.text = args[j].text.split(":", 1)[-1]  # hatch run env:cmd
            args[j] = w
        return self.program(args[j:], cmd)

    def find_exec(self, args: list) -> bool:
        self.via.append("find")
        for j, a in enumerate(args):
            if a.text in FIND_EXEC:
                rest = []
                for b in args[j + 1:]:
                    if b.text in (";", "+"):
                        break
                    rest.append(b)
                if self.program(rest, None):
                    return True
        return False


# ------------------------------------------------- A hand mutation run in one command (TXE-8351)
# The TXE-7547 incident shape: edit executable source, then run the tests over the live tree, in one
# command, outside mutate-sandboxed. No program in it is named for mutation, so the rules above see
# nothing to run. One command is refused when all three hold (coordinator ruling on PR 306):
# 1. it writes executable source (.go, .py, .sh): an output redirection or `tee` to such a file, an
#    in-place `sed -i`/`perl -i`/`ruby -i` of one, or interpreter code (an argument, a here-document
#    or a here-string) that may write a file while the command names such a file anywhere. Which
#    file the code writes is not resolved, so a source name inside written Markdown counts too: an
#    over-refusal on the safe side (TXE-8351 review);
# 2. the same command runs a test runner: go test, pytest, python -m pytest, bazel test;
# 3. its text names a mutant or a mutation (MUTANT_FILE, with mutate-sandboxed's own name removed).
# An edit of .md or .ts files, an edit with no test, and a test with no mutation word stay allowed;
# so does a test run by mutate-sandboxed, whose program is the runner, not the test.
SOURCE_EXT = re.compile(r"\.(?:go|py|sh)$")
TEST_PROGRAMS = re.compile(r"^(?:pytest(?:-3)?|py\.test)$")
# Interpreter code that may write a file: a deliberately wide net, matched anywhere in the code's
# text (fail closed; TXE-8351 review). It is one half of condition 1; the other is a source token
# anywhere in the command.
CODE_WRITES = re.compile(r"""\bopen\s*\(|\.write(?:_text|_bytes|lines)?\s*\(|\bwrite\w*\s*\("""
                         r"""|\.(?:rename|replace|symlink_to|hardlink_to|link_to|touch|truncate)\s*\("""
                         r"""|\b(?:copy\w*|move|copyfileobj|symlink|link|fileinput|inplace|FileIO|mkstemp)\b"""
                         r"""|\bwriteFile(?:Sync)?\b|\bFile\s*\.\s*write\b|\bprint\s*\{|>>?\s*['"]""")


def program_words(ws: list) -> list:
    """The words from the program on: assignments, keywords, wrappers and runners skipped (an
    approximation of Judge._program for the rule below)."""
    i = 0
    while i < len(ws):
        t, b = ws[i], base(ws[i])
        if ASSIGN.match(t) or t in KEYWORDS:
            i += 1
        elif b in WRAPPERS:
            value_opts, positionals = WRAPPERS[b]
            i += 1
            while i < len(ws) and (ws[i].startswith("-") or (b == "env" and ASSIGN.match(ws[i]))):
                i += 2 if ws[i] in value_opts else 1
            i += positionals
        elif b in RUNNERS:
            i += 1
            if RUNNERS[b] is not None:
                while i < len(ws) and ws[i] != RUNNERS[b]:
                    i += 1
                i += 1
            while i < len(ws) and ws[i].startswith("-"):
                i += 2 if ws[i] in RUNNER_VALUE_OPTS else 1
        else:
            return ws[i:]
    return []


def runs_tests(cmd: Cmd) -> bool:
    """Whether this command's program is a test runner over a tree: go test, pytest, python -m
    pytest, bazel test."""
    ws = program_words([w.text for w in cmd.words])
    if not ws:
        return False
    prog, args = base(ws[0]), ws[1:]
    if prog in ("go", "bazel", "bazelisk"):
        return "test" in [a for a in args if not a.startswith("-")][:2]
    if TEST_PROGRAMS.match(prog):
        return True
    if PYTHONS.match(prog):
        # Python's options end at -c, -m, a script operand, `-` or `--`: words after them are the
        # program's arguments (`python3 -c '...' -m pytest` runs no tests; TXE-8351 review).
        n = 0
        while n < len(args):
            a = args[n]
            if not a.startswith("-") or a in ("-", "--"):
                return False
            if a == "--check-hash-based-pycs":
                n += 2  # takes a separate value
                continue
            if a.startswith("--"):
                # Another long option may take a value this reader does not know: fail closed on
                # `-m pytest` anywhere after it (local security review of a1b8495d).
                rest = args[n + 1:]
                return any((b == "-m" and rest[i + 1:i + 2] == ["pytest"]) or b.endswith("mpytest")
                           for i, b in enumerate(rest))
            for k in range(1, len(a)):
                if a[k] == "c":
                    return False
                if a[k] == "m":
                    return (a[k + 1:] or (args[n + 1] if n + 1 < len(args) else "")) == "pytest"
                if a[k] in "WX":
                    n += 0 if a[k + 1:] else 1  # the value is attached or the next word
                    break
            n += 1
        return False
    return False


def writes_source(cmd: Cmd, names_source: bool) -> bool:
    """Whether this command writes executable source other than by an output redirection (those
    are in Parser.writes): tee or an in-place editor of a source file, or interpreter code that
    may write a file while the command names source anywhere (`names_source`). Which file the code
    writes is not resolved: a variable, an argument, a shell expansion or an API not modelled
    could each hide it, so the guard fails closed (TXE-8351 review)."""
    ws = program_words([w.text for w in cmd.words])
    if not ws:
        return False
    prog, args = base(ws[0]), ws[1:]
    if prog == "tee":
        return any(SOURCE_EXT.search(a) for a in args)
    in_place = any(a.startswith("--in-place") or (a.startswith("-") and not a.startswith("--") and "i" in a[1:])
                   for a in args)
    if prog in ("sed", "gsed", "perl", "ruby") and in_place and any(SOURCE_EXT.search(a) for a in args):
        return True
    if (PYTHONS.match(prog) or prog in OTHER_INTERPRETERS) and names_source:
        texts = list(args) + [src[1] for src in cmd.fds.values()
                              if isinstance(src, (list, tuple)) and src[0] in ("text", "text-expanding")]
        return any(CODE_WRITES.search(t) for t in texts)
    return False


def hand_mutation_run(command: str, cmds: list, writes: list) -> bool:
    if not MUTANT_FILE.search(command.replace("mutate-sandboxed", " ")):
        return False
    if not any(runs_tests(c) for c in cmds):
        return False
    if any(SOURCE_EXT.search(w) for w in writes):
        return True
    # A source name anywhere: in code, a here-document, an argument or a shell variable's value.
    names_source = any(SOURCE_EXT.search(tok) for tok in CODE_TOKEN.findall(command))
    return any(writes_source(c, names_source) for c in cmds)


def remote_reads_stdin(remote: str):
    """The language in which a remote command (ssh's) reads its PROGRAM from stdin: "shell" for
    none at all (a login shell) or a shell with no script operand or -s; "python" or "other" for
    such an interpreter; None when no command reads a program from stdin (code from -c/-e/-m, or a
    script operand). Each interpreter's options are read with their values (python -W ignore,
    -X opt; a shell's -o opt), so a value is never taken for the script (review 5). A command this
    reader cannot follow counts as a shell reading it (fail closed)."""
    if not remote.strip():
        return "shell"
    try:
        cmds = Parser(remote, 1).parse()
    except Exception:  # noqa: BLE001 - not readable: assume a shell reads stdin
        return "shell"
    for c in cmds:
        raw = [w.text for w in c.words]
        # `env -S 'python3 -'` (also clustered -iS): the split string is the command (review 7).
        for n, word in enumerate(raw):
            if base(word) != "env":
                continue
            m = n + 1
            while m < len(raw):
                t = raw[m]
                if not t.startswith("-") or t == "-":
                    break
                k = next((x for x in range(1, len(t)) if t[x] in "uCPS"), None) if not t.startswith("--") else None
                if t == "--split-string" or (k is not None and t[k] == "S" and k == len(t) - 1):
                    payload = raw[m + 1] if m + 1 < len(raw) else ""
                    rest = raw[m + 2:]
                elif t.startswith("--split-string="):
                    payload, rest = t.split("=", 1)[1], raw[m + 1:]
                elif k is not None and t[k] == "S":
                    payload, rest = t[k + 1:], raw[m + 1:]
                else:
                    # -u NAME, -C DIR, -P PATH with the value in the next word: skip it, so a later
                    # -S is still found (security review of 0aea2a651).
                    m += 2 if (k is not None and k == len(t) - 1) or t in ("--unset", "--chdir") else 1
                    continue
                if "\\" in payload or "${" in payload:
                    # env -S decodes its own escapes (\_ is a space, \c ends input) and expands
                    # ${NAME}: what runs is not this text, so it counts as a shell reading stdin.
                    return "shell"
                inner = remote_reads_stdin(" ".join([payload] + [shlex.quote(x) for x in rest]))
                if inner is not None:
                    return inner
                break  # the split payload is the command: judged, so the option scan ends here
            break
        ws = program_words(raw)
        if not ws:
            continue
        prog, args = base(ws[0]), ws[1:]
        shell, py = bool(SHELLS.match(prog)), bool(PYTHONS.match(prog))
        if not (shell or py or prog in OTHER_INTERPRETERS):
            continue
        # Letters taking a value (attached, or the next word), and letters whose value is code.
        value_opts = "WX" if py else ("oO" if shell else "rI")
        code_opts = "c" if shell else ("cm" if py else ("ep" if prog in ("node", "nodejs", "deno", "bun") else "eE"))
        long_value = {"--rcfile", "--init-file", "--check-hash-based-pycs", "--require", "--import"}
        j, code, from_stdin = 0, False, False
        while j < len(args):
            a = args[j]
            if a == "--":
                j += 1
                break
            if shell and a in ("+o", "+O"):
                j += 2
                continue
            if a == "-" or not a.startswith(("-", "+")) or a.startswith("--"):
                if a.startswith("--"):
                    j += 2 if a in long_value else 1  # --rcfile FILE takes the next word
                    continue
                break
            for n in range(1, len(a)):
                ch = a[n]
                if ch in code_opts:
                    code = True
                    if shell and ch == "c":
                        # `bash -c 'python3 -'`: the code itself may start an interpreter that reads
                        # ssh's forwarded stdin (review 6). Judge the payload the same way.
                        # bash's grammar for the code: options continue after -c; every o/O letter
                        # (in the -c cluster too: -co) takes the next word in turn; `-` or `--`
                        # ends the options; the FIRST other word is the code, and $0 and the rest
                        # after it are data (review 8: `bash -c 'cat' bash` only reads). No code
                        # word at all: a shell reads stdin (fail closed).
                        pending = sum(1 for ch in a[n + 1:] if ch in "oO")
                        payload, q = None, j + 1
                        while q < len(args):
                            b = args[q]
                            if pending:
                                pending -= 1
                            elif b in ("-", "--"):
                                payload = args[q + 1] if q + 1 < len(args) else None
                                break
                            elif b[:1] in "-+" and len(b) > 1:
                                pending += sum(1 for ch in b[1:] if ch in "oO")
                            else:
                                payload = b
                                break
                            q += 1
                        if payload is None:
                            return "shell"
                        inner = remote_reads_stdin(payload) if payload else None
                        if inner is not None:
                            return inner
                        if re.search(r"\$(?:[0-9@*]|\{[0-9@*#!])|\beval\b|BASH_ARGV|\bfor\s+\w+\s*(?:;|\bdo\b)"
                                     r"|\bselect\b|\bgetopts\b|OPTARG|/proc/", payload):
                            # The code expands its positional parameters ("$@", $1, $0), indirectly
                            # (${!n}, BASH_ARGV) or evals: every word after the code, $0 included,
                            # may run as a command (security reviews of 3c32f9f53 and f3e409b96).
                            data = args[q + 1:]
                            for cand in data + [" ".join(shlex.quote(x) for x in data)]:
                                inner = remote_reads_stdin(cand) if cand else None
                                if inner is not None:
                                    return inner
                    break
                if shell and ch == "s":
                    from_stdin = True
                if ch in value_opts:
                    j += 0 if a[n + 1:] else 1  # its value is attached, or the next word
                    break
            j += 1
            if code:
                break
        if code:
            continue
        lang = "shell" if shell else ("python" if py else "other")
        if from_stdin or j >= len(args) or args[j] in ("-", "/dev/stdin"):
            return lang
    return None


def refuses(command: str, depth: int = 0, outer=None) -> bool:
    if depth > MAX_DEPTH:
        return True  # shell code nested this deep is not read: refused rather than let through
    judge = Judge(depth, outer)
    parser = Parser(command, depth)
    cmds = parser.parse()
    if parser.too_deep:
        return True
    if depth == 0 and outer is None and len(cmds) == 1 and not parser.heredocs:
        judge.sole_tokens = sole_command_tokens(command)
        judge.home_named = "HOME" in command
        judge.raw_command = command
    if sets_flag_in_expansions(parser, judge):
        return True
    # TXE-9375 (F1): which of these commands still see the hook's HOME (home_exempt); REG.home_ok
    # says, while each command is judged, whether a leading `~/` in it is the hook's home.
    exempt = home_exempt(command, parser, cmds)
    # Code read as a nested shell's (bash -c, eval, env -S, a wrapper's payload) is expanded by that
    # shell, whose HOME a wrapper may have reset (sudo -H/-i, su, env -i): never exempt there.
    # The caller's flag is saved as it was and restored exactly (round 12: restoring the narrowed
    # value left the caller's own, caller-expanded `~/` operand UNKNOWN after a nested parse).
    saved = REG.home_ok if REG is not None else True
    eligible = saved and depth == 0 and outer is None
    verdict = False
    try:
        for k, cmd in enumerate(cmds):
            if REG is not None:
                REG.home_ok = eligible and exempt[k]
            if judge.runs_mutation(cmd):
                verdict = True
                break
    finally:
        if REG is not None:
            REG.home_ok = saved
    verdict = verdict or hand_mutation_run(command, cmds, parser.writes)
    # An arithmetic body that expands a variable (`(( $V = 1 ))`) assigns whatever the variable
    # names: judged once the command's assignments are known.
    return verdict or sets_flag_in_expansions(parser, judge, indirect=True)


# TXE-9375 (F1, root's allowlist form). Only the shell running the command can change the HOME
# its `~/` expands from: an external program runs as a child process and cannot change it. The
# risk is the shell's own builtins and constructs, so a command may come before an exempt `~/`
# only when its program is one of these, each listed with why it cannot change HOME:
HOME_SAFE_BUILTINS = {
    "cd": "changes PWD, OLDPWD and the directory only",
    "pushd": "changes the directory stack, PWD and OLDPWD only",
    "popd": "changes the directory stack, PWD and OLDPWD only",
    "pwd": "prints the directory; assigns nothing",
    "echo": "prints its arguments; assigns nothing",
    "true": "assigns nothing",
    "false": "assigns nothing",
    ":": "assigns nothing itself (its arguments' expansions are checked by home_exempt)",
    # printf is NOT here: its %n conversion assigns a variable named by an argument, -v or not
    # (`N=HO; printf '%n' "${N}ME"` sets HOME; round 11). Formats are not parsed.
    "test": "evaluates no assignment unless an operand holds an array subscript, which withdraws it",
    "[": "as test",
}
# External programs: none is a bash builtin or keyword, so each runs as a separate process. The
# call defines no function (home_exempt), and a non-interactive shell expands no alias, so the
# name cannot mean anything else. A path to one of them (`/usr/bin/git`, `~/.pyenv/.../python3`)
# names the same program. env is listed only without an assignment (home_safe_command).
HOME_SAFE_PROGRAMS = {
    "bash", "sh", "zsh", "python", "python3", "node", "env", "git", "go", "rx", "kubectl", "gh", "orca",
    "ls", "cat", "grep", "head", "tail", "wc", "sort", "uniq", "cut", "tr", "sed", "awk", "find", "xargs",
    "mkdir", "rm", "cp", "mv", "touch", "chmod", "ln", "date", "sleep", "shasum", "sha256sum", "diff",
    "jq", "curl", "docker", "make", "tee", "uname", "id", "whoami", "hostname", "realpath", "readlink",
    "dirname", "basename", "stat", "du", "df", "tar", "gzip", "timeout", "gtimeout", "nohup",
}
# A command whose first word is one of these is a compound command or a construct that can run
# its commands again, later, or under other state: no `~/` in the call is exempt.
HOME_CONSTRUCTS = KEYWORDS | DATA_KEYWORDS | {"function", "coproc", "[[", "]]"}
# Arithmetic made only of numbers and operators: no name bash could evaluate, recursively, as an
# expression that assigns (home_exempt). The grammar is exact (root's condition on (g)):
# - decimal digits only: no base notation (`16#ff`) or `0x1f`. Their letters are digits, not
#   names, but the grammar admits no letter at all, so no form needs a case analysis;
# - whitespace is space, tab and newline, as bash reads it (not every Unicode space);
# - operators + - * / % ( ) < > = ! & | ^ ~ ? : and the comma. Without a name nothing can be
#   assigned, so a malformed body (`1 +`, `1 = 2`) only errors;
# - anything else (a letter, `$`, `[`, `#`, `.`, `@`, `_`, a quote, a backslash) withdraws the
#   exemption: it is never evaluated here.
ARITH_NUMERIC = re.compile(r"[0-9 \t\n+\-*/%()<>=!&|^~?:,]*")
# A parameter transform, `${NAME@op}` or `${NAME[sub]@op}`: the operator only directly after the
# name (as PARAM_HEAD reads it) and an optional subscript (round 15). `@P` at the end of a
# fallback or pattern word (`${X:-mail@P}`, `${X%mail@P}`) is text, not a transform.
PARAM_TRANSFORM = re.compile(r"\$\{(?:[A-Za-z_][A-Za-z0-9_]*|[0-9]+|[@*#?$!-])(?:\[[^\]]*\])?@[A-Za-z]\}$")
# Integer constants written with letters (round 13, the coordinator's ruling): `BASE#DIGITS`
# (`16#ff`, `64#a@_`) and `0xHEX`. Their letters are digits of one constant, which names no
# variable; a constant cannot be glued to a name (the look-behind), and a letter left over after
# one (`0xfg`) still fails ARITH_NUMERIC.
ARITH_CONSTANT = re.compile(r"(?<![0-9A-Za-z_@#])(?:[0-9]+#[0-9A-Za-z@_]+|0[xX][0-9a-fA-F]+)")


def arith_numeric(body: str) -> bool:
    """TXE-9375 (F1, g): this arithmetic text names no variable: only decimal numbers, the
    ARITH_CONSTANT forms, whitespace and operators (ARITH_NUMERIC)."""
    return bool(ARITH_NUMERIC.fullmatch(ARITH_CONSTANT.sub("0", body)))


# Bash variables whose assignment does more than store text (round 13): evaluated as arithmetic
# (RANDOM, SRANDOM, SECONDS, LINENO, HISTCMD, OPTIND, EPOCHSECONDS, EPOCHREALTIME), or changing how
# later commands are found, read or run (HOME, PATH, CDPATH, ENV, BASH_ENV, IFS, GLOBIGNORE,
# SHELLOPTS, BASHOPTS, POSIXLY_CORRECT, PS4, PROMPT_COMMAND, FUNCNEST, DIRSTACK, PWD, OLDPWD), the
# integer variables below, and every name starting BASH (BASHPID, BASH_ARGV0, BASH_COMPAT, ...).
# An assignment to any of them is not a safe command (home_safe_command).
HOME_SPECIAL_VARS = {"RANDOM", "SRANDOM", "SECONDS", "LINENO", "HISTCMD", "OPTIND", "EPOCHSECONDS",
                     "EPOCHREALTIME", "HOME", "PATH", "CDPATH", "ENV", "BASH_ENV", "IFS", "GLOBIGNORE",
                     "SHELLOPTS", "BASHOPTS", "POSIXLY_CORRECT", "PS4", "PROMPT_COMMAND", "FUNCNEST",
                     "DIRSTACK", "PWD", "OLDPWD",
                     # integer-attributed or integer-read variables, failed closed whether or not a
                     # given bash version evaluates the value (plugin on 3b7e75f5: BASHPID is
                     # integer, so its value is evaluated before the assignment is dropped)
                     "PPID", "UID", "EUID", "GROUPS", "HISTSIZE", "HISTFILESIZE", "TMOUT", "MAILCHECK",
                     "OPTERR", "COLUMNS", "LINES", "SHLVL"}
# A plain assignment value (after quote removal): printable characters, space and tab, but no
# `[`, `]`, `(`, `)`, `$`, backquote, `{` or `}`. A value reaches arithmetic only through a special
# name (refused above), the integer attribute (set only by declare/typeset/local -i, none of which
# is a safe command), or a subscript or compound array assignment, which needs those brackets.
# No backslash either (plugin on 3b7e75f5): `${X@P}` and `$'...'`-style decoding turn `\044` into
# `$`, so a value with a backslash is not plain.
PLAIN_VALUE = re.compile(r"[ \tA-Za-z0-9!\"#%&'*+,\-./:;<=>?@^_|~]*")


def home_safe_command(cmd: "Cmd") -> bool:
    """TXE-9375 (F1): this command cannot change HOME for the commands after it. Its program is
    a literal word (or a leading `~/` path) naming a HOME_SAFE_BUILTINS entry or, as a bare name
    or a path, a HOME_SAFE_PROGRAMS entry, with the stated conditions; a command that is only
    assignments (whose names home_exempt checks) also qualifies. Anything else (a wrapper such
    as command, builtin, exec or time, an option where the program should be, a program the
    shell expands, any other builtin) withdraws the exemption from everything after it."""
    if getattr(cmd, "group", None):
        return False
    words = cmd.words
    # An assignment-looking word the shell expands (`HO$Z=x` is a program word, not an assignment)
    # is taken as the program, which then is not safe.
    p = next((k for k, w in enumerate(words) if not ASSIGN.match(w.text) or w.expanded), len(words))
    for w in words[:p]:
        name, _, value = w.text.partition("=")
        name = name.rstrip("+")
        if "[" in name:
            return False  # `a[i]=x`: the subscript is arithmetic, evaluated recursively
        if name in HOME_SPECIAL_VARS or name.startswith("BASH"):  # BASHPID, BASHOPTS, BASH_*
            return False  # `RANDOM='a[...]'` is evaluated as arithmetic (round 13), and so on
        if not PLAIN_VALUE.fullmatch(value):
            return False  # a value with brackets, `$` or braces is not plain
    if p == len(words):
        return True
    prog, args = words[p], words[p + 1:]
    if prog.procsub is not None or (prog.expanded and not prog.home_tilde):
        return False
    name = prog.text
    if "/" in name:
        return os.path.basename(name) in HOME_SAFE_PROGRAMS
    if name in HOME_SAFE_BUILTINS:
        if name in ("test", "["):
            return not any("[" in a.text or a.expanded for a in args if a.text != "]")
        return True
    if name in HOME_SAFE_PROGRAMS:
        return name != "env" or not any("=" in a.text or a.expanded for a in args)
    return False


def home_exempt(command: str, parser: "Parser", cmds: list) -> list:
    """TXE-9375 (F1): for each command of the parse (in text order), whether a word in it whose
    only expansion is a leading `~/` (Word.home_tilde) is the hook's home directory. True only
    when every command before it is home_safe_command, it is not inside a command substitution,
    a process substitution or a here-document (Cmd.nested), and the call as a whole has none of:
    - a group, a function definition, or a command starting with a keyword or construct
      (HOME_CONSTRUCTS: if, !, {, time, while, for, case, [[ ...), whose commands may run
      again, later or under other state;
    - a word naming HOME or BASH_ENV, or assigning ENV or PATH (a prefix, `env X=`, `export X=`),
      since HOME, the startup file a nested bash reads, or what a name runs may change;
    - a `${HOME=...}`-style or `${ cmd; }`/`${| cmd; }` expansion, or arithmetic through `$`,
      `[` or one of those names.
    - a redirection that assigns a descriptor to a variable (`{HOME}>f`, `{X}>f`);
    - the text HOME or BASH_ENV anywhere in the raw command (a backstop to the word checks).
    Otherwise every command's tilde stays UNKNOWN."""
    none = [False] * len(cmds)
    # Bash removes a backslash-newline from its input before it tokenises, so a continuation can
    # form `${`, `{X}>`, a keyword or HOME across the break, and this parse, which runs on the raw
    # text, never sees it (round 17: `$\<nl>{X@P}`, `{X}\<nl>>f`). Any backslash-newline anywhere in
    # the call withdraws the exemption: also inside single quotes, where bash keeps it, because
    # telling quotes apart here would need comment and here-document awareness, and an apostrophe
    # misread as a quote would hide a later continuation (fail closed; class (g)).
    if "\\\n" in command:
        return none
    # The normalised reads below stay as defence in depth for the recorded spans.
    command = command.replace("\\\n", "")
    params = [p.replace("\\\n", "") for p in parser.params]
    ariths = [a.replace("\\\n", "") for a in parser.ariths]
    if parser.functions or parser.compounds or parser.ariths_paren or "HOME" in command or "BASH_ENV" in command:
        return none
    if parser.fd_assign or any(str(key).startswith("{") for cmd in cmds for key in cmd.fds):
        return none  # `{NAME}>file` assigns NAME in this shell, even on echo (plugin on ceab8896)
    if any("\\" in p for p in params):
        return none
    if any(re.match(r"\$\{[\s|]", p) or re.search(r"(HOME|BASH_ENV|ENV|PATH)\s*:?=", p) for p in params):
        return none
    # Bash evaluates a variable named in arithmetic as an expression, recursively, so `X` whose
    # value is `HOME=5` assigns HOME (plugin on 18826dcf). Arithmetic is harmless only when it
    # holds numbers and operators: an arithmetic body, a `${V:off:len}` offset or length, and an
    # array subscript (`${a[i]}`, `a[i]=x`) are all arithmetic; `$[...]` is the old spelling.
    if any(not arith_numeric(a) for a in ariths) or "$[" in command:
        return none
    # The arithmetic inside a parameter expansion (a subscript, a `${V:off:len}` offset or length)
    # through the same extractor the trust-bit check uses (param_arithmetic; round 12). A span it
    # does not understand comes back whole, so it fails the numeric test (fail closed).
    if any(not arith_numeric(part) for p in params for part in param_arithmetic(p)):
        return none
    if any(p.startswith("${!") for p in params):
        return none  # `${!N}`: N's value names the parameter, and a subscript in it is arithmetic
    if any(PARAM_TRANSFORM.match(p) for p in params):
        return none  # `${X@P}` expands X's value as a prompt (escapes decoded, then expanded)
    for cmd in cmds:
        if getattr(cmd, "group", None):
            return none
        words = cmd.words
        p = next((k for k, w in enumerate(words) if not ASSIGN.match(w.text)), len(words))
        if p < len(words) and words[p].text in HOME_CONSTRUCTS:
            return none
        for w in words:
            if "HOME" in w.text or "BASH_ENV" in w.text or re.match(r"(ENV|PATH)(\[[^]]*\])?\+?=", w.text):
                return none
    out, safe = [], True
    for cmd in cmds:
        if getattr(cmd, "nested", False):
            # Inside a command or process substitution or an arithmetic body (round 11): never
            # exempt, and not part of the chain either, since a substitution runs in a subshell
            # that cannot change this shell's HOME, and arithmetic that could is refused above.
            out.append(False)
            continue
        out.append(safe)
        safe = safe and home_safe_command(cmd)
    return out


def sets_flag_in_expansions(parser: "Parser", judge: "Judge", indirect: bool = False) -> bool:
    """TXE-9350 D3: an expansion the shell performs assigns MUTATE_SANDBOXED. The spans come from
    the reader, so only text the shell expands counts: not single-quoted text, a comment or a
    quoted here-document (`git commit -m 'Document ${MUTATE_SANDBOXED:=1}'` is data), while an
    apostrophe in a comment or here-document cannot hide a real expansion after it, and a backtick
    body or eval'd text is read again where the shell reads it again.
    - ${MUTATE_SANDBOXED=x} / ${MUTATE_SANDBOXED:=x}, with or without a subscript;
    - an assignment, compound assignment, ++ or -- of it inside (( )), $(( )) or a ${...} subscript;
    - with `indirect`, an arithmetic body or subscript expanding a variable while a value the
      command can see names the flag."""
    # Arithmetic is only an arithmetic body or a parameter's own subscript (`${a[i]}`), never a
    # parameter's operator or fallback text: `${note:-MUTATE_SANDBOXED=1}` is a literal (review 5).
    arithmetic = parser.ariths + [part for p in parser.params for part in param_arithmetic(p)]
    # Each expansion is judged by its OWN head (`${MUTATE_SANDBOXED:=`), never by text inside its
    # word: a nested expansion the shell performs is recorded as a span of its own, while a quoted
    # or escaped one (`${note:-'${MUTATE_SANDBOXED:=1}'}`) is not, and is data (review 6).
    hit = any(SANDBOX_EXPANSION_SET.match(p) for p in parser.params) or any(ARITH_SET.search(s) for s in arithmetic)
    if not hit and indirect:
        hit = any("$" in s for s in arithmetic) and any(SANDBOX_FLAG in str(v) for v in judge.env_values())
    if hit and REG is not None:
        REG.flag_set = True
    return hit


def command_of(data: dict):
    """The shell command a tool call runs, or None. Claude's Bash and Codex's shell tools carry
    it as tool_input.command or tool_input.cmd, as a string or an argv list (quoted back into one
    command line, so `["bash", "-lc", "python3 x.py"]` keeps its code string whole). A call whose
    harness-supplied tool_name is exactly a file-edit tool carries file content, not a command."""
    tool_name = data.get("tool_name")
    if isinstance(tool_name, str) and tool_name in FILE_EDIT_TOOLS:
        return None
    tool_input = data.get("tool_input")
    if not isinstance(tool_input, dict):
        return None
    for key in ("command", "cmd"):
        value = tool_input.get(key)
        if isinstance(value, str):
            return value
        if isinstance(value, list) and value:
            return shlex.join(map(str, value))
    return None


class DeadlineReached(BaseException):
    """Not an Exception: the guard's broad `except Exception` fallbacks (the Python grammar's and
    code view's) must not swallow it and carry on judging (TXE-9350 review 2)."""


def _deadline_reached(signum, frame):
    raise DeadlineReached(f"the guard did not finish within {HOOK_DEADLINE_S} s")


QUERY_USAGE = "usage: mutant-run-guard --query [--ref REV] -- PATH..."


QUERY_SCHEMA = 1
# A PATH may not hold a control character (output and path confusion) or a `:` (a `rev:path`
# would name another revision's file), and may not start with `-` (option confusion).
QUERY_PATH_BAD = re.compile(r"[\x00-\x1f\x7f:]")
QUERY_GIT_TIMEOUT_S = 5
# Every transport git knows by name; a remote helper for another scheme is not reached at all,
# because --no-lazy-fetch starts no fetch.
QUERY_GIT_PROTOCOLS = ("file", "ext", "fd", "ssh", "git", "http", "https", "ftp", "ftps")
QUERY_DEADLINE_S = 30
QUERY_NOTE = ("A registry answer describes classification, never permission: authorizes_execution is "
              "always false. The guard judges a command by the registries it reads when that command "
              "runs, so an answer read at a ref says nothing about a different working-tree file, and "
              "a not-registered answer does not let anything run outside mutate-sandboxed.")


class QueryError(Exception):
    """--query cannot answer: it exits 3 with no verdict (fail closed)."""


def _query_git(root: str, *args: str) -> bytes:
    """One bounded, local-only git read in `root`. No stdin; no inherited GIT_* variable (GIT_DIR,
    GIT_WORK_TREE or GIT_OBJECT_DIRECTORY would read another repository); no system config; no
    replace refs; a timeout; and output over the registry cap is refused. Callers check a blob's
    size first.
    A missing object in a partial clone must fail the read, never start a fetch, an upload-pack, a
    configured ssh command or a remote helper. `--no-lazy-fetch` (git 2.44+) does that; an older
    git rejects the option, so --ref cannot answer there (exit 3), rather than relying on protocol
    policy. As defence in depth, every transport is also denied by key: a per-protocol key
    (`protocol.file.allow`) outranks `protocol.allow` in git's lookup, and a command-line `-c`
    outranks repository and global config for the same key."""
    import subprocess  # only in --query: the hook path never starts a process
    env = {k: v for k, v in os.environ.items() if not k.startswith("GIT_")}
    env.update(GIT_NO_REPLACE_OBJECTS="1", GIT_TERMINAL_PROMPT="0", GIT_NO_LAZY_FETCH="1",
               GIT_CONFIG_NOSYSTEM="1", GIT_PROTOCOL_FROM_USER="0")
    deny = [a for p in QUERY_GIT_PROTOCOLS for a in ("-c", f"protocol.{p}.allow=never")]
    try:
        argv = ["git", "--no-lazy-fetch", "-c", "protocol.allow=never", *deny, "-C", root, *args]
        r = subprocess.run(argv,
                           stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
                           stderr=subprocess.DEVNULL, env=env, timeout=QUERY_GIT_TIMEOUT_S, check=False)
    except (OSError, subprocess.SubprocessError) as e:
        raise QueryError(f"git {args[0]} {args[1] if len(args) > 1 else ''}: {type(e).__name__}") from None
    if r.returncode != 0:
        raise QueryError(f"git {' '.join(args[:2])} exited {r.returncode}")
    if len(r.stdout) > REGISTRY_MAX_BYTES:
        raise QueryError(f"git {' '.join(args[:2])} wrote more than {REGISTRY_MAX_BYTES} bytes")
    return r.stdout


def _query_ref_registry(root: str, ref: str):
    """REV:ops/ci/mutant-consumers.json of the repository at `root`, read as a git blob and
    validated as the hook validates a file: (registry, provenance). The repository must be the
    one at `root` (git's own top level) and carry the registry machinery on disk."""
    top = _query_git(root, "rev-parse", "--show-toplevel").decode("utf-8", "replace").strip()
    if os.path.realpath(top) != os.path.realpath(root):
        raise QueryError(f"git's top level {top} is not the worktree {root}")
    if not any(os.path.lexists(os.path.join(root, m)) for m in REGISTRY_MARKERS):
        raise QueryError(f"{root} is not a repository with the mutant-consumer registry machinery")
    commit = _query_git(root, "rev-parse", "--verify", "--quiet", "--end-of-options",
                        ref + "^{commit}").decode("ascii", "replace").strip()
    if not re.fullmatch(r"[0-9a-f]{40}|[0-9a-f]{64}", commit):
        raise QueryError(f"{ref} does not name one commit")
    obj = f"{commit}:{REGISTRY_REL}"
    if _query_git(root, "cat-file", "-t", obj).strip() != b"blob":
        raise QueryError(f"{REGISTRY_REL} at {commit} is not a file")
    size = int(_query_git(root, "cat-file", "-s", obj).strip() or b"-1")
    if not 0 <= size <= REGISTRY_MAX_BYTES:
        raise QueryError(f"{REGISTRY_REL} at {commit} is {size} bytes, over the {REGISTRY_MAX_BYTES}-byte cap")
    blob = _query_git(root, "rev-parse", "--verify", "--quiet", "--end-of-options", obj).decode("ascii", "replace").strip()
    raw = _query_git(root, "cat-file", "blob", blob)
    if len(raw) != size:
        raise QueryError(f"git returned {len(raw)} bytes for a {size}-byte blob")
    label = f"{commit}:{REGISTRY_REL}"
    try:
        reg = parse_registry(label, raw)
    except RegistryError as e:
        raise QueryError(f"{label}: {e}") from None
    return reg, {"source": "ref", "ref": ref, "commit": commit, "blob": blob, "repository": root,
                 "registry": REGISTRY_REL}


def _query_path_problem(p: str, cwd: str, root) -> str:
    """Why PATH cannot be answered ("" when it can). With --ref (`root` set) it must name a file
    inside that repository: a path elsewhere would be judged by another registry."""
    if not p or p.startswith("-") or QUERY_PATH_BAD.search(p):
        return "empty, an option, or holding a control character or ':'"
    if root is not None:
        rel = os.path.relpath(os.path.realpath(os.path.join(cwd, p)), os.path.realpath(root))
        if rel == "." or rel == ".." or rel.startswith("../") or os.path.isabs(rel):
            return f"outside the repository the ref is read from ({root})"
    return ""


def _query_entries(names, p: str, rel: str, index: dict) -> list:
    out = []
    for name in sorted(names):
        for c, _, reg_path in index.get(name, []):
            out.append({"file": c["file"], "kind": c["kind"], "runner": c["runner"], "suite": c.get("suite"),
                        "sha256": c.get("sha256"), "match": "path" if c["file"] in (p, rel) else "basename",
                        "registry": reg_path})
    return out


def query_main(argv: list) -> int:
    """TXE-9373: the sanctioned read-only registry query, `--query [--ref REV] -- PATH...`. It
    prints one JSON document: for each PATH, how the guard classifies it, from the registries the
    hook would read for a command naming these paths, or, with --ref, from REV's registry blob in
    the repository holding the working directory. It reads; it writes no file and imports,
    executes or evaluates nothing from any repository. Exit 0: every path answered; 3: no
    classification (a worktree registry is unreadable, so `results` gives every path the verdict
    `unknown`; or a git read or the query itself failed, so `results` is absent); 64: usage, or a
    PATH or REV refused as option or path confusion. Run it only through the installed wrapper,
    which verifies the pinned bytes first and fails closed when it cannot (TXE-9373 install)."""
    global REG
    out = {"query": QUERY_SCHEMA, "authorizes_execution": False, "note": QUERY_NOTE}

    def emit(code: int) -> int:
        print(json.dumps(out, indent=1, sort_keys=True))
        return code

    ref = None
    if argv[:1] == ["--ref"]:
        if len(argv) < 2 or not QUERY_REF.match(argv[1]):
            out["error"] = QUERY_USAGE + " (REV: letters, digits and ._/@{}^~-, no leading '-', no ':')"
            return emit(64)
        ref, argv = argv[1], argv[2:]
    if argv[:1] != ["--"] or len(argv) < 2:
        out["error"] = QUERY_USAGE
        return emit(64)
    paths, cwd = argv[1:], os.getcwd()
    previous = signal.signal(signal.SIGALRM, _deadline_reached)
    signal.alarm(QUERY_DEADLINE_S)
    try:
        REMOTE_DEPTH[0] = 0
        root = worktree_root(cwd) if ref is not None else None
        if ref is not None and root is None:
            raise QueryError("the working directory is in no git worktree, so --ref has no repository")
        problems = {p: _query_path_problem(p, cwd, root) for p in paths}
        if any(problems.values()):
            out["error"] = "a PATH was refused"
            out["results"] = [{"path": p, "verdict": "invalid", "why": why} for p, why in problems.items() if why]
            return emit(64)
        targets = {}
        if ref is None:
            REG = Registries(cwd, " ".join(shlex.quote(p) for p in paths))
            # Resolve every path first: target() discovers the registry of a worktree a path (or
            # its symlink target) lives in, which raw-text discovery can miss (a spaced path). Only
            # then are errors, registries and verdicts read, so a registry found late still counts.
            targets = {p: REG.target(p) for p in paths}
            out["provenance"] = {"source": "worktree", "ref": None, "cwd": cwd}
            out["registries"] = ([{"registry": reg["path"], "state": "ok"} for reg in REG.loaded.values()]
                                 + [{"registry": p, "state": "unreadable", "error": e} for p, e in REG.errors])
        else:
            if root is None:  # checked above; restated for the reader
                raise QueryError("no repository for --ref")
            reg, out["provenance"] = _query_ref_registry(root, ref)
            REG = Registries.empty(cwd)
            REG.index(root, reg)
            out["registries"] = [{"registry": reg["path"], "state": "ok"}]
        results = []
        for p in paths:
            if REG.errors:
                results.append({"path": p, "verdict": "unknown",
                                "why": "a registry is unreadable, so the guard refuses every script this would run"})
                continue
            names = {base(p)} if ref is not None else targets[p][0]
            rel = os.path.relpath(os.path.realpath(os.path.join(cwd, p)), os.path.realpath(root or worktree_root(cwd) or cwd))
            entries = _query_entries(names, p, rel, REG.exec_index)
            verdict = "consumer" if entries else "not-registered"
            if not entries:
                entries = _query_entries(names, p, rel, REG.data_index)
                if entries and ref is not None:
                    verdict = "data-at-ref"  # bytes are verified only where a command runs them
                elif entries:
                    _, path, real = targets[p]
                    # Every matching basename (its own and its symlink target's), as the hook does:
                    # one unverified entry makes the path unverified.
                    unverified = any(REG.data_unverified(n, p, path, real) for n in sorted(names) if n in REG.data_index)
                    verdict = "data-unverified" if unverified else "data-verified"
            results.append({"path": p, "verdict": verdict, "entries": entries})
        out["results"] = results
        return emit(3 if REG.errors else 0)
    except (QueryError, DeadlineReached, Exception) as e:  # noqa: BLE001 - fail closed: no verdict
        out.pop("results", None)
        out["error"] = f"{type(e).__name__}: {e}"
        return emit(3)
    finally:
        signal.alarm(0)
        signal.signal(signal.SIGALRM, previous)


def main() -> int:
    if len(sys.argv) > 1 and sys.argv[1] == "--query":
        return query_main(sys.argv[2:])
    try:
        data = json.load(sys.stdin)
    except (ValueError, OSError):
        return 0
    if not isinstance(data, dict):
        return 0
    command = command_of(data)
    if command is None:
        return 0
    global REG
    try:
        # The session's working directory, from the hook input (Claude Code and Codex send `cwd`);
        # the hook process's own directory when the input has none.
        cwd = data.get("cwd")
        if not (isinstance(cwd, str) and os.path.isabs(cwd)):
            cwd = os.getcwd()
        REMOTE_DEPTH[0] = 0
        # TXE-9350: the guard's own deadline, inside the harness's 10 s hook timeout, so a
        # judgement that stalls (a stat on a hung mount) is refused instead of timing out open.
        # SIGALRM interrupts Python code and interruptible system calls only.
        previous = signal.signal(signal.SIGALRM, _deadline_reached)
        started = time.monotonic()
        signal.alarm(HOOK_DEADLINE_S)
        try:
            REG = Registries(cwd, command)
            refused = refuses(command)
        finally:
            signal.alarm(0)
            signal.signal(signal.SIGALRM, previous)
        if time.monotonic() - started >= HOOK_DEADLINE_S:
            raise DeadlineReached(f"the guard took longer than {HOOK_DEADLINE_S} s")
    except DeadlineReached as e:
        print(f"Refused: the mutant-run guard (TXE-9350) did not judge this command in time ({e}). "
              "Ask your coordinator; do not rephrase or split anything to get past this check.", file=sys.stderr)
        return 2
    except Exception as e:  # noqa: BLE001 - fail closed: a command the guard cannot judge is refused
        print(f"Refused: the mutant-run guard (TXE-7549) could not read this command ({type(e).__name__}). "
              "Ask your coordinator; do not rephrase or rename anything to get past this check.", file=sys.stderr)
        return 2
    if refused:
        print(REG.message() or REASON, file=sys.stderr)
        return 2
    return 0


if __name__ == "__main__":
    sys.exit(main())
