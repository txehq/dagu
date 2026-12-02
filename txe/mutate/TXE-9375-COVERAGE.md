# TXE-9375 coverage inventory

TXE-9375 changes the mutant-run guard (`guard-hook.py`) in exactly two places. This is the scope
root chose, S3.

1. **A script operand the shell expands** is refused as UNKNOWN while a mutant-consumer registry
   is involved. Example: `V=<consumer>; bash "$V"`.
2. **An env or sudo word that env takes as an assignment** is judged. Example:
   `env 'BASH_FUNC_x%%=() { :; }' bash <consumer>`. This includes every exported-function body in
   a chain, env options this guard does not read, and words the shell expands.

The literal judgement is a floor: nothing refused before this change is allowed now. The README's
TXE-9375 section states the rules.

This file classifies every concrete counterexample from the reviews of this change:
- six independent reviews (r1 to r6, on 5eaef69a, 0d8fe9be, 525f8a45, 3b9a84f2, 3b9a0d80 and
  68076a5e);
- the review of the final S3 diff;
- the security-review plugin's passes.

Each verdict was derived by reading origin/main 2df086f9's code and this change. The categories are:
- **NEWLY REFUSED:** allowed at main, refused now. Tests are in `guard_expand_test.go`, on the
  normal path and with a malformed registry.
- **UNCHANGED REFUSAL:** refused at main, and still refused.
- **UNCHANGED ALLOWANCE:** allowed at main, and still allowed. These are pre-existing and
  unresolved, a heuristic's documented limits. The class follow-up TXE-9432 owns them,
  design-first.

How each verdict is established:
- **"Now" is tested.** `TestGuardExpandCoverageInventory` asserts every concrete UNCHANGED row
  against this change's guard, so this file cannot drift from the code.
- **"At main" is inspection-derived.** Each baseline verdict was derived by reading origin/main
  2df086f9's `guard-hook.py`. No test runs main's guard: CI's checkout is shallow, so main's
  blob is not available to a test. The floor corpus, `TestGuardExpandFloor`, is a regression
  check against this change; it passes at main too.

`<c>` is a registered consumer, `<u>` an unregistered script, and `$U` a name the call never
assigns. "Registry context" means the call reads a mutant-consumer registry, or fails to read
one.

## NEWLY REFUSED (registry context)

| Source | Command | Verdict |
|---|---|---|
| ticket | `V=<c>; bash "$V"`, `sh`, `zsh`, `source "$V"`, `. "$V"`, `source -- "$V"`, `--rcfile "$V"`, `--rcfile="$V"`, `python3 "$P"`, `node "$U"`, `perl "$U"`, `ruby "$U"`, `go run "$U"` | UNKNOWN |
| ticket | `env 'BASH_FUNC_x%%=() { :; }' bash <c>`, `env 'A%%=1' bash <c>`, `env 'A.B=1' bash <c>`, `sudo 'A%%=1' bash <c>` | refused (consumer) |
| ticket | `env 'BASH_FUNC_x%%=() { bash <c>; }' bash -c x`, also `BASH_FUNC_x()=` | refused (body as code) |
| S3 review P1-1 | `env 'A%%=1' 'BASH_FUNC_x%%=() { bash <c>; }' bash -c x`, with `env --`, `timeout`, `sudo` | refused (every body in the chain) |
| S3 review P1-2 | `source -- <c>`, `. -- <c>` | refused (consumer) |
| ticket | `env 'BASH_FUNC_x%%='"$C" bash -c x`, `env "$X" bash <u>`, `sudo "$X" bash <u>` | UNKNOWN |
| ticket | `env - bash <c>`, `env -a foo bash <c>`, `env --argv0 foo bash <c>`, `env --weird val bash <c>`, `env -X val bash <c>` | refused (every start judged) |
| S3 re-check P1 | `F='BASH_FUNC_x%%=() { bash <c>; }'; env 'A%%=1' "$F" bash -c x`, with `env --`, `env A=1`, `timeout`, `sudo` | UNKNOWN (a later word the shell expands) |
| S3 r3 P1 | `F=...; env 'A%%=1' "$F" env -S 'bash -c x'`, with `env --`, `-S'...'`, `timeout`, `nice`, `sudo`; `env "$F" ./run.sh`, `env "$F" /bin/true`, `env "$F" "$P"`, `env "$F" xargs true`, `env "$F"` | UNKNOWN (every expanded env or sudo word, with no exception) |
| S3 r4 P1, plugin on d35b5158 | `env PATH=/tmp/x "$F" ls`, `env -P /tmp/x "$F" ls`, `env "$F" sort --compress-program=bash x`, `F=...; env -a true "$F" bash -c x`, `X="-S 'BASH_FUNC_x%%=...' bash -c x"; env "$X" true` | UNKNOWN (option A: the expanded word may itself be an option, so no program after it is safe) |
| S3 r5 P1 | `env -- FOO="$X" true`, `env -- "$X" true`, `sudo -- "$X" true`, `env -S "$X"`, `X='bash <c>'; env -S "$X"`, `env -S"$X"`, `--split-string="$X"`, `env -u "$X" true`, `-u"$X"`, `--unset="$X"`, `env -P "$X" true`, `sudo -u "$X" true`, `-u"$X"`, `--user="$X"`, `sudo -g "$X" true`, `sudo -D "$X" true`, `env -C "$X" true`; r4-1 `V=<c>; env -S bash "$V"` (an unchanged allowance until this round) | UNKNOWN (every argument position checked before it is read) |
| S3 r5 P1 | `sudo -- 'BASH_FUNC_x%%=() { bash <c>; }' bash -c x`, with `sudo -u root --`, `env -u HOME --` | refused (body as code, after `--` too) |
| S3 r7 P1 (refuse-only) | `PATH=<bin>:/usr/bin env -aS 'runme arg' env PATH=/usr/bin true` (runme links to a consumer) | refused, as at main (speculative readings restore the guard's and the registry's state; floor row and a state-identity test) |
| step 1 on e9525d77, F1 | `HOME=/tmp; bash ~/x.sh`, `unset HOME`, `read HOME`, `declare "$N=..."`, `printf -v "$N"`, `source f`, `eval`, `${HOME:=...}`, `(( $N = 1 ))`, `for HOME in`, `declare -n h=HOME`; `bash ~root/x.sh`, `~+`, `~-`, `~/x$Y`, `~/x*`, `~/{a,b}`, `~/"$X"`, `"~/$X"` | UNKNOWN (a tilde the hook cannot resolve from its own HOME) |
| round 10 / root, F1 allowlist | `{ . cfg; }; bash ~/x.sh`, `f() { . cfg; }; f; ...`, `command -p . cfg; ...`, `BASH_ENV=… bash -c 'bash ~/x.sh'`, `ENV=…`, `PATH=…; bash ~/x.sh`, `npm test; bash ~/x.sh`, `X=$(date); bash ~/x.sh`, `(bash ~/x.sh)`, `echo "$(bash ~/x.sh)"`, `[[ … ]] && bash ~/x.sh` | UNKNOWN (only allowlisted commands may come before an exempt `~/`). Allowed at main; refused now as intentional conservative refusals (a)-(g), root's scope decisions (README); (g) adds arithmetic, subscripts, substring offsets and indirect expansions that name a variable (`n=$((i+1))`, `${!N}`, `${X@P}`; the constants `16#ff` and `0x1f` stay allowed), and, as deliberate rules of round 20, an arithmetic body holding a parenthesis (`$(( (1) + 2 ))`) and any `{NAME}` redirection including a close (`X=1; : {X}>&-`); TestGuardExpandIntentionalChanges pins one row per class; (f) adds `bash -c 'bash ~/x.sh'`, `sudo -H bash -c '...'`, `env -i bash -c '...'` and any `{NAME}>`/`>>`/`<&`/`<>` redirection, while `sudo -H bash ~/x.sh` (the caller expands it) stays exempt. Remedy: spell the full path when that preserves the intended target |
| step 1 on e9525d77, root's ruling A | `D=/home/u/briefs; ...; cd $D; bash launch.sh` (main's must-allow "Observed false positive 3") | UNKNOWN, an intended change: TestGuardExpandIntentionalChanges; remedy `cd /home/u/briefs; bash launch.sh` allowed |
| RED run on PR #329's tests-first commit | `<launcher> -- bash -c "sudo -- 'BASH_FUNC_x%%=() { python3 mutants.py; }' true; bash <c>; true"`, the same with `env -u HOME --` and with plain `env` | newly refused (main allows them through its own short-circuit; README final list, "Launcher", a behaviour class: outside its run form, any UNKNOWN or added refusal in the launcher's command counts as a consumer; found by measurement, correcting round 20's "every new refusal listed") |
| review round 23 (traced) | `<launcher> -- env -a mutmut true` (mutmut unregistered); `<launcher> -- bash "$V"` with no run form | newly refused, examples of the same "Launcher" class (not exhaustive) |
| review round 24 (traced) | `./mutate-sandboxed -- bash "$V"` (a launcher-named file that is not the installed one); `<launcher> --image sha256:abc -- bash "$V"` (a broken run form) | newly refused: the uninstalled launcher refuses whatever its command newly refuses (README "Launcher", boundary (e2)); a broken run form is no run form (boundary (d2)) |
| S3 r8 P1 (refuse-only) | `PATH=<bin>:/usr/bin find . -exec <wrapper> --tree . --image <img> -- env -a foo env PATH=/usr/bin mutmut \; -exec runme \;`; `<wrapper> <run form> -- bash -c "env 'A%%=1' cd <other> python3 mutants.py"; bash <c>` | refused, as at main (a refusing speculative reading keeps only its refusal records) |
| S3 r6 P1 (refuse-only) | `~/.coding_global/bin/mutate-sandboxed -- bash -c '<any early refusal>; bash <c>; true'` | refused (main's run-form refusal kept: every refusal this change adds counts as a consumer under the launcher) |
| plugin on 33a1eafe | `sudo -R /x "$X" true`, `-R/x`, `sudo -a t "$X" true`, `sudo -c c "$X" true`, `sudo -Z z "$X" true`, `sudo -R "$X" true`, `--chroot="$X"`; `sudo -R /x 'BASH_FUNC_x%%=...' bash -c x` | UNKNOWN; refused (body as code) |
| deliberate false positives | `env "$X" true`, `env FOO="$X" ls`, `env PATH="$PATH:/x" make`, `sudo "$X" true` | UNKNOWN (observed cases, not a measured rate; `FOO="$X" ls` without env stays allowed, and is an equivalent form only for a known ordinary variable) |
| plugin on d2d4b7bf | `V=<c>; source -p /tmp "$V"`, `-p/tmp`, `-p /tmp -- "$V"`, `. -p /tmp "$V"`, `source -p "$D" x.sh`, `source -x x.sh` | UNKNOWN |
| plugin on d2d4b7bf | `source -p /tmp <c>` | refused (consumer) |
| r1 P1-1 | `W=<c>; V=<u>; declare -n V=W; bash "$V"` | UNKNOWN |
| r1 P1-2 | `N=V; V=<u>; printf -v "$N" '%s' <c>; bash "$V"` | UNKNOWN |
| r1 P1-3, plugin r1 #1 | `V=<c> bash -c 'false && V=<u>; bash "$V"'` | UNKNOWN |
| r1 P1-4 | `V=$'<c>\0x'; bash "$V"`, `bash $'<c>\0x'` | UNKNOWN |
| r2-1 | `builtin declare -n V=W; bash "$V"` | UNKNOWN |
| plugin r2 #2 | `V=<u>; eval 'V=<c>'; bash "$V"`, `source f; bash "$V"` | UNKNOWN |
| plugin r3 #1 | `V=<u>; for i in 1 2; do bash "$V"; V=<c>; done` | UNKNOWN |
| r4-6 | `REPLY=<u>; read <<< <c>; bash "$REPLY"`, `(( V = 1 )); bash "$V"`, `declare -l V; bash "$V"` | UNKNOWN |
| r4-8 | `false && V=<u>; bash "$V"` | UNKNOWN |
| plugin r4 #3 (operand part) | `trap 'V=<c>' DEBUG; V=<u>; bash "$V"` | UNKNOWN |
| r6-2 | `F=/dev/fd/3; V=<c>; bash 3< "$V" "$F"` | UNKNOWN |
| S3 review P2-3 | `V=<c>; eval "bash $V"`, `V=<c>; bash -c "bash $V"` (the reparsed code holds an expanded operand) | UNKNOWN |
| condition 2 | `cd "$X" && bash a.sh`, `env -C "$X" bash a.sh`, `(cd "$X" && bash a.sh)` | UNKNOWN |

## UNCHANGED REFUSAL (refused at main, still refused)

| Source | Command | Why main refuses it |
|---|---|---|
| r2-2, plugin r2 #3 | `$X <c>`, `"$X" <c>`, `"$PY" -x <c>` | unknown program in a variable: its first operand is judged as a script |
| r2-2 | `V=<c>; $V`, `V=<c>; "$V"` | the program's assigned value, by name |
| plugin r1 #2 | `env --split-str 'bash <c>'` | the fallback program word names the consumer's path |
| S3 re-check P2 | `env --weird bash <c>`, `env --weird=1 bash <c>`, `env -X bash <c>`, `env -iX bash <c>` | main skips an option it does not know, and judges `bash <c>` |
| r1 P2-6, r2-4, r3-4 (floor) | `env -a mutants.py true`, `env -aS 'bash mutants.py'`, `env -a X=mutants.py python3 -c '...os.environ["X"]...'`, `env -a PATH=/usr/bin PATH=<bin> runme` | main's reading of env, kept |

## UNCHANGED ALLOWANCE (allowed at main, still allowed: TXE-9432)

| Source | Command | Class |
|---|---|---|
| r1 P1-5 | `V=<c>; bash < "$V"` | stream source (stdin file) |
| r2-3, r3-2 | `V=<c>; cat "$V" \| bash`, `V=<c>; bash <(cat "$V")` | stream source (upstream words, process substitution) |
| r3-3 | `V=<c>; source <(cat "$V")` | stream source (sourced process substitution) |
| r4-4 | `C='bash <c>'; bash <<< "$C"` | stream source (expanded here-string) |
| r4-5 | `exec 3< <c>; cat <&3 \| bash` | stream source (descriptor) |
| r4-7 | `C='bash <c>'; rx "$C"` | code payload (rx) |
| — | `V=<c>; bash -c "$V"` | code payload (bash -c of a variable) |
| r5-2 | `M=cProfile; P=<py consumer>; python3 -m "$M" "$P"` | module selector |
| r5-3 | `python3 -W "$W" -c pass` | warning category |
| r4-3 | `node --require "$U" -e ''` | preload |
| r6-1 | `go test -exec "$(printf ./<c>)" ./...` | code payload (go -exec) |
| r6-3 | `export BASH_ENV; printf -v BASH_ENV '%s' <c>; bash -c true` | execution variables |
| plugin r4 #3 (action part) | `trap 'bash <c>' EXIT` | code-running builtins |
| r6-4 | `set -o history; history -s 'bash <c>'; fc -s` | history execution |
| plugin r5 (S2) | `ls \| xargs bash` | run-time operands |
| r2-2 | `W=<c>; declare -n V=W; "$V"` | program word through a nameref |

The same classes contain more forms that the reviews named and that are not pinned above:
- other stream sources: `cat /dev/fd/3 3< "$V" \| bash`, `cat 0>&4 \| bash`, `cat <<< 'bash <c>' \| bash`,
  unquoted here-documents;
- code payloads: `ssh host "$C"`, `python3 -c "$C"`, `node -e "$C"`, `perl -e "$C"`, `mapfile -C "$C"`;
- runners: `python3 -m cProfile "$P"`, `coverage run "$P"`;
- preloads: `--require="$U"`, `-r"$U"`, `--require <(cat "$U")`;
- PYTHONWARNINGS, BASH_ENV, PROMPT_COMMAND, PS0 and PS4 assignments;
- `enable -f`, `compgen -C`, `find -exec bash {}`;
- remote stdin through an abbreviated `--split-string` (`ssh remote-dev env --split-str=bash <<< ...`);
- program words built by substitution or parameter operators: `$(echo bash) <c>`, `"${R:-true}"`;
- a checked grammar of every execution entry with slot-level completeness (r5-1, r6-5);
- sudo's literal option grammar (plugin on 33a1eafe): main's reading does not know that -R,
  -a and -c take a value, so it reads `sudo -R /tmp bash <c>` with `/tmp` as the program. This
  change does not alter that reading, and its verdict is not pinned here. Teaching main's reading
  those options would let `sudo -R mutants.py true` through, which main refuses, so it belongs to
  TXE-9432. This change's own check of every sudo argument position does know them.

Each of those is either refused at main by the rules that predate this change, or allowed. TXE-9432
re-derives them against its own design.

## Not applicable to S3

S3 resolves no value; it refuses every expanded operand in a registry context. Defects that
existed only in the S2 machinery are therefore not applicable:
- the HOME exception (plugin on 68076a5e);
- quoted keywords and conditional-tracking order (plugin r5);
- hop caps (plugin r2b).

The exposure estimates in the scope analysis are approximate pattern counts over past commands,
not a measured false-positive rate. For example, about 1.9% of txe-worktree commands hold an
interpreter or source operand with `$`.
