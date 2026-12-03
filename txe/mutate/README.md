# mutate-sandboxed: mutation tests that cannot reach the host (TXE-7549)

A mutant breaks a guard on purpose. On 2026-11-16 a hand-written mutant runner ran one with the
session's real environment, and the code under test deleted the Mac's shared Go module cache
(postmortem TXE-7547: txehq/txe `docs/postmortems/2026-11-16-shared-gomodcache-deletion.md`).
Mutation tests run only through this runner, never through a per-ticket script.

```sh
mutate-sandboxed --mutants mutants.json --tree . --image sha256:<local image id> -- go test ./internal/intg/machineauth/...
# ~/.coding_global/bin/mutate-sandboxed runs main's copy of txe/mutate/mutate-sandboxed.py
```

`mutants.json` is a list of `{"name", "file", "old", "new"}` objects, with an optional `count`
(default 1). `old` must occur exactly `count` times in `file`, relative to the tree.

## What it guarantees

- **A fresh copy per mutant.** The live tree is copied once (without `.git`, `node_modules` and
  `.local`; `--exclude` adds names), and each run gets its own copy of that. The live tree is
  never edited. Every file a mutant names is read before the copy, and a change to any of them
  after any run (baselines included) stops the run.
- **A container per run.** It has two mounts, both inside the work directory this run created:
  the run's own directory (read-write, at `/work`) and the seeded module proxy (read-only, at
  `/goproxy`), plus, only when `--ro-mount` is given, one read-only copy the runner made at
  `/work/src/.git` (below). It has no network (`--network none` unless `--network` says otherwise), no Docker
  socket, no capabilities, a read-only root, `--memory`/`--cpus`/`--pids` limits (8g, 4, 4096 by
  default) and no variable from the caller's environment. Its host footprint is bounded too: a
  run whose captured output passes `--max-output-mib` (64), whose own directory (its only writable
  host path) passes `--max-disk-mib` (16384), or that leaves less than `--min-free-mib` (2048)
  free beside the work directory is stopped as ERROR and its container removed. The size checks
  poll (output every second, the directory every 5 s, and both once more before a normal exit is
  accepted), so a run can overshoot a bound by what it writes in that interval. `/work` is not
  quota-backed storage: the bounds detect and stop a writer, they cannot refuse a fast burst. Runs
  do not accumulate either: each run's directory is discarded once its result is recorded (its
  log is kept outside it), and before every copy into the work directory its total size is
  checked against `--max-work-mib` (32768) and the free space beside it against `--min-free-mib`,
  with the copy's full size added first (a sparse file counts at its apparent size, which is what
  a copy writes out); either failing stops the run (exit 6). GOPATH, GOMODCACHE, GOCACHE, TMPDIR,
  XDG_CACHE_HOME and XDG_CONFIG_HOME point under `/work/sandbox`. HOME is never set, here or
  anywhere in the runner: the container keeps its image user's default. Every `docker run` has
  `--pull never`, and an image that is not present locally is refused: name it by its id. An
  image that declares a `VOLUME` is refused too: Docker would give every run an anonymous
  writable host volume outside the sandbox's bounds. Every run has `--log-driver none`, so Docker keeps no second,
  unbounded copy of the output on its data root (the attached stream the runner captures and
  bounds is unaffected; with no real container run since this change, that is from Docker's
  documentation, not observed here). A mount
  that would be, contain or lie inside the shared caches, GOPATH, HOME, the Docker socket or the
  live tree is refused before docker runs.
- **Mount paths must be plain enough for docker's `--mount`.** Its value is comma-separated fields, and the runner
  does not quote them. A `--workdir-root` (or any mount source or target) containing a comma, a double quote, or a
  line break (LF or CR) is refused with exit 2 before any docker call, never passed to docker split or corrupted.
  Every other path character, spaces included, is passed as is.
- **The shared module cache is only read, and only before any mutant runs.** On the host, `go mod
  download` fills an owned cache from the unmutated copy with
  `GOPROXY=file://<shared GOMODCACHE>/cache/download,<your GOPROXY>`. Go never writes to a file
  proxy, and `go mod download` runs no project code. The seed's environment is built from
  nothing: PATH, HOME (unchanged, never overridden), the standard proxy variables, the caller's
  resolved GOPROXY/GOSUMDB/GOPRIVATE/GONOPROXY/GONOSUMDB/GOINSECURE, the owned caches, and
  `GOWORK=off`, `GOENV=off`, `GOTOOLCHAIN=local`, so no caller variable can point Go at a live file
  or make the seed switch to another toolchain. `--no-seed` skips
  this for a tree with no module dependencies.
- **The seed's go follows the copy's go.mod (TXE-9667).** The runner reads go.mod's `go` and
  `toolchain` directives as text. Leading whitespace does not matter; block context does: the lines
  of a `verb (` ... `)` block are its entries. A `go` or `toolchain` block, a repeated or malformed
  directive, a block that is never closed, or a version the runner cannot read is refused with exit
  2, never guessed. With no go.mod or no `go` line, the host's go (the first `go` on PATH) seeds, as
  before. Otherwise the runner asks that binary itself for `GOVERSION`, `GOHOSTOS` and `GOHOSTARCH`
  with `GOTOOLCHAIN=local`, so a caller's `GOTOOLCHAIN` (an explicit release, `auto`, `path`) cannot
  make the answer describe a toolchain it would switch to. When it satisfies the `go` line, it seeds.
  Otherwise the seed runs the official toolchain module
  `<shared GOMODCACHE>/golang.org/toolchain@v0.0.1-<name>.<GOHOSTOS>-<GOHOSTARCH>`, never in place:
  it runs an owned copy of it, with the same owned caches (TXE-9677, below). `<name>` is the `toolchain` line when it is at least the `go` line,
  else `go<go line>` (`go1.N.0` for a bare `1.N`). One that is absent, a link, not executable, or
  whose `VERSION` is not `<name>` is refused with exit 2, the version and path named; cache it once
  with `GOTOOLCHAIN=<name> go version`. Every seed, the host's go included, runs with
  `GOTOOLCHAIN=local`: no caller setting and no go.mod `toolchain` line can make it switch to or
  fetch another toolchain, so the runner never downloads one. The earlier `go env` read of the
  shared caches and proxy settings also runs with `GOTOOLCHAIN=local`, so a caller's explicit
  `GOTOOLCHAIN` cannot switch or fetch before any of this. The version read and the download share
  the run's command budget: the download gets what the read left. A `devel` go counts as newer
  than every release. The report's `seed_go` records which go seeded (`path`, `version`, `source`; for a cached toolchain also `copied_from` and `h1`).
  **The toolchain's copy (TXE-9677).** Before the seed runs a cached toolchain, the runner reads the
  module's `cache/download/golang.org/toolchain/@v/v0.0.1-<name>.<GOHOSTOS>-<GOHOSTARCH>.ziphash` once
  (a regular file, never through a link, holding one `h1:` hash), then copies the toolchain into
  `<work dir>/seed-toolchain`, hashing the exact bytes it writes, and runs the copy's `bin/go` only
  when the copy's dirhash `h1` equals that `.ziphash`. The only file left out of the hash is the
  `go.mod` go writes beside each `_go.mod` when it first uses a toolchain, and only when its bytes are
  the `_go.mod`'s. Refused with exit 2, the version and paths named, never run: a missing or malformed
  `.ziphash`; a symlink, a special file or a name with a newline in the tree; a file that changes, or
  an entry that appears, goes or changes, during the copy (the tree is walked again afterwards); more
  than 50000 files and directories, 2 GiB or 64 levels; a `seed-toolchain` that already exists (it is
  left as it is); and a copy whose `h1` is not the `.ziphash` (a changed, deleted or extra file). Both
  walks, the copy and the check after it, read each directory as a stream and spend the deadline and
  the entry bound per entry, never listing or sorting a directory whole. The time bound is the
  command budget and at most 300 s (exit 6). The copy's files are mode 0500 when go itself marks them executable (everything
  under `bin` and `pkg/tool`, and `lib` files named `go_?*_?*_exec`) and 0400 otherwise, whatever
  their modes in the cache, and its directories are 0500. The copy is removed after the seed, whatever
  the outcome (a refusal, a stop, or the budget check before the download), and only while it is still
  the directory this run created (its device and inode at creation). It costs about 1.3 s for go1.27.4 darwin-arm64 (12072 files, 222.9 MB), plus about
  0.55 s to remove, and is paid only when the host go is older than the go line.
  **Threat model.** The sandbox defends against mutants and mis-run tools, and neither gets a mount of
  the shared cache. The residual risk is an accidental or partial change to the cache, and the
  `.ziphash` check catches it. The `.ziphash` is mutable together with the tree, so this is
  corruption detection under the trusted-host and trusted-cache model, not independent authenticity
  verification: a deliberate, coordinated replacement of the tree and its `.ziphash` is out of scope.
  A deliberate writer with the runner's uid already owns its trust root (the launcher, the go on PATH,
  docker, the checkout), so an independent anchor would buy nothing against it. **Limit:** exec bits
  are not hashed (an `h1` covers names and contents only); the copy's modes come from the fixed policy
  above. **Limit:** the copy's bounds (entries, bytes, depth, time) and its change checks are
  cooperative file-I/O checks made as the walk goes, not hard real-time guarantees, and the
  device-and-inode identity checks give no protection against a malicious process of the same uid
  racing them. The `VERSION` check stays an identity sanity check against a mislabelled directory.
  Before TXE-9667 a host go older than go.mod's `go` line, with `GOTOOLCHAIN=local` in the caller's
  go env file, refused every run at the seed (TXE-9666: Homebrew go 1.27.3, dagu's go.mod at 1.27.4).
- **Host checks after every run.** The identity (device, inode and, where the filesystem records
  one, birth time) of the shared GOMODCACHE, its `cache/download`, GOCACHE, GOPATH, HOME and the
  live tree; for each of those that held readable entries at the first check, that at least one of
  those entries is still there under its name with the same identity (TXE-8535; its limits are
  under Limits); that no entry directly inside the shared GOMODCACHE, its `cache/download` or GOCACHE disappeared
  or was replaced (new entries are fine: other sessions fill the caches); the content of a fixture
  sentinel file where one exists; and the content of each live-tree file a mutant names. Any
  change stops the run at once with exit 3 and a banner; the work directory is kept as evidence
  and that run gets no verdict.
- **Kills must repeat.** The unmutated tree must pass first (exit 4 otherwise) and again at the
  end. Each killed mutant runs again in a new sandbox; a kill that does not repeat is reported as
  `UNREPEATED-KILL`, a finding (exit 5), never a flake. docker's own failures (exit 125 to 127)
  and timeouts are findings too, never kills.
- **Only a discriminating kill kills (TXE-9581).** See "Exit classification" below: an exit that
  is not a declared kill exit, and (with `--outcomes`) a kill made only by a harness error, are
  findings, never kills, and the summary never says `findings: 0` beside one.
- **Flagged runs are kept (TXE-9581).** Every run of a mutant whose class is a finding keeps its
  directory, and the work directory is then kept whatever the exit, 0 included (see "Retained
  evidence" below).
- **Cleanup deletes only what it created.** The work directory is removed only when its identity
  and the ownership token written into it at creation still match.

Exit codes: 0 done with no finding (survivors are listed, not failures); 2 refused or bad input;
3 shared state changed; 4 the unmutated tree failed; 5 findings; 6 stopped by `--deadline` (every
run, settlement and integrity check; cooperative bounds, no process-exit guarantee: see "The bounds" below),
by SIGTERM, SIGINT or SIGHUP, or by `--max-retained-runs` or `--max-work-mib`; 7 a `--diagnostic` run
completed and was recorded (below). Any exit from 3 to 7 keeps the work directory as evidence.

## Exit classification (TXE-9581)

The design, with the reasons and the evidence behind each rule, is `TXE-9581-DESIGN.md`.

A mutant run's exit status, read from the docker client, is classified like this:

| exit | class | finding |
| --- | --- | --- |
| 0 | SURVIVED | no |
| a declared kill exit (`--kill-exit N`, repeatable; default `1`) | KILLED, then confirmed by a second run | no |
| 2 to 124, not declared | NON-DISCRIMINATING (`exit N is not a declared kill exit`) | yes |
| 128 to 255 (a signal, or a shell's report of one: 129 SIGHUP, 137 SIGKILL or OOM, 143 SIGTERM) | NON-DISCRIMINATING | yes |
| 125 to 127 (docker's own), a client killed, a bound, a timeout | ERROR or TIMEOUT, as before | yes |
| 0, a kill exit or an undeclared one, with a build failure in the log (TXE-9708, below) | BUILD-FAILED | yes |

- 0, 125 to 127 and 128 to 255 are reserved: `--kill-exit` is refused (exit 2), before any
  docker call, unless it is 1 to 124.
- **Migration.** Before TXE-9581 every nonzero exit but 125 to 127 was KILLED. The default now
  narrows that to exit 1, and nothing is widened unless a campaign passes `--kill-exit`. The
  recorded campaigns killed only with exit 1. A campaign that needs exit 2 (a pytest collection
  error caused by the mutant, say) passes `--kill-exit 2`, and should also use `--outcomes`,
  because exit 2 is also pytest's "interrupted" and a shell's usage error.
- **The limit of exit-only classification.** Without `--outcomes`, a harness error that exits 1
  (a fixture or a reaper failing, as in lane C's B26) is still KILLED: only structured outcomes can
  tell it from a property kill.

**A mutant that does not compile is BUILD-FAILED (TXE-9708).** `go test` exits 1 for a build
failure, as for a failing test, so before TXE-9708 a compile error counted as a kill. TXE-9698's
"30/30 killed" held one mutant that failed with "declared and not used". Now a mutant run whose log
shows a build failure is BUILD-FAILED, whatever its exit status (0, a kill exit or an undeclared
one). It is a finding (exit 5) and never a kill. The signals are whole lines of the run's whole
log, not only its 8 KiB tail:

- go's own markers, `FAIL<tab><import path> [build failed]` and `FAIL<tab><import path> [setup failed]`;
- under `go test -json`: an `output` event whose Output is that marker, or an event whose
  `FailedBuild` names a package;
- a compile error before any test runs: a `# <package>` line (go test's `# <pkg> [<pkg>.test]`
  included) followed directly by a `<file>.go:<line>[:<col>]: ` line, as go build and go vet print.

- A run with a build failure and a failing test is BUILD-FAILED. A mutant lives in one package: a
  package that imports it does not build either, and one that does not import it never sees it.
  The failing test lines are counted in `class_reason` as context, never as a kill.
- A BUILD-FAILED first run is not re-run. A kill whose confirmation is BUILD-FAILED takes that
  class, as for every class.
- Each result carries `class_reason` (`build failed: <first marker, or the compile error>`),
  `build_failures` (the matched lines, at most 50, with tabs shown as `\t` and every other
  unprintable character escaped), `build_failures_count` and `compile_error` (the first error after
  a `# <package>` line, or null).
- **Trust direction: a heuristic, not a compiler attestation.** The log is the subject's to write,
  like its exit status. A test that prints a fake marker turns its own kill into BUILD-FAILED, a
  finding, which fails closed: the safe direction. A real marker is written by the go tool, and the
  mutant's code never runs when its package does not build. A line longer than 4096 bytes is
  ignored, never a signal. Filtered or unsupported tool output is not detected: a campaign must not
  filter go's output (`| grep -v FAIL`, say), or it can hide the marker.
- **Bounded memory, no hard I/O deadline.** The log is read as a stream of capped lines, so its
  memory is bounded, but the read has no I/O deadline of its own (see the cooperative bounds below).
- **Go only.** A Python module that fails to parse is classified by the exit rules above (unittest
  exits 1, so KILLED; pytest's collection error exits 2, NON-DISCRIMINATING unless declared). The
  Python analogue is TXE-9719.

**Structured outcomes (`--outcomes`).** The container gets `MUTATE_OUTCOMES=/work/outcomes.json`,
and the test command's reporter writes there:

```json
{"version": 1, "complete": true, "tests": [{"id": "...", "outcome": "passed|failed|error|skipped", "harness": true}]}
```

- `--outcomes` needs `--outcomes-adapter unittest|pytest` (exact, never detected; anything else,
  Go included, is refused with exit 2) and `--expect-tests FILE`: a JSON list of the exact ids
  the command runs, generated from the same discovery and selection before any mutation and
  frozen (its sha256 is in `report["expect_tests_sha256"]`). `--harness-tests FILE` lists harness
  tests by exact id, each in the selection; an entry may also tag itself `"harness": true`.
- unittest ids are `TestCase.id()`, with every subtest folded into one entry for its test. pytest
  ids are node ids, the same for discovery and reporting, with one entry per node. An id that is
  not 1 to 512 printable ASCII characters fails; it is never normalized. A skipped test is
  reported as `skipped`, never left out.
- The file is a **self-report the mutant can change**: the runner reads it safely and keeps a copy
  (`<work>/outcomes/<seq>.json`), and authenticates nothing. It is read only after the container
  is confirmed gone and stopped, opened without following a link and without blocking, and must
  be a regular file with one link, owned by the runner's user, at most 4194304 bytes and 100000
  entries, UTF-8 JSON with no duplicate key, no NaN and no array or object nested deeper than
  16 levels (the schema needs 3; a linear scan refuses it before decoding, on every Python).
  Error messages name an untrusted value in a bounded form (reprlib: bounded depth and length; its
  recursion is bounded, not absent). Anything else fails closed: a bad file is invalid outcomes for that run, and a bad
  `--expect-tests` or `--harness-tests` is refused before any docker call.
- With a declared kill exit: invalid outcomes, a harness error alone, or no failing test is
  NON-DISCRIMINATING; a subject failure beside a harness error is HARNESS-ERROR, a finding with
  `subject_kill` recorded; a subject failure alone (failed or error) is KILLED. With exit 0, a
  failing test, a harness error or a missing expected test is INCOMPLETE. The confirmation run
  must also be KILLED; a first run that is already a finding is not re-run.
- Because the outcomes are an untrusted self-report, completeness is required only where it decides
  a pass. A kill may stop early (fail-fast), so a KILLED run may leave expected tests unreported:
  its subject failure is the evidence. The baseline (first and after) and any exit-0 run must
  report the full expected selection, or they are not clean (INCOMPLETE, or exit 4 for a
  baseline). This is root's review condition for the TXE-9581 bytes.
- The baseline, first and after, must exit 0 with valid, complete outcomes for exactly the
  expected selection, every test passed (exit 4 for the first otherwise).

The summary line is
`mutants: K/N killed; build-failed: B; non-discriminating: M; harness errors: H; findings: F; kill exits: {1}; outcomes: off`.
K counts only KILLED, so "N/N killed" never includes a mutant that did not compile.

## Retained evidence (TXE-9581)

- `--retain-runs flagged` (the default) keeps every run directory of a mutant whose class is a
  finding: its first run and its confirmation. The exception is BUILD-FAILED (TXE-9708), an
  explicit D3 policy exception to "all findings retained": its directory (a whole tree copy) is not
  kept and does not count against `--max-retained-runs`, while its whole log (outside every mount,
  in the work directory, which exit 5 keeps), the report and the classification evidence (the
  matched lines, the compile error and the tail) are kept.
  `--retain-runs all` keeps every mutant run.
- `report["retained"]` lists `{name, dir, log, outcomes, reason}`; stderr prints
  `retained: <name>: <dir>` for each, then `work directory kept: <path>`.
- `--max-retained-runs N` (default 8) caps retained mutant-run directories exactly: a mutant starts
  only when its run and its confirmation both fit (one place with `--no-confirm-kills`), so with
  confirmations on, 8 places allow at most 7 first-run findings. A cap below one mutant's
  reservation is refused. Retained directories also count against `--max-work-mib`.
- A bound stops the run with exit 6 and never deletes evidence. The runner never removes, repairs
  or reads into a retained directory; removal by anything else, or a runner killed by SIGKILL, is
  outside what it can promise.

## Diagnostic runs and the read-only git view (TXE-8053)

```sh
mutate-sandboxed --ro-manifest /abs/view                       # prints the view's digest; runs nothing
mutate-sandboxed --diagnostic --tree . --image sha256:<id> \
  --ro-mount /abs/view:/work/src/.git:<digest> -- python3 -I -B ops/ci/mutant-consumers-check.py --static-only
```

**`--diagnostic`** runs the unmutated tree once, with the same boundary, bounds and host checks as
any run, and records the command's result as evidence. It takes no mutant list (`--mutants` with
it is refused). The command's stdout and stderr go to `<work>/logs/001.stdout` and
`001.stderr`, outside every mount; the report holds each one's path, size, sha256 and tail, and
`"mode": "diagnostic", "gate": "never"`. The stderr file is the docker client's: it also carries
anything docker itself prints. The two streams' interleaving is not recorded. The work directory
is always kept.

- **Exit 7 means evidence complete, not command success.** The container ran to its own exit with
  a code N that is not docker's own (125 to 127), every host check held, the run's container was
  confirmed removed or absent by the owner-checked cleanup call (docker's `--rm` is not taken on
  trust), and the end-of-run checks held. Only then is the `DIAGNOSTIC: command exit N` line
  printed. The outcome is `DIAGNOSTIC`, never PASSED, SURVIVED, KILLED or FAILED. A diagnostic
  never exits 0, so it never passes a gate that reads exit 0. Read the report; do not chain on the
  exit status, and never treat `command_exit` 0 as a gate success (`gate: never`).
- **Separate facts, never merged.** `report["diagnostic"]` keeps:
  - `command_exit`: the docker client's raw exit status, ALWAYS kept as evidence (null only when
    the client was stopped or died before returning), with `command_exit_attribution`: `command`,
    `ambiguous: docker-or-command` for 125 to 127, or `none: ...`;
  - `settlement`: `confirmed` (the container removed or absent), `unconfirmed`, or `not checked`;
  - `integrity`: `held`, `failed` (exit 3) or `incomplete` (the final check could not finish);
  - `evidence`: `complete` only with exit 7, else `incomplete`; and `status`, a summary.
  The overall exit is `report["exit"]`.
- **7 never masks a failure.** A run that did not complete (docker's 125 to 127, the timeout, an
  output or disk bound, the client killed by a signal, a container not confirmed removed) is exit
  5 with `status: not-completed: ...`. A shared-state or read-only-mount change is exit 3: during
  the run no diagnostic is recorded, and after it (in cleanup or the final check) the recorded one
  is marked `integrity: failed`, `status: invalid: shared state changed`. Refusals are 2 and the
  deadline or a signal 6, as in any run.
- **Ambiguity: 125, 126 and 127 are attributed to neither side.** docker run reports its own
  failures with those codes and the client cannot tell them from the command's, so the runner
  does not claim either: such a run is exit 5, `not-completed`, with the value kept in
  `command_exit` and `command_exit_attribution: ambiguous: docker-or-command`.
- **Anything unexpected is a finding.** An exception the runner does not expect (a host-side step
  failing, such as removing a run directory the command made unremovable) is exit 5 with
  `report["error"]`; whenever a report is written, its `exit` equals the process's exit status.
- **Reports first, terminal output last.** At the end the runner writes `--report` and, when the
  work directory stays, `<work>/report.json`; only then removes the work directory; and only
  then writes its held stderr lines and the `DIAGNOSTIC` line. A report that cannot be written
  (`report_error`; the work directory is then kept as the evidence that survives), a work
  directory that cannot be removed (`cleanup_error`), and a terminal write that fails for any
  reason but a broken stream (`stream_errors`) each turn 0 or 7 into 5, and the reports are
  written again with that exit. A broken pipe or a closed stdout or stderr, the expected case of a
  reader that went away, is only noted (`broken_streams`) and changes nothing. No report can be
  promised on a filesystem that refuses every write: then the exit is 5 and stderr says why.
- **The bounds under `--deadline D`, none extended, all COOPERATIVE** (the report's `budgets`):
  they bound what the runner checks a clock around. They are not a process-exit guarantee: see
  the last item.
  - **D, the active and integrity deadline.** Runs end a reserve before it: min(45, D/3) s,
    chosen to hold settlement and the read-only mount checks after a run and at the end, each a
    full re-hash of the view (with a view, the reserve has to cover two hashes; a large view or a
    small D makes the end check run out). The reserve's adequacy is not measured. A run, a
    settlement or an integrity check that cannot finish by D is exit 6 (integrity `incomplete`
    when it is the end check), never 7; an earlier 2, 4 or 5 also becomes 6, the report keeping its
    findings and results.
  - **Emergency cleanup: 10 s after D,** one budget that every container-removal call past D
    consumes (each call's timeout is what is left of it; none restarts its own); once it is spent
    no call starts and the container is reported as not confirmed removed.
  - **A 5 s termination margin** for the local steps left: the end-of-run host check (identities
    and one-level listings of the watched directories), the report writes, the work directory's
    removal and terminal output. These do host I/O with NO deadline of their own, and the
    finalizer ignores SIGTERM, SIGINT and SIGHUP so that cleanup is not cut short. The margin is
    an allowance for a caller to add, not something the runner enforces or has measured.
  - **No process-exit guarantee; the caller owns the hard deadline and custody.** A caller that
    needs the process gone by a time must enforce it from outside (SIGKILL, a job timeout), no
    earlier than D + 15 s (`budgets.least_external_hard_deadline_s`), and keep custody of what a
    kill leaves: the work directory, whose `cids/` holds each started container's id (and whose
    name and owner label carry the run's token) for removal by hand. txe's CI launcher and
    `fixture-demo.py` are such callers; the global launcher (`~/.coding_global/bin/mutate-sandboxed`)
    is not: it execs the runner and adds no bound.
- **Settlement after "removal already in progress".** When `rm -f` fails, the runner inspects the
  same owner-checked container once more, within the emergency cleanup budget; only docker's own
  "no such" counts as absent. Anything else, "in progress" included, is unconfirmed: exit 5.

**`--ro-mount SRC:DST:SHA256`** gives the container a read-only view of a directory, in either
mode. SRC is only read on the host and never mounted: the runner copies it into
`<work>/ro/<n>` and mounts that copy.

- **SRC** is absolute and equal to its own realpath (on macOS `/private/tmp/...`, not `/tmp/...`),
  a plain directory, and does not equal, contain or lie inside the shared module or build cache,
  GOPATH, the Docker socket, the live tree or the run's work directory; it may lie inside HOME but
  not contain it. It holds only directories and regular files with names in `[A-Za-z0-9._-]`, no
  two in one directory equal ignoring case.
- **Bounds:** `--ro-max-files` (100000 entries), `--ro-max-depth` (32 levels), `--ro-max-mib`
  (4096 MiB in all) and `--ro-max-file-mib` (2048 MiB per file). Bytes are counted as read, so a
  file that grows during the copy is still bounded.
- **Races:** every directory is opened relative to its parent's descriptor with `O_NOFOLLOW`, and
  every file with `O_NOFOLLOW | O_NONBLOCK` and checked to be regular, so a directory or file
  replaced mid-walk by a link or a FIFO is refused, not followed. The copy, not the source, is
  hashed: a writer racing on the source can only cause a refusal.
- **The copy** is new files and directories whose modes the runner sets explicitly (0644 and
  0755, whatever the umask or the source's modes, on Linux and macOS alike) and checks, owned by
  the runner's uid, which is the uid the container runs as (so git's ownership check holds);
  times are not kept. Its manifest must equal SHA256. It is checked again (manifest, one link per file,
  owner, and the git view's shape) immediately before every mount and after every run; a failure
  then is exit 3.
- **The manifest:** every entry below the root, sorted by its relative path as bytes,
  `D <rel>\n` per directory (empty ones included) and `F <size> <sha256> <rel>\n` per file; its
  digest is the sha256 of those lines joined. It covers names, types, sizes and contents, not
  modes, owners or times. `--ro-manifest DIR` prints it with the same code. That mode takes no
  `--deadline` (refused, exit 2): the walk is bounded by the `--ro-max-*` limits, and a caller that
  needs a time bound wraps the command; a digest it cannot deliver (stdout gone or failing) is 5.
- **DST** must be exactly `/work/src/.git`, a named exception to "no mount overlaps `/work`".
  Any other destination, a second `--ro-mount`, two mounts on one target, or a read-only source
  that a read-write mount source contains or lies inside is refused. There is no option field: a
  writable form does not exist. Two separate checks guard the mountpoint:
  - **No source data is shadowed.** The tree copy never holds `.git` (excluded at every depth),
    and after each run's copy the runner refuses if anything exists at `src/.git`, before it
    creates the mountpoint.
  - **The mountpoint is the runner's.** The runner then creates it as an empty plain directory,
    and immediately before building the argv checks that no link lies on its path and that it is
    still an empty directory, so docker neither creates it nor resolves it through a link.
- **The git view's contents.** Byte integrity says nothing about what the bytes are, so the copy
  must also be the TXE-8047 view: `HEAD` (a detached object id), `config` (only `[core]` with
  `repositoryformatversion`, `filemode`, `bare`, `logallrefupdates`, `ignorecase`,
  `precomposeunicode`, `symlinks`, plain values), `objects/` (packs, idx and rev files, loose
  objects, an empty `info/`), `refs/` (directories only), and optionally `index` and `shallow`.
  Anything else (hooks, alternates, refs, `packed-refs`, reflogs, remotes, credential helpers,
  includes, `commondir`, `description`) is refused. The runner does not check which commit the
  objects hold or that the index matches it: that binding is the view builder's.
- With the view mounted the container gets `GIT_OPTIONAL_LOCKS=0`, so git skips its optional
  index refresh instead of trying `.git/index.lock`; a command that needs a lock fails on the
  read-only mount.

Limits: the read-only bind is enforced by Docker (on macOS by the VM's file sharing); the tests'
fake docker cannot enforce it, so the per-run re-check is the alarm if it fails. Teardown: the
mountpoint goes with the run's directory; the copy goes with the work directory under its
ownership check, and stays as evidence whenever the work directory is kept.

**Containers the runner started, and only those, are removed when it stops.** Each `docker run`
records its container id with `--cidfile` in the work directory, outside every mount, and carries
a unique name and an owner label holding the run's random token. **A container leaves the
runner's custody only when an owner-checked inspect or removal confirms it gone**, in every mode
and outcome: a docker client that returned normally proves nothing (`--rm` is not taken on
trust). After each run the runner settles it (removed, or confirmed absent) by the deadline before
the next run starts or its directory is discarded; if a check after the run raises first (an
integrity incident, the deadline), it stays pending and the finalizer's emergency removal settles
it, or reports it in `containers_left`. Removal happens only when docker reports that exact name and
token on the container. Runs stop the reserve (a third of `--deadline`, at most 45 s) before the
deadline; settlement and the clearing of a stopped run draw on the deadline itself, and only the
finalizer's emergency removal draws on the one budget that ends 10 s after it (above). A cleanup
that fails is reported as `cleanup error` on stderr and in the report.

The build cache: the baseline's GOCACHE is copied (copy-on-write on APFS) into each mutant's
sandbox so a mutant does not rebuild from nothing; `--no-warm-gocache` gives each an empty one.
The sandbox sets `GOFLAGS=-modcacherw -count=1`, so that copied cache never replays a cached test
result: every baseline and mutant run executes its tests.

## JavaScript trees: the node seed (TXE-8348)

A pnpm workspace's `node_modules` on a Mac holds macOS binaries (esbuild, rollup, rolldown,
lightningcss), and a run's container is Linux with no network, so vitest cannot start in it. The
copy never takes the host's `node_modules` (it is a default `--exclude`). Instead a Linux
`node_modules` is built once, with network, and copied into every run's tree:

```sh
# once per lockfile, with network (the seed's install only)
mutate-sandboxed --node-seed-build /abs/new-seed-dir --tree okr/web --image sha256:<node+pnpm image id>
# every run, offline as always
mutate-sandboxed --node-seed /abs/new-seed-dir --no-seed --tree okr/web --image sha256:<same id> \
  --mutants mutants.json -- sh -c 'cd apps/web && exec node_modules/.bin/vitest run src/format.test.ts'
```

- **A JavaScript tree without a seed is refused.** A tree with a `package.json` or a
  `pnpm-lock.yaml` at its root, given neither `--node-seed` nor `--no-node-seed`, is refused (exit
  2) before any docker call, with the commands above in the message: unseeded, every run would fail
  for want of a `node_modules`. `--no-node-seed` runs it as it is (a command that needs no
  `node_modules`). Trees with no root `package.json` or `pnpm-lock.yaml` are unaffected. Pass
  `--no-seed` too: a JavaScript tree has no `go.mod` for the Go module seed.
- **The build** (`--node-seed-build DIR`, DIR new, its parent existing, outside the live tree, the
  caches, GOPATH and the Docker socket; inside HOME is allowed) runs ONE container with
  `--node-seed-network` (default `bridge`). Every other bound of a run applies to it: no Docker
  socket, no capabilities, read-only root, the memory, CPU, process, time, output and disk bounds,
  the host checks after it, owner-checked removal. It takes no command, no mutants, no
  `--diagnostic` and no `--ro-mount`, and does not run the Go module seed.
- **The seed is data, not code from the tree.** The install's `/work/src` holds only the
  workspace's manifests: the root's `pnpm-lock.yaml`, `pnpm-workspace.yaml` and `.npmrc` (when
  present) and every `package.json`; no source file, no `.pnpmfile.cjs`. Its command is the
  runner's own, recorded in `seed.json` (`script`) and in `install.log` (`set -x`):

  ```sh
  pnpm --version
  pnpm install --frozen-lockfile --ignore-scripts --ignore-pnpmfile --package-import-method=copy \
    --config.manage-package-manager-versions=false --store-dir="$MUTATE_NODE_STORE" --reporter=append-only
  # only with --node-seed-allow-build NAME (repeatable):
  pnpm rebuild -r --config.dangerously-allow-all-builds=true --config.ignore-pnpmfile=true \
    --config.manage-package-manager-versions=false --store-dir=... --reporter=append-only NAME...
  ```

  The rebuild carries the install's pnpmfile and package-manager settings. It rejects the
  `--ignore-pnpmfile` flag, and `--config.ignore-pnpmfile=true` kept a `.pnpmfile.cjs` unloaded
  where the same rebuild without it loaded one (pnpm 10.33.0, measured). The install's other
  flags do not apply to a rebuild: it resolves nothing, imports nothing, and running the named
  packages' scripts is its purpose. The rebuild has network too: an allowlisted script can
  download code (esbuild's install script fetches a binary when its platform package is missing)
  and runs it inside the container.

  `--ignore-scripts` disables every lifecycle script, the workspace's own and every dependency's.
  `--node-seed-allow-build NAME` is the reviewed allowlist: after the install, `pnpm rebuild`
  runs the install scripts of exactly the packages named. A name must be an npm package name, and
  names reach the container as arguments, never as script text. pnpm 10's build policy blocks even
  a named rebuild of a package the workspace has not approved, silently; with
  `dangerously-allow-all-builds` the named rebuild ran exactly the named packages (measured with
  pnpm 10.33.0 on 2026-11-24: a second package's postinstall and the workspace's own stayed unrun).
  `-r` is what reaches a package that only a workspace project (say `apps/web`) depends on: run at
  the root without it, the rebuild ran nothing there (same pnpm, same day; found in review).
  Because the rebuild selects by name, a name equal to a workspace project's own `name` is refused
  before the container starts (that project's scripts are tree code), and a name that no installed
  dependency has is refused after the install (its rebuild would run nothing, silently), with no
  seed written. `lifecycle_scripts` records each package by name and version, with the scripts of
  every path it is installed at (`paths`: path to scripts), so copies at two paths cannot hide one
  another's scripts.
  Packages that ship their native binary as a per-platform optional dependency (esbuild, rollup,
  rolldown, lightningcss) need no script: the Linux container installs the Linux one.
- **What ran is recorded.** After the install the host reads every installed package's
  `package.json` (bounded, link-free, not executed) and records in `seed.json`
  `lifecycle_scripts`: each workspace project's own lifecycle scripts (`workspace_skipped`) and
  each dependency with a `preinstall`, `install` or `postinstall` script, or a `binding.gyp`
  (`node-gyp rebuild`), marked `allowlisted` or `skipped`. The build's last line names both lists.
- **A closed set of configurations.** The seed supports exactly the pnpm configuration and layout
  it was built and tested for, okr/web's (txehq/txe main `b002c1d0`, 2026-11-24), and refuses
  anything else by name, before the build's container starts and again before a seed is applied.
  It never quietly builds a different seed (`check_node_config`):
  - no `.npmrc` setting (comments only);
  - `pnpm-workspace.yaml` keys `packages`, `overrides` and `ignoredBuiltDependencies` only;
  - `pnpm-lock.yaml` version `'9.0'`, sections `lockfileVersion`, `settings`, `overrides`,
    `importers`, `packages` and `snapshots` only, and settings exactly `autoInstallPeers: true`
    and `excludeLinksFromLockfile: false`;
  - both YAML files are parsed whole by a small grammar, the block style pnpm writes (`key: value`,
    `key:` over an indented block, `- scalar` items, bare or single-quoted). Duplicate keys,
    double quotes, anchors, aliases, tags, block scalars, tabs and trailing comments are refused,
    never guessed;
  - every NESTED entry is matched whole (root's review): `overrides` (in both files) map a plain
    package name to a registry version or range, or an `npm:` alias; workspace `packages` are
    relative globs inside the tree (no absolute path and no `..`, after an optional `!`); every lockfile `packages` entry is a registry `name@version` whose
    `resolution` is `{integrity: sha512-...}` only, with fields from `engines`, `hasBin`,
    `peerDependencies`, `peerDependenciesMeta`, `cpu`, `os` and `libc`; every snapshot key and
    dependency version is a registry version (with pnpm's peer suffix) or an `npm:` alias's
    target; every importer is a workspace project, each dependency exactly `specifier` and
    `version`, and the only `link:` is a `workspace:*` dependency's version naming a workspace
    project. So `file:`, `link:`, tarball, directory, git and URL forms are refused wherever they
    appear (`TestNodeConfigClosedSet` has a negative control for each route);
  - manifest fields that pnpm's install reads, limited to those the tested layout uses (`name`,
    `version`, `private`, `type`, `scripts`, `engines`, `packageManager`, `dependencies`,
    `devDependencies`, `peerDependencies`, `bin`), plus fields the install never reads (`exports`,
    `main`, `types`, `files`, `description`, `license` and the like). So `pnpm`,
    `dependenciesMeta`, `optionalDependencies`, `peerDependenciesMeta`, bundled dependencies,
    `publishConfig`, `directories` and `workspaces` are refused;
  - dependency specifiers that are a registry version, range or dist-tag (no `:` or `/`),
    `workspace:*`, or an `npm:` alias of a registry version. So `file:`, `link:`, git, URL and
    GitHub forms, and other `workspace:` ranges, are refused.

  Supporting more is a reviewed change to these lists and their tests (`TestNodeConfigClosedSet`
  checks okr/web's configuration surface and each refusal). The checks below stay as a second line.
- **The host checks the result**: the manifests unchanged (a rewritten lockfile is refused; each is
  opened no-follow and non-blocking and must be a regular file, so a FIFO the container left is
  refused, never waited on), no special file, a root `node_modules`, and every link in the seeded
  `node_modules` resolving inside one of them or to exactly a workspace project's directory. The
  tree's `.npmrc` or `pnpm-workspace.yaml` can move pnpm's layout (`virtual-store-dir`,
  `modules-dir`), and only `node_modules` is copied, so a layout that puts packages elsewhere is
  refused instead of leaving dangling links (found in review). The lifecycle record finds packages
  under any `node_modules` directory, so `node-linker=hoisted` is recorded too. A workspace
  package that pnpm injects (`injectWorkspacePackages`, `dependenciesMeta.injected`) is a copy of
  its source, which a manifest-only install cannot have, so a seed with one is refused: an installed
  package directory whose name is a project's and whose `package.json` is that project's, byte for
  byte. A linked workspace package is a symlink and is fine, and so is a published release with a
  project's name (its own `package.json`). A workspace package with a `bin` (or `directories.bin`)
  that the lockfile links into another project (an importer's version `link:` to it) is refused
  before the container starts: its bin points at source the install does not have, so pnpm links no
  shim, with only a warning (found in review). The lockfile decides, never a name: a dependency on a
  published release that shares that project's name has a registry version, installs its own bin,
  and is fine (TXE-8374). It copies each
  project's `node_modules` (root and workspace projects) to `DIR/tree/`, hashes each copy (every
  entry's type, name, size and content, each file's execute bits, and every link's target), and
  writes `seed.json` last. A setuid or setgid file is refused: exported with its mode, it would be a
  privilege a script inside the container planted on the host.
  An install that fails is exit 2, its log kept in the work directory, and no seed is written.
- **The run** (`--node-seed DIR`) refuses, before any container, a seed whose `pnpm-lock.yaml`
  sha256 differs from the tree's (the key), whose manifests differ (each one named), whose image
  id differs from `--image`'s (native packages depend on the image's platform and libc), or
  whose `node_modules` no longer hash as recorded. It copies the seed into the tree copy once, and
  hashes the copy, not the seed, so what runs is what was checked; each run then copies that tree as
  any run does. Runs are unchanged otherwise: `--network` (default `none`), the one `/work` mount
  (the seed is copied, never mounted). Node runs also get `XDG_DATA_HOME`, `XDG_STATE_HOME` and
  `npm_config_cache` under `/work/sandbox`; HOME stays unset.
- **The image, by its immutable id.** Node runs (the build and every run with `--node-seed`)
  resolve `--image` to its id once, at the start, and launch every container by that id, never by
  the tag: a tag retargeted while a run is in progress cannot swap the image the seed was built
  with or a mutant runs in (root's review), and a tag that moved before a run starts resolves to
  another id, which the seed refuses. The id is resolved before the declared-volume check, and
  that check reads the same id, so a tag retargeted between the two inspections cannot admit
  another image's volumes. The image needs node and pnpm on its PATH for any uid (the
  container runs as yours). A pnpm
  bin shim records absolute paths under `/work/src`, which is where both the install and every run
  see the tree, so `node_modules/.bin/vitest` works in each run.
- **Where the seed is written: relative to a descriptor, never by pathname (TXE-8385).**
  - The build opens the seed's parent directory `O_DIRECTORY | O_NOFOLLOW` and refuses it unless
    it is still the directory screened at the start: the same device and inode as the very
    `lstat` that `check_seed_parent` screened, never a later sample. A replacement in between is
    refused, before anything is written.
  - It creates the seed directory in that descriptor with `mkdirat`, mode 0700 (`make_seed_dir`),
    opens it `O_DIRECTORY | O_NOFOLLOW`, and checks the descriptor (`open_seed_dir`): it is the
    directory at that name now (`fstat` against an `lstat` of the name, by device and inode),
    owned by you, mode 0700 exactly (a umask that removes owner bits is refused), and empty.
    These checks do not prove it is the inode `mkdirat` created; that rests on the prerequisite
    below.
  - Every later write is relative to that descriptor: directories with `mkdirat`, each opened
    `O_NOFOLLOW` and checked the same way; files created `O_CREAT | O_EXCL | O_NOFOLLOW`; links
    with `symlinkat`. A descriptor-walking copy (`copy_dir_at`) replaces `shutil.copytree` for the
    export. It keeps what the old export kept: links as links, each file's and directory's
    permission bits (setuid, setgid and sticky dropped) and times. Each `node_modules` is hashed
    again through the same descriptors before `install.log` and, last, `seed.json` are written.

  Once the seed directory's descriptor is obtained, a rename of the seed directory, its parent or
  any ancestor moves the writes with the directory, and none lands where the old pathname now
  leads. An entry planted in the seed directory (a link at `seed.json`, `install.log` or `tree`)
  is refused, never followed. Every descriptor the writer opens is closed on every path, a
  refusal included. The exported seed hashes the same as the old `copytree` export, entry by
  entry: checked on okr/web's real seed (`TestNodeSeedRealExportHashesAlike`, run with
  `NODE_SEED_EXPORT_DIR`). That check copies the real seed's `node_modules` both ways; it does not
  rebuild the seed.

  **Prerequisite: a trusted namespace from the screening through the open.** From
  `check_seed_parent`'s screening, through the creation of the seed directory, to the open of its
  descriptor, no untrusted party may be able to rename or create entries in the parent, or to
  replace the parent through an ancestor. The checks above detect the swaps they can see, but
  they cannot prove that the directory opened is the one created. The descriptor protects the
  writes only after it is obtained.

  `check_seed_parent` stays as a second line of defence. It refuses to run as root, and it
  screens the destination's parent and every ancestor up to `/`: each must be owned by you or
  root, and either writable by no group or other user, or sticky (as `/tmp` is). That screens
  owner uid, POSIX mode bits and the sticky bit only; ACLs and other non-mode permissions are not
  examined, which is why the prerequisite above is stated rather than checked.

  **Residual risk.** The descriptor fixes where the writes go after it is obtained. It does not
  make the result private. A party with ACL or other non-mode write or delete rights on the parent
  can, in breach of the prerequisite, swap the parent or the new seed directory before the open.
  Even when the prerequisite holds during the build, such a party can afterwards:
  - delete or rename the finished seed directory;
  - put another directory at its pathname after the build, for a later `--node-seed` to read. A
    run re-checks the seed it reads (lockfile, manifests, image id and each `node_modules` digest),
    but it trusts `seed.json` itself.

  A process of your own uid is trusted. Run the seed build, and keep the seed, in directories only
  you control.
- **Limits.** pnpm workspaces only (no npm or yarn lockfile). The seed trusts pnpm, the image and
  the registry; `--frozen-lockfile` binds it to the lockfile's integrity hashes. A mutant of a
  `package.json` or the lockfile runs against the seed of the unmutated one.

## Limits

- Tests that need `.git` in the tree, network access or a host service do not run unchanged.
- Host-side copies of a tree a container wrote (the baseline's build cache) copy only
  directories, regular files and symlinks: a special file (a FIFO would block the copy) is refused.
  The source path may hold no symlink and must resolve inside the run's own directory; links
  nested below it are copied as links, never followed. The host reads a run's directory only
  after confirming its container is gone or stopped.
- A tree holding a symlink that resolves outside it is refused: a host-side step (the seed's
  `go mod download` updating `go.sum`, say) could write through it into live files.
- **Seeding trusts the tree.** The seed's `go mod download` fetches every module the tree's
  `go.mod` requires from the shared cache (private modules included), and code in the sandbox can
  read them, and could encode them into its verdicts. The runner's threat is its own mutants
  breaking guards in the caller's own tree, not a hostile tree. For a tree you do not trust, run
  with `--no-seed`: nothing is read from the shared module cache and the sandbox has
  `GOPROXY=off`.
- **A path removed and recreated can keep its inode** (TXE-8535). ext4 hands a freed inode
  straight back: on remote-dev, `rmtree` then `mkdir` of a directory under `~` got the same inode
  on the first try. The identity of a watched directory, and of each entry directly inside a
  shared cache, therefore also carries the birth time where the filesystem records one:
  `st_birthtime` on macOS, `statx(2)`'s `stx_btime` on Linux (Python's `os.stat` has none there).
  Where it is recorded, a recreated path differs by birth time even with its inode reused.
- **The top-level check, exactly.** At the first check the runner records, for each watched
  directory it can list, every entry directly inside it with that entry's device, inode and birth
  time where recorded. A later check fails when not one of those names is present with the same
  identity. Nothing more is claimed for it. In particular, where no birth time is recorded:
  - an entry recreated under the same name with the same device and inode matches, both here and
    in the one-level check of the shared caches;
  - an entry moved out of a watched directory and back into the recreated directory keeps its
    identity, and matches;
  - a single matching entry passes the whole check, whatever happened to the directory;
  - a directory that was empty, or could not be listed, at the first check has no recorded
    entries, so this check never fires for it.
  The check also fails, with no recreation at all, when every recorded entry was removed or
  replaced during the run. ctime is not compared: it changes whenever an entry is added, which
  the checks must allow.
- **The host checks are an alarm, not proof that nothing changed.** They see a watched directory
  replaced, an entry one level inside a shared cache removed or replaced, and a sentinel's content
  changed. They do not see a deletion deeper inside a cache (one module's files, one build-cache
  object), a change to files outside the watched paths, or a change made and undone between two
  checks. Device and inode alone would miss an in-place deletion that keeps the root directory,
  which is why the entry and sentinel checks exist. The container's mounts are the boundary; the
  checks are how you learn the boundary failed.
- The guard hook (below) is a heuristic over command text, not complete enforcement: a script
  with an ordinary name, a command built at run time, or a run from inside a script the command
  calls gets past it.

## The forgotten-wrapper check

`guard-hook.py` is a PreToolUse hook for Claude Code and Codex. It refuses (exit 2, reason on
stderr) a shell command that runs a mutation tool, or a script whose name says mutant or
mutation, any way other than through `mutate-sandboxed`. It catches the habit that caused the
incident; the rule in `~/.coding_global/AGENTS.md` is the policy.

It reads the command the way a shell does (quotes, escapes, pipelines, lists, subshells, command
and process substitution, redirections, here-documents) and judges only what would execute
(TXE-7641):

- **Refused:** a mutation tool or a mutant-named file as the program (`mutmut run`,
  `./mutants.py`, `source run-mutations.sh`), also behind wrappers and runners (`timeout`, `env`,
  `nohup`, `xargs`, `uv run`, `uvx`, `poetry run`, `find -exec`); an interpreter whose script is
  one (`python3 -I tools/mutants.py`, `python3 -I <(git show x:mutants.py)`, `python3 -m mutmut`,
  `python3 - < mutants.py`, `cat mutants.py | python3`, `go run ./tools/mutate`); and shell code
  that does any of these (`bash -c '...'`, `eval`, a here-document or here-string to `bash`,
  `$(...)` and backticks anywhere, an unquoted here-document's substitutions); and code for a
  non-shell interpreter (`python3 -c`, `node -e`, `perl -e`, a here-document on python3's
  stdin) that imports a mutant module, or names a mutant script or tool and calls something that
  runs a file or a process (`runpy`, `exec`, `subprocess`, `os.system`, `require`, `load`, ...),
  also when the mutant is one of the code's own arguments (`python3 -c '...' mutants.py`: the
  guard does not follow data flow, so it errs toward refusing).
- **Python data reads versus execution (TXE-8183).** The shared run-call list above has
  other-language words (`load`, `system`, `require`), so `json.load(...)` used to count as running
  a file. Python code is now parsed with `ast.parse`, which builds a tree and runs nothing. It can
  be cleared as data only in one supported form, and only when it fits a deliberately small grammar.

  The supported form:
  - the isolated interpreter, `python3 -I` (plus only `-B`/`-u`), with the code given by `-c` or
    on stdin;
  - not interactive: no `-i` and no PYTHONINSPECT;
  - at the top level of the command, either directly or behind
    timeout/nice/nohup/command/`env` without `-S`. Not inside eval, `env -S`, `bash -c`, go
    `-exec`, sudo or `uv run`;
  - with no `PYTHON*` variable set.

  The grammar, in one module scope:
  - `import` of `json`, `ast` and `sys` only, with no alias that shadows a builtin or a binding;
  - plain `NAME = ...` assignments, where NAME is never a module or a builtin name;
  - `with open(...) as NAME:`;
  - expression statements;
  - calls only to a few builtins (`print`, `len`, `open` in a literal read mode, ...), to
    `json.load`/`loads`/`dumps`, `ast.parse`/`dump`/`literal_eval`, and to a few methods (`read`,
    `get`, `split`, ...), each with only its listed keywords. No callback keyword: `key=`,
    `object_hook=`, `opener=` and the like are refused;
  - a module only as `module.attr`, and never assigned or deleted;
  - no def, lambda, comprehension, loop, class, `del`, `_` name or attribute, `*args`/`**kwargs`,
    coding comment, `\r` or BOM.

  The code must also reach Python exactly as written. It must come from single quotes, a quoted
  here-document or a single-quoted here-string. Code that the shell expands first is never
  cleared: `"...$X..."`, `"...$(cmd)..."`, `$'...'`, an unquoted `<<EOF` or an expanded `<<<`.

  Code in any other form or shape is not cleared. A json.load of a mutant-named input without `-I`
  is therefore still refused, as it was before TXE-8183: a documented false positive, pending
  explicit review. With `-i`, the stdin that Python reads after the code is judged as a program.

  Cleared code is data, whatever its arguments, variables or tokens name. That includes
  `mutants.json` and a `mutate-sandboxed-*` work directory, so a runner's `report.json` can be
  read. Code that is not cleared is judged as before, with two additions:
  - executable deserialization and dynamic access count as run calls (`pickle`, `marshal`,
    `importlib`, `getattr`, `__builtins__`, ...): `pickle.load` is execution and `json.load` is
    not;
  - an input names a mutant when ANY path component does, whatever its extension. So
    `exec(open("mutants.json").read())`, `runpy` on `mutants` or on a `.txt` file, and execution of
    a file under a `mutate-sandboxed-*` work directory are refused.

  No extension or path is exempt. A pathname alone proves neither execution nor its absence;
  only code shown not to execute makes its inputs data. Every newly allowed read in `guardAllowed`
  has executing counterparts in `guardRefused`.

  Trusted, not checked:
  - `python3` on PATH is CPython, with an unmodified standard library;
  - its site-packages `.pth` files, which `-I` does not disable, and anything installed system-wide
    are state outside the command.
- **Python string literals are data (TXE-8351).** An editing script carries the text it writes
  as string literals. On 2026-11-24 two such scripts were refused: a Markdown spec edit and an OKR
  web `domains.ts` edit, both on a quoted here-document to `python3`. Their replacement text held
  both halves of the run-call rule: a backtick (a code span) counted as the run call, and
  `mutation` (TanStack Query's word for a write) counted as the name. Uncleared Python code now
  looks for its run call in the code only, via a view of the source with every string literal and
  comment blanked. `tokenize` builds that view and runs nothing. Names are still read from the full
  text, strings included, because a string is what names the file a real run call runs:
  `subprocess.run(["python3", "mutants.py"])` is refused, and so is a here-document program that
  writes a mutated file and runs `go test` or `pytest`.

  The view is used only when blanking a string cannot hide how a string becomes a call. Otherwise
  the code is judged on its full text, as before. It needs all of these:
  - Python runs the text exactly as written, and imports nothing it does not show. That excludes:
    - shell-expanded text (`"...$X..."`, an unquoted `<<EOF`, `$'...'`), including an unquoted
      `*`, `?`, `[`, `{` or `~`. Pathname, brace or tilde expansion can replace the word, so a file
      named like code becomes the program;
    - any interpreter flag outside `-BbdEIOPqRsSuv`: `-x` skips the first source line, `-W`
      imports a warning category's module, and `-X` and `-i` are not modelled;
    - a `PYTHON*` variable in the command (`PYTHONPATH`, `PYTHONWARNINGS`);
    - code that is not at the top level of the command: inside `bash -c`, `eval`, `env -S`, go
      `-exec`, a subshell or a substitution. An outer shell may expand that text first. In
      `bash -c "python3 -c 'print(\"$X\")'"`, `$X` can close the Python string and add code;
    - a wrapper or runner other than timeout, nice, nohup, `command` or `env` without `-S`. `watch`
      runs its words through `sh -c`, `xargs -I` rewrites them, `sudo -s` starts a shell, and
      `uv run`, `find -exec` and the like are not modelled;
  - every import comes first, before any other statement, at module level. Otherwise a statement
    could write `json.py` and a later `import json` would run it;
  - the code tokenizes and parses, with no coding comment, `\r` or BOM;
  - no from-import of a private name or `*`: `from os import _execvpe` runs a process under a
    name no run rule lists;
  - no module reached through a text module. An attribute at any depth below an imported module,
    or a from-import, that names a standard-library module keeps the strings, because it reaches
    past the import list: `pathlib.operator`, `os.path.genericpath.os`, `from pathlib import os`.
    `os.path` is not a top-level module name, so it stays;
  - an imported module used only as `module.attr`. Rebinding it (`p = pathlib`), passing it on, or
    holding it (`[pathlib][0]`) keeps the strings;
  - every import is absolute and of a text-handling module: `os`, `sys`, `re`, `json`, `pathlib`,
    `io`, `shutil`, `textwrap`, `difflib`, `glob`, `fnmatch`, `hashlib` or `tempfile`. A module
    such as `timeit`, `string`, `operator` or `pkgutil` can run a string or look up a callable by
    its name, so it keeps the strings;
  - `sys` is used only as `sys.argv`, `sys.stdin`, `sys.stdout`, `sys.stderr`, `sys.exit` or a few
    read-only facts. `sys.breakpointhook` resolves a callable named by `PYTHONBREAKPOINT`, and
    `sys.modules` reaches any loaded module, so any other use keeps the strings. So do `os.sys`,
    and `sys` passed on or rebound;
  - before Python 3.12 an f-string is one token, so an `f`/`t`-prefixed string is never blanked.
    From 3.12 only its literal text is blanked, and its `{...}` expressions are code.

  On the view, these also count as run calls, since each can look a callable up by a name only a
  string holds: a dunder (`os.__dict__["system"]`), a private attribute, a frame or code attribute
  (`gi_frame`, `f_builtins`), `help()` (it imports a module by name) and `sys.modules`. The view is
  read in NFKC form, as Python reads identifiers, so a fullwidth `ｅｘｅｃ` is `exec`. `os`'s
  process calls imported by name (`from os import popen, execvp`) are run calls too.

- **A hand mutation run in one command (TXE-8351).** A mutant applied by hand and tested over the
  live tree in the same command is the TXE-7547 shape: `python3 - <<'PY' ... PY && go test ./...`.
  No program in it is named for mutation. One command is refused when all three hold:
  1. it writes `.go`, `.py` or `.sh` source. That means an output redirection or `tee` to such a
     file, or an in-place `sed -i`, `perl -i` or `ruby -i` of one. It also counts as writing
     source when interpreter code may write a file (`open(`, `write_text`, a rename, copy, link
     or touch, `fileinput`, `writeFileSync`, ...) and the command names a `.go`, `.py` or `.sh`
     file anywhere: in the code, an argument, or a shell variable's value. Which file the code
     writes is not resolved. Resolving it drew a new bypass in each review round (a starred
     `open` mode, a name bound in a loop, a shell-expanded here-document, an aliased `shutil`, a
     copy into a directory), so the rule fails closed instead;
  2. it runs `go test`, `pytest`, `python -m pytest` or `bazel test`;
  3. its text names a mutant or a mutation (comments included; `mutate-sandboxed` itself does not
     count).

  These stay allowed:
  - an edit of `.md` or `.ts` files, even followed by a test;
  - a source edit with no mutation word;
  - an edit with no test;
  - a test that `mutate-sandboxed` runs.

  A warning filter's category is imported when Python starts. So a `-W` or `PYTHONWARNINGS` whose
  category is in a mutant-named module (`-W ignore::mutants.Warning`) is refused, whatever the
  code, isolated or not.
- **Descriptors:** each command's redirections are tracked per descriptor, left to right (`<`,
  `<>`, output redirections, `<&N`, here-documents, here-strings), so `python3 3< mutants.py <&3`
  and `python3 /dev/fd/3 3< mutants.py` are judged on what they read. A descriptor path the
  command does not set (`/dev/fd/$N`, one opened by an earlier `exec 3<`, any `/proc` path) fails
  closed, as does nesting deeper than the reader follows and any internal error.
- **Allowed, because the words are only data:** grep and sed patterns, echo and printf
  arguments, `--body`/`--text`/`-m` messages, paths given to cat, ls or shasum, a here-document
  written to a file, comments, and interpreter code that only mentions the names (prints them,
  counts them, edits text that contains them). `mutate-sandboxed` itself, and the guard's own
  files (`mutant-run-guard`, `guard-hook.py`), are never refused, except that a launcher naming a
  registered txe consumer must be the installed wrapper in its run form (TXE-9350, below).
- **File-edit tools (TXE-8344).** Codex sends a patch to its hooks as
  `{"tool_name": "apply_patch", "tool_input": {"command": "<patch>"}}`. That is the canonical name
  in openai/codex rust-v0.171.0 `core/src/tools/hook_names.rs`, where `Write` and `Edit` are
  matcher aliases that never reach the hook. A patch is file content, not a command, and read as
  shell text its prose lines become programs (a line `+Mutant file ...` names a program
  `+Mutant`). So a call whose harness-supplied `tool_name` is exactly `apply_patch` is not judged.
  - **What stays judged as a command, as before:** the same text under any other name — `Bash`,
    `exec_command`, `shell`, an unknown, missing or non-string name, or a case or spelling variant
    such as `APPLY_PATCH` or `apply-patch`.
  - **Never exempted:** nothing is exempt because of what the payload text looks like (a command
    can begin with `*** Begin Patch`), and the hook registration's matcher is unchanged.
  - **Limit:** a patch that writes a mutant script is allowed, because writing runs nothing.
    Running that script afterwards is judged like any other command.
- **txe's mutant-consumer registry (TXE-9350).** On 2026-12-01
  `rx bash ops/ci/test-apply-prod-alertmanager.sh` ran a registered code consumer (suite
  `alertmanager-apply`, whose arms write and run executable mutants) on remote-dev, outside the
  sandbox. Its name says nothing about mutants, and `rx` was not a wrapper the guard read. The guard
  now reads txe's `ops/ci/mutant-consumers.json` as a **heuristic input, not authentication**. The
  file is mutable and consumers are matched by basename, so it only ever adds refusals: nothing in it
  can allow what the name rules refuse.
  - **Which registries:**
    - the worktree that holds the hook input's `cwd`;
    - the worktree of every path-like word in the command;
    - the canonical clone `$HOME/Projects/txe`, whenever any of those is a txe worktree or `cwd`
      is in no worktree at all, so a branch that drops an entry is still judged.
    An entry that refuses in any of them refuses. A repository without the registry machinery is
    never judged by it.
  - **Refused:**
    - **code and seam consumers**, in every position where the guard judges a script that executes
      (also through `rx`, which is read the way rx parses its arguments, and through `ssh`, whose
      command words are read as shell code). A `pytest` consumer is not judged under pytest: that
      is CI's ordinary run, where txe's conftest and builders fence the mutant tests;
    - **a data consumer whose run file does not verify.** The file the word actually runs is
      resolved from the hook's cwd, following symlinks before `..` as the kernel does. It must be a
      registered entry's own file, and its bytes must match the pin of every data entry of that
      name in every registry read. These are unverified:
      - a copy elsewhere;
      - a missing or unreadable file;
      - a revision (`rev:path`);
      - a remote file (inside `ssh` or `rx`);
      - a relative path after a directory change (`cd`, `pushd`, `-C`);
    - **a symlink to a consumer** under another name, from any repository, and a Python module path
      whose last component is a consumer's `<name>.py` (`python3 -m`, `runpy`, an import);
    - **a relative word after a directory change** (TXE-9363). After `cd DIR`, `pushd DIR` or
      `env -C DIR` (`--chdir`, `-iC`), a relative word is resolved from DIR as well as from the
      hook's cwd, so `cd ops/ci && bash runme` sees the symlink `runme`'s consumer. DIR is read
      quote-removed, from the cwd and from every directory changed into before it (`cd ops && cd ci`).
      Its worktree's registry is read too (`env -C '/tmp/a b/txe' bash ops/ci/<consumer>` from
      another repository). The record over-approximates: a `cd` inside a subshell still counts;
    - **a command that may set `MUTATE_SANDBOXED` at execution time.** That covers a shell
      assignment, `export`/`declare`/`readonly`/`local`/`read`/`getopts`/`mapfile`/`printf -v` naming
      it, and a `${MUTATE_SANDBOXED:=...}` expansion or arithmetic assignment (`(( ))`, `$(( ))`,
      `let`, a subscript). Those are read from the spans the parser actually expands, so the same
      text in single quotes, a comment or a quoted here-document stays data. It also covers
      interpreter code that names it at all, unless `python3 -I`'s read-only grammar clears it; that
      is a known false positive for code that only prints it.
  - **TXE-9233's `runner-mutated` kind** is validated and authorizes nothing: such a file is judged as
    if unregistered.
  - **A registry that cannot be read** refuses every command that runs a script, judged by position
    (an interpreter's operand, `source`, a shell's stdin, a program given as a path), not by file
    suffix. That covers a registry that is:
    - missing with the machinery present;
    - unreadable, a FIFO or over 4 MiB (it is read without blocking or following a symlink);
    - not JSON, or with a duplicate key or an unknown kind;
    - failing the shape check, including a value of the wrong JSON type (an array or object where a
      string belongs). Any malformed value is this case, never an error that refuses every command
      (TXE-9363).

    Commands that run no script still pass, so the registry can be restored. Every word of the
    command is resolved, with no cap. The whole judgement runs under the hook's own 7 s deadline,
    and a judgement that does not finish is refused.
  - **The only local entry point** is the installed wrapper written as its path
    (`~/.coding_global/bin/mutate-sandboxed`, `$HOME/...` or `${HOME}/...`), with `--tree`,
    `--image sha256:<id>` and the consumer only after `--`. A launcher's command is judged as a
    command (`-- bash -c '...'` included), not as file names. Neither of these authorizes anything:
    - the bare name on PATH, another file of that name, or a launcher name elsewhere in the command;
    - CI's `ops/ci/mutant_sandbox.py`, which is CI's own entry and still refused here by its name.
  - **Scope.** This check prevents ACCIDENTAL plain execution of a registered consumer through the
    ordinary shell, wrapper and path forms agents type, including the quoting tools generate
    (`'\''`, `$'...\n'`). It is a heuristic over command text, NOT an adversarial security
    boundary. A determined agent can get past it.
  - **Not seen, so the consumer runs unrefused.** Each example below runs
    `ops/ci/test-apply-prod-alertmanager.sh` or sets the trust bit:
    - a file name built at run time: `f=ops/ci/test-apply-prod-$X.sh; bash "$f"`;
    - a brace expansion that yields it: `bash ops/ci/test-apply-prod-{alertmanager,x}.sh`;
    - a function or alias defined in an EARLIER call: `t() { bash ops/ci/test-apply-prod-alertmanager.sh; }` in one call, then `t` in the next. Each call is judged alone;
    - a renamed copy: `cp ops/ci/test-apply-prod-alertmanager.sh /tmp/t.sh && bash /tmp/t.sh`;
    - a directory change by any other program's option (`sudo -D ops/ci bash runme`,
      `git -C`, `make -C`), or into a directory made or named at run time (`cd "$d"`), then a
      differently named symlink run by a relative path. The consumer's own name is still refused
      there, by basename;
    - a consumer run from inside another script, a Makefile target or a git hook: `make check`;
    - a program the guard does not know that runs its arguments: `mytool bash <consumer>`,
      `orca terminal send --text '...'`, `tmux send-keys '...'`, `docker exec`, `kubectl exec`;
    - a command word built from an expansion: `${X}d /tmp && bash ops/ci/<data>.sh` (only the
      data-pin exemption depends on seeing the directory change);
    - a registry weakened in every copy read (`TestGuardRegistryWeakened` pins this);
    - `ssh host "bash -c '<code>' \$0 <args>" < <consumer>` where the code runs its arguments in a
      way the guard does not list. Listed: `$@`, `$1`, `$0`, `${!n}`, `BASH_ARGV`, `eval`,
      `for x;`, `select`, `getopts`, `/proc/`. Unlisted examples: `set -- "$@"; "${@:1}"`, or the
      arguments read back from a file;
    - the option grammar of interpreters other than shells, python and node when they read a
      program from ssh's forwarded stdin (`ssh host ruby -E utf-8 - < x`, php, Rscript). Every
      registered consumer is a shell or Python file, so this matters only for the
      unreadable-registry fail-closed rule, where such a run is not refused;
    - the trust bit set by code the guard cannot read: a script file that sets it, or a variable
      name built at run time;
    - the trust bit set through an arithmetic context the parser does not record, all deliberate
      constructions rather than ordinary use: `echo $[MUTATE_SANDBOXED=1]` (deprecated syntax),
      `for ((MUTATE_SANDBOXED=1; 0; )); do :; done`, `[[ MUTATE_SANDBOXED=1 -eq 1 ]]`, an
      indirect `V=MUTATE_SANDBOXED; : ${!V:=1}`, and `unset 'a[MUTATE_SANDBOXED=1]'`.
      Consequence: a later command in the same call sees the flag set. The sandbox's other fixed
      facts (cwd `/work/src`, TMPDIR `/work/sandbox/`) are still required by txe's conftest.

    CI's `mutant-consumers-check.py` remains the backstop for what runs in CI.
  - **Refused although harmless (known false positives):**
    - interpreter code that names `MUTATE_SANDBOXED` outside `python3 -I`'s read-only grammar
      (`node -e 'console.log("MUTATE_SANDBOXED")'`);
    - `bash -n <consumer>` in any form but the controlled parse entry (TXE-9373, below);
    - an arithmetic body that STARTS with a word containing `MUTATE_` (`(( MUTATE_SANDBOXED == 1 ))`,
      `$(( ++MUTATE_SANDBOXED_COUNT ))`). This is pre-existing, not from this change: the reader
      also reads the body as commands, and the name rule refuses `MUTATE...` as a program, as the
      guard did before TXE-9350;
    - a registered DATA consumer run through `rx` or `ssh` (its bytes are remote);
    - a data consumer run by a relative path in a command that mentions `cd`, `pushd` or `-C`
      anywhere;
    - Python code with a coding declaration, in a txe worktree.
  - The tests are in `guard_registry_test.go`.
- **Mentions versus execution (TXE-9373).** After TXE-9350, a syntax check (`bash -n <consumer>`)
  and Python that read the registry were refused, although neither runs a consumer. Root's ruling
  (2026-12-02): no parser-wide allowance. Two exact entries are allowed, and nothing else changes:
  the python3 -I grammar and the run-call rule are as they were. Every execution refusal stays.
  - **The controlled parse entry:** `/usr/bin/env -i /bin/bash --norc --noprofile -n -- FILE`.
    `env -i` empties the environment, so `BASH_ENV`, `ENV`, `SHELLOPTS`, `BASHOPTS` and exported
    functions do not exist. With `--norc --noprofile` and no `-i` or `-l`, no startup file runs.
    `-n` parses and executes nothing. Both programs are absolute paths, so no PATH entry, function
    or alias picks another. The options come in this fixed order, with `--` before the file.
    `TestGuardMentionParseEntryNoExecution` checks these facts on the bash it runs on, using
    test-owned tripwire files only:
    - `.bashrc`, `.bash_profile`, `.bash_login` and `.profile`;
    - `BASH_ENV`, both as a file and as a value holding a command substitution;
    - `ENV`, and an exported function;
    - in the script: a direct write, `$(…)`, `$(( $(…) ))`, a here-document substitution and
      `set +n`.

    Each tripwire has a positive control that fires it when bash runs without the entry's
    protections. What the test shows is that none of these execution tripwires fires for the
    commands it runs. It is not a sandbox guarantee, and a mark that did not fire does not prove a
    file was never opened or parsed.

    Each control is built so that a different host cannot pass it by accident (TXE-9429):
    - **It owns its inputs:** `/bin/bash` by absolute path, its `argv[0]`, its arguments, its whole
      environment and its working directory.
    - **It must exit 0, and it keeps its output.** A shell error or a signal never passes as
      "nothing fired".
    - **It asserts the exact set of marks.** A host whose bash takes another startup path fails the
      control and names what fired.
    - **The ENV control runs an interactive shell invoked as `sh`.** Apple's bash 3.2 (bash-144)
      reads `~/.bashrc` and not `ENV` for `bash --posix -i`, against its own manual.

    The login controls, and the interactive `.bashrc` control, read the host's system startup files
    first: Apple's managed profile or `/etc/profile`, and a compiled-in system bashrc where the
    build defines one, such as Debian's `/etc/bash.bashrc`. bash cannot skip those and still read
    the owned dotfile, so the dependency is stated, not removed. The test logs the sha256 of those
    files, of `/bin/bash` and of `/usr/bin/env`, and any top-level entry a run added to the owned
    HOME. Other side effects of system startup code are not recorded. The entry itself reads none
    of them.

    **Child custody (`custody_test.go`).** Every run starts its own session and process group.
    - **The anchor is the leader, kept unreaped.** A process that has not been reaped (running or
      a zombie) keeps its pid, and so the group id, from being reused. The test therefore never
      calls `Process.Wait` early: `Cmd.Wait` reaps first. It polls the leader's state with
      argument-free `ps` until the leader is a zombie, and reaps it (`Cmd.Wait`) only when the group
      holds nothing else. Every signal it sends to a group therefore goes while the group is
      anchored: the 60 s bound, a leftover descendant, or a handled signal to the test.
    - **Launch and record.** `Start` and registration happen under the same lock the signal
      handler takes, so a handled signal cannot fall between them. With
      `TXE_MUTATE_CUSTODY_FILE` set to an absolute path, each group is appended to that
      run-specific JSON-lines record: `launched` (pgid, test, test pid), then `leader` (its
      `ps -o lstart=`).
    - **Only confirmed emptiness closes custody.** A member left behind, such as a background
      child of a bash that exited 0, is listed, the group is killed, and the run fails. The record
      says `settled` only once the group holds nothing but the zombie leader and that leader is
      reaped. A group that cannot be confirmed empty stays `outstanding`, keeps its leader
      unreaped, and fails the run.
    - **Inspection fails closed.** Every `ps` call is bounded to 10 s. A non-zero exit, a signal,
      the bound or an unparseable line is an error, and no output comes back with it. Emptiness is
      read only from a listing that succeeded, parsed in full, and showed the group's own leader as
      a zombie. Anything else leaves the group `outstanding`, so the run fails.
    - **Signals.** SIGTERM, SIGINT or SIGHUP makes the test mark custody closing, so nothing new
      starts. It then kills every open group (each still anchored), records it, and exits.
    - **Record failures are never silent.** Every write is checked, including short writes, and so
      are sync and close. A failure fails the test as incomplete custody. The signal handler
      reports its failures on stderr.
    - **After SIGKILL,** the caller reports from the record and signals nothing. Once the test
      process is gone, its unreaped leaders are reaped by launchd or init, so nothing anchors their
      group ids any more. A later check of a leader's start time cannot be bound to a later
      `kill`: the leader can exit, and its id be reused, in between. Any kill is then a separate,
      explicit decision with that race stated.

    The test reads the entry's words from `guard-hook.py`'s `INERT_PARSE`. `-n` alone already stops
    the tripwires carried by the environment, so the full entry would still run nothing with
    `env -i` removed. For each of those tripwires that a non-interactive shell can fire, the test
    therefore runs each protection on its own (`env -i` without `-n`, then `-n` without `env -i`),
    each beside a twin that lacks that one protection too. The twin must fire its mark. Removing
    `env -i` or `-n` from `INERT_PARSE` then fails a run that completed and fired.

    `--norc`, `--noprofile` and `--` change nothing a tripwire can see for this non-interactive,
    non-login invocation on an owned absolute file. Only the parity check against the grammar
    tests, and the shape check, catch their removal.

    CI runs the test on ubuntu's bash 5 and GNU env. Its `test-txe-mutate-macos` job runs every
    `TestGuardMention` test on macos-15's Apple bash and BSD env, and logs their sha256. It also
    runs `TestUnexpectedErrorIsFinding` and `TestCleanupStillReportsWhatItCannotRemove`, whose
    trigger (the user-immutable flag) exists only on macOS (TXE-9551). That job
    is gated on `txe/mutate`, `go.mod`, `go.sum` and `ci.yaml` itself, which
    `TestCIMacOSGuardJobGate` holds. macos-15 names an OS generation, not this Mac's binary. So a
    CI pass is NOT proof for this Mac's `/bin/bash` 3.2 unless the hashes match, and this Mac is
    still checked before activation (below).
  - **The registry query:** `~/.coding_global/hooks/mutant-run-guard --query [--ref REV] -- PATH...`
    is `guard-hook.py`'s read-only mode, run from the pinned bytes the wrapper verifies. It prints
    one JSON document (`"query": 1`):
    - `provenance` says where the answer came from: the working tree, or the ref with its resolved
      commit, registry blob id and repository;
    - `registries` lists each registry it read, and whether it was readable;
    - `results` gives each path a verdict (`consumer`, `data-verified`, `data-unverified`,
      `data-at-ref`, `not-registered`, `unknown` or `invalid`) and the matching entries;
    - `authorizes_execution` is always `false`.

    Without `--ref`, it reads the registries the hook would read. With `--ref`, it reads
    `REV:ops/ci/mutant-consumers.json` as a git blob in the repository holding the working
    directory:
    - git must agree that this is its top level, and the registry machinery must be on disk;
    - git runs local-only: no inherited `GIT_*` variable, no system config and no replace refs;
    - an object missing from a partial clone fails the query instead of starting a fetch, because
      git runs with `--no-lazy-fetch` (git 2.44 or later). An older git rejects that option, so
      `--ref` cannot answer there (exit 3);
    - every transport is also denied by key: `-c protocol.allow=never`, plus
      `-c protocol.<name>.allow=never` for each named transport, because a per-protocol key in the
      repository's or the user's config would otherwise outrank `protocol.allow`;
    - each read has a 5 s timeout, and the blob's type and size (at most 4 MiB) are checked before
      it is read;
    - REV may not start with `-` or contain `:`;
    - a PATH may not start with `-` or contain `:` or a control character, and with `--ref` it must
      lie inside that repository.

    **A `--ref` answer is not permission to run a working-tree file**: the hook judges each command
    by the registries it reads when that command runs, so a file `not-registered` at a ref is still
    refused if the working tree lists it. Exit codes:
    - 0: every path was answered;
    - 3: no classification (fail closed). Either a worktree registry is unreadable, so `results`
      gives every path the verdict `unknown`, or a git read or the query itself failed, so
      `results` is absent;
    - 64: a usage error or a refused PATH or REV.

    The guard allows the query even while a registry is unreadable. The wrapper must pass `--query`
    through, and fail closed when it cannot verify the pin. That change comes with the install.
  - **Activation gates (the install, not this change).** Nothing here is active until the wrapper's
    pin moves, and that step needs its own START. These gates bind it:
    - **The Mac's bash first.** Before the new pin is installed, run
      `TestGuardMentionParseEntryNoExecution`, or the same owned, isolated fixture commands with
      their positive controls, on the Mac's own `/bin/bash` 3.2 and `/usr/bin/env`, and record the
      result. A failure there blocks activation. Record the `git --version` the wrapper resolves
      too: below 2.44, `--query --ref` always exits 3.
    - **One atomic commit.** The pin bump and the wrapper's `--query` pass-through land in one
      commit, never one without the other. Without the pass-through, the allowed query would run
      the wrapper in hook mode, which prints a misleading DEGRADED line.
    - **The wrapper's canary must cover:**
      - `--query` with the pin deliberately unverifiable prints the fixed "query unavailable" line,
        exits non-zero and prints no JSON verdict;
      - `--query` whose guard child exits with a status other than 0, 3 or 64 does the same;
      - `--query` never falls back to the wrapper's textual fallback.
  - **Both entries must be the whole tool call:**
    - one simple command, every word literal;
    - the parser reads exactly one command;
    - its words equal `shlex`'s tokens of the entire text, with `; & | ( ) < >` split out and `#`
      kept.

    So no list, pipeline, group, subshell, redirection, here-document, background `&`, comment or
    second line may surround it. The query's `~` must be the raw text's first character, unquoted
    and unescaped: `'~/…'`, `\~/…` or `"~"/…` does not expand, so it runs `./~/…`, and it is
    judged as always. Any prefix assignment, wrapper, extra or reordered option,
    cluster, nesting or neighbouring command gets ordinary judgement, and so does bare
    `bash -n FILE`. A query word or wrapper name elsewhere in a command authorises nothing.
  - Two gaps that predated this change, a script operand held in a variable (`bash "$V"`) and an
    env assignment whose name is not an identifier (`env 'A%%=x' bash <consumer>`), are closed by
    TXE-9375 (below). Not every execution form is covered.
  - The tests are in `guard_mention_test.go`.
- **TXE-9375: script operands the shell expands, and env/sudo assignment-like words.** Exactly two
  forms ran a registered consumer and were allowed: `V=<consumer>; bash "$V"`, and
  `env 'BASH_FUNC_x%%=() { :; }' bash <consumer>`. This change closes those two forms and claims
  nothing more. The literal judgement is a floor: nothing refused before is allowed now.
  - **Script operands.** An interpreter's script operand that the shell expands is refused as
    UNKNOWN (`Refused (TXE-9375)`) while a mutant-consumer registry is involved in the call (one
    was read, or one failed to read). That covers `bash "$V"`, `python3 "$(x)"`, `node "$1"`,
    `bash "$HOME/x.sh"`, `--rcfile "$X"`/`--rcfile="$X"`, `source "$V"`/`. "$V"` (also after `-p
    PATH` and `--`; a `-p` value the shell expands, or another option before the file, is UNKNOWN
    too), and go run's files.
    Nothing is resolved: the guard never guesses a value, so it never guesses one wrong. A `cd`,
    `pushd` or `env -C` into a directory the shell expands makes every relative file run after it
    unknown, in any repository.
  - **The home directory (an allowlist).** One expansion has a value the hook knows: a word whose
    only expansion is an unquoted `~/` that starts it (`~/x.sh`) is the hook's home directory,
    and keeps the literal judgement, which already resolves `~/`. Only the shell running the
    command can change the HOME that `~/` expands from; an external program runs as a child and
    cannot. So the exemption holds only when every command BEFORE the tilde's command is one of
    these (home_safe_command), each with its reason in the code:
    - builtins: `cd`, `pushd`, `popd` (the directory only), `pwd`, `echo`, `true`, `false`, `:`,
      `test`/`[` without an array subscript in an operand (not `printf`: its `%n` assigns the
      variable an argument names, with or without `-v`);
    - external programs, by name or by path (none is a bash builtin, and the call defines no
      function): bash, sh, zsh, python, python3, node, env (without an assignment), git, go, rx,
      kubectl, gh, orca, ls, cat, grep, head, tail, wc, sort, uniq, cut, tr, sed, awk, find, xargs,
      mkdir, rm, cp, mv, touch, chmod, ln, date, sleep, shasum, sha256sum, diff, jq, curl, docker,
      make, tee, uname, id, whoami, hostname, realpath, readlink, dirname, basename, stat, du, df,
      tar, gzip, timeout, gtimeout, nohup;
    - a command that is only assignments.

    Any other command before it withdraws the exemption, as do a program word the shell expands
    (`$E`, `X=$(cmd)`) and a wrapper such as `command`, `builtin`, `exec` or `time`. In the whole
    call there must also be no group or subshell, function definition, keyword or compound command
    (`if`, `!`, `{`, `for`, `while`, `case`, `[[`), no word naming HOME or BASH_ENV or assigning
    ENV or PATH, no `${HOME:=...}`, `${ cmd; }` or `${| cmd; }`, no arithmetic (a `(( ))` or
    `$(( ))` body, an array subscript, a `${V:off:len}` offset or length, `$[...]`) that is not
    only numbers and operators, no indirect expansion (`${!N}`), no `{NAME}>file` redirection (it assigns NAME), and no `HOME` or `BASH_ENV` in the raw
    text at all. A command or process substitution, or an arithmetic body, runs in a subshell or
    assigns nothing the checks above allow, so it does not withdraw the exemption from later
    commands (`echo "$(npm v)"; bash ~/x.sh`, `echo $((1 + 2)); bash ~/x.sh`); but a tilde inside a
    command or process substitution, or in code a nested shell
    reads (`bash -c '...'`, `eval`, `env -S`, a `sudo -H` payload), whose HOME a wrapper may have
    reset, is never exempt; one the calling shell expands before a wrapper runs
    (`sudo bash ~/x.sh`) is. Otherwise the tilde
    is UNKNOWN like any other expansion, as are a bare `~`, `~user`, `~+`, `~-`, a quoted or
    escaped tilde with another expansion, a tilde with any other expansion (`~/x$Y`, `~/*.sh`),
    and `$HOME/x`, which is never exempt. The remedy is to spell the full path, when that
    preserves the intended target; it is never a way around a refusal for a genuine consumer.

    The allowlist is not widened for convenience in this change; any new entry needs evidence and
    review.

  - **TXE-9375: the final list of accepted behaviour changes against main.** Main is the
    installed guard before TXE-9375. The ticket's core additions are described in the bullets
    above: script operands the shell expands ("Script operands"), env and sudo argument words
    ("env and sudo"), the launcher and speculation rules ("Under the installed launcher",
    "Readings main never makes leave no trace"), and their deliberate false positives
    ("Deliberate false positives", below). This list adds the ruled changes beyond those. Each
    item below was ALLOWED by main and is REFUSED by this change, accepted by root as an
    intentional conservative refusal. No false-positive rate is
    claimed; the examples are the observed or constructed cases. The remedy, where one exists, is
    a semantically equivalent form: the directory or path written literally. It is never a way
    around a refusal for a genuine consumer.
    - **Ruling A.** A relative script run after a `cd`, `pushd` or `env -C` into a directory the
      shell expands is UNKNOWN in any repository: `D=/home/u/briefs; cd $D; bash launch.sh`
      (main's recorded "Observed false positive 3", pinned by TestGuardExpandIntentionalChanges).
      Remedy: `cd /home/u/briefs; bash launch.sh`.
    - **Launcher (a behaviour class).** In a registry context (launcher_refuses acts only there),
      under the installed launcher (`~/.coding_global/bin/mutate-sandboxed`) OUTSIDE its run
      form (no valid `--tree` and `--image sha256:...`), the launcher allows a command that
      names or runs no consumer and refuses one that does (launcher_refuses). This change makes
      it treat, as consumer evidence, ANY of the following found while it judges the launcher's
      command (guard-hook.py, launcher_refuses: the `consumer` expression counts the growth of
      REG.unresolved and REG.added):
      - an UNKNOWN (an expanded script operand, a directory the shell expands, an env or sudo
        word the shell expands);
      - a refusal from this change's env and sudo readings (Judge.added at env_args_unknown and
        at both env_word_runs sites): an exported-function body refused as code, or the command
        refused when read as starting at a later word (any_split), for example a mutation tool
        taken as the program;
      - a refusal of `source`'s operand after its options.

      The call is then refused for the missing run form. Main allows such a call whenever its
      own reading of the child either refuses without recording a consumer hit (which ends its
      judgement first), or does not refuse at all.

      This is CONSERVATIVE PROPAGATION, not proof of a consumer. Any speculative refusal in the
      child counts as consumer evidence, whether or not the command really invokes a registered
      consumer. What main counts is a registered-consumer match, a recorded hit: a literal
      registered path as a script operand, or as any direct argument of the launcher. Even that
      does not prove execution, because a consumer path passed as data (to `echo`) matches too.
      The class also takes in text that is not a real
      consumer invocation and that main allows: `env -a mutmut true` names a mutation tool but
      no consumer at all, and `bash "$V"` refuses because `$V` cannot be resolved, whatever it
      holds. That is intended: such a call may run a consumer, the guard cannot tell, and the
      remedy is the run form, which costs a legitimate call nothing. Measured or traced
      EXAMPLES of the class, NOT an exhaustive list:
      - `~/.coding_global/bin/mutate-sandboxed -- bash -c "sudo -- 'BASH_FUNC_x%%=() { python3 mutants.py; }' true; bash ops/ci/test-merge-pr.sh; true"`
      - `~/.coding_global/bin/mutate-sandboxed -- bash -c "env -u HOME -- 'BASH_FUNC_x%%=() { python3 mutants.py; }' true; bash ops/ci/test-merge-pr.sh; true"`
      - `~/.coding_global/bin/mutate-sandboxed -- bash -c "env 'BASH_FUNC_x%%=() { python3 mutants.py; }' true; bash ops/ci/test-merge-pr.sh; true"`
        (these three were measured: the RED run on PR #329's tests-first commit)
      - `~/.coding_global/bin/mutate-sandboxed -- env -a mutmut true`, where `mutmut` is not
        registered (traced by review round 23: main's env reading skips `-a` and refuses
        `mutmut` as a tool, without a consumer hit)
      - `~/.coding_global/bin/mutate-sandboxed -- bash "$V"`, with no run form (an UNKNOWN
        operand; traced: main's reading refuses nothing)

      The sanctioned allowance is unchanged: the installed launcher in its run form. Boundary
      cases for review, each with its verdict at this change and at main, read from
      guard-hook.py (judge returns launcher_refuses directly for the launcher; nothing here was
      run). Where the verdict changes from main, the case says so. `<hex>` is 64 hex digits.
      - Run form, each run-form option spelling, with a consumer:
        `~/.coding_global/bin/mutate-sandboxed --tree d --image sha256:<hex> -- bash ops/ci/test-merge-pr.sh`,
        and the same with `--tree=d` and `--image=sha256:<hex>`, or with `--mutants l.json`
        added. ALLOWED, as at main. `consumer` is true (a hit), `--` is present, `--tree` and
        a matching `--image` are present, and no option is a registered consumer, so
        `problems` is empty.
      - Run form whose child is a refused tool or an UNKNOWN:
        `~/.coding_global/bin/mutate-sandboxed --tree d --image sha256:<hex> -- env -a mutmut true`,
        and `... -- bash "$V"`. ALLOWED, as at main. `consumer` is now true, but the run form
        is valid, so `problems` is empty and launcher_refuses returns False. The refused child
        does not make the launcher call a refusal; the runner sandboxes it.
      - No run form, with an allowed child: `~/.coding_global/bin/mutate-sandboxed -- ls`,
        `... -- echo "$V"`, `... -- cat "$V"` (reads are not script operands, so no UNKNOWN).
        ALLOWED, as at main: no hit, no UNKNOWN, no added refusal, so `consumer` is false.
      - No run form, with a child this change newly refuses: CHANGED, newly refused. This is
        the class above.
      - Run form missing an option or with a bad image (`--image sha256:abc`, no `--tree`, no
        `--`):
        - (d1) with a consumer: REFUSED, as at main;
        - (d2) with a child that is only an UNKNOWN or an added refusal
          (`~/.coding_global/bin/mutate-sandboxed --image sha256:abc -- bash "$V"`): CHANGED.
          Main allows it (`consumer` false); this change refuses it, because a broken run form
          is no run form, which puts it in the class above.
      - A launcher-named file that is not the installed one (`./mutate-sandboxed`, the bare
        name), refused when its command names a consumer or would be refused on its own
        (`runs`, guard-hook.py:2582). Its verdict follows its child's verdict.
        - (e1) A child main already refuses, or one with a consumer: REFUSED, as at main.
        - (e2) A child this change newly refuses: CHANGED, newly refused. Example:
          `./mutate-sandboxed -- bash "$V"`. Main allows it, because the expanded operand
          produces no refusal and no hit, so `consumer` and `runs` are both false. Here the
          operand records an UNKNOWN, `runs` becomes true, and the uninstalled launcher is
          rejected (guard-hook.py:2581-2585). The same holds for every child this change newly
          refuses (an UNKNOWN, an added refusal, and the intended changes in this list), because
          the uninstalled launcher refuses whatever its command refuses.

      The short-circuit for main's own refusals, with no refusal of this change involved, is
      pre-existing and left as it was.

    Correction record: an earlier review round (20) stated that every new refusal was listed. That
    was false. The RED run on PR #329's tests-first commit (main's guard, this change's tests)
    found three launcher forms allowed by main, and review round 23 traced a fourth
    (`env -a mutmut`). The launcher item now describes the class from the code, with those
    forms as examples, and says plainly that the class is conservative propagation. Review round
    24 found that an earlier boundary case claimed no change for a launcher-named file that is
    not the installed one; `./mutate-sandboxed -- bash "$V"` is newly refused. The boundary
    cases now separate unchanged verdicts from changed ones.

    The rest concern a `~/` script operand, or a `cd ~/...` followed by a relative script, in a
    registry context: the `~/` is exempt only under the home-directory allowlist above, and
    is UNKNOWN when any of these holds.
    - **(a)** A command outside the allowlist runs before it: `npm test; bash ~/x.sh`,
      `printf 'x\n'; bash ~/x.sh` (printf assigns through `%n`).
    - **(b)** An assignment runs before it, alone or as a prefix, whose value the shell expands
      (`X=$(date); bash ~/x.sh`, `X=~/a; bash ~/x.sh`), whose name is special
      (`IFS=:; bash ~/x.sh`, `RANDOM=1`, `HISTSIZE=1`, any name starting BASH), whose name holds
      a subscript (`a[X]=1`), or whose value is not plain (PLAIN_VALUE: printable ASCII, space
      and tab only, without a bracket, parenthesis, `$`, backquote, brace or backslash). So a
      value with a newline or a non-ASCII character is refused too: `X='a[1]'; bash ~/x.sh`,
      `a=([X]=1)`, `X='a\b'` (a backslash may decode to `$`), `MSG='café'; bash ~/x.sh`. The source for the special names follows below.
    - **(c)** It is inside a command or process substitution: `echo "$(bash ~/x.sh)"`.
    - **(d)** The call has a subshell, a group, a function definition, a keyword or compound
      command (including an arithmetic command `(( ... ))`, `coproc` and `!`), or `[[ ... ]]`
      anywhere: `(bash ~/x.sh)`, `(( 1 )); bash ~/x.sh`, `[[ -n x ]] && bash ~/x.sh`. The parser
      flags `( ... )` and `(( ... ))` where they open, since an empty container is not recorded
      as a command.
    - **(e)** The call names HOME or BASH_ENV, or assigns ENV or PATH, anywhere:
      `export PATH=/usr/bin; bash ~/x.sh`.
    - **(f)** It is in code a nested shell reads (`bash -c 'bash ~/x.sh'`,
      `sudo -H bash -c '...'`, `env -i bash -c '...'`), or the call has any `{NAME}`
      descriptor redirection, an assignment or a close (`{NAME}>file`, `{NAME}>>file`,
      `{NAME}<&0`, `{NAME}>&-`; round 20). A tilde the calling shell expands before a wrapper
      runs stays exempt (`sudo -H bash ~/x.sh`).
    - **(g)** The call has arithmetic (a `(( ))` or `$(( ))` body, an array subscript, a
      `${V:off:len}` offset or length, `$[...]`) that is not only numbers and operators, an
      arithmetic body holding a parenthesis at all (`echo $(( (1) + 2 )); bash ~/x.sh`, a
      deliberate rule of round 20: such a body is reread as commands, and its grouping is not
      told apart from a real group), an
      indirect expansion (`${!N}`), a parameter transform (`${X@P}`, which re-reads the
      value as a prompt, and any other `${X@op}`), a backslash inside a `${...}`, or a
      raw backslash-newline anywhere in the call, quoted or not (bash removes it before it
      tokenises, so a continuation can form `${`, `{X}>`, a keyword or HOME that this check
      never sees; a plain newline without a backslash does not withdraw it):
      `n=$((i+1)); bash ~/x.sh`, `echo a \<newline> b; bash ~/x.sh`. The grammar is read by literal
      tokenising, never by evaluation: decimal digits; the integer constants `BASE#DIGITS`
      (`16#ff`) and `0xHEX` as single tokens not joined to a name; space, tab and newline; and
      `+ - * / % ( ) < > = ! & | ^ ~ ? : ,`. Anything else withdraws the exemption.

    Source for the assignment rules in (b) and (g), from the installed bash 5.3 documentation:
    - Assignments to RANDOM and SECONDS are evaluated as arithmetic expressions (bash NEWS for
      5.1, item jj, NEWS line 487), and bash evaluates a variable named in arithmetic
      recursively, so a value such as `a[expr]` evaluates `expr`. SRANDOM (NEWS line 403),
      EPOCHSECONDS and EPOCHREALTIME (line 568) and BASHPID (line 1371) are dynamic variables of
      the same family.
    - A value is evaluated as arithmetic when the variable has the integer attribute. The bash
      manual ("Bash Builtins", declare) sets it only with declare, typeset or local `-i`, none
      of which is a safe command; an imported environment variable is a plain string.
    - Subscripts and compound array assignments are arithmetic in an indexed array (the bash
      manual, "Arrays"), and need `[` or `(`, which a plain value excludes.
    - HISTSIZE, HISTFILESIZE, TMOUT, MAILCHECK, OPTERR, COLUMNS, LINES, LINENO, HISTCMD,
      OPTIND, PPID, UID, EUID, GROUPS and SHLVL are refused without a claim that each version
      evaluates them: they are integer-valued, and listing them removes a version-dependent
      argument. HOME, PATH, CDPATH, ENV, BASH_ENV, IFS, GLOBIGNORE, SHELLOPTS, BASHOPTS,
      POSIXLY_CORRECT, PS4, PROMPT_COMMAND, FUNCNEST, DIRSTACK, PWD and OLDPWD change how later
      commands are found, read or run.
  - **env and sudo.** Both take every word holding `=` before the program as an assignment,
    whatever its name. Such a word is judged as follows:
    - every exported function's body (`BASH_FUNC_<name>%%=...`) from that word on, however many
      assignments come before it, is judged as code, and is UNKNOWN in a registry context when
      the shell expands it;
    - the command is judged as if it started at every later word;
    - the word is then read as before.

    The same applies to an env option this guard does not read (`-a`, `--argv0`, `-`, an
    abbreviation) and to a word the shell expands.

    Before any of env's or sudo's words is read, every argument position up to the program is
    checked (an UNKNOWN found there is pending: main's reading of the command still runs to its
    end, so a consumer it finds is recorded and named first, and the refusal joins afterwards): options and their values, attached (`-u"$X"`, `--chdir="$X"`) or separate
    (`-S "$X"`, `-u "$X"`, `-P "$X"`, sudo's `-u "$X"`), `--` and the words after it, and
    assignments, identifier ones included (`env -- FOO="$X" true`). A word the shell expands in
    any of these positions is UNKNOWN in a registry context, with no exception. An expanded
    `-C`/`--chdir`, or sudo `-D` or `-R`/`--chroot`, value also marks the directory unknown.
    Every value-taking option is known (sudo's `-R`, `-a` and `-c` among them), and a letter
    this check does not know is taken to consume the next word, so the scan errs toward going on. A literal exported
    function's body is judged as code, after `--` too and for sudo too. The program is the first
    literal word that is not an option, an option's value or an assignment; when an option this
    guard does not know comes first, the next word is taken as its possible value.

    An expanded word may carry an exported function (`F='BASH_FUNC_x%%=...'; env 'A%%=1' "$F"
    bash -c x`), or be an option that defines one and starts a shell
    (`X="-S 'BASH_FUNC_x%%=...' bash -c x"; env "$X" true`). The guard cannot see what it
    expands to, so no program after it is ever safe.
  - **Readings main never makes leave no trace.** Reading an env or sudo command from every word,
    and an exported function's body as code, are extra readings. Each runs on a snapshot of the
    guard's state and the shared registry state, restored exactly when the reading does not refuse,
    and restored after a refusal too except for the refusal's own records (its hits, UNKNOWNs,
    launcher problems, registry errors, the added count, and the flags that only make later
    judgement stricter): a refusal under a launcher in its run form is allowed, and the commands
    after it are judged on. So a candidate's `env PATH=...`, `cd` or registry load never changes
    the reading main makes
    (`PATH=<bin>:/usr/bin env -aS 'runme arg' env PATH=/usr/bin true` still finds `runme` on the
    command's own PATH).
  - **Under the installed launcher.** Any refusal this change adds (an UNKNOWN, or an exported
    function's body refused as code) ends the judgement of the launcher's command early, before a
    later literal consumer could record its hit. The launcher therefore counts it as a consumer,
    so a command main refuses for a missing `--tree`/`--image` run form is still refused
    (`mutate-sandboxed -- bash -c 'env -- FOO="$X" true; bash <consumer>; true'`).
  - **Deliberate false positives.** In a txe worktree, a script operand that the shell expands is
    refused even when its value is harmless: `S=x.sh; bash "$S"`, `python3 "$HOME/x.py"`. Write the
    script's path literally. A relative script run after a cd into a directory the shell expands is
    refused in any repository, even when the directory was assigned literally just before:
    `D=/home/u/briefs; cd $D; bash launch.sh`. That shape is main's recorded "Observed false
    positive 3", allowed before this change and refused on purpose now (root's ruling A, pinned by
    TestGuardExpandIntentionalChanges); write the directory literally (`cd /home/u/briefs; bash
    launch.sh`). In the same way, an env or sudo
    word the shell expands is refused whatever the program: `env "$X" true`, `env FOO="$X" ls`,
    `env PATH="$PATH:/x" make`, `sudo "$X" true`. These are observed cases from the reviews and
    the scope analysis's exposure estimate (pattern counts over past commands), not a measured
    false-positive rate. For a KNOWN ordinary environment variable, after checking that its
    meaning is the same, the shell's own prefix assignment (`FOO="$X" ls`, no env) may be an
    equivalent form; it is not a universal remedy. Variables that affect what runs (PATH,
    BASH_ENV/ENV, exported functions, preload controls such as LD_PRELOAD or DYLD_*, and the
    like) keep the judgement they already have, and no rewrite bypasses a refusal: a command
    refused because it runs a genuine mutant or consumer is never rewritten to pass. It runs
    through mutate-sandboxed, or you ask your coordinator. The complete list of behaviour
    changes against main (ruling A and (a) to (g)) is the "final list" bullet above.
  - **Not covered.** Every other form the reviews of this change found is listed, with its
    verdict at main and now, in `TXE-9375-COVERAGE.md`, and is tracked by the class follow-up
    TXE-9432. That includes:
    - program words built by substitution, code on the command line built from variables, and
      streams (`cat "$V" | bash`, `bash < "$V"`, here-strings);
    - python -m/-W, preloads and runners;
    - trap, fc and other builtins that run code;
    - remote command text.

    The guard is a heuristic over command text, not enforcement.
  - The tests are in `guard_expand_test.go`.

The case lists in `mutate_test.go` (`guardRefused`, `guardAllowed`) hold the v3 rollout's
acceptance cases and every false positive observed since, in their observed shape. The reader
never fails: input it cannot follow (unbalanced quotes, unknown syntax) is read as words.

### Documented limits (TXE-7658)

The guard reads command text; it does not run a shell. These get past it, by design, and are not
covered by parser work: the AGENTS.md rule, the sandboxed runner and the runner's host checks are
the controls for them.

- A renamed script, or a program or file name assembled at run time (`python3 "$f"` inside a
  loop, `$(printf ./mutants.py)`, a name read from a file). Since TXE-9375, a script operand the
  shell expands is refused as UNKNOWN while a mutant-consumer registry is involved in the call; in
  any other repository it is still judged on its text alone, so a mutant-named script reached that
  way is not refused there. A program word, code or a stream assembled at run time is judged on its
  text everywhere (TXE-9375-COVERAGE.md).
- A mutation run started from inside a script the command calls, or by a tool the guard does not
  know.
- **Names mean bash's defaults.** The guard judges one tool call's text as bash would read it with
  its default builtins. A function, alias or hook defined outside that text (the user's shell
  profile, zsh's `chpwd`, a loadable builtin enabled earlier) can make a name such as `cd` or
  `git` do something else, including change HOME; no command-text check can see that. TXE-9375's
  home-directory allowlist relies on the same assumption as the rest of the guard.
- **Substitutions in go's exec flags.** `-exec "$(printf ./mutants.py)"` leaves no `$` in the word
  the guard sees, so it is judged as the empty string. A literal `$VAR` or backtick in an
  `-exec`/`-toolexec`/`-vettool` value is refused.
- **Go environment state the command does not show.** A go env file reached through HOME,
  XDG_CONFIG_HOME, GOROOT or GOTOOLCHAIN, or written by an earlier command, can set
  `GOFLAGS=-exec=...`. Only a visible GOENV assignment and GOFLAGS on the command line are read.
- **Redirections on compound commands.** `while`/`until … done`, `if … fi` and `case … esac` bodies
  do not inherit the redirections or pipe written after the closing keyword
  (`while read l; do python3; done < mutants.py`). `( … )` and `{ …; }` groups do.
- State set outside the command: an exported variable, an alias or function from the shell's rc
  files, an `exec 3<` in an earlier call.
- **Python's startup state outside the command (TXE-8183).** Clearance requires `-I`, so neither
  the current directory nor a PYTHON* variable can redirect `import json`. Two kinds of state
  remain trusted, not checked:
  - an exported PYTHON* variable is ignored under `-I`, but an unusual `python3` on PATH is not;
  - a system site-packages `.pth` file runs at startup even under `-I`.
- **Stdin continuation is judged only from what the command shows.** With `-i` (or
  PYTHONINSPECT), the stdin that Python reads after the code, module or script is judged as a
  program, so `< mutants.py` and `cat mutants.py |` are refused. A stdin the command does not
  show, such as a terminal or an inherited descriptor, cannot be judged.
- **Other languages keep the shared run-call list.** `node -e`, `perl -e` and `ruby -e` code are
  judged as before, and no read-only grammar clears them. Their string literals are not blanked
  either (TXE-8351 covers Python only), so they can still be refused for a word like `load` or
  `require` used as data.
- **Lazy imports in non-isolated Python.** Without `-I` the current directory is on `sys.path`.
  A standard-library call made after the program writes a file can import a module by name, and
  that file can be it: an uncaught exception imports `traceback`, and the `idna` codec imports
  `stringprep`. The code view cannot see such an import. Only imports the program states are
  required to come first. Code meant to be read as data is safest under `python3 -I`.
- **The hand-mutation rule needs a source extension in the command's text.** A path built by
  concatenation or formatting still shows one (`"internal/guard" + ".go"`, `f"{b}.go"`,
  `"%s.go" % b`). An extension split apart (`"." + "go"`) is a name assembled at run time, as in
  the first limit above.
- **The hand-mutation rule over-refuses source names in written text.** Take one command that
  writes Markdown naming a source file, runs a test, and mentions a mutation, for example
  `Path("README.md").write_text("Mutation example: tools/guard.py") && go test`. It is refused,
  although only Markdown is written. To proceed, split the edit and the test into two commands,
  or make the edit with an editor tool.
- **Edit, then test, in two commands.** The hand-mutation rule (above) judges one command. An edit
  of `.go`, `.py` or `.sh` source in one Bash call followed by `go test` in the next is not refused,
  and neither is a write the rule does not model (`cp`, `mv`, `git apply`). The same applies to a
  runner it does not list (`make test`, `npm test`).
- **Python's path-component rule over-refuses.** Uncleared Python code that may run something
  is refused when any word names a mutant in any component, for example
  `subprocess.run(["go", "test", "./txe/mutate/..."])`. That code is not a data read; ask your
  coordinator.

A shape gets a parser fix only when an agent would plausibly write it by accident while running a
mutant, with a fixture in `guardRefused` that shows it.

## The acceptance demonstration

`fixture-demo.py` runs `testdata/fixture` (a module with no dependencies, whose one mutant runs
`go clean -modcache` with its environment), one step per call, each against sentinel-only fake
caches. Neither step reads the real module cache, and the image is named by its id (never
pulled).

- `fixture-demo.py sandboxed <evidence> <image-id> [--deadline 300]`: through the real sandbox.
  Expected: exit 0, the mutant SURVIVED, the fake caches and sentinels unchanged, and, from the
  fixture test's own `go test -v` lines kept in the report (each result's `output_tail`), the
  mutant's `go clean` returned nil and its sandbox GOMODCACHE is gone while the baseline's is
  still there. Those lines are what was observed inside the sandbox, not an inference.
- `fixture-demo.py outer-negative <evidence> <image-id> [--deadline 180]`: the alarm, with the
  boundary removed, proven inside an outer container with no network, no capabilities, no Docker
  socket, no credentials and no mount but a read-only copy of this directory. There
  `negative-in-outer.sh` plays the host with fake caches and gives the runner
  `testdata/leaky-docker.py`, which runs the mutant with the caller's environment. Expected: the
  runner inside exits 3. A boundary-off run never happens on a real host: there is no flag for it.

`--deadline` bounds the whole demo, every container, error handling and cleanup included. Past
it, or on SIGTERM, SIGINT or SIGHUP, the demo stops the runner and both force-remove only the
containers recorded as started (docker's `--cidfile`, kept outside every mount), each only when
docker reports that container's own name and owner token. The demo works inside one directory it
creates exclusively and stamps with a token; it removes it only when the token and the
directory's identity still match, and keeps it as evidence after any unexpected result.

Tests: `go test ./txe/mutate/`. They start no container, download nothing and run no
destructive mutant: a fake docker plays the container on a temporary directory, and the alarm
tests change sentinel-only fake caches from that fake docker, at paths the test names.
