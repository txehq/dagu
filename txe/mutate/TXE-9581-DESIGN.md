# TXE-9581 design: non-discriminating kills and retained evidence

Status: revision 2, for review. Nothing here is implemented, activated or pinned. Revision 2
answers root's five conditions and the Codex design review (NEEDS CHANGES: P1 FIFO, P2 lifecycle
tests). Root accepted the direction: default kill exits `{1}`, bounded retention of flagged runs,
and opt-in structured outcomes with the exit-only limit stated.

## The problem, from the evidence

Campaign B r6.6 (lane C) printed `27/27 killed; findings: 0` and exited 0. B26's first run
exited 1 with unittest `FAILED (errors=1)`. Its only error was in
`__main__.HarnessReap.test_an_empty_barrier_is_read_again_until_written`: the barrier injector got
`FileNotFoundError` on `/work/sandbox/tmp/l3test-…/barrier-1`. The property test did not fail in
that run. The confirmation run failed the property test (`__main__.L3B.test_b7_custody_ks_force_true`,
`FAILED (failures=1)`). The harness said "state kept at /work/sandbox/tmp/…", inside the run's own
directory, and the runner deleted that directory (`discard()`) and then the work directory (exit 0).
Campaign A r6 did the same with a flake.

The runner sees one fact per run, the exit status, and `run()` maps every status other than 0 and
docker's 125 to 127 to `KILLED`. Lane D r6.8 adds that 143, 129 and 2 are KILLED too.

## 1. Kill exits: reserved codes and the migration

- **Only a declared kill exit can kill.** `--kill-exit N` is repeatable, and the default set is
  `{1}`. The set used is recorded in `report["kill_exits"]` and printed on the summary line.
- **Reserved, never a kill, whatever `--kill-exit` says:**
  - 0, which is a pass;
  - 125 to 127, docker's own failures, which are ERROR today;
  - 128 to 255, termination by a signal (129 SIGHUP, 130 SIGINT, 137 SIGKILL or OOM, 143 SIGTERM)
    or a status that a shell reports for one.
  - `--kill-exit` with a reserved value, or one outside 1 to 255, is refused (exit 2) before any
    docker call.
  - A run that ended in TIMEOUT, in ERROR (the docker client killed, or an output, disk or
    file-count bound), or in a docker infrastructure exit stays what it is today: a finding,
    never a kill.
- **Any other status** (2 to 124, not declared) is NON-DISCRIMINATING, a finding, with
  `class_reason: "exit N is not a declared kill exit"`.
- **Inventory of existing campaigns.** I read the recorded reports in `~/Projects/txe-evidence` and
  the lane C evidence, with grep only:
  - 42 reports hold 1584 KILLED results;
  - 1582 of them, in 40 reports, have `exit_code` 1;
  - the other 2 are in TXE-7988's hand-written one-line fixture reports (`r5/v0`), which record
    no exit code;
  - every UNREPEATED-KILL and FAILED result recorded exits 1, except one FAILED baseline that
    exits 4;
  - no recorded campaign killed with any status but 1.
  - The Codex review found no inspected caller that needs another kill exit either.
- **Migration, explicit, with no silent broadening:**
  - The default narrows today's rule. Nothing is widened unless a campaign passes `--kill-exit`.
  - Exit 2 has legitimate kills: a pytest collection or import error caused by the mutant, or a
    panic in a directly run Go test binary (`go test` itself exits 1). A campaign that needs
    those passes `--kill-exit 2`. Exit 2 is also pytest's "interrupted" and a shell's usage
    error, so such a campaign should also use `--outcomes`.
  - The README gets an "Exit classification" section with this table, and the launcher pin bump
    (a separate reviewed change) names the change in its description.
- **Limitation of exit-only classification, stated:** without `--outcomes`, an exit-1 harness
  error (B26) is still KILLED. Only `--outcomes` can tell a harness error from a property kill.

## 2. Structured outcomes: an untrusted self-report

**What the file is.** With `--outcomes`, the container gets `MUTATE_OUTCOMES=/work/outcomes.json`.
That file is written by the code under test, and the mutant can change that code. It is
subject-controlled evidence, not an attestation:
- a subject can fabricate a failing test to get KILLED;
- it can report only passing or harness entries to get NON-DISCRIMINATING;
- it can remove the file.

The runner reads the file safely and keeps its bytes, which protects the host and preserves the
evidence. It authenticates nothing. That is the same exposure as today's exit status, which the
subject also controls. A stronger guarantee needs a reporter the subject cannot reach, and that is
out of scope.

**Strict schema; any violation fails closed:**

```json
{"version": 1, "complete": true, "tests": [{"id": "…", "outcome": "passed|failed|error|skipped", "harness": true}]}
```

- The top level has exactly `version` (1), `complete` and `tests`.
- Each entry has exactly `id`, `outcome` and, optionally, `harness` (a boolean). No other key.
- `id`: 1 to 512 printable ASCII characters (0x20 to 0x7e), unique in the file.
- `outcome`: one of the four values.
- Refused as well: duplicate JSON keys, `NaN` and `Infinity`, and anything that is not UTF-8.
- Bounds: the file is at most 4 MiB (4194304 bytes) and holds at most 100000 entries.
- `complete: true` is the finalization mark. The harness writes it last, and should write the file
  under a temporary name and rename it. A run killed mid-write leaves no file, a torn file, or
  `complete: false`, and each of those fails closed.

**The expected selection.** `--outcomes` requires `--expect-tests FILE`, a JSON list of exact
test ids: the selection the campaign runs. `--harness-tests FILE` lists the harness tests (tests
the mutant's subject does not reach) by exact id; there are no prefixes or patterns. Every id in
it must be in the expected selection, or the campaign is refused (exit 2). A test is a harness
test when its id is on that list, or when its entry carries `"harness": true`; the harness sets
that for an exception from harness code, such as a fixture, an injector or a reaper.

**Classification of a mutant run.** It applies only to a run that is not ERROR or TIMEOUT and
whose container is confirmed stopped (§5). S is the non-harness tests with `failed` or `error`,
and H is the harness tests with `failed` or `error`.

| exit | outcomes | class | finding |
| --- | --- | --- | --- |
| reserved or undeclared | any (still read and kept) | NON-DISCRIMINATING | yes |
| declared kill exit | invalid, missing or incomplete | NON-DISCRIMINATING, `invalid outcomes: …` | yes |
| declared kill exit | an id outside the expected selection | NON-DISCRIMINATING, `invalid outcomes: … not in the expected selection` | yes |
| declared kill exit | S empty, H not empty | NON-DISCRIMINATING, `harness error only` | yes |
| declared kill exit | S empty, H empty | NON-DISCRIMINATING, `no failing test` | yes |
| declared kill exit | S and H both not empty | HARNESS-ERROR, with `subject_kill: true` recorded | yes |
| declared kill exit | S not empty, H empty | KILLED; missing ids are allowed (fail-fast) and recorded as `missing_tests` | no |
| 0 | invalid, or any `failed` or `error`, or an expected id missing | INCOMPLETE, `contradictory: …` or `incomplete selection` | yes |
| 0 | valid, complete, every expected id passed or skipped | SURVIVED | no |

An `error` in a subject test kills, like `failed`: a mutant that makes its subject raise is a real
kill, so this is not "any ERROR means failure". Without `--outcomes`, only the exit rows apply.

**Confirmation.** A KILLED first run runs again. If the second run is KILLED, the mutant is
KILLED. If it is SURVIVED, the mutant is UNREPEATED-KILL. Any other class makes the mutant that
class, so the confirmation must discriminate too. A first run that is already a finding is not
re-run (coordinator and root: B26 stays a finding, so a flaky harness never passes as a confirmed
kill).

**Findings and the summary.** NON-DISCRIMINATING, HARNESS-ERROR and INCOMPLETE are findings
(exit 5). A harness error mixed with a subject failure is a finding by default (root, condition
3), and the subject kill is recorded separately as `subject_kill` and `subject_failures`. The
summary line is

```
mutants: K/N killed; non-discriminating: M; harness errors: H; findings: F; kill exits: {1}; outcomes: on
```

K counts only KILLED. H counts mutants with any harness error, whatever their class. Since every
non-KILLED and non-SURVIVED class is a finding, `findings: 0` is never printed next to a flagged
mutant. Each result carries:
- `class_reason`;
- `subject_failures` and `harness_errors`: ids, at most 50 of each, plus the counts;
- `missing_tests` (a count);
- `outcomes`: the path of the kept copy.

## 3. The baseline must be clean and complete

With `--outcomes`, a baseline (the first or the after run) passes only if all of these hold:
- it exits 0;
- its outcomes are valid and `complete`;
- the set of ids equals the expected selection exactly: none missing and none extra;
- every entry is `passed`. A skip, a failure, an error, or any harness error fails it, even with
  exit 0.

Otherwise the first baseline is exit 4 (`the baseline …`, naming the reason), and a failed after
baseline is a finding, as today. A partial run, a missing test or a termination cannot pass as a
clean baseline. Without `--outcomes` the baseline rule is unchanged: exit 0.

## 4. Retention

**The decision comes before `discard()`.** When a mutant's final class is a finding, every
directory of that mutant is retained: the first run and its confirmation. With
`--retain-runs all`, every mutant run is retained. `discard()` (on main after #333, which removes
a directory with `remove_owned_tree()`) is called only for runs that are not retained, so
`remove_owned_tree()` still handles every directory that is actually deleted.

**The work directory.** When anything is retained, the work directory is kept whatever the exit,
0 included: `finish()` treats a non-empty `report["retained"]` as keep. `report["retained"]` lists
`{name, dir, log, outcomes, reason}`. stderr prints `retained: <name>: <dir>` for each, then the
existing `work directory kept: <path>`.

**Bounds stop the campaign; they do not trim evidence.**
- Retained directories count against the existing `--max-work-mib` and `--min-free-mib`, which
  are checked before every copy.
- `--max-retained-runs` (default 8) counts retained mutant-run directories. A mutant does not
  start while the count is at the maximum.
- Either bound stops the campaign with exit 6 and `report["stopped"]` naming the bound.
- Baseline runs are not counted. A failing after baseline leaves its directory as well, so the
  count can pass the maximum by one.

**Accounting.** A confirmed kill uses two directories. With `--retain-runs all` and
confirmations, the default 8 allows 4 killed mutants. The 5th mutant then does not start, and
the campaign ends with exit 6 and no after baseline. A forensic campaign raises
`--max-retained-runs` and `--max-work-mib` together. With the default `flagged` policy, 8
covers 4 flagged mutants that were confirmed, or 8 that were not re-run.

**Scope of "not deleted":**
- During the campaign and at its end, the runner does not remove a retained run's directory, its
  log or its outcomes copy.
- It does not remove the work directory that holds them.
- It also does not repair them: a retained directory is left exactly as the container left it,
  links, FIFOs and unreadable directories included, and the runner never follows or reads into it
  after the copy-out.
- Out of scope: removal by anything other than the runner (a person, a temporary-file cleaner),
  and a runner killed by SIGKILL. That leaves everything in place, with no report.

## 5. Reading the outcomes file safely

- **Only after a confirmed stop.** The file is read only after the container is confirmed removed
  or absent (`settle_or_stop`) and stopped (`assert_stopped`), as the warm cache is. A run whose
  container is not confirmed gets no outcomes read: it is NON-DISCRIMINATING
  (`invalid outcomes: container not confirmed stopped`), and the run is already a finding through
  `containers_left`.
- **Opening without blocking (Codex P1).** The path is resolved with `plain_target(run_dir,
  "outcomes.json")`, so no link lies on it. It is opened with
  `O_RDONLY | O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC`, so a FIFO cannot block the open and a final
  link is refused. Then the descriptor is checked with `fstat`: a regular file, `st_nlink == 1`,
  owned by the runner's euid. At most 4194304 + 1 bytes are read from that descriptor, in the
  `config_text()` pattern. A FIFO, socket, device, directory, link or hard link, and a file that
  is over the bound or unreadable, are each `invalid outcomes: …` (fail closed). The file is
  never opened by name a second time.
- **The kept copy.** The bytes read are written to `<work>/outcomes/<seq>.json`, outside every
  mount. The file is new (`O_CREAT | O_EXCL | O_NOFOLLOW`), mode 0644 and owned by the runner. It
  outlives the run's directory, and it is the copy the classification parsed.

## Not changed

These stay as they are: diagnostic mode, ERROR and TIMEOUT, the meanings of the exit codes, the
launcher and its pin. Activation for lane C is a separate change after a reviewed pin bump: the
campaign adopts `--outcomes`, `--expect-tests` and `--harness-tests`, and its unittest harness
writes the file.

## Overlap with #333 (TXE-9551)

The implementation is based on main after #333 merges:
- retention is decided before `discard()`;
- `remove_owned_tree()` is kept for every directory actually deleted;
- `finish()`'s whole-work-directory removal checks `report["retained"]` first.

## Tests

`kill_classes_test.go`, 18 top-level tests. **Behavioural red** means the test fails today because
the runner classifies or retains wrongly. **Interface red** means it fails today only because
the runner refuses a flag it does not have yet. Interface red is acceptance coverage, not
evidence of the current defect.

| test | red today |
| --- | --- |
| TestAbortedHarnessExitIsNotKill (143, 129, 2) | behavioural |
| TestRetainedRunsCountAgainstWorkBound | behavioural |
| every other test | interface |

Every test runs the real, unmodified runner from this tree against the fake docker of
`mutate_test.go`. No test mutates runner or operational code. Details are in the phase-1 report.
