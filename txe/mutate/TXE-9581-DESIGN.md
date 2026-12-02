# TXE-9581 design: non-discriminating kills and retained evidence

Status: revision 5, DESIGN SOUND (Codex, 2026-12-03); implemented on this branch in
`mutate-sandboxed.py` and the README's "Exit classification" and "Retained evidence". Not
activated and not pinned: the launcher pin bump is a separate reviewed change.
- Revision 5 answers the fourth Codex review: `--outcomes-adapter unittest|pytest` is required
  and anything else is refused before execution (new test TestOutcomesAdapterMustBeSupported),
  and the note states subtest aggregation, pytest node ids and the explicit failure of
  out-of-bounds ids.
- Revision 4 answered the third Codex review:
  - the id granularity and discovery adapters (unittest and pytest only), with Go structured
    outcomes declared unsupported in this ticket;
  - `noDockerRun` handles an empty log explicitly;
  - the first-run retention accounting is corrected (7, not 8, with confirmations on).
- Revision 3 answered the second Codex review:
  - the refusal tests' docker-log helper;
  - retention capacity is reserved for a mutant and its confirmation;
  - how `--expect-tests` is produced;
  - the reserved row's wording;
  - skipped ids are reported;
  - the fixture-boundary wording.
- Revision 2 answered root's five conditions and the first Codex design review (P1 FIFO, P2
  lifecycle tests).
- Root accepted the direction: default kill exits `{1}`, bounded retention of flagged runs, and
  opt-in structured outcomes with the exit-only limit stated.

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

**How the campaign produces `--expect-tests` (Codex r2, P2-3).**
- The campaign GENERATES the list from the same discovery and selection that invokes the tests:
  the same command, the same filters, the same tree.
- **The id granularity is the reporter's, and discovery must produce exactly that granularity.**
  The ids in `--expect-tests` and in the outcomes file are the same strings, one per test the
  reporter reports.
- **The adapter is declared and enforced (Codex r4, P2).** `--outcomes` requires
  `--outcomes-adapter unittest|pytest`. The runner refuses with exit 2, before any docker run:
  - an undeclared adapter: "--outcomes needs --outcomes-adapter (unittest or pytest)";
  - any other value, compared exactly and case-sensitively (`go`, an empty string, `Unittest`):
    "--outcomes-adapter X is not supported (unittest or pytest)";
  - `--outcomes-adapter` without `--outcomes`: "--outcomes-adapter needs --outcomes".
  There is no autodetection from the command. The declared adapter is recorded in
  `report["outcomes_adapter"]` and on the summary line. It is a declaration the campaign author
  makes, like `--expect-tests`: the runner cannot check that the harness really uses that
  reporter. What it removes is the silent path, in which an unsupported reporter (for example
  one that reports top-level ids on success and subtest ids on failure) passes baseline equality
  and then yields wrong findings, without anyone having claimed a supported granularity.
- **Supported adapters in this ticket (Python only):**
  - unittest: ids are `module.Class.test_method`, as `TestCase.id()` gives them. Discovery is the
    same `unittest` loader call (same start directory, pattern and names) walking the suite and
    collecting each `id()`. A unittest `subTest` is never a separate id: the reporter aggregates
    every subtest result into ONE final entry for the enclosing test (failed if any subtest
    failed, error if any errored), which keeps ids unique.
  - pytest: ids are node ids (`path::Class::test[param]`), from `pytest --collect-only -q` with
    the same arguments, markers and `-k`. Discovery and reporting use identical node ids and
    identical selection arguments, with one final entry per node (setup, call and teardown
    reports are folded into that entry).
  - For both adapters, an id outside the schema's bounds (non-printable-ASCII or longer than 512
    characters) FAILS explicitly: the reporter and the generator never normalize, truncate or
    escape an id to make it fit, so such a suite cannot use `--outcomes`.
- **Go structured outcomes are UNSUPPORTED in this ticket (Codex r3, P2).** `go test -list` takes
  its own regexp (it is not filtered by `-run`), lists only top-level tests and never subtests,
  and does not qualify names by package. So a recipe built on it could fail a healthy baseline's
  selection equality, and the matching adapter (package qualification, subtest ids from
  `go test -json`) is a design of its own. No current campaign needs it: lane C's suites are
  Python unittest (B26's ids are `__main__.HarnessReap.*` and `__main__.L3B.*`), and every
  campaign on record classifies by exit status, since structured outcomes do not exist yet. A
  Go campaign uses the exit-only rules (§1) until a reviewed Go adapter exists; with
  `--outcomes`, it is refused at `--outcomes-adapter` (above), not left to the baseline's
  equality check.
- It does this BEFORE any mutation, on the unmutated tree, and FREEZES the result: the file is
  written once, its sha256 is recorded in the campaign's evidence, and the runner records the
  same sha256 in `report["expect_tests_sha256"]`.
- It is never derived from completed outcomes, which may already omit a test that did not run.
- The runner cannot check how the list was made. What it does check is that the baseline
  reports exactly this set, so drift between the list and the actual selection stops the
  campaign at the baseline (exit 4). It does not prove that discovery itself is correct.

**Reporters list every selected test, skipped ones included.** A skipped test appears with
`"outcome": "skipped"`; it is never left out. An omitted id is missing (`incomplete selection`),
not skipped.

**Classification of a mutant run.** It applies only to a run that is not ERROR or TIMEOUT and
whose container is confirmed stopped (§5). S is the non-harness tests with `failed` or `error`,
and H is the harness tests with `failed` or `error`.

| exit | outcomes | class | finding |
| --- | --- | --- | --- |
| 128 to 255 (a signal or termination), or 2 to 124 and not declared | any (still read and kept) | NON-DISCRIMINATING | yes |
| declared kill exit | invalid, missing or incomplete | NON-DISCRIMINATING, `invalid outcomes: …` | yes |
| declared kill exit | an id outside the expected selection | NON-DISCRIMINATING, `invalid outcomes: … not in the expected selection` | yes |
| declared kill exit | S empty, H not empty | NON-DISCRIMINATING, `harness error only` | yes |
| declared kill exit | S empty, H empty | NON-DISCRIMINATING, `no failing test` | yes |
| declared kill exit | S and H both not empty | HARNESS-ERROR, with `subject_kill: true` recorded | yes |
| declared kill exit | S not empty, H empty | KILLED; missing ids are allowed (fail-fast) and recorded as `missing_tests` | no |
| 0 | invalid, or any `failed` or `error`, or an expected id missing | INCOMPLETE, `contradictory: …` or `incomplete selection` | yes |
| 0 | valid, complete, every expected id passed or skipped | SURVIVED | no |

The table covers only exits the container's command produced. Exit 0 has its own rows. A run that
ended as ERROR (docker's 125 to 127, a client killed, a bound) or TIMEOUT is not in the table: it
stays that class, a finding, as today.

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
mutants: K/N killed; non-discriminating: M; harness errors: H; findings: F; kill exits: {1}; outcomes: unittest
```

The last field is the declared adapter, or `off` without `--outcomes`.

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
- `--max-retained-runs` (default 8) caps retained mutant-run directories, and the cap holds
  exactly (Codex r2, P2-2). A mutant may retain up to two directories: its first run and its
  confirmation. So it starts only if the count plus its reservation fits under the cap. The
  reservation is 2 with confirmations on and 1 with `--no-confirm-kills`. The reservation is
  made before the first run and released by what the mutant does not retain: a clean KILLED
  under `flagged` releases both, and a finding that is not re-run releases one. The count
  therefore never passes the cap. A cap smaller than one reservation (1 with confirmations on,
  0 in any case) is refused (exit 2).
- Either bound stops the campaign with exit 6 and `report["stopped"]` naming the bound.
- Baseline runs are not counted against the cap. A failing after baseline leaves its directory
  as well, as today's failed baseline does: it is the one directory outside the cap, and it is
  stated in the report.

**Accounting.** A confirmed kill uses two directories.
- With `--retain-runs all` and confirmations, the default 8 allows 4 killed mutants. The 5th
  mutant then does not start, and the campaign ends with exit 6 and no after baseline.
- With the default `flagged` policy, a clean KILLED retains nothing, so the cap limits only
  flagged mutants. A mutant starts only while two places are free (Codex r3, P3), so with
  confirmations on, 8 places allow at most 7 consecutive first-run findings (one directory
  each, not re-run): after the 7th, one place is left, and the 8th mutant cannot reserve two.
  Or they allow 4 mutants flagged by their confirmation (two directories each). Eight first-run
  findings fit only with `--no-confirm-kills`, where the reservation is one place.
- A forensic campaign raises `--max-retained-runs` and `--max-work-mib` together.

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
  mount. `<seq>` is the run's whole sequence number, never truncated: run 1000 is `1000.json`,
  not `100.json` (Codex #334). The file is new (`O_CREAT | O_EXCL | O_NOFOLLOW`), mode 0644 and owned by the runner. It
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

`kill_classes_test.go`, 24 top-level tests: the 22 below, TestOutcomesCopyKeepsWholeRunNumber
(added for Codex's #334 P2 on the kept copy's name; it calls keep_outcomes directly), and
TestReadIDListOpensCloseOnExec (TXE-9626; it records the flags read_id_list passes to os.open). **Behavioural red** means the test fails today because
the runner classifies or retains wrongly. **Interface red** means it fails today only because the
runner refuses a flag, or lacks a report field, that it does not have yet. Interface red is
acceptance coverage, not evidence of the current defect.

| test | red today |
| --- | --- |
| TestAbortedHarnessExitIsNotKill (143, 129, 2) | behavioural: classification (KILLED, exit 0) |
| TestFlaggedRunDirectoryIsKept | behavioural: retention (the run's directory is deleted) |
| every other test | interface |

TestOutcomesAdapterMustBeSupported was added in r5, after red run 2, and is interface red by
construction: today `--outcomes-adapter` is an unrecognized argument. Its refusal subtests are
pinned to their specific messages, so argparse's generic exit 2 does not pass them.

With the implementation, every refusal is made in argument validation, before any preflight,
seed or docker call (Codex r5, P3), and the refusal tests assert exactly that with
`noDockerCall`: the fake docker's log is absent or empty. It replaces `noDockerRun`, which
allowed inspection calls.

Red run 2 (2026-12-03, at 7bcab942, inside the installed launcher's `--diagnostic` mode with the
pinned Go 1.27.4 image) completed red: runner exit 7, command exit 1, all 21 tests failing and
none passing, the two behavioural families as stated, 19 interface red, and no compile,
environment or seed error. Evidence: `~/Projects/txe-evidence/TXE-9581/red-run3-evidence/`
(stdout sha256 `9952e8e6…`).

Red run 1 (2026-12-02, under a START that root later withdrew) corrected two claims:
- TestRetainedRunsCountAgainstWorkBound is interface red, not behavioural. Today it already
  stops with exit 6, for another reason: the first run's directory is still present when its
  confirmation is copied. It fails only on the missing `report["retained"]`.
- The refusal tests needed `noDockerRun`, because a refusal leaves no docker log.

The log is `~/Projects/txe-evidence/TXE-9581/red-run1.log` (sha256 `9b9a7d25…`).

**Execution boundary (root's ruling).** Every test runs the real, unmodified runner from this tree
against the fake docker of `mutate_test.go`. That fake docker runs each fixture's `check.sh`,
edited by the test's mutants, on the host it runs on, with no containment. Root classifies that as
executable fixture mutation. So this suite, and `mutate_test.go`'s, runs only inside the reviewed
container boundary: the installed launcher's `--diagnostic` mode, with the fake docker only, no
Docker socket inside, and a pinned Go 1.27.4 image.

**What the fixtures touch.**
- Writes: fixture commands write only under each test's `t.TempDir()`.
- Reads: they read host tools from PATH and `/dev/zero` (the size case).
- Metadata: the runner itself reads HOME and the fake caches' metadata, as it does in any run.
- Whatever runs inside the container is bounded by the container.
