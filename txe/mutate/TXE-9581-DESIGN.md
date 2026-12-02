# TXE-9581 design: non-discriminating kills and retained evidence

Status: design for review. Nothing here is implemented, activated or pinned.

## The problem, from the evidence

Campaign B r6.6 (lane C) printed `27/27 killed; findings: 0` and exited 0. B26 was "killed" by an
ERROR in a harness test (`HarnessReap`), not by a test of its property, and the work directory
holding the forensic state was deleted on exit 0. Campaign A r6 did the same with a flake. The
runner sees one fact per run, the exit status, and `run()` maps every status other than 0 and
docker's 125 to 127 to `KILLED` (`mutate-sandboxed.py`, the `outcome = ... "KILLED"` line).
Lane D r6.8 adds that exits 143 (SIGTERM), 129 (SIGHUP) and 2 (an aborted harness) are KILLED
too.

The runner cannot know from a status which test failed or whether the failure was the harness.
It must not guess by parsing framework output. It has two declared sources instead.

## Classification rule

Each mutant run that is not ERROR or TIMEOUT gets one class: `KILLED` (a discriminating kill),
`NON-DISCRIMINATING`, or `SURVIVED`. Steps, in order:

1. **Exit 0** is SURVIVED, as now.
2. **An exit outside the declared kill exits is NON-DISCRIMINATING.** `--kill-exit N`
   (repeatable) declares them; the default is `{1}`, which is the "tests failed" status of
   `go test`, pytest, unittest and vitest. Exits 2 (pytest interrupted, a usage error, a shell
   syntax error), 128+N (a signal: 129, 130, 137, 143) and any other status are not kills unless
   a campaign declares them. This covers lane D's 143/129/2 fact with no `--outcomes`.
3. **Without `--outcomes`**, a declared kill exit is KILLED, as today. The summary says that
   kills were classified by exit status only.
4. **With `--outcomes` (opt-in structured test outcomes):** the runner gives the container
   `MUTATE_OUTCOMES=/work/outcomes.json`, and the command writes

   ```json
   {"version": 1, "tests": [{"id": "pkg.Class.test_name", "outcome": "passed|failed|error|skipped", "harness": false}]}
   ```

   `harness` is optional: the campaign's harness sets it on an entry it reports for an exception
   raised from harness code (a fixture, a reaper, an injector), which need not be a test.
   `--harness-tests FILE` declares, as a JSON list, the test ids the mutant's subject does not
   reach: exact ids, or prefixes written with one trailing `*` (`"suite.HarnessReap.*"`). A test
   is a **harness test** when its id matches that list or its entry has `"harness": true`.
   Then, for a declared kill exit:
   - outcomes missing, unreadable, not the schema, or over the bound: NON-DISCRIMINATING
     (`no structured outcomes`). A harness killed mid-run writes none or a torn file.
   - S = the non-harness tests with `failed` or `error`. H = the harness tests with `failed` or
     `error`.
   - S empty: NON-DISCRIMINATING (`harness error only` when H is not empty, else
     `no failing test`).
   - S not empty: KILLED. `error` counts like `failed`: a mutant that makes its subject raise is
     a real kill (root's "not a blanket any ERROR means failure"). If H is not empty too, the
     result carries `harness_errors` (step 6).

   For exit 0, the outcomes are still read; a harness test with `failed` or `error` is recorded
   as `harness_errors` on the SURVIVED or PASSED result.
5. **The baseline must write valid outcomes** when `--outcomes` is given, or the campaign stops
   with exit 4 (`the baseline wrote no structured outcomes`): a campaign whose harness does not
   report is found before any mutant runs, not 27 times.
6. **Confirmation.** A KILLED mutant runs again (as now). KILLED again: KILLED. SURVIVED again:
   UNREPEATED-KILL (as now). NON-DISCRIMINATING again: NON-DISCRIMINATING, since the second run
   did not show a discriminating kill. A NON-DISCRIMINATING first run is not re-run: it is
   already a finding.

**Findings and exit.** A NON-DISCRIMINATING mutant is a finding, as an UNREPEATED-KILL is, so the
campaign exits 5. A harness error beside a real kill (KILLED with `harness_errors`), or on a
SURVIVED or PASSED run, is not a finding: the exit stays as it was, 0 included, and the
evidence is retained (below). The summary line becomes

```
mutants: 26/27 killed; non-discriminating: 1; harness errors: 1; findings: 1
```

and it never prints `findings: 0` with a non-discriminating mutant, because each one is a
finding. Each result in the report gains `class_reason`, `subject_failures` and
`harness_errors` (test ids, at most 50 each, with the count) and `outcomes` (the path of the
copy kept outside the mount).

**Reading the file safely.** It is written by sandboxed code, so it is read only after the
container is confirmed stopped (`assert_stopped`, as for the warm cache), through `plain_target`
(no link on the path), opened `O_NOFOLLOW`, regular, at most 4 MiB, at most 100000 entries, ids
of at most 512 characters. It is copied to `<work>/outcomes/<seq>.json`, outside every mount, so
it outlives the run's directory. A forged file can do no more than the forged exit status it
could already produce.

## Retention rule

- **A flagged run keeps its directory.** A run whose result is NON-DISCRIMINATING, or carries
  `harness_errors`, is not discarded after its result is recorded (today `discard()` removes
  every run's directory at once). Its log and outcomes copy stay as well.
- **A campaign with a retained run keeps its work directory, whatever its exit, 0 included.**
  `report["retained"]` lists each one: `{name, dir, log, outcomes, reason}`. stderr names each
  (`retained: B26 (again): <dir>`), followed by the existing `work directory kept: <path>`.
- **Bounded, and evidence is never deleted to stay inside the bound.** Retained directories
  count against the existing `--max-work-mib` and `--min-free-mib`, checked before every copy;
  `--max-retained-runs` (default 8) caps the count: once that many runs are retained, no further
  run starts. Either bound stops the campaign (exit 6, `report["stopped"]` naming the bound)
  with every retained directory in place. The bound stops the campaign; it never trims evidence.
- **Opt-in wider policy:** `--retain-runs flagged` (the default) or `all` (every mutant run, for
  a forensic campaign), under the same bounds. There is no mode that drops a flagged run.

## Not changed

Diagnostic mode, the baseline's own pass/fail rule apart from step 5, ERROR and TIMEOUT, the exit
codes' meanings, and the launcher and its pin. Activation for lane C means a campaign adopts
`--outcomes` and `--harness-tests` after a reviewed pin bump, in a separate change.

## Decisions for root

1. The default kill exits `{1}` turn today's exit-2 and signal "kills" into findings for every
   campaign, including Go ones. The alternative is to keep every status a kill unless
   `--outcomes` is on; that would leave the 143/129/2 case open by default. Recommended: `{1}`.
2. Retention of flagged runs is on by default (Done means requires it even on exit 0); only the
   wider `all` policy is opt-in.
3. `--outcomes` stays opt-in. Lane C's B26 is caught only once the campaign writes outcomes and
   declares `HarnessReap` as a harness test; step 2 alone does not catch an exit-1 harness error.

## Red tests

`kill_classes_test.go`, against main's runner. Each fails today: the signal and exit-2 test on
the behaviour itself (the runner says KILLED and exits 0); the others also because the runner
refuses the new flags.
