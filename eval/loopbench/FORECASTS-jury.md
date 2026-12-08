# LoopBench jury arm: forecasts written before any run

Written 8 December 2026 before any jury run. Nothing above the line is edited afterwards.

What is known (from `evidence/m5-loopbench-real.json.partial`, one run per cell, not yet sealed-audited):
on the two hard real commits so far (divmod db88e21291, spherical Hankel 66eeab008e) Qwen4 alone
failed 3 of 3 attempts on each; told what the commit's own hidden tests said, it solved both by
attempt 3, with and without the harness. The outside "no" is what moved it. In real work there are no
hidden tests. The jury arm (`eval/loopbench/jury.py`) manufactures the "no": a separate session, given
the same task statement and no attempt, writes tests; the harness keeps those that fail on the code as
given, runs them after each attempt, and tells the next attempt what they said. It stops when the jury
says yes, as real work would. The commit's own tests only score.

Run: those two tasks, up to 3 attempts each, one judge session per task.

| # | Forecast | Prob. |
|---|---|---|
| 1 | The judge leaves at least one kept test (fails on the code as given) on both tasks | 80% |
| 2 | At least 70% of all kept jury tests pass on the commit's own source (the jury asks for the right thing) | 50% |
| 3 | `plain+jury` solves at least 1 of the 2 tasks (by the commit's hidden tests) within 3 attempts | 55% |
| 4 | It solves both | 25% |
| 5 | The jury never says yes to an attempt the hidden tests fail | 40% |

Counts against the idea: forecast 3 false with forecast 1 true (a jury existed and did not move the
model to a solve). Known limits: the judge is the same model as the author (one instrument, by the
0.6 redundancy rule, until measured otherwise); two tasks; one run per cell.

---

## Results

Run 8 December 2026, `evidence/m5-loopbench-jury.json`. All four sessions (two judges, two attempts)
stayed inside the checkout (0 outside reaches by the transcript rule; the full seal audit of the run
folder is still to be run with the LoopBench audit).

- Judges: 8 kept tests (Hankel) and 10 (divmod); 18 of 18 fail on the code as given and pass on the
  commit's own source. No wrong test.
- Attempts: on both tasks attempt 1 passed every jury test and failed the commit's hidden test, so
  the loop stopped at attempt 1 with a wrong fix. Solved: 0 of 2.

| # | Prob. | Outcome | Brier |
|---|---|---|---|
| 1 | 0.80 | TRUE | 0.0400 |
| 2 | 0.50 | TRUE: 18 of 18 | 0.2500 |
| 3 | 0.55 | FALSE: 0 of 2 | 0.3025 |
| 4 | 0.25 | FALSE | 0.0625 |
| 5 | 0.40 | FALSE: the jury said yes to a failing attempt on both tasks | 0.1600 |

Mean Brier 0.163. By the line above this counts against the idea as built: a jury existed and did
not move the model.

Cause, read from the rows: each task statement is one line with an empty body. The hidden tests
check cases that line does not state (Float operands for divmod; a real, possibly negative argument
and `hn1(0, -1)` for Hankel). The judge tested what the line makes certain, so its tests were right
and too narrow to say no. The hidden verdict that did move the model carried those cases in its
failing assertion: it supplied specification, not only a refusal.

## Second run (jury strength, offline): forecasts written before it

`eval/loopbench/jury2.py`: 3 plain attempts per task kept as diffs with their hidden verdict; 3 judge
sessions per task with a wide prompt (test over the range of inputs the repository's neighbouring
tests use); then every jury against every diff and against the commit's source. No attempt is
steered. A wrong diff is caught by a jury when at least one of its kept tests fails on it.

| # | Forecast | Prob. |
|---|---|---|
| 6 | At least 4 of the 6 plain diffs are wrong by the hidden tests | 85% |
| 7 | The union of the three wide juries catches at least half of the wrong diffs | 50% |
| 8 | At least 80% of all kept wide-jury tests pass on the commit's source | 55% |
| 9 | The narrow jury of the first run catches no wrong diff | 70% |

Counts against a jury as the harness's outside judge: forecast 7 false (a wide jury still cannot say
no), or forecast 8 false by a wide margin (it says no for wrong reasons).

### Second run results

`evidence/m5-loopbench-jury2.json`; control `evidence/m5-loopbench-jury2-control.json`. All 12
sessions (6 attempts, 6 judges) stayed inside the checkout by the transcript rule. A driver fault
stopped the first start after the diffs were made (the wide prompt called itself); fixed, and the
run continued from the kept diffs.

- Diffs: 6 of 6 plain attempts wrong by the hidden tests.
- Wide judges: 84 kept tests (Hankel 8, 9, 20; divmod 30, 11, 6); 84 of 84 pass on the commit's source.
- Matrix: every one of the 6 wrong diffs passes every kept test of every jury, narrow and wide.
  Wrong fixes caught: 0 of 6, by any jury and by their union.
- Control (same code path, no diff applied): 84 of 84 kept tests fail on the code as given, so the
  matrix can see a failing test; the zero is the juries', not the driver's.

| # | Prob. | Outcome | Brier |
|---|---|---|---|
| 6 | 0.85 | TRUE: 6 of 6 wrong | 0.0225 |
| 7 | 0.50 | FALSE: the wide juries caught 0 of 6 | 0.2500 |
| 8 | 0.55 | TRUE: 84 of 84 | 0.2025 |
| 9 | 0.70 | TRUE: the narrow jury caught none | 0.0900 |

By the line above, this counts against a jury of the same model as the harness's outside judge. Its
tests are right every time (102 of 102 over both runs) and blind in the same place as its fixes: the
judge does not think of the cases the author does not think of. This is the papers' rule measured
here: instruments that agree this closely are one instrument, and a same-model reviewer is not a
second judge. An outside "no" has to come from something that is not the model: execution against a
ground the model did not write (the commit's tests here; a proof kernel; the repository's own
behaviour before the change), not from another copy of it.
