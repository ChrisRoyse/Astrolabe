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

(not yet run)
