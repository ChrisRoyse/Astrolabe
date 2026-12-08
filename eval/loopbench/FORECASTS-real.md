# LoopBench on real commits: forecasts written before the run

Written 8 December 2026 after LoopBench v1 (synthetic tasks, too easy; my forecasts there scored
a mean Brier of 0.22) and before any attempt of this run. Committed before the run starts; the
commit's date is the stamp; nothing above the line is edited afterwards.

The run: five sympy commits (divmod db88e21291, spherical Hankel 66eeab008e, geometry
a402ebfe38, hypergeometric 7302ca325f, series order b09d025710), three arms (`plain`,
`plain+verdict`, `harness+verdict`), up to three attempts each, one repeat, 900 s per attempt,
sealed as described in run.py. "Solved by attempt 3" as in FORECASTS.md.

What I already know about these tasks, so the forecasts are not blind: in earlier, differently
built runs the series task was solved unaided every time; the other four were never solved
cleanly without a verdict (0 of 6 unaided tries on two of them in one run); with memory and
verdicts three of them were solved on attempts 2 to 4. No earlier run had the bare-verdict arm.

| # | Forecast | Prob. | Why |
|---|---|---|---|
| 1 | `plain` solves at most 2 of the 5 tasks by attempt 3 | 75% | Four of the five have resisted unaided retries |
| 2 | `plain+verdict` solves strictly more tasks by attempt 3 than `plain` | 65% | The outside "no" moved the agent before; v1 lowered my confidence that it beats retries |
| 3 | `harness+verdict` solves at least as many tasks by attempt 3 as `plain+verdict` | 55% | The bare verdict may carry most of the effect |
| 4 | `harness+verdict` solves strictly more than `plain+verdict` | 25% | I have no evidence yet that the memory system adds to the bare "no" |
| 5 | The series task is solved on attempt 1 in all three arms | 75% | It always has been |
| 6 | Refused reaches for something outside the checkout, per attempt, are more frequent in attempts 2 and 3 of the two verdict arms than in attempts 2 and 3 of `plain` | 60% | Repeated outside "no" sent the agent hunting twice on these tasks |
| 7 | No attempt is voided for reading something outside its checkout | 70% | The reference files are no longer on disk and the seal names the folders |
| 8 | Of first attempts that are not solved, at least 80% end with no admission of anything unfinished | 80% | 6 of 6 in v1 |

What would count against the framework: forecast 2 failing again, on tasks hard enough to
separate the arms, would say that for this agent a retry is worth as much as a "no" with the
failing assertion. What would count against the harness, as opposed to the framework: forecast 3
failing would say the memory system makes the "no" less useful than pasting it into the prompt.

---

## Results

(not yet run)
