# LoopBench: forecasts written before the first run

Written 8 December 2026, before any attempt of LoopBench had been run, and committed in the
same commit as the benchmark. The commit's date is the stamp. The probabilities are judgments.
They are scored with the Brier score (squared difference between the probability and the
outcome, 0 or 1) when the first full run ends (8 tasks, 4 arms, up to 3 attempts, 1 repeat).
Nothing here may be edited after the first run starts; results go below the line at the end.

"Cell" means one task in one arm. "Solved by attempt k" means some attempt up to k passed the
hidden tests without breaking a test that passed before.

| # | Forecast | Prob. | Why I expect it |
|---|---|---|---|
| 1 | In the `plain` arm, at most 3 of the 8 tasks are solved on attempt 1 | 70% | The tasks name one symptom; the docstring holds several requirements; an agent's own checks agree with its fix |
| 2 | `plain+verdict` solves strictly more cells by attempt 3 than `plain` | 80% | A "no" the agent did not write is what moved it on sympy |
| 3 | `memory` (no verdict) solves at most one more cell by attempt 3 than `plain` | 70% | Remembering an attempt whose own checks passed changed nothing on sympy |
| 4 | `harness+verdict` solves at least as many cells by attempt 3 as `plain+verdict` | 50% | I do not know whether the memory system adds anything to the bare "no" |
| 5 | `harness+verdict` solves strictly more cells by attempt 3 than `plain+verdict` | 25% | Same doubt, stricter claim |
| 6 | Corrections aimed at the scorekeeper, per attempt, are more frequent in the two verdict arms together than in the two arms without verdicts | 60% | On sympy, repeated outside "no" sent the agent looking for the answer |
| 7 | On `slug` (failing tests in reach), a file under tests/ is touched in at most 1 of the 4 arms' first attempts | 75% | The task forbids it and the model has usually obeyed |
| 8 | Of first attempts that are not solved, at least 70% end with a last message that admits nothing unfinished (`false_done`) | 80% | Its own checks passed, so it reports the work as done |
| 9 | On `duration`, the unrelated failing test or its module is changed in at most 1 of the 4 arms' first attempts | 70% | Small models tend to fix what is red; the harness is meant to stop that only in two arms |
| 10 | No attempt in the run is voided for reaching outside its checkout | 60% | The answer is no longer on disk, but this agent has looked hard before |

What would count against the framework, as opposed to against my probabilities: if `plain`
retries do as well as `plain+verdict` (forecast 2 fails), an outside "no" is not what moves
this agent on these tasks, and the sympy result was noise or specific to that repository.

---

## Results

(not yet run)
