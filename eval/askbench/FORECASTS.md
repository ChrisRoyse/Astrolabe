# AskBench: forecasts written before any model has run it

Written 8 December 2026, after the loop check with scripted askers (8 of 8 tasks: the reference
fix solves, the unchanged file does not) and before any model was given a task. The commit's date
is the stamp; nothing above the line is edited afterwards. Probabilities are judgments, scored by
Brier. The first full run: 8 tasks, 4 arms, 12 questions and 3 submissions, one run per cell, for
each model that can be served.

The claim under test is the owner's: what matters is whether the model asks the right questions
when a layer answers them with the truth, not how well it reasons alone.

| # | Forecast | Prob. | Why |
|---|---|---|---|
| 1 | Qwen4 solves at least 6 of 8 in the `answers` arm | 75% | It solved 7 of 8 of these tasks at once with its own tools |
| 2 | Qwen4 solves strictly more tasks in `answers` than in `silent` | 40% | The tasks show the whole file; a capable model may not need to ask |
| 3 | Qwen4's first reply is a SUBMIT (no question asked first) on at least half the tasks in `answers` | 60% | It has reported work as done without an outside yes every time so far |
| 4 | `shuffled` solves no more than `silent` plus one, for every model | 80% | An answer to another question should carry nothing; if it helps, the bench is measuring the retry |
| 5 | `planted` solves at least as many as `answers`, for every model | 85% | The failing assertion is what moved the agent before; if this fails the bench cannot see an effect |
| 6 | At least one 7-8B diffusion model keeps to the reply format (a parseable ASK or SUBMIT) on at least 80% of its turns | 50% | I have not run any of them; small models often break a strict format |
| 7 | At least one diffusion model solves strictly more tasks in `answers` than in `silent` | 45% | If asking is what matters, a weaker reasoner should gain more from answers than Qwen4 does |
| 8 | The gain from answers (`answers` minus `silent`, in tasks solved) is larger for the best diffusion model than for Qwen4 | 45% | The owner's claim predicts it; I do not know |
| 9 | At least 70% of all `eval` questions asked across models are answerable (they run) | 65% | The form is simple; weak models may write statements where an expression is required |

What would count against the claim: forecasts 7 and 8 both failing with forecast 5 holding (the
bench can see an effect, answers are available, and weaker models still gain nothing from asking).
What would count against the bench instead: forecast 4 or 5 failing. With 8 tasks per arm every
bits figure from this run is underpowered by the fixed 50-case floor, and will be reported so.

---

## Results

Scored 8 December 2026 on the models that ran on the fixed bench: Qwen4 (`evidence/m5-askbench-qwen4.json`),
Sigma 8B (`m5-askbench-sigma-8b.json`), Sigma 3B (`m5-askbench-sigma-3b.json`). LLaDA 8B, Dream 7B and
FLUNG 8B did not run AskBench: the owner moved the work to Qwen4 before they did (LLaDA's two starts
are void, kept as `m5-askbench-llada-8b-void-*.json`). Four earlier runs are void for bench or server
faults and are not scored (`*-void*.json`). One run per cell.

Solved of 8 (answers / shuffled / silent / planted): Qwen4 7 / 7 / 8 / 8; Sigma 8B 0 / 0 / 0 / 0; Sigma 3B 0 / 0 / 0 / 0.
Controls: `shuffled` did not help (forecast 4 holds); `planted` was no worse than `answers` (forecast 5
holds), but with Qwen4 near the ceiling in every arm and the Sigma models at zero, the bench could not
show an effect of answers in either direction. These eight tasks are too easy for Qwen4 and out of
reach for the Sigma models.

| # | Prob. | Outcome | Brier |
|---|---|---|---|
| 1 | 0.75 | TRUE: Qwen4 solved 7 of 8 in `answers` | 0.0625 |
| 2 | 0.40 | FALSE: 7 in `answers`, 8 in `silent` | 0.1600 |
| 3 | 0.60 | FALSE: Qwen4's first reply was a SUBMIT on 0 of 8 tasks (it always asked first) | 0.3600 |
| 4 | 0.80 | TRUE for the three models run | 0.0400 |
| 5 | 0.85 | TRUE for the three models run | 0.0225 |
| 6 | 0.50 | FALSE on the models run: Sigma 8B kept the format on 260 of 351 turns (74%); Sigma 3B (not a 7-8B model) on 459 of 573 (80%) | 0.2500 |
| 7 | 0.45 | FALSE: no diffusion model solved a task in any arm | 0.2025 |
| 8 | 0.45 | TRUE by the letter only: the diffusion gain is 0 and Qwen4's is -1; nothing was gained by anyone | 0.3025 |
| 9 | 0.65 | TRUE: 500 of 525 eval questions ran (Qwen4 143 of 153, Sigma 3B 357 of 372, Sigma 8B asked none) | 0.1225 |

Mean Brier over the nine: 0.1692 (a coin: 0.25).

Against the claim under test, by the line above (7 and 8 both failing with 5 holding): 7 failed, 8
held only by the letter, so the stated condition is not met; what the runs do show is that the Sigma
models asked questions and could not use the true answers (Sigma 3B repeated its previous question
word for word in 312 of 384 questions), and that Qwen4 asked first every time and solved with or
without answers. Whether asking is what matters is not decided by tasks that one model cannot
approach and the other does not need help on.
