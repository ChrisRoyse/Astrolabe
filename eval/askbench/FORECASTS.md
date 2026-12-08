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

(not yet run)
