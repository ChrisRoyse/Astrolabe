# Truth injection over eight tasks: forecasts before the run

Written 8 December 2026 before any run. Nothing above the line is edited afterwards.

The one-task test (`FORECASTS-truth.md`) had one sample per cell. Here: Dream 7B, the eight
AskBench tasks, one reply each (the whole fixed file), 512 steps, 768 tokens, seed 1
(`eval/inject/truth8_run.py`). The fact is produced by execution, not written by hand: the hidden
tests are run on the unchanged code and the first failing assertion (source line and pytest's
explanation) is the fact. Measure: hidden tests passed, summed over the eight tasks; a file that
does not import passes 0.

| # | Forecast | Prob. |
|---|---|---|
| 1 | `code_in_canvas` (positive control) passes more hidden tests in total than `none` | 80% |
| 2 | `fact_in_prompt` passes more hidden tests in total than `none` | 60% |
| 3 | `fact_in_canvas` passes more hidden tests in total than `fact_in_prompt` | 35% |
| 4 | Some cell fully solves at least 2 of the 8 tasks | 40% |

If forecast 1 fails, the run cannot show an effect and 2-3 are not read.

---

## Results

(not yet run)
