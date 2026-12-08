# Truth injection, minimal test: forecasts before the run

Written 8 December 2026 before any run. Nothing above the line is edited afterwards.

Question: does a true fact written into the reply a masked diffusion model is denoising (token
mode, at the start of its code block) make its fix pass more hidden tests than the same fact in the
prompt, or no fact? Dream 7B, the AskBench `money` task, one reply (the whole file), 512 tokens,
seeds 1-5, 8 hidden tests (`eval/inject/truth_run.py`). Cells: `none`, `hint_in_prompt`,
`hint_in_canvas`, `code_in_canvas` (the two core lines of the reference fix as a comment: the
positive control). The hint: "Use q, r = divmod(cents, n); the first r parts get q + 1, the rest get q."

| # | Forecast | Prob. |
|---|---|---|
| 1 | `code_in_canvas` passes more hidden tests in total (over 5 seeds) than `none` | 80% |
| 2 | `hint_in_canvas` passes more hidden tests in total than `hint_in_prompt` | 45% |
| 3 | Some seed in some cell passes all 8 hidden tests | 25% |

The prompt never mentions the type and value checks two hidden tests require, so all 8 is a high
bar; the measure is the count passed. If forecast 1 fails, the bench cannot see a planted effect
and forecast 2 is not read.

---

## Results

(not yet run)
