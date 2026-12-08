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

Run 8 December 2026, `evidence/m5-truth-dream.json` (Dream at its defaults here: 512 tokens in
256 steps, two tokens per step). Faults first:
- Scoring fault: a fix that does not import fails in pytest as one collection error, and the first
  scoring counted that as 1 failure of 8 (so two cells read 7 of 8). Fixed; every row rescored from
  its saved text; the first values are kept per row. No generation was rerun.
- The five seeds gave one distinct text per cell: each cell is one sample, not five.

| cell | hidden tests passed | the code |
|---|---|---|
| none | 3 of 8 | keeps `round(cents / n)` (the bug); adds type and value checks |
| hint_in_prompt | 0 of 8 | the divmod method, but the file does not parse (a string broken across lines; `[q] [1] * r`) |
| hint_in_canvas | 7 of 8 | correct divmod fix with the negative case; misses only rejecting `bool` |
| code_in_canvas | 0 of 8 | the divmod method, but does not parse (`TypeError(centsents must be an integer)`) |

| # | Prob. | Outcome | Brier |
|---|---|---|---|
| 1 | 0.80 | FALSE: 0 vs 15 passed (the positive control did not parse) | 0.6400 |
| 2 | 0.45 | not read: forecast 1 failed, so by the rule above the run cannot show an effect | - |
| 3 | 0.25 | FALSE: no reply passed all 8 | 0.0625 |

All three cells given the method wrote it; two of the three wrote it into code that does not parse,
with the slips of parallel decoding (doubled and dropped pieces). The one valid fix came from the
fact in the canvas, but one sample per cell cannot separate that from the slips. Next: the same
cells at one token per step (512 steps), so the slips are not what is measured.

## Second run (512 steps): forecasts written before it

| # | Forecast | Prob. |
|---|---|---|
| 4 | At 512 steps, `code_in_canvas` passes more hidden tests than `none` | 75% |
| 5 | At 512 steps, `hint_in_canvas` passes more hidden tests than `hint_in_prompt` | 40% |

### Second run results

`evidence/m5-truth-dream-512.json`, 512 steps (one token per step), seeds 1-3, scored with the fixed
scorer. Again one distinct text per cell (each cell is one sample).

| cell | hidden passed | the code |
|---|---|---|
| none | 3 of 8 | keeps the bug |
| hint_in_prompt | 7 of 8 | exact divmod fix with the negative case; misses only rejecting `bool` |
| hint_in_canvas | 3 of 8 | takes the method but slips on the last line: `[q + 1] * r + [q] * n` |
| code_in_canvas | 7 of 8 | as hint_in_prompt |

| # | Prob. | Outcome | Brier |
|---|---|---|---|
| 4 | 0.75 | TRUE: 7 vs 3 (the positive control works at one token per step) | 0.0625 |
| 5 | 0.40 | FALSE: 3 in the canvas vs 7 in the prompt | 0.1600 |

What the two runs answer, on one task and one sample per cell: a true method hint helps Dream (3 to
7 of 8) when it is in the prompt; written into the reply as a comment, it was taken up but not
carried through exactly. Run 1's "canvas wins" was a two-tokens-per-step slip in the other cells.
Writing the fix's own code into the reply works as well as the prompt does (7 of 8), so the canvas
is a working channel for code; it is not shown here to be a better channel for a fact than the
prompt. Seeds do not vary Dream's output at temperature 0.2 here, so more samples need more tasks
or prompts, not more seeds.
