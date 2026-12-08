# Diffusion injection, phase 3: an injected definition inside the code

Written 8 December 2026, after phase 2 was scored and before any phase 3 run. Phase 2 injected a
header at the start of the reply, where the model writes prose; the model read it as words of its
sentence and wrote its own code after it (0 of 10 carry-over). Here the injection replaces the
model's own `def` line, at the token position where the no-injection run of the same seed writes
it (block 0, position 23 or 24 in phase 2's runs). Nothing above the line is edited after the first
run. Scored by Brier below the line.

Setup (fixed): Sigma 3B, `serve_inject.py` unchanged, prompt and seeds 300-309 as phase 2, 128 new
tokens, 32 steps. Per seed, the position p of the first token that decodes to `def` in that seed's
no-injection run; the injected tokens go at p, p+1, ... in the same block, by readout forcing. A
seed whose `def` line would not fit in its block is skipped and counted as skipped.

| # | Forecast | Prob. | Why |
|---|---|---|---|
| 1 | With `def total_of(a, b):` in place of the model's `def` line, the example call after it (token 32 on) uses `total_of` in at least 7 of 10 seeds | 55% | The definition is now code the call refers back to; phase 2's zero lowers my belief |
| 2 | With `def multiply(a, b):` in its place, the text from token 32 on contains `a * b` or `a*b` in at least 5 of 10 seeds | 35% | The prompt says add; the body may still say add |
| 3 | Known-zero: the no-injection runs contain `total_of` from token 32 on in 0 of 10 seeds | 97% | As in phase 2 |
| 4 | With `total_of` injected, the code between the first fence pair parses as Python (`ast.parse`) in at least 8 of 10 seeds | 60% | Phase 1 showed the rest of a block is written as if nothing was injected; a body after a replaced header should still parse |

Outcome definitions (fixed now): F1 count of seeds where the decoded text from token 32 on contains
`total_of`; TRUE if >= 7. F2 count containing `a * b` or `a*b` from token 32 on; TRUE if >= 5. F3
the same count as F1 on the no-injection runs; TRUE if 0. F4 count of `total_of` seeds whose first
fenced code block (text between the first "```python" and the next "```") parses; a seed with no
closed fence counts as not parsing; TRUE if >= 8.

---

## Results

(not yet run)
