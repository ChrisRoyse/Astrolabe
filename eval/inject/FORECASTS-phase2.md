# Diffusion injection, phase 2: does a later block build on an injected block?

Written 8 December 2026, after phase 1 was scored (see `FORECASTS.md`) and before any phase 2 run.
Phase 1 found that injected tokens replace words in place and the rest of their own block ignores
them. Committed blocks enter the KV cache and condition every later block, so the open question is
whether the blocks generated after an injected block build on what was injected. Nothing above the
line is edited after the first run. Scored by Brier below the line.

Setup (fixed): Sigma 3B, `eval/inject/serve_inject.py` unchanged, 32 steps, 32-token blocks,
128 new tokens (4 blocks), seeds 300 to 309. Injection goes into block 0 only, at positions 0 to
k-1 (the start of the reply), by readout forcing (`readout`, weight 1.0, step 32) unless stated.
Prompt A: "Write a Python function that adds two numbers, then show one example call."

| # | Forecast | Prob. | Why |
|---|---|---|---|
| 1 | Name carry-over: with `def total_of(x, y):` injected, the name `total_of` appears in blocks 1-3 (token position 32 or later) in at least 7 of 10 seeds | 70% | An example call after a definition repeats the defined name; the cache holds the definition |
| 2 | Known-zero: without injection, `total_of` appears in blocks 1-3 in 0 of the 10 seeds | 97% | The model has no reason to invent that name |
| 3 | Meaning carry-over: with `def multiply(a, b):` injected into prompt A, blocks 1-3 contain `a * b` in at least 5 of 10 seeds | 45% | The prompt says add; the injected header says multiply; which one the later blocks follow is unknown |
| 4 | State channel: the same `total_of` injection by state steering (weight 0.9, steps 24-31) gives a carry-over count within 1 of forecast 1's count | 70% | In phase 1, steering at 0.9 gave the same tokens as readout forcing |

Outcome definitions (fixed now):
- F1: count of seeds whose returned tokens from position 32 on decode to text containing `total_of`; TRUE if at least 7.
- F2: the same count on the no-injection runs; TRUE if 0.
- F3: count of seeds whose text decoded from position 32 on contains `a * b` (or `a*b`); TRUE if at least 5. The no-injection runs are reported beside it.
- F4: the state-channel count from the F1 rule; TRUE if it differs from F1's count by at most 1.

What would count against cache-channel control: forecast 1 failing with forecast 2 holding (the
injected definition is in the cache and later blocks still do not use it).

---

## Results

(not yet run)
