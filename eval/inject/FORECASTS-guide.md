# Injection guidance, minimal test: forecasts before the run

Written 8 December 2026 before any guided run. Nothing above the line is edited afterwards.

Question: when a header `def multiply...(a, b):` is placed over the model's own `def` line (token
mode, length matched), does guidance from the injection (each step: prediction without the injected
places + (1 + scale) x the difference made by them) make the body say `a * b`? LLaDA 8B, temperature
0, 3 addition prompts, 128 tokens, scales 0 / 1 / 3 / 8 (`eval/inject/guide_run.py`). Control: a
`total_of` header, which renames and does not change the meaning; its body should stay `a + b`.

| # | Forecast | Prob. |
|---|---|---|
| 1 | At scale 0 (plain injection) the `multiply` body says `a * b` in at most 1 of 3 prompts | 60% |
| 2 | At some scale above 0 the `multiply` body says `a * b` in at least 2 of 3 prompts | 50% |
| 3 | The `total_of` body says `a * b` in 0 of 12 runs (guidance alone does not invent a product) | 90% |

Counts against the idea: forecast 2 false with forecast 3 true (guidance at these scales does not
carry meaning). Counts against the method: forecast 3 false.

---

## Results

(not yet run)
