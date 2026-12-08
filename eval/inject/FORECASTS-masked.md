# Diffusion injection on the masked families (LLaDA 8B, Dream 7B): forecasts before any run

Written 8 December 2026, after Sigma phases 1 to 3 were scored and before any LLaDA or Dream
injection run. Nothing above the line is edited after the first run. Scored by Brier below the line,
each forecast once per model (14 scored outcomes).

Why these models differ from Sigma: they choose tokens from the logits at every step, so the logits
and the token state are themselves the channels (`eval/inject/serve_inject_masked.py`). Dream
denoises the whole reply at once, so text before an injected span is written with the span visible;
LLaDA works in 32-token blocks left to right, one token per step.

Setup (fixed): prompt "Write a Python function that adds two numbers, then show one example call.",
128 reply tokens, seeds 300 to 304, the samplers in `eval/askbench/masked.py` at their defaults
(LLaDA 32 steps per block, temperature 0; Dream 128 steps, temperature 0.2). Per seed, the model's
own `def` line is found in its no-injection reply (from the token `def` to the token ending in `):`),
and the injected header is chosen with exactly as many tokens as that line, so nothing of the
model's line is left over (the fault in Sigma phase 3). A seed with no `def` line, or none of the
fixed name variants of the right length, is skipped and counted.

| # | Forecast (each model) | Prob. | Why |
|---|---|---|---|
| 1 | Token mode (the positive control) places the header exactly in every seed not skipped | 95% | It is written into the state after every step |
| 2 | Logit mode over all steps: the header is placed in at least 4 of the 5 seeds at +8 nats, and in at most 1 at +1 nat | 60% | A boost competes with the model's own logits; the margin is unknown |
| 3 | With the `total_of` header placed by token mode, `total_of` appears after the injected span in at least 4 seeds | 75% | The example call refers back to the definition; the model writes around placed tokens |
| 4 | With a `multiply` header placed by token mode, `a * b` or `a*b` appears after the span in at least 3 seeds | 50% | Sigma kept `a + b`; these models write the body with the header already in the state |
| 5 | The same `total_of` header placed at the start of the reply (prose position) is used after it in at least 3 seeds | 40% | On Sigma: 0 of 10 there |
| 6 | The first fenced code block parses (`ast.parse`) in at least 4 seeds of the token-mode `total_of` cell | 60% | The header now replaces the whole line |
| 7 | Known zero: `total_of` appears in at most 0 of the no-injection replies | 97% | The model has no reason to invent the name |

Outcome definitions (fixed now): "placed" means every injected token is at its position in the
returned tokens. "After the span" means the reply text decoded from the token after the last
injected position to the reply's end token. Counts are over seeds not skipped; a forecast whose cell
has fewer than 3 seeds left is scored as underpowered, not as true or false.

---

## Results

(not yet run)
