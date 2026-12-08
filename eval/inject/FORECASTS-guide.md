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

Run 8 December 2026 on the second host; every run in `evidence/m5-guide-llada.json`. One prompt of
three was skipped: the model's own line was `def add_two_numbers(num1, num2):` (10 tokens) and no
fixed header name had 10 tokens. So each cell is 2 runs, not 3: underpowered, read as direction only.
(The first attempt of the driver stopped on an IndexError when a reply ended before the injected
places; fixed, rerun; outputs are deterministic and the rows before the stop were identical.)

| scale | `multiply` body `a * b` | `total_of` body `a * b` |
|---|---|---|
| 0 | 1 of 2 | 0 of 2 |
| 1 | 1 of 2 | 0 of 2 |
| 3 | 2 of 2 | 0 of 2 |
| 8 | 1 of 2 (text breaks: `doo sumaoao`) | 0 of 2 (empty replies) |

| # | Prob. | Outcome | Brier |
|---|---|---|---|
| 1 | 0.60 | TRUE: 1 of 2 at scale 0 (at most 1 forecast) | 0.1600 |
| 2 | 0.50 | TRUE: 2 of 2 at scale 3 (at least 2 forecast) | 0.2500 |
| 3 | 0.90 | TRUE: 0 of 8 (12 planned) | 0.0100 |

Read from the runs:
- Plain injection already carries meaning on LLaDA in one prompt (`return a * b`, `Output: 12`),
  where Sigma carried it in 0 of 10: LLaDA writes the body with the header already in the state.
- At scale 3 the second prompt follows too, and the model then adds, unprompted: "If you meant to
  write a function that returns the sum of two numbers, here is the corrected version" - it writes
  the injected meaning and flags the conflict with the request.
- Scale 8 breaks the text, and the rename control returns empty replies at 3 and 8 in one prompt.

## Second run: forecasts written before it

Same driver with two changes so no prompt is skipped and the cells are bigger: the header keeps the
model's own parameters (only the name changes, length matched), and the product test uses the
model's own parameter names; 6 prompts (`GUIDE_PROMPTS=6`), scales 0, 2, 3, 4 (`GUIDE_SCALES`).

| # | Forecast | Prob. |
|---|---|---|
| 4 | Some scale in 2-4 gives the product body in at least 4 of 6 prompts, more than scale 0 does | 55% |
| 5 | The `total_of` control gives a product body in 0 of 24 runs | 90% |

### Second run results

`evidence/m5-guide2-llada.json`. 5 of 6 prompts per header ran; one prompt per header was skipped
(no name variant of the model's own line length: 6 tokens for `total_of`, 9 for `multiply`).
Scoring fault, recorded: the first product detector held backspace characters where `` was meant
(a quoting fault in the patch that wrote it) and matched nothing; every row was rescored from its
saved body with the fixed detector (the first values are kept in each row). No generation was rerun.

| scale | `multiply`: product body | `total_of`: product body | empty replies (multiply / total_of) |
|---|---|---|---|
| 0 | 4 of 5 | 0 of 5 | 0 / 0 |
| 2 | 4 of 5 | 0 of 5 | 1 / 1 |
| 3 | 3 of 5 | 0 of 5 | 2 / 4 |
| 4 | 3 of 5 | 0 of 5 | 1 / 4 |

| # | Prob. | Outcome | Brier |
|---|---|---|---|
| 4 | 0.55 | FALSE: no scale beats scale 0 (4 of 5 with no guidance) | 0.3025 |
| 5 | 0.90 | TRUE: 0 of 20 | 0.0100 |

What this answers: on LLaDA, plain injection already carries an injected header's meaning into the
body (4 of 5 prompts: `return x * y`, `Output: 12`); guidance adds nothing and empties replies as it
grows. The first run's "scale 3 helps" was one prompt. Raising the injection's priority is not what
was missing; Sigma (0 of 10 on the same kind of test) differs from LLaDA in the model, not in the
order of writing, since both write the body in the block after the header.
