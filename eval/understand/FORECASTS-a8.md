# Does the model use the `as` line? (#1183 phase 4): forecasts written before the run

Written 9 December 2026, before any scored task ran. Nothing above the line is edited afterwards.

**Seen at the time of writing:**
- one discarded timing task on qual-flask (a dev repository, not in this run): 8 tool calls per arm, no correction, 2 `as` lines seen in the on arm;
- the off switch checked on real packets: the a8f34a4 binary ignores `ASTROLABE_AS=off`; this build drops the `as` and `alt` lines and leaves every item line the same.

**Run (`a8_as.py`).**
- Model: Qwen4 (`qwen4-35b-a3b`, local, temperature 0).
- Tasks: 40 tasks each on qual-tokio, qual-requests and qual-click (120 tasks), seed 20261209, drawn by the A8 rule (real fix or feature commits after the cut; truth = the non-test code files changed).
- Arms: `on` (the line as built) and `off` (`ASTROLABE_AS=off`), same server build and same manifest.
- Budget: at most 8 tool calls per task, then submit up to 3 files.
- Pins: misread rows an arm-run keeps are removed after it, so every run starts from the same pins.
- Model server: the owner stopped the Pi coding agent for this run, so the server had no other client.

**Measures.**
- Solved: a submitted file is a truth file.
- Correction: a call that passes `mean` or `corrects`.
- Right correction: its packet's items name a truth file.
- Improved correction: it was right, and the call it corrects (same `u:` id) was not.

**Rule for reading a difference between arms.** An exact sign test on the tasks the arms disagree
on. A difference is a difference only at p < 0.05; otherwise the verdict is underpowered, whichever
way it points. Shares are read against their threshold with Clopper-Pearson 95% intervals, as in
`FORECASTS.md`.

| # | Forecast | Prob. |
|---|---|---|
| 1 | The model passes `mean` or `corrects` in at least 1 on-arm task in 10 | 25% |
| 2 | At least half of the on-arm corrections are right (underpowered under 10 corrections) | 50% |
| 3 | On solves at least as many tasks as off (point count) | 55% |
| 4 | On and off differ in solved tasks at p < 0.05 | 10% |
| 5 | Tokens per solved task, on <= off | 45% |
| 6 | The off arm passes `mean` or `corrects` at least once (the manifest offers them) | 20% |
| 7 | At least 20% of on-arm tool calls carry an `as` line | 60% |

**What counts against the line being used:**
- forecast 1 false: the model does not act on the line;
- or forecast 2 false with at least 10 corrections: it acts, but wrongly.

**What counts against its cost:**
- forecast 5 false, with on solving no more tasks than off.

**Limits:**
- one model, one run per task;
- locating, not editing;
- the manifest describes the lines in both arms, so the off arm is told about lines it never sees;
- 120 tasks cannot show a small difference in solved rate.

---

## Results (9 December 2026, appended after the run)

**Run.**
- Run file: `evidence/understand-a8.json`, sha256 `d7698014…4ab615`.
- 240 runs (120 tasks × 2 arms).
- Binary: c0ec3f8.
- The endpoint failed twice with HTTP 500 (once per arm), and one off-arm run submitted no answer. All three count as unsolved.
- No pin was kept, so none was dropped.

**Verdicts.** The table is printed by `a8_as.py report` from the stored run file. Totals: 3 met, 2 missed, 2 underpowered.

| # | Measured | Verdict |
|---|---|---|
| 1 | tasks with a correction: 0/120, 95% [0.000, 0.030] | missed |
| 2 | right corrections: 0/0 | underpowered |
| 3 | solved: on 100, off 97 of 120 | met |
| 4 | sign test: on only 6, off only 3, p 0.5078 | missed |
| 5 | tokens per solved: on 38960.7, off 40936.1; paired tokens per task on - off -622.725, 95% [-1883.075, 639.1417] | underpowered |
| 6 | off-arm calls passing mean or corrects: 2 (status error code bad_args; status error code bad_args) | met |
| 7 | on-arm calls with an `as` line: 212/866, 95% [0.216, 0.275] | met |

**What this says.**
- **The model did not act on the line.** Forecast 1 is false, which is the stated outcome against the line being used. Qwen4 saw 212 `as` lines in 866 calls (202 of them `unmeasured`) and never passed `mean` or `corrects`. No on-arm packet carried an `alt` line, so the model was never handed a ready alternative.
- **No measurable effect.** Solved 100 vs 97 is inside the noise (6 tasks only on, 3 only off, p 0.51). Tokens per task differ by -623, with a 95% interval across zero. The line neither helped nor cost anything this run could see.
- **Only the off arm used `mean`, and wrongly.** The model passed prose ("definition of is_urllib3_1 flag in compat module") as `mean`, and both calls were refused `bad_args`. Without an `as` line to copy from, the argument's name invites a guess. That is a defect of the manifest: `mean` has no description.
- **What would have to change** for a model to use the line, none of it tested here:
  - an `alt` line on the misreads the bank found;
  - a description for `mean`;
  - a model that reads the grade. Phase 2 shows the grade carries the signal: 17.4% of the uncertainty about right/misread.
