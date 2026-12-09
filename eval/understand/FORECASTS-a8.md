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
