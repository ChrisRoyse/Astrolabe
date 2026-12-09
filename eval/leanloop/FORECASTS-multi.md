# LeanLoop on 12 more papers: forecasts written before any model sees these lemmas

Written 9 December 2026. Seen: the four runs on arXiv 2407.14091 (`FORECASTS*.md` in this folder) and
the controls on the new lemmas below. No model has been given any of them. Nothing above the line is
edited afterwards.

Why this run. On one paper, every arm (message, verdict, blind, hint) landed within the spread of
blind against itself (6 and 4 of 26 with reasoning off). 26 lemmas cannot tell arms apart by 2 or 3.
This run uses 200 lemmas from 12 other papers and a paired test, so a real difference of the size seen
so far can show.

Papers: all 4,100 papers of `google-deepmind/formal-papers-2024` use Lean v4.36.0 and PaperLib
v4.36.0. The papers were ordered by the sha256 of their arXiv id and the first 12 taken: 2404.16900,
2404.11639, 2405.17819, 2404.04451, 2405.09500, 2405.07297, 2410.02819, 2404.18517, 2408.09387,
2411.17985, 2411.19152, 2404.13371. All 12 built in one project sharing the built packages.

Lemmas: the pick rule of `run.py` (tactic proofs of 2 to 12 lines, taken in turn across files) found
1,549 candidates; it stopped at its cap of 1,000, and both controls held on all 1,000 (original proof
accepted, empty proof refused). This run takes every 5th of those 1,000 in pick order: 200 lemmas, from
all 12 papers (6 to 31 each); original proofs of 2-3 lines: 71, 4-7 lines: 79, 8-12 lines: 50.
`pick200.json` sha256 6c954a69...

Run: reasoning off (`LEAN_THINK=off`), `LEAN_MAXTOK` 4000, at most 4 rounds, temperature 0.6,
Qwen4-35B-A3B on the second machine. Two arms on the same 200 lemmas, run at the same time so drift
falls on both alike: `message` (`run.py solve`, the kernel's output fed back) and `blind` (`arms.py`, a
fresh try each round).

M, B = lemmas accepted within 4 rounds. Discordant lemmas: proved by one arm and not the other.

Rule fixed now: an arm is read as ahead only if an exact two-sided sign test (McNemar) on the
discordant lemmas gives p below 0.05; otherwise underpowered.

| # | Forecast | Prob. |
|---|---|---|
| 1 | `message` one-shot is between 10 and 40 of 200 | 70% |
| 2 | M > B | 45% |
| 3 | The test gives p below 0.05, either way | 30% |
| 4 | Blind ahead by the rule | 15% |
| 5 | Message ahead by the rule | 15% |
| 6 | Blind within 4 rounds exceeds blind one-shot by at least 10 | 60% |
| 7 | Pooling both arms, the share proved is higher for 2-3 line originals than for 8-12 line ones | 90% |
| 8 | Fewer than 1 in 20 replies, over both arms, cut off or without a proof | 85% |

Counts against "feeding the kernel's output back helps": blind ahead by the rule, or M no larger than
B. Limits: reasoning off is a weaker prover than the one the loop would really run with; one draw per
arm; the 12 papers may be in the model's training data.

---

## Results
