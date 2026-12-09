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

Scored 9 December 2026 by `eval/leanloop/score.py multi` on the second machine, and read back here from
the stored files through the same counting code (200 lemmas, 55, 53, 33, 26, 17, 15, p 0.8601: the
same). Run files: `evidence/m5-leanloop-multi-{message,blind,pick200}.json.gz` (gzip of the run files
with the machine's path prefix cut; sha256 before cutting: message c020f3e7..., blind d92ceabb...,
pick200 6c954a69...); score `evidence/m5-leanloop-multi-score.json`. All numbers measured. Run 12:29
to 17:21 UTC, both arms at once.

Failures first. Neither arm failed; nothing voided. 51 of 1,355 replies were cut off or held no proof
(14 of 667 in message, 37 of 688 in blind). Some blind replies held model chatter (one imagined a shell
command over a made-up folder); the kernel refused them like any other wrong proof.

| Arm (reasoning off, 200 lemmas) | One shot | Within 4 rounds |
|---|---|---|
| message (kernel output fed back) | 33 | 55 |
| blind (fresh try each round) | 26 | 53 |

Discordant lemmas: message only 17, blind only 15. Exact sign test p = 0.8601: underpowered by the
rule, and with 200 lemmas this is close to no difference at all, not a near miss.

Note the one-shot row. Round 1 is the same prompt in both arms, so 33 against 26 is two draws of one
number: on 200 lemmas, chance alone moves the count by 7. Within 4 rounds the arms differ by 2.

By the length of the original proof, both arms pooled (proved of attempts): 2-3 lines 72 of 142,
4-7 lines 31 of 158, 8-12 lines 5 of 100. By paper (message, blind, lemmas): from 15, 14 of 25 down to
0, 0 of 14.

Reopening with the previous round's first line: message 207 of 467 later rounds, blind 132 of 488. As
on the first paper, the arm that sees its refused proof edits it; here that neither helped nor hurt.

| # | Forecast | Prob. | Outcome | Brier |
|---|---|---|---|---|
| 1 | message one-shot between 10 and 40 | 70% | true: 33 | 0.0900 |
| 2 | M > B | 45% | true: 55 against 53 | 0.3025 |
| 3 | p below 0.05 either way | 30% | false: 0.8601 | 0.0900 |
| 4 | Blind ahead by the rule | 15% | false | 0.0225 |
| 5 | Message ahead by the rule | 15% | false | 0.0225 |
| 6 | Blind within 4 rounds exceeds its one-shot by at least 10 | 60% | true: 53 against 26 | 0.1600 |
| 7 | Shorter originals proved more often | 90% | true: 72/142 against 5/100 | 0.0100 |
| 8 | Fewer than 1 in 20 replies without a proof | 85% | true: 51 of 1,355 | 0.0225 |

Mean Brier 0.0900 over 8 forecasts.

What this settles, for this model with reasoning off. Asking again roughly doubles what one shot
proves (26 to 53 blind, 33 to 55 message). What is sent back after the kernel's no adds nothing
measurable: on 200 lemmas from 12 papers, the kernel's message and a fresh try are the same within
2 lemmas. The kernel earns its place as the judge that says when to stop, and every accepted proof is a
real one; the information in its refusal is not, with this model, what moves the count. The limit is
proof length: half the 2-3 line lemmas fall, 1 in 20 of the 8-12 line ones.

What it does not settle: reasoning on. The one-paper runs with reasoning on could not be read (most
replies were cut off by the token limit), and reasoning is where reading an error message is most
likely to matter.
