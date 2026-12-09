# LeanLoop with capped reasoning: forecasts written before the run

Written 9 December 2026, after `FORECASTS-multi.md` was scored. Seen: those results (reasoning off,
200 lemmas: message 55, blind 53 within 4 rounds, p 0.86), and two test replies to a toy statement
that is not a paper lemma: with `thinking_budget_tokens` 300 the model stopped reasoning at about 600
characters and wrote a proof; with no cap it ran to the 6,000 token limit and wrote none. Not seen: how
the reasoning-off runs did on any single lemma of the subset below. Nothing above the line is edited
afterwards.

Why this run. Reasoning off, the kernel's message adds nothing over a fresh try (200 lemmas). With
reasoning on and no cap, most replies never reached the kernel, so that case could not be read. A model
that reasons is where reading the kernel's error is most likely to help. Here the reasoning is on but
capped at 1,500 tokens a reply (`LEAN_THINK_BUDGET=1500`, `LEAN_MAXTOK` 4000), so it can think and
still answer.

Lemmas: every 2nd of the 200 in `FORECASTS-multi.md` (every 10th of the 1,000 picked): 100 lemmas from
all 12 papers; original proofs 2-3 lines 38, 4-7 lines 42, 8-12 lines 20. `pick100.json` sha256
8fe2b8d4... Two arms at once, at most 4 rounds, temperature 0.6, Qwen4-35B-A3B on the second machine:
`message` (kernel output fed back) and `blind` (fresh try each round). Same rule as before: an arm is
ahead only if the exact two-sided sign test on discordant lemmas gives p below 0.05.

M, B = lemmas proved within 4 rounds with capped reasoning. "Off" = the reasoning-off `message` run of
`FORECASTS-multi.md`, read on the same 100 lemmas.

| # | Forecast | Prob. |
|---|---|---|
| 1 | `message` one-shot is higher than Off's one-shot on the same lemmas | 75% |
| 2 | M > B | 50% |
| 3 | The test gives p below 0.05, either way | 25% |
| 4 | Message ahead by the rule | 15% |
| 5 | Blind ahead by the rule | 8% |
| 6 | Fewer than 1 in 20 replies cut off or without a proof | 70% |
| 7 | M is higher than Off's within-4-rounds count on the same lemmas | 75% |
| 8 | At least 5 of the 40 attempts at 8-12 line lemmas (20 lemmas, both arms) succeed | 40% |

Counts against "a reasoning model uses the kernel's message": M no larger than B. Limits: 100 lemmas
can show only a large difference between arms; one draw per arm; a cap of 1,500 tokens is one setting
of many.

---

## Results

Scored 9 December 2026 by `eval/leanloop/score.py budget` on the second machine, and read back here
from the stored files through the same counting code (100 lemmas; 38, 37, 23, 23; 8 and 7
discordant; p 1.0; reasoning off on the same lemmas 17 and 29: the same). Run files:
`evidence/m5-leanloop-budget-{message,blind,pick100}.json.gz` (path prefix cut; sha256 before cutting:
message 48d8a78b..., blind d0a5a75a..., pick100 8fe2b8d4...); score
`evidence/m5-leanloop-budget-score.json`. Both files record `think: on`, `think_budget: 1500`. All
numbers measured. Run 17:28 to 23:55 UTC, both arms at once.

Failures first. Neither arm failed; nothing voided. 21 of 627 replies were cut off or held no proof
(9 of 316 message, 12 of 311 blind): the cap did what it was for.

| Arm (reasoning capped at 1,500 tokens, 100 lemmas) | One shot | Within 4 rounds |
|---|---|---|
| message (kernel output fed back) | 23 | 38 |
| blind (fresh try each round) | 23 | 37 |
| reasoning off, message, same 100 lemmas (`FORECASTS-multi.md`) | 17 | 29 |

Message against blind: 8 against 7 discordant lemmas, exact sign test p = 1.0. Underpowered by the
rule, and as close to no difference as the counts allow.

By the length of the original proof, both arms pooled: 2-3 lines 38 of 76, 4-7 lines 28 of 84, 8-12
lines 9 of 40 (reasoning off on the 200: 5 of 100 at 8-12 lines). Reopening with the previous round's
first line: message 96 of 216, blind 47 of 211.

| # | Forecast | Prob. | Outcome | Brier |
|---|---|---|---|---|
| 1 | message one-shot above Off's on the same lemmas | 75% | true: 23 against 17 | 0.0625 |
| 2 | M > B | 50% | true: 38 against 37 | 0.2500 |
| 3 | p below 0.05 either way | 25% | false: 1.0 | 0.0625 |
| 4 | Message ahead by the rule | 15% | false | 0.0225 |
| 5 | Blind ahead by the rule | 8% | false | 0.0064 |
| 6 | Fewer than 1 in 20 replies without a proof | 70% | true: 21 of 627 | 0.0900 |
| 7 | M above Off's within-4 count on the same lemmas | 75% | true: 38 against 29 | 0.0625 |
| 8 | At least 5 of 40 attempts at 8-12 line lemmas succeed | 40% | true: 9 | 0.3600 |

Mean Brier 0.1145 over 8 forecasts.

What this adds. Reasoning, capped so every reply still reaches the kernel, raises what is proved (one
shot 17 to 23, within 4 rounds 29 to 38 on the same lemmas; reasoning off and on were run at different
times, one draw each, so this is a measured difference, not a tested one). Reasoning helps most on the
long proofs (8-12 lines: 9 of 40 here against 5 of 100 with it off). And with reasoning on, the
kernel's message still adds nothing over a fresh try: 38 against 37.

Where LeanLoop stands, all measured, Qwen4-35B-A3B on formal-papers-2024:
- The Lean kernel works as the judge: controls held on all 1,026 lemmas checked, and every accepted
  proof is a real one.
- Retrying until the kernel says yes is what pays: it roughly doubles one shot with reasoning off and
  adds about 60% with reasoning capped.
- What is fed back after a refusal has made no measurable difference in any run: 200 lemmas reasoning
  off (55 against 53), 100 lemmas reasoning capped (38 against 37), and the smaller runs before.
- Proof length is the wall; reasoning moves it a little.
