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
