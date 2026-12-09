# LeanLoop without reasoning: forecasts written before any lemma is put to the model this way

Written 9 December 2026, after the arms run was scored (`FORECASTS-arms.md`). Seen: those results, and
one reply with reasoning off to a toy statement that is not a paper lemma (`n + 0 = n`: 45 tokens, a
proof in a code block, no reasoning text). Nothing above the line is edited afterwards.

Why this run. In the arms run 156 of 246 replies were cut off by the 8,000 token limit while the model
was still reasoning, so in most rounds the kernel never saw a proof and its message could not act. All
three arms came out within the noise (message 9, blind 9, verdict 8 of 26). Raising the limit far
enough would cost up to about 8 minutes a reply. Here the reasoning is switched off instead
(`LEAN_THINK=off`, the chat template's `enable_thinking: false`), so nearly every reply holds a proof
and every round is a kernel test. The cost: the model proves with less thought, so the counts are not
comparable with the arms run as a measure of ability, only as a test of the loop.

Everything else as in the arms run: the same 26 lemmas (`evidence/m5-leanloop-arms-pick26.json`,
controls 26 of 26 and 26 of 26), Qwen4-35B-A3B on the second machine, temperature 0.6, at most 4
rounds, `LEAN_MAXTOK` 4000, the same three arms (`message`, `verdict`, `blind`), the same rule: a
difference between arms is read only if it is larger than the largest gap between the three one-shot
counts (the noise); otherwise underpowered.

M, V, B = lemmas accepted within 4 rounds in `message`, `verdict`, `blind`, reasoning off.

| # | Forecast | Prob. |
|---|---|---|
| 1 | Fewer than 1 reply in 20, over all three arms, is cut off or holds no proof | 85% |
| 2 | `message` one-shot is at most 7 of 26 (the count with reasoning on) | 70% |
| 3 | M > B | 55% |
| 4 | M - B is larger than the noise | 30% |
| 5 | M > V | 55% |
| 6 | B is strictly more than blind's own one-shot count | 70% |
| 7 | M is at least 9 (the count with reasoning on) | 35% |
| 8 | At least 11 lemmas are proved by some arm (as many as with reasoning on) | 35% |

Counts against the idea that the kernel's message is what helps the loop: with nearly every round a
kernel test, M no larger than B. Limits: one paper, 26 short lemmas, one run per arm; reasoning off is
a different and weaker prover than the one in the arms run.

---

## Results

Scored 9 December 2026 by `eval/leanloop/score.py nothink`, which reads the three run files back
(`evidence/m5-leanloop-nothink-{message,blind,verdict}.json`, sha256 96e68c2d..., 02599ec5...,
ab615730...; score in `evidence/m5-leanloop-nothink-score.json`). All numbers measured, one run per
arm, 26 lemmas, 08:39 to 09:39 UTC. Controls as for the arms run (same pick file).

Failures first. None of the runs failed or was voided. 8 of 282 replies were cut off or held no proof,
so this time the kernel judged nearly every round, as intended. With reasoning off the model is a much
weaker prover: 2 of 26 at one shot in `message`, against 7 of 26 with reasoning on.

| Arm | One shot | Within 4 rounds |
|---|---|---|
| message (kernel output fed back) | 2 of 26 | 3 of 26 |
| verdict (only "refused") | 3 of 26 | 3 of 26 |
| blind (fresh try each round) | 2 of 26 | 6 of 26 |

Noise (largest gap between the one-shot counts): 1. By the rule fixed above, blind is ahead of both
message and verdict (B - M = 3 and B - V = 3, both larger than 1); message against verdict is
underpowered.

How strong that is, said plainly. The rule was written before the run, and blind passes it. But the
counts are small: blind proved 4 lemmas message did not, message proved 1 blind did not. On those 5
discordant lemmas an exact two-sided sign test gives p = 0.375, nowhere near conventional strength.
Read it as: the run gives no sign that feeding the kernel's output back helps, and a weak sign that it
hurts.

A measured difference that fits the weak sign: later rounds opened with the same first line as the
round before in 28 of 71 (message) and 39 of 69 (verdict) later rounds, against 12 of 64 in blind. The
arms that keep the refused proof in view mostly edit it; blind draws a new one. This is consistent with
the model anchoring on its refused attempt, not shown to cause the gap.

| # | Forecast | Prob. | Outcome | Brier |
|---|---|---|---|---|
| 1 | Fewer than 1 in 20 replies cut off or without proof | 85% | true: 8 of 282 | 0.0225 |
| 2 | `message` one-shot at most 7 | 70% | true: 2 | 0.0900 |
| 3 | M > B | 55% | false: 3 against 6 | 0.3025 |
| 4 | M - B larger than the noise | 30% | false | 0.0900 |
| 5 | M > V | 55% | false: 3 and 3 | 0.3025 |
| 6 | B more than blind's own one-shot | 70% | true: 6 against 2 | 0.0900 |
| 7 | M at least 9 | 35% | false: 3 | 0.1225 |
| 8 | At least 11 lemmas proved by some arm | 35% | false: 7 | 0.1225 |

Mean Brier 0.1428 over 8 forecasts.

Across the two runs (reasoning on in `FORECASTS-arms.md`, off here), feeding the kernel's message back
has not beaten fresh tries once: 9 against 9 with reasoning on, 3 against 6 with it off. The kernel's
yes is still the right stopping rule (every accepted proof is a real proof); what to send back after
its no is the open question. The next test this points at: fresh tries that are shown the kernel's
message for the refused proof but not the proof itself, so the information arrives without the
anchor.
