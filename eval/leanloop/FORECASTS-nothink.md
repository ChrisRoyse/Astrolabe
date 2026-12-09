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
