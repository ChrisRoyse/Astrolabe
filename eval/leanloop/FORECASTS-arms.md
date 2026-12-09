# LeanLoop arms: forecasts written before either arm runs

Written 8 December 2026, while the first LeanLoop run (the `message` arm, 12 lemmas) was still on its
first lemma. Seen at the time of writing: that lemma refused at rounds 1, 2 and 3, round 3 taking 151
seconds (most likely stopped by the 8,000 token limit). Nothing else. Nothing above the line is edited
afterwards.

The question. The first run cannot tell "the kernel's message unlocked the proof" from "a second try
unlocked it": the model answers at temperature 0.6, so every reply is a new draw, and forecast 2 of
`FORECASTS.md` would come true from retries alone. LoopBench asked the same thing of the hidden-test
verdict. Three arms on the same lemmas, same model, same settings, same judge, at most 4 rounds each:

- `message` (`run.py solve`): after a refusal the compiler's output is fed back.
- `verdict` (`arms.py`, `LEAN_ARM=verdict`): the model is told only that Lean refused. No output.
- `blind` (`arms.py`, `LEAN_ARM=blind`): every round is a fresh one-shot. No history, nothing fed back.

Lemmas: all 26 candidates of the pick rule (tactic proofs of 2 to 12 lines in arXiv 2407.14091), each
admitted only if both controls hold (original proof accepted, empty proof refused). The first 12 are
the lemmas of the first run; its 12 `message` rows are reused and the other 14 are run the same way.

M, V, B = lemmas accepted within 4 rounds in `message`, `verdict`, `blind`.

Rule fixed now for reading a difference. Round 1 is the same condition in all three arms, so the
three one-shot counts are three draws of one number. Call their largest gap the noise. A difference
between two arms is read as a difference only if it is larger than the noise; otherwise the verdict is
underpowered, whichever way it points.

| # | Forecast | Prob. |
|---|---|---|
| 1 | M > B: the kernel's message beats the same number of blind tries | 55% |
| 2 | M >= B + 3 | 30% |
| 3 | M > V: the message beats the bare no | 55% |
| 4 | V >= B: keeping the refused attempts in view is no worse than starting fresh | 60% |
| 5 | B is strictly more than blind's own one-shot count: retries alone add lemmas | 80% |
| 6 | The noise (largest gap between the three one-shot counts) is at most 3 of 26 | 65% |
| 7 | At least 1 reply in 5, over all three arms, is cut off by the token limit | 30% |
| 8 | M - B is larger than the noise (the run can tell the arms apart at all) | 25% |

Counts against the idea that the kernel's message is what helps: forecast 1 false with B - M larger
than the noise, or M no larger than V. Limits: one paper, 26 short lemmas, one run per arm; a reply cut
off by the token limit is counted as a refusal in every arm alike, which caps all three; the paper may
be in the model's training data.

---

## Results

Scored 9 December 2026 by `eval/leanloop/score.py arms`, which reads the three run files back
(`evidence/m5-leanloop-arms-{message26,blind26,verdict26}.json`, sha256 ad54886b..., ff8f45b5...,
70722007...; score in `evidence/m5-leanloop-arms-score.json`). All numbers measured, one run per arm.

Failures and voids first.
- A first attempt at this run is void and not counted: a second agent ran a pick in the same Lean
  project at the same second, both wrote one check file, and one lemma came back with its verdicts
  swapped (original refused, empty proof accepted). The controls caught it. Since d16aba4 each run
  checks through its own file. A second attempt died at once because the model server had been
  stopped; it produced no replies. Both are kept on the second machine under `void/`.
- Controls on the counted run: 26 of 26 original proofs accepted, 26 of 26 empty proofs refused.
- 156 of 246 replies (63%) were cut off by the 8,000 token limit before a proof was written. The kernel
  saw a proof on 36 of 81 replies in `message`, 24 of 82 in `verdict`, 32 of 83 in `blind`. Most
  rounds in every arm were not a kernel test at all.
- The first 12 `message` rows are the first LeanLoop run, reused as registered; the other 14 and both
  other arms were run on 9 December.

| Arm | One shot | Within 4 rounds |
|---|---|---|
| message (kernel output fed back) | 7 of 26 | 9 of 26 |
| verdict (only "refused") | 6 of 26 | 8 of 26 |
| blind (fresh try each round) | 5 of 26 | 9 of 26 |

Noise (largest gap between the three one-shot counts): 2. Every difference between arms is at most 1,
so all three comparisons are underpowered by the rule fixed above.

| # | Forecast | Prob. | Outcome | Brier |
|---|---|---|---|---|
| 1 | M > B | 55% | false: 9 and 9 | 0.3025 |
| 2 | M >= B + 3 | 30% | false | 0.0900 |
| 3 | M > V | 55% | true: 9 against 8 (inside the noise) | 0.2025 |
| 4 | V >= B | 60% | false: 8 against 9 (inside the noise) | 0.3600 |
| 5 | B is more than blind's own one-shot | 80% | true: 9 against 5 | 0.0400 |
| 6 | Noise at most 3 of 26 | 65% | true: 2 | 0.1225 |
| 7 | At least 1 reply in 5 cut off | 30% | true: 156 of 246 | 0.4900 |
| 8 | M - B larger than the noise | 25% | false: 0 | 0.0625 |

Mean Brier 0.2087 over 8 forecasts.

What this shows. Asking again, with nothing fed back, proved as many lemmas within 4 rounds as feeding
the kernel's output back (9 and 9 of 26); retries alone added 4 lemmas over blind's one-shot count. On
these lemmas, with this token limit, the run does not show that the kernel's message helps beyond a
new draw. That is the outcome the forecasts named as counting against the idea. It is not shown that
the message does nothing: the arms differ by at most 1 against a noise of 2, and in most rounds the
kernel never saw a proof, so its message could not act. 11 of 26 lemmas were proved by at least one
arm; 15 by none.

Before the next run: the token limit, not the judge, decides most rounds. The next run caps the
model's reasoning or raises the limit, with its own forecasts written first.
