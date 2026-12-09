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
