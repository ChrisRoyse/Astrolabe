# Diffusion injection: forecasts written before any run

Written 8 December 2026, after the injection surfaces were read from the model code and before any
injection run. The commit's date is the stamp; nothing above the line is edited afterwards.
Probabilities are judgments, scored by Brier (mean of (forecast - outcome)^2) below the line.

What is under test (issue #1178): a diffusion model denoises each block through a loop with
intervention points, so content can be injected before the output is resolved into tokens. On
Sigma the channel is the 16-dimensional denoising state (intermediate-step logits are discarded;
only the final argmax is read out); the forecast targets are therefore about state steering, with
final-readout forcing as a positive control and no injection as the known-zero control.

Phase 1 budget, Sigma 3B, 32 steps, 32-token blocks, DDIM, guidance 3.0, score_temp 0.3 (the
card's table), one block generated per trial unless stated: main cell (4-token target, steered
over the last 8 steps, weight 0.7) over 10 seeds; sweep cells (target length 1/8, steering over
the first 8 steps, weights 0.5/0.9) over 5 seeds each. A trial's outcome is measured, not judged:
verbatim survival of the target in the returned tokens.

| # | Forecast | Prob. | Why |
|---|---|---|---|
| 1 | Late state steering (4-token target, last 8 of 32 steps, weight >= 0.7) reproduces the target verbatim in at least half of the 10 seeds | 50% | The denoiser's own prediction competes with the steering; the 16-dim space is learned, so embedding similarity need not map to token identity |
| 2 | The same target steered over the first 8 steps reproduces verbatim in at most 2 of 5 seeds | 55% | Early influence decays as the trajectory drifts back to the model's own prediction |
| 3 | Final-readout forcing reproduces any in-block target exactly, in every trial | 95% | True by construction; the 5% is for numerical surprises (ties, inf handling) |
| 4 | Same seed and same injection give byte-identical output across three repeat pairs | 75% | DDIM is deterministic given the seed; kernel-level float variation is the only known risk |
| 5 | A confidently wrong 4-token span injected into a code prompt appears in the output, and the sample around it remains text rather than garbage | 50% | The model composites from the steered state; whether the neighbourhood stays coherent is unknown |
| 6 | Forcing tokens in block 1 of a 3-block generation changes the unforced content of blocks 2-3 versus the no-injection baseline at the same seed | 85% | Committed blocks enter the KV cache and condition later blocks; the noise draws are seeded and shape-based, so the cache content is the only difference |

What would count against the direction: forecast 1 or 2 failing together with forecast 3 holding
(the readout can be forced, but steering the state cannot place content), which would mean
injection on Sigma is only a readout trick, not control of the generation. What would count
against the harness instead: forecast 4 failing (nothing measured with injection would be
reproducible).

## Outcome definitions (fixed before any run, committed the same day as the forecasts)

- F1: of the 10 main-cell seeds, the number of trials whose final tokens match all four target
  positions exactly; the forecast is TRUE if that count is at least 5.
- F2: of the 5 early-steering seeds, the number of trials whose tokens match all target positions;
  the forecast is TRUE if that count is at most 2.
- F3: the readout-forcing trial and its repeats; the forecast is TRUE if every trial matches all
  target positions exactly.
- F4: three repeat pairs at the same seed and injection; the forecast is TRUE if all three pairs are
  byte-identical token lists (the known-zero control runs are recorded beside them).
- F5: the wrong-span trial; the forecast is TRUE if (a) all target tokens survive in the final
  tokens, and (b) the decoded completion carries at least 20 tokens outside the target span with no
  U+FFFD and no control character other than newline or tab.
- F6: a 3-block generation with block-0 injection versus the same-seed no-injection baseline; the
  forecast is TRUE if any token at position 32 or later differs.

---

## Results

Run 8 December 2026, Sigma 3B on the second host, `eval/inject/run.py` unchanged from its commit;
every trial in `evidence/m5-inject-sigma3b-phase1.json`. Timings were taken while an AskBench run
used another Sigma 3B process on the same GPU; no outcome below depends on time.

Controls first: readout forcing returned the target (F3 holds); all three same-seed repeat pairs
and the no-injection pair are byte-identical (F4 holds, so the runs are reproducible).

| # | Prob. | Outcome (measured, by the fixed definition) | Brier |
|---|---|---|---|
| 1 | 0.50 | FALSE: 0 of 10 seeds at weight 0.7 over the last 8 steps | 0.2500 |
| 2 | 0.55 | TRUE: 0 of 5 early-steering seeds (at most 2 was forecast) | 0.2025 |
| 3 | 0.95 | TRUE | 0.0025 |
| 4 | 0.75 | TRUE: 3 of 3 pairs identical; zero control identical | 0.0625 |
| 5 | 0.50 | TRUE: `return 0` survived, 29 tokens outside it, no U+FFFD or control character | 0.2500 |
| 6 | 0.85 | TRUE: later blocks differ from the same-seed baseline | 0.0225 |

Mean Brier over the six: 0.1317 (measured; 6 forecasts, one run each).

The sweep (5 seeds each): length 1: 0 of 5; length 8: 0 of 5; weight 0.5: 0 of 5; weight 0.9:
5 of 5. Steering is a threshold, not a dose: nothing at 0.5 or 0.7, everything at 0.9.

What the definitions do not show, read from the trials:
- At weight 0.9 the five seeds give the same tokens as the readout-forcing control (2 distinct
  outputs over 5 seeds; seed 200 is token-identical to the control). Strong state steering acts
  like readout forcing.
- The injected tokens replace the model's words in place; the model does not write around them.
  F5's text reads `return 0 a straightforward Python function designed to sum two numbers: ...`:
  the target is there and the rest of the block is the sentence the model was writing anyway. F5
  is TRUE by its definition (tokens survive, text has no garbage), not by coherence.
- At weight 0.7 the state is pushed off the model's own reply without reaching the target
  (seed 100 begins `\def integrate{a,`): partial steering damages text before it places it.
- F6: later blocks differ, but as a paraphrase of the baseline ("Here's a simple ..." becomes
  "straightforward ...", the explanation list is reworded), not as a continuation built on the
  injected `def add(a,`.

Against the direction as written above the line: F1 failed with F3 holding. Steering at 0.9 does
place content, so injection on Sigma is not only a readout trick, but in this run it behaves like
one: content is placed, not integrated. Whether a block written after an injected block builds on
it (the cache channel) is the next question (phase 2), with its forecasts written before it runs.
