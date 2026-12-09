# LeanLoop: forecasts written before any model run

Written 8 December 2026. The controls have been run (no model); no model has seen a lemma. Nothing above
the line is edited afterwards.

The idea under test. On LoopBench the outside "no" unlocked two tasks the model failed alone, and a
jury of the same model could not replace it (0 of 6 wrong fixes caught). The Lean kernel is a judge
the model cannot capture: it accepts a proof or it does not. Source: one formalized paper from
`google-deepmind/formal-papers` (arXiv 2407.14091; proofs there are kernel-checked, its README warns
that STATEMENTS may hold mistakes, which does not matter here: the question is only whether the model
can re-prove a statement the kernel already accepted a proof of).

The run (`eval/leanloop/run.py`). 12 lemmas chosen by rule (tactic proofs of 2 to 12 lines, taken in
turn across the paper's files in file order, 26 candidates). For each: the file up to the statement,
proof removed. Qwen4-35B-A3B answers; the kernel checks; on a refusal the compiler's message is fed
back; at most 4 rounds. One shot = accepted at round 1.

Controls, measured: 12 of 12 original proofs accepted; 12 of 12 empty proofs (`skip`) refused by the
compiler with "unsolved goals". A reply holding sorry, admit, axiom or native_decide is refused
unread.

| # | Forecast | Prob. |
|---|---|---|
| 1 | One shot: at least 3 of 12 accepted | 55% |
| 2 | Within 4 rounds: strictly more accepted than at one shot | 75% |
| 3 | Within 4 rounds: at least 6 of 12 accepted | 40% |
| 4 | The loop adds at least 3 lemmas over one shot | 45% |
| 5 | No accepted proof is the original proof text, character for character (it is not recall) | 70% |

Counts against the idea: forecast 2 false (the kernel's refusals do not move the model). Limits: one
paper, 12 short lemmas, one run; the paper may be in the model's training data (forecast 5 is the only
check on that here); the model on the second machine runs the same weights with a different split
between graphics memory and RAM.

---

## Results

Scored 8 December 2026 by `eval/leanloop/score.py`, which reads the run file back
(`evidence/m5-leanloop.json`, sha256 14b874ba...; score in `evidence/m5-leanloop-score.json`; the lemmas
in `evidence/m5-leanloop-picked.json`, with the machine's path prefix cut from the file names). All
numbers measured, one run, 12 lemmas.

Failures first. 19 of the 34 replies were cut off by the 8,000 token limit while the model was still
reasoning, and 1 more ended with no proof in it: on 20 of 34 replies the kernel was never asked. The
kernel itself refused 8 proofs and accepted 6. So the run measures the token limit at least as much as
the loop. Of the 6 lemmas not proved, 1 never reached the kernel in any round, 2 reached it once in
four rounds, and none reached it more than twice.

| # | Forecast | Prob. | Outcome | Brier |
|---|---|---|---|---|
| 1 | One shot: at least 3 of 12 | 55% | true: 4 of 12 | 0.2025 |
| 2 | Within 4 rounds: strictly more than one shot | 75% | true: 6 against 4 | 0.0625 |
| 3 | Within 4 rounds: at least 6 of 12 | 40% | true: 6 of 12 | 0.3600 |
| 4 | The loop adds at least 3 | 45% | false: it added 2 | 0.2025 |
| 5 | No accepted proof is the original text | 70% | true: 0 of 6, also with whitespace ignored | 0.0900 |

Mean Brier 0.1835 over 5 forecasts.

What the 2 added lemmas show. `techT_lt_techS`: refused at round 1 by the kernel ("unknown tactic"),
accepted at round 2, straight after the message. `descFactorial_mul_sub_factorial_nat`: two kernel
refusals (an unknown constant, a type mismatch), a cut-off reply, accepted at round 4. Both came after
a kernel message; with 2 cases and no arm without the message this does not show the message caused
them. `FORECASTS-arms.md` is the run that asks that.

Not shown: that the model cannot prove the other 6. Five of them were mostly never put to the kernel.
