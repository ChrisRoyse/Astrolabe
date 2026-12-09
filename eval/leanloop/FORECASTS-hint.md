# LeanLoop hint arm: forecasts written before it runs

Written 9 December 2026, after `FORECASTS-nothink.md` was scored. Seen: those results (reasoning off,
26 lemmas, within 4 rounds: blind 6, message 3, verdict 3; feedback arms reopened with the refused
proof's first line in 28 of 71 and 39 of 69 later rounds, blind in 12 of 64). Nothing above the line
is edited afterwards.

The question. In both runs so far, feeding the kernel's output back never beat fresh tries, and with
reasoning off the arms that kept the refused proof in view mostly edited it. Is the kernel's
information useless, or is it the refused proof that holds the model back? The `hint` arm
(`arms.py`, `LEAN_ARM=hint`) starts every round fresh, as blind does, but adds the kernel's messages
for the earlier refused proofs to the prompt, never the proofs.

Run: the same 26 lemmas (`evidence/m5-leanloop-arms-pick26.json`), reasoning off, `LEAN_MAXTOK` 4000,
at most 4 rounds, the model and server of the earlier runs. Two arms, in this order: `hint`, then
`blind` again (`blind2`), so the blind count has a second draw.

H = lemmas accepted within 4 rounds in `hint`. B1 = 6 (blind, reasoning off, already measured).
B2 = the same in `blind2`. M = 3 (message, reasoning off, already measured).

Rule fixed now: hint against blind is read as a difference only if H - B2 is larger than both
|B1 - B2| (how far two blind runs disagree) and 1; otherwise underpowered.

| # | Forecast | Prob. |
|---|---|---|
| 1 | H > B2 | 45% |
| 2 | H > M (more than 3) | 65% |
| 3 | \|B1 - B2\| is at least 2 (blind alone is that noisy) | 50% |
| 4 | H is at least 6 | 40% |
| 5 | In `hint`, fewer later rounds reopen with the previous round's first line than in `message` (under 28 of 71 as a share) | 75% |
| 6 | H - B2 passes the rule above | 20% |

Counts against "the kernel's information helps once the refused proof is out of view": H no larger
than B2. Limits: one paper, 26 short lemmas, one run per arm, reasoning off; the earlier arms ran
hours apart on the same server, so the two blind draws are also the check on drift.

---

## Results

Scored 9 December 2026 by `eval/leanloop/score.py hint`, which reads the run files back
(`evidence/m5-leanloop-nothink-hint.json` sha256 a1f21b84..., `evidence/m5-leanloop-nothink-blind2.json`
sha256 237a76d9..., with the earlier blind and message files; score in
`evidence/m5-leanloop-nothink-hint-score.json`). All numbers measured, one run per arm, 26 lemmas,
09:42 to 10:21 UTC.

Failures first. No run failed or was voided. Replies cut off or without a proof: 3 of 93 (hint), 1 of
96 (blind2).

| Arm (reasoning off) | One shot | Within 4 rounds |
|---|---|---|
| hint (fresh, with the kernel's earlier messages) | 3 of 26 | 4 of 26 |
| blind2 (fresh, nothing; this run) | 2 of 26 | 4 of 26 |
| blind1 (fresh, nothing; `FORECASTS-nothink.md`) | 2 of 26 | 6 of 26 |
| message (kernel output fed back; same) | 2 of 26 | 3 of 26 |

Hint against blind2: 4 and 4, underpowered by the rule fixed above (1 lemma each that the other did not
prove). Hint later rounds reopened with the previous round's first line in 11 of 67, against 28 of 71
in message: taking the refused proof out of view stopped the editing, as intended, and did not add
proofs.

The finding that matters most is the second blind draw. The same arm, same lemmas, same settings,
gave 6 and then 4. Two blind runs differ by 2, so the earlier reading in `FORECASTS-nothink.md`
(blind 6 against message 3, "blind ahead by the rule") rests on a gap only 1 larger than what blind
does against itself. That earlier reading is weaker than its rule said; it is not withdrawn there
(nothing under a line is rewritten), it is qualified here.

| # | Forecast | Prob. | Outcome | Brier |
|---|---|---|---|---|
| 1 | H > B2 | 45% | false: 4 and 4 | 0.2025 |
| 2 | H > M | 65% | true: 4 against 3 | 0.1225 |
| 3 | \|B1 - B2\| at least 2 | 50% | true: 2 | 0.2500 |
| 4 | H at least 6 | 40% | false: 4 | 0.1600 |
| 5 | hint reopens less than message | 75% | true: 11/67 against 28/71 | 0.0625 |
| 6 | H - B2 passes the rule | 20% | false | 0.0400 |

Mean Brier 0.1396 over 6 forecasts.

Where the LeanLoop line stands after four runs on one paper (all measured, 26 lemmas unless said):
- The kernel as the stopping rule works: every accepted proof is a real proof (controls 26 of 26 and
  26 of 26), and with reasoning on 0 of 6 accepted proofs in the first run were the original text.
- What is sent back after a refusal has not been shown to matter. Message, verdict, blind and hint
  all land within the run-to-run spread of blind alone: 9, 8, 9 of 26 with reasoning on; 3, 3, 6, 4,
  4 with it off.
- Reasoning matters more than any feedback: 7 of 26 at one shot with it on, 2 or 3 with it off.
- Every count here is small. Telling arms apart by 2 or 3 lemmas needs many more lemmas (more
  papers) or repeated draws per arm, not another arm.
