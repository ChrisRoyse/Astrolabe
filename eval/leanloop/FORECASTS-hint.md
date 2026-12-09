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
