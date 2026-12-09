# Misreads by reading kind (#1183 phases 2 and 3): forecasts written before the run

Written 9 December 2026, before any bank item was asked of the server. Seen at the time of writing:
- the bank's inputs and truths (generated, read to fix three generation defects, none of them answers);
- the scorer run on made-up packets only.

While building, the feature was used by hand on qual-flask and qual-kubernetes; those two are dev
repositories and carry no verdict. Nothing above the line is edited afterwards.

**Bank.**
- `eval/understand/bank.jsonl`, 1,771 items, sha256 `a42f5cdf7975f20fae02dc4336965638aa0a7817215d416ed2df14ca7ca2ce36`.
- Built by `bank.py`, seed 20261209.
- Held out: qual-tokio (Rust), qual-requests and qual-click (Python), 1,047 items.
- Dev: qual-flask and qual-kubernetes, 724 items.
- Every truth is a symbol sampled from the index; the request is made from it by a fixed rule (kinds in `bank.py`).

**Binary.** 5972971, built from `main` (`target-understand/release/astrolabe.exe`).

**Scoring (`run.py`, fixed now, dry-run passed on made-up packets).** Each reply counts as one of:
- answered: the status is exact, candidate, stale or partial;
- asked: the status is ambiguous;
- absent: the status is not_in_index.

An answered item is right if a truth receipt is among its item lines, and a misread otherwise. Its
reading kind comes from the printed `as` line (`run.py kind()`).

**Reading a rate against x.**
- met: the upper end of the Clopper-Pearson 95% interval is at most x;
- missed: its lower end is above x;
- underpowered: otherwise.

**Admission (phase 3).**
- Declared level: a misread rate of 10%.
- A kind is admitted when its held-out upper 95% bound is at or below 10%.
- `run.py admit` writes `eval/understand/admission.json` from the stored run file. The binary reads it, never a typed number.
- A kind not in the file, or not admitted, is marked `unmeasured` on its `as` line.
- Literal input (no `as` line) and pinned readings (the model's own correction) are never marked.

**Grade bits.**
- Mutual information, in bits, between the grade class (none, whole, chosen, partial, pinned) and right/misread, over the answered held-out items.
- p comes from 2,000 permutations of right/misread.
- Known-zero control: a seeded coin in place of the grade must give p of at least 0.05. If the control fails, there is no verdict on forecast 12. By construction it fails about 1 time in 20.

| # | Forecast (held out) | Prob. |
|---|---|---|
| 1 | `locate literal` (exact names, limit 10) misread rate <= 10%. Common names such as `new` or `poll` have more atoms than fit. | 15% |
| 2 | `locate:name` (words joined into a name) misread <= 10% | 40% |
| 3 | `locate:words` misread <= 10% | 15% |
| 4 | `locate:any` misread <= 10% | 5% |
| 5 | `locate:frame` misread <= 10% (Python `File "…", line N` and Rust `at …:N:C`) | 60% |
| 6 | `explain literal` (unique names) misread <= 10% | 95% |
| 7 | `atom:case differs` misread <= 10% | 85% |
| 8 | `atom:tests set aside` misread <= 10% (likely underpowered outside tokio) | 70% |
| 9 | `atom:type above` misread <= 10% (Python only) | 75% |
| 10 | At least 90% of bank-kind `ambiguous` items are answered `ambiguous` (asked) | 85% |
| 11 | Misspelt names: at least half are absent or misread | 70% |
| 12 | The grade carries at least 0.05 bits about right/misread, with permutation p < 0.01 | 70% |
| 13 | Control: the coin gives p >= 0.05 | 95% |
| 14 | At most 4 non-literal reading kinds are admitted | 75% |

**What counts against the `as` line as a signal:** forecast 12 false, meaning the grade tells a model
nothing about whether to trust the answer.

**Limits:**
- three held-out repositories, two languages for most kinds, one for `above`;
- requests made by rule, not by people or models (phase 4 is the model);
- limit 10 for locate;
- one run, though the server is deterministic.

---
