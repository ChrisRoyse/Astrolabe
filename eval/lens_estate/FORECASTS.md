# Lens-estate forecasts (#1181) — pre-registered before any task run

Written 2026-12-09, before any lens is trained or scored against a threshold. These
thresholds may not be moved by the harness to make a run pass; a changed threshold needs a
`type:decision` issue. A sanity check that the encoder learns at all (in-sample identity
top-1 0.3608 vs chance 0.0226, commit `2cf79e8`) was run before this file and is not a task
verdict; no task threshold below had been read when it was run.

## Common design (frozen before any score is read)

- **Testbed:** sympy-observed — 38,500 symbols, 92,979 resolver-backed CALLS, 3,708 observed.
- **Split:** symbols split 85 / 15 by seed 20261209, frozen before any score is read. The lens
  trains on the 85%; every task is scored on the held-out 15% only.
- **Reliability:** 5 seeds. Seed dispersion must be below the effect size; dispersion >= effect
  gives **underpowered**, not a verdict.
- **Controls:** `untrained` (random weights) and `shuffled` (each record's tokens permuted across
  records), run through the identical code path.
- **Intervals:** paired bootstrap, 10,000 resamples, seed 20261209, on the lens−control difference.
- **Verdicts:** met / missed / underpowered. An interval spanning the decision boundary is never a
  pass and never a clean refusal.
- **Admission gate (football's, adapted):** retrieval needs lift over chance >= 1.3; the AUC tasks
  use the CIs below; redundancy rho <= 0.6 against any already-admitted lens.
- **Leak control:** no outcome (commit class, co-change count, test pass/fail) is ever a training
  label or a token; such fields are scored only.

## T4 Provenance — impersonation guard (the 0.9982 template)

- **Task:** for each held-out symbol, 1 genuine claim (its true folder) + 10 sampled impostor
  claims (wrong folders). Score = cos(symbol vector, folder centroid), the centroid being the mean
  vector of that folder's *training* symbols. AUC over genuine-vs-impostor claims.
- **Baselines:** chance 0.5; `untrained`; `shuffled`; a `kind-only` ablation whose tokens drop the
  resolver strategy and degree fields — does the who-field add value over symbol kind alone?
- **Admit (met):** 5-seed mean AUC 95% CI lower bound > 0.65 AND CI of (lens − best control) > 0
  AND seed dispersion < 0.05.
- **Refuse (missed):** mean AUC 95% CI upper bound < 0.60.
- **Underpowered:** otherwise.

## T5 Retrieval — known-item search (the 0.9646 template)

- **Task:** query = a held-out symbol's structural embedding (who-field tokens carry no path).
  Candidates = the other held-out symbols. Ground truth = same folder. Metric: precision@10.
- **Baselines:** chance (folder frequency); `untrained`; `shuffled`. The exact folder filter (which
  reads the path) is reported for honesty — it trivially gives 1.0 and shows the lens's only value
  is structural retrieval with no path available.
- **Admit (met):** precision@10 95% CI lower bound > 1.3 × chance AND CI of (lens − untrained) > 0
  AND seed dispersion below effect.
- **Refuse (missed):** precision@10 95% CI upper bound < 1.15 × chance.
- **Underpowered:** otherwise.
- **Honest note:** exact views (the path) solve same-folder retrieval trivially. The lens is only
  additive when the path is unavailable. If it does not beat chance on structural retrieval alone,
  it is refused as redundant — that is the gate working, not a failure to train harder.

## T6 Drift — commit-touch novelty (the 0.8857 template, constrained)

- **Constraint (stated before the run):** Astrolabe has no commit-stamped structural history — the
  base graph is a static snapshot and the git checkout is shallow (1 commit). The "change
  signature" here is commit metadata plus co-touched files, not structural composition. This is
  strictly weaker than football's 0.8857 and will be reported as such.
- **Task:** entity = file. Record = one commit that touched the file, in time order.
  novelty_t = 1 − cos(v_t, mean of the file's previous <= 6 commit vectors). Event = commit class
  `refactor`, scored only, never trained. AUC of novelty vs event.
- **Event count:** 487 refactor commits in sympy (vs 5,200 other). Comparable to football's 227 QB
  changes; the power limit is noted, not hidden.
- **Baselines:** chance 0.5; `table` columns (commit metadata: nfiles + class one-hot) — football's
  table baseline was 0.4822, below chance.
- **Admit (met):** novelty AUC 95% CI lower bound > 0.60 AND CI of (novelty − table) > 0.
- **Refuse (missed):** CI upper bound < 0.55.
- **Underpowered:** otherwise (plausible here given the event count and the constraint).
- **Needs** a commit-record token builder, separate from the symbol builder.

## Standing limits (stated before the runs)

- **Who-field caveat (the paper's own §7):** a "belongs to module M" or "this changed" flag may be
  detecting a changed structural *description*, not a deep behavioural change. The kind-only
  ablation exists to expose exactly this.
- Exact views are strong. A lens that does not beat them on held-out data is refused.
- Astrolabe has **zero** admitted lenses today. A meaning needs >= 5 admitted lenses (five-sense
  rule D4). This estate is a step toward that count, not a meaning by itself.
---

## Results (appended after the run, 2026-12-09 — the forecast above is unchanged)

Source of truth: `evidence/m5-lens-estate-provenance.json`. Every number below is read from
that file; none is typed by hand.

**Verdict: met.** Gate pre-registered above: admit if the 5-seed mean AUC
95% CI lower bound > 0.65 AND the CI of (lens - best control) > 0 AND
seed dispersion < 0.05.

| system | mean AUC | dispersion |
|---|---|---|
| lens | 0.8135 | 0.0006 |
| kind_only | 0.7376 | 0.0009 |
| untrained | 0.7256 | 0.0116 |
| shuffled | 0.6651 | 0.0037 |

- lens mean-AUC 95% CI [0.8081, 0.8188]; lower bound 0.8081 > 0.65: **met**
- lens - kind_only (best control) 95% CI [+0.0711, +0.0807]; above 0: **met**
- lens - untrained 95% CI [+0.0833, +0.0926]; lens - shuffled 95% CI [+0.1436, +0.1533]
- lens seed dispersion 0.0006 < 0.05: **met**

Split: 26,543 train / 4,681 held-out valid over 159 folders (held_digest `8aa998b303de...`).

**Additional (not pre-registered) baselines, recorded for honesty:** bags raw 0.7146, bags centred 0.8048, lens centred 0.8280. The raw who-field bags already carry folder signal (0.7146) that any distance-preserving projection inherits, and centring removes the anisotropy that masks it. The centred lens (0.8280) is +0.0232 over the centred bags — the learned encoder's contribution over a simple centred bag similarity is real but modest. The forecast's "chance 0.5" was optimistic; the measured floor (untrained) is 0.7256.

Config: 40 epochs, 5 seeds, 10,000 bootstrap resamples, tau 0.1, dim 64. Weight BLAKE2b digests are in the evidence file for the drift gate.
