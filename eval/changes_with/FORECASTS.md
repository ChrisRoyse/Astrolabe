# changes-with lens pilot — forecast (pre-registered)

Issue #1179. Written 9 December 2026 by the coding session, BEFORE any run. Nothing above
the "Results" line may be edited after a run starts; a changed threshold needs a
type:decision issue. Scores go below the line, tagged measured or projected.

## What is being measured

One lens, one relation: `changes-with` (PRD §6.2 and §6.3). A frozen hashed-table encoder
(mean-pool over hashed ontology tokens — the recipe's pooling without attention; the
transformer form is the M5 shipping target once this relation is admitted or refused).
Trained on the base's own rows — resolver-backed call edges, folder, symbol kind, and the
commit classes of the commits that touched each file — over five corpus repositories
(serde, hyper, clap, gin, django). Never serialised source, never symbol names as lexical
text; those belong to the trigram control.

The anchor is later co-change recorded in git. The anchor is high-entropy: a query is
"which of the repository's 8,519 symbols changes with this one" (H ≈ 13 bits), never a
single pass/fail bit.

Primary stratum: **scarce** — the 249 recent qual-tokio commits (measured, sizing script)
whose query file has no recorded co-change with any file the commit touches. There the
exact view is empty by construction. A lens that carries bits here carries something the
ontology's recorded history does not. Secondary stratum: recorded (351 commits) — does the
lens add on top of the exact view (PRD EX-3)?

Controls through the same code path: untrained table, shuffled-pairs table, recorded
co-change streamed so it only sees commits strictly before each query, same-folder
ranking, trigram BM25. Absolute calibration: a pair-cosine cutoff fitted on training-repo
validation at pair precision ≥ 0.90, then measured on tokio.

## Thresholds (written before any score is read)

Paired bootstrap over queries, 10,000 resamples, seed 20261209, percentile CI.

- **admitted** iff, on the scarce stratum, hit@10:
  - lens − folder baseline: CI lower end > 0
  - lens − trigram: CI lower end > 0
  - lens − untrained: CI lower end > 0
  - lens − shuffled: CI lower end > 0

  and the calibration cutoff holds precision ≥ 0.85 on tokio scarce queries restricted to
  entries at or above the cutoff.
- **refused** iff any of: lens − folder CI upper end < 0; or any control beats the lens
  with CI lower end > 0; or cutoff precision on tokio < 0.70.
- **underpowered** otherwise: the interval spans zero, or the stratum cannot resolve the
  pre-registered minimum margin of 0.10 hit@10 at 95%.

The minimum margin that would count as a win is 0.10 hit@10. Warrant: described-by's table
beat its controls by ~0.30 recall@10 on its own validation; a margin under 0.10 here would
not justify the M5 transformer form or the serving memory.

Seed reliability: five seeds trained; the verdict uses the five-seed ensemble ranking. If
seed dispersion of hit@10 is ≥ the winning margin, the verdict is unresolved per the
admission contract (§12.1 step 2), whatever the bootstrap says.

## Expectations (honest, before seeing anything)

1. The lens beats untrained and shuffled. Warrant: described-by's table beat both on its
   own validation (0.6475 vs 0.3351 and 0.3529 recall@10, measured).
2. The folder baseline is strong. Co-change clusters by folder, and token thinness is
   measured: serde has 221 of 2,243 symbols with resolver edges, tokio 3,092 of 8,519.
   The lens's structural signal is largely folder + kind + class. I expect lens ≈ folder,
   possibly below. If the lens does not beat folder by ≥ 0.10 with CI lower end > 0, the
   honest verdict is refused or underpowered, and the register of refusals records that
   the structural signal in this ontology is exhausted by folder and exact views.
3. Trigram is mid: names carry some co-change signal but not folder-level structure.
4. Power: 249 scarce queries; at p ≈ 0.3 the 95% CI half-width is ≈ ±0.057. Margins under
   ~0.12 are not resolvable; the run may come back underpowered by construction. That is
   a verdict, not a failure.
5. Calibration: I expect the cutoff to reach pair precision 0.90 on training-repo
   validation at some recall cost; on tokio I expect precision at cutoff ≥ 0.85 if the
   relation is real.

## Results

(to be filled after the run, below this line only)
