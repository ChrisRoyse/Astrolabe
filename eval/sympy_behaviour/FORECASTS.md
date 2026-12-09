# sympy behaviour lens — pre-registered forecasts

Written before any training or evaluation ran, and committed before the run. Thresholds below
are fixed; the harness does not move them. Scoring happens in the Results section, below the line.

Issue: #1180. Doctrine: #1153 ("smaller, truer, sooner"). Admission procedure: bits §12.1.

## The question

On the same co-change relation that refused `changes-with` (#1179), do tokens derived from what
the code **did at runtime** — observed tests, runtime callers, argument and return types — carry
signal that form tokens (folder/kind/class) and the lexical trigram do not, and are they distinct
from the exact call graph?

## Relation and split (measured, not assumed)

- Source: sympy-observed. Base 49,241 nodes; 38,500 symbols with a file path. Observed layer
  `seen`: 3,975 functions; 3,747 rows (94%) join to a base symbol → **3,708 observed symbols**
  across 230 files.
- Co-change ground truth: sympy's own git history in the sidecar (10,000 commits, 21,470 touches).
  Pairs are symbols in different files touched by the same commit, both observed, cap 20 pairs per
  commit, deterministic sample (seed 20261209).
- Split by `commit_time`, 85/15: **27,938 train / 4,946 validation** pairs. Validation is later
  than every training pair.
- Token richness (measured): 99%+ of observed functions have ≥1 test, ≥1 caller and ≥1 example.

## Systems, all through the same code

| system | what it is |
|---|---|
| behaviour | trained lens; tokens `t/<test-file>`, `c/<caller-file>`, `a/<arg-type>`, `r/<ret-type>` from `seen` |
| form | trained lens; folder / label / commit-class (the #1179 tokens, retrained on sympy) |
| untrained | random table, same tokenisation — control for "token overlap alone" |
| shuffled | trained on random pairs — control for the trained-lens ceiling on garbage |
| trigram | lexical trigram of name+path — untrained control |
| exact-calls | resolver CALLS edges (direct, then 2-hop) — the call graph Astrolabe already serves |

5 seeds for behaviour and form; ensemble by mean score across seeds. Paired bootstrap, 10,000
resamples, seed 20261209, for every difference.

## Thresholds (fixed before the run)

1. **Primary — does behaviour carry signal beyond form and its own controls?** Behaviour must beat
   form, untrained and shuffled on validation hit@10, each difference with paired-bootstrap 95%
   CI lower bound **> 0**. A point estimate that is higher but whose interval includes 0 is not a
   pass.
2. **Redundancy — is behaviour distinct from the call graph?** Behaviour versus exact-calls is
   reported separately. If behaviour does not beat exact-calls (CI lower bound ≤ 0), behaviour is
   **refused as redundant**: the call graph already serves it and a lens adds nothing shippable.
3. **Calibration — does the lens know when it is right?** Pooled cutoff fitted on training pairs at
   the smallest cosine achieving ≥ 0.90 cumulative precision (in-domain recall reported). Validation
   precision and coverage at that cutoff are reported. A cutoff that does not transfer is a finding,
   not a number to bury.

**Verdict.** Admit only if (1) holds and behaviour beats exact-calls. Refuse-as-redundant if (1)
holds but exact-calls ≥ behaviour. Refuse-as-no-signal if (1) fails. Underpowered if any deciding CI
includes 0.

## Controls that must run

- Shuffled pairs trained to the same loss: if behaviour does not beat shuffled, nothing was learned.
- Untrained table: isolates token overlap from learning.
- Known-zero: a symbol with no observed behaviour tokens must score 0 against every query, never a
  spurious neighbour.
- The trigram is the bar `changes-with` failed; behaviour must clear it.

## Predictions (honest, written before the run)

- Behaviour tokens are dense (99%+) and execution-derived, where form tokens collapse ~36k symbols
  into a few hundred folders. I predict **behaviour > form** with CI lower bound > 0: the finer,
  behaviour-grounded signal should separate partners form cannot.
- But observed callers encode the runtime call graph. Where co-change is driven by call
  relationships, behaviour may largely re-read exact-calls. I predict the **behaviour vs
  exact-calls** comparison is genuinely uncertain and is the real result of this experiment.
- I do not predict behaviour will be shippable. This is a signal test on one repository's tested
  code, with a time split, not cross-repo admission.

## Results

(filled in below the line after the run; nothing above this line is edited)

### Correction to the sizing, recorded before the results

The pair counts in the section above (27,938 train / 4,946 val) came from a sizing script that had
an indentation bug: the per-commit cap and the pair count sat inside the `for i` (file-pair) loop
instead of after it, so each commit was counted once per file index, inflating the total ~3x. The
trainer does it correctly — cap and extend once per commit. The real figures, read back from
`evidence/m5-sympy-behaviour.json`, are **9,076 train / 1,633 validation** pairs over 189 held-out
queries and 3,708 candidates. The time-split cutoff is unchanged (same eligible commits, same 85%
index). No threshold above was moved; the experiment simply has less power than the sizing claimed.

### Measured results (all from `evidence/m5-sympy-behaviour.json`, 5 seeds, seed 20261209)

| system | hit@10 | precision@10 | mrr |
|---|---:|---:|---:|
| behaviour (5-seed ensemble) | 0.0594 | 0.0059 | 0.0130 |
| form (5-seed ensemble) | 0.0563 | 0.0056 | 0.0188 |
| shuffled (trained on random pairs) | 0.0551 | 0.0055 | 0.0142 |
| trigram (lexical control) | 0.0490 | 0.0049 | 0.0074 |
| untrained (random table) | 0.0306 | 0.0031 | 0.0070 |
| exact-calls (resolver call graph) | 0.0116 | 0.0012 | 0.0034 |

Paired bootstrap on hit@10, 10,000 resamples, seed 20261209:

| difference | 95% CI | mean |
|---|---|---:|
| behaviour − untrained | [+0.0184, +0.0398] | +0.0288 |
| behaviour − exact-calls | [+0.0361, +0.0600] | +0.0478 |
| behaviour − trigram | [−0.0018, +0.0227] | +0.0104 |
| behaviour − shuffled | [−0.0037, +0.0122] | +0.0043 |
| behaviour − form | [−0.0129, +0.0190] | +0.0031 |

Calibration: pooled cutoff 0.6267 fitted on training pairs, in-domain recall 0.6496 (calibratable).
Applied to validation it answers all 189 queries (coverage 1.0) at **precision 0.0206** — the cutoff
does not transfer, the same failure mode as #1179.

### Verdict: underpowered — the deciding intervals span 0

The primary threshold (beat form, untrained and shuffled, each CI lower bound > 0) **fails**: behaviour
does not beat form or shuffled. It does beat untrained and exact-calls, significantly. No deciding
interval is cleanly negative, so this is not a clean refusal; per the pre-registered rule it is
**underpowered**. But the nuance matters and is reported, not buried:

- **behaviour vs shuffled is close to conclusive, and negative.** The interval [−0.0037, +0.0122] is
  narrow and sits on +0.004. A lens trained on behaviour tokens is not better than one trained on
  randomly paired symbols. The training is not extracting co-change structure that random pairing
  lacks.
- **behaviour vs form is genuinely underpowered.** [−0.0129, +0.0190] spans zero; behaviour could be
  up to ~1.9 points better and the data cannot say. The point estimate (+0.0031) is too small to act
  on even if it were real.
- **Two results are solid.** Behaviour beats the untrained table [+0.0184, +0.0398] — learning does
  pull structure out of behaviour tokens that a random projection lacks. And behaviour beats the
  exact call graph [+0.0361, +0.0600] by a wide margin: the resolver call graph is a *weak* co-change
  predictor here (0.0116), so co-change in sympy is not driven by direct calls. Behaviour is not a
  re-read of the graph.

### What this means

Behaviour tokens are dense (99%+ of observed functions carry tests, callers and types) and they are
not noise — they beat the random table and the call graph. But for the co-change relation they do not
clear the bar #1179 set: they do not beat coarse form tokens, and they do not beat a lens trained on
garbage. This is the second relation-token combination to fail the same way (#1179 form on co-change;
here behaviour on co-change). The honest reading is that **co-change among tested sympy functions is
weakly predictable from static or observed structure at all** — every system lands at 0.03–0.06
hit@10 against a ~0.0027 random floor, and none separates from the others. The binding constraint is
the relation, not the token type. Behaviour may carry signal for a different relation (impact, test
reachability, behavioural similarity); co-change is not where it shows.

The lens is **not admitted**. It stays recorded as underpowered, with the sizing correction above,
alongside the #1179 refusal.
