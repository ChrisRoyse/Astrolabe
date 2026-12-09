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
