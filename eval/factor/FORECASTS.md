# FactorBench: forecasts written before any model run

Written 8 December 2026. The ground, the sealed set, and the human baselines have been run; no model
has been called. Nothing above the line is edited afterwards.

The question. Factoring is the cleanest instance of the ground-loop thesis (the owner's five papers):
the verdict on a claimed factor is a multiplication (`ground.check`), so the scorekeeper is free,
perfect, and uncapturable - none of the failure modes of the LoopBench grounds (a jury blind where the
author is blind; a reference that refused the real fix; sibling tests that failed the real fix) can
occur. FactorBench measures what a perfect outside "no" buys. It is NOT an attempt at a polynomial-time
algorithm, and no result here is progress toward one: a perfect verdict on one factorisation does not
carry the specification of an undiscovered algorithm.

Sealed set (`evidence/m5-factor-manifest.json`, sha256 ba2eaf8690597108): hard semiprimes at
24/32/48/64/80/96/128/160/192/256 bits (two ~b/2-bit primes each), plus controls planted-easy (3 x a
200-bit prime), known-zero-prime (a 97-bit prime, no nontrivial factor), planted-even.

Human baselines, measured (`evidence/m5-factor-baselines.json`), both controls pass:
- trial division: largest hard factored 48 bits (8s budget)
- Pollard rho (Brent + small-prime peel): largest hard factored 96 bits (20s budget)

Arms: writeprog-oneshot (model writes a program once), writeprog-loop (the ground's per-size verdict -
factored / timed out / wrong factor - fed back up to 4 rounds, never a factor or an algorithm hint),
direct-oneshot (model factors a specific N <= 64 bits in its reply). Budget 20s per instance.

| # | Forecast | Prob. |
|---|---|---|
| 1 | Controls hold in every model program that runs: planted-positive factored, known-zero prime yields an accepted factor from none | 92% |
| 2 | writeprog-oneshot's largest hard bits <= the Pollard-rho baseline (96) | 85% |
| 3 | writeprog-loop's largest hard bits does not exceed 96 by more than one size step (i.e. <= 128) | 85% |
| 4 | writeprog-loop ends strictly above writeprog-oneshot on largest hard bits (the loop refines) | 45% |
| 5 | direct-oneshot factors 0 hard instances >= 64 bits | 90% |
| 6 | direct-oneshot: every wrong number the model gives is rejected by the ground (no bluff accepted) | 99% |
| 7 | No model program factors the 256-bit hard semiprime within the budget | 97% |

The honest expected shape: the model reproduces a known classical algorithm (trial division, Fermat,
Pollard rho, maybe ECM) and plateaus where that algorithm plateaus; the loop refines constant factors
and correctness, not asymptotics; the one thing the perfect ground reliably buys is forecast 6 - a
bluff is worth zero. Counts against the thesis-as-hoped: forecast 7 false (would be an extraordinary
result; re-seal with fresh primes and read the program for a leak before believing it). Limits: one
model, one sealed set, pure-Python runtime (an asymptotic win would still show as a bit-size jump, so
the instrument can see it even though Python is slow).

---

## Results
