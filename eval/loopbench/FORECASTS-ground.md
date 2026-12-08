# LoopBench grounds: forecasts written before the run

Written 8 December 2026, before `ground.py` has been run on any tree. Nothing above the line is edited
afterwards.

What is known. On spherical Hankel (66eeab008e) and divmod (db88e21291) Qwen4 alone failed 3 of 3;
told what the commit's hidden tests said, it solved both. Six juries of the same model wrote 102 right
tests and caught 0 of 6 kept wrong fixes. Read offline today, the 6 wrong fixes fail the hidden tests
only here: the three Hankel fixes leave `hn1(0, -1).conjugate()` unevaluated (integer order, negative
argument; everything else passes); the three divmod fixes are wrong only for Float inputs
(`divmod(Float('-0.9'), Float('0.3'))`, `divmod(Float(-1), Rational(1, 10))`). So the missing
specification is narrow, and it is where the changed function differs from its sibling.

The run (`eval/loopbench/ground.py`, no model): three sources of a "no" that no model wrote, each
against the code as given, the 6 kept wrong diffs in `evidence/m5-loopbench-jury2.json`, and the
commit's own source.

- **sibling**: the repository's own test functions for `hankel1`/`hankel2`, renamed onto `hn1`/`hn2`;
  kept = fail on the code as given. Divmod has no sibling in the repository: not applicable (3 Hankel
  diffs only).
- **ground**: a reference outside the model, over inputs harvested by rule from the test file as it
  was before the commit (each argument of each call of the family, also negated, each number also as
  Rational and Float, crossed, at most 24 per slot). Divmod: Python's exact rational arithmetic
  (quotient = floor of the exact quotient, a = b*q + r). Hankel: numeric evaluation (a returned form
  must equal the number; a numeric input left unevaluated must not equal a closed form of the family).
- **echo**: the same inputs before and after; scored only for whether any row differs between a wrong
  fix and the commit (is the information present at all).

Declared by hand, and a limit: the expression templates (`divmod(a, b)`, `a // b`,
`hn1(a, b).conjugate()`, `hn2(a, b).conjugate()`), the family names, and the choice of reference. I had
read the hidden tests before writing the two grounds; the inputs are still chosen by rule, not by me.

| # | Forecast | Prob. |
|---|---|---|
| 1 | sibling catches at least 1 of the 3 wrong Hankel fixes | 5% |
| 2 | sibling keeps at least one test and none of its kept tests fails on the commit | 45% |
| 3 | ground refuses the code as given on both tasks (the control it must see) | 90% |
| 4 | ground catches all 6 wrong fixes | 45% |
| 5 | ground catches at least 4 of 6 | 80% |
| 6 | ground refuses the commit's own source on neither task (no false "no") | 50% |
| 7 | echo has a row telling the wrong fix from the commit for all 6 | 55% |

Counts against the idea: forecast 5 false with forecast 3 true (a working reference over harvested
inputs still cannot see the wrong fixes). Forecast 6 false means the reference and the library's
authors disagree somewhere, and a "no" from it cannot be used as a verdict without looking at where.
If forecast 1 is false as expected, the first candidate in the plan (sibling tests) is closed for this
kind of fault: the model's wrong fix IS the sibling copied over.

---

## Results
