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

Run 8 December 2026, `evidence/m5-loopbench-ground.json`. No model ran. 1,152 inputs per task (two
templates, 24 x 24 harvested values). A first run stopped on a fault in my probe (a Rational passed to
`Float` as text); fixed and rerun, nothing else changed.

Failures and limits first.

- **Sibling tests are closed as a source for this fault.** Renaming the four `hankel1`/`hankel2` test
  functions onto `hn1`/`hn2` gave 4 kept tests, and 4 of 4 also fail on the commit's own source. They
  fail on the wrong fixes too, so they cannot tell wrong from right. (Whole functions were moved; one
  line that does not hold for the spherical functions fails the function.) And by construction the
  model's wrong fix is the sibling's rule copied over.
- **On divmod the reference says no to the commit itself**: 8 of 1,152 inputs, all with the Float
  0.333... (e.g. `divmod(Float(12), Float(-0.333...))`: the library's authors give -36, exact
  arithmetic on the stored binary values gives -37). The authors' rule for Floats is a design choice,
  not arithmetic. A "no" from this reference is not a verdict there.
- **One wrong divmod fix (wrong-1) is not told apart at all**: on all 1,152 inputs it gives exactly
  what the commit gives; its 8 refusals are the commit's 8. The harvest rule did not reach an input
  like `divmod(Float('-0.9'), Float('0.3'))`. Wrong-2 and wrong-3 are refused on 8 inputs, 4 of them
  inputs where the commit is not refused (`divmod(Float(12), Rational(-1, 3))`: -37, exact -36).
- I had read the hidden tests before choosing the two references.

What held.

- **Hankel: the numeric ground separates wrong from right with no false "no".** Code as given: 258
  refusals. Each of the 3 wrong fixes: 90 refusals, e.g. "`hn1(0, -1).conjugate()` left unevaluated,
  but as a number it equals hn2(0, -1)". The commit's own source: 0 refusals of 1,152. This is the
  exact specification the hidden test carried, found with no hidden test and no model.
- Controls: the code as given is refused on both tasks (258 and 20).
- Upstream text, read after the run (free): the divmod pull request names
  `divmod(Float(-1), Rational(1, 10))` -> `(-10, 0.0)`, which wrong-2 and wrong-3 fail; it does not
  name the case wrong-1 fails. The Hankel pull request does not mention integer order at all.

| # | Forecast | Prob. | Came true | Brier |
|---|---|---|---|---|
| 1 | sibling catches at least 1 of 3 wrong Hankel fixes | 5% | yes by the letter (4 kept tests fail on all 3); empty, since they fail on the commit too | 0.9025 |
| 2 | sibling keeps a test and none fails on the commit | 45% | no (4 of 4 fail on the commit) | 0.2025 |
| 3 | ground refuses the code as given on both tasks | 90% | yes | 0.0100 |
| 4 | ground catches all 6 | 45% | yes by the letter (refusals on 6 of 6); 5 of 6 with refusals the commit does not share | 0.3025 |
| 5 | ground catches at least 4 of 6 | 80% | yes | 0.0400 |
| 6 | ground refuses the commit on neither task | 50% | no (divmod, 8 inputs) | 0.2500 |
| 7 | echo tells all 6 wrong fixes from the commit | 55% | no (5 of 6) | 0.2025 |

Mean Brier 0.273 (seven forecasts). Forecast 1 was worded so that an empty catch counts; that is my
fault in the wording, scored as written.

What it means. Where the truth is mathematical (the value of a function), a reference the model did
not write can stand in for the hidden test. Where the missing specification is the authors' choice
(how Floats round), no reference holds it; only the authors, their tests or their words do. Next:
the loop with the ground as the verdict (`groundloop.py`), forecasts below before it runs.

---

# The ground in the loop: forecasts written before the run

Written 8 December 2026 after the offline result above and before `groundloop.py` has run. Arm
`plain+ground`: Qwen4 as in `plain`; after each attempt the reference is asked over the harvested
inputs and the next attempt is told what it refused (up to 6 refusals shown); stop when it refuses
nothing; at most 3 attempts; the commit's hidden tests only score. Compared with, on the same two
tasks, one run each: `plain` 0 of 2 solved (0 of 6 attempts), `plain+verdict` (hidden tests) 2 of 2,
`plain+jury` (same-model jury) 0 of 2.

| # | Forecast | Prob. |
|---|---|---|
| 8 | Hankel is solved (hidden tests pass) within 3 attempts | 65% |
| 9 | Hankel: the ground never says yes to an attempt the hidden tests fail | 75% |
| 10 | divmod is solved within 3 attempts | 15% |
| 11 | divmod: the ground still refuses at attempt 3 or the loop ends on a wrong fix (the false "no" misleads or does not help) | 80% |

Counts against the idea: forecast 8 false with forecast 9 true (the right "no" was given and did not
move the model). One run per cell: a solve here is an existence result, not a rate.

---

## Results (loop)

Run 8 December 2026, `evidence/m5-loopbench-groundloop.json`. **plain+ground solved 0 of 2.** Both
tasks ran two attempts: a1 the ground refused (Hankel 90, divmod 6), a2 the ground refused nothing
over 1,152 inputs and the loop stopped there — and a2 still failed the commit's hidden test on both.
So the ground gave a **false "yes" on both tasks** and ended the loop on a wrong fix. For comparison,
on the same two tasks `plain+verdict` (the commit's hidden tests as the "no") solved 2 of 2, and
`plain` solved 0 of 2.

Why the false "yes" (the real finding, failures first):

- The loop is the model **optimising against the ground**, which the offline matrix was not. Offline,
  the ground scored six *fixed* wrong diffs and refused them; in the loop the model produced a *new*
  attempt that satisfies exactly what the ground checks and nothing more. A ground used only to score
  is a different instrument from a ground that is optimised against.
- Hankel: my numeric ground **cannot see symbolic arguments at all** (it returns no verdict when an
  argument has free symbols), but the commit's hidden assertions are mostly symbolic
  (`f(n, z).conjugate() == g(conjugate(n), conjugate(z))`). The model's a2 satisfied the concrete
  numeric cases the ground does check and left the symbolic rule wrong. A numeric ground and a
  symbolic specification are different instruments; the numeric one says "yes" where the symbolic one
  says "no".
- divmod: a2's wrong fix fell in the gap between the harvested inputs; the ground refused nothing it
  was given. Same coverage limit seen offline (wrong-1 was invisible to the harvested inputs), now
  reached by the model rather than planted.

This does not contradict the offline result; it sharpens it. Offline the ground was a sound *scorer*
of fixed diffs. In a loop it is a *target*, and its "yes" is only as strong as its coverage of the
true specification — which, for a manufactured ground, is partial by construction. The outside "no"
that carried the real specification (the hidden test, `plain+verdict`) solved both; the ground that
covered only part of the space stopped early on a wrong fix.

| # | Forecast | Prob. | Came true | Brier |
|---|---|---|---|---|
| 8 | Hankel solved within 3 attempts | 65% | no (ground stopped it at a2, wrong) | 0.4225 |
| 9 | Hankel: ground never says yes to an attempt the hidden tests fail | 75% | no (it did, at a2) | 0.5625 |
| 10 | divmod solved within 3 attempts | 15% | no | 0.0225 |
| 11 | divmod: ground refuses at a3, or the loop ends on a wrong fix | 80% | yes (ended on a wrong fix at a2) | 0.0400 |

Mean Brier 0.262 (four forecasts). Forecast 9 was my worst call: I gave 75% that a numeric ground
would not pass a wrong fix, and it passed two, because I underweighted that the model optimises
against whatever it is told. That is the lesson to carry to FactorBench and to any ground-in-the-loop:
**a ground that is optimised against must have its coverage measured, not assumed** — which is exactly
why factoring is the clean case (its ground has no blind spot: a claimed factor either divides N or it
does not).
