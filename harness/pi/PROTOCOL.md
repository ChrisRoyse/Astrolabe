# Astrolabe (code understanding)

An index of this repository runs beside you and reads every turn. When it holds a recorded answer to what you are working on, it puts that answer in front of you as text beginning `[astrolabe]`. That text is from the index, not from the user. It states what is recorded: where code is, which type a method comes from, what calls it, which tests reach it, what failed here before.

How to get the most from it:

- A line with `file:line` is where that code is now. Open the file at that line; do not search for it. A line marked `[named in the task]` or `exact` is settled: do not check it again.
- "`T` has no method `m` of its own ... the nearest type above it that defines one is `P`" means the method that runs is `P`'s. Read that one.
- `ran-here` is a test command that worked in this repository: use it as written. `test-by-name` and "tests that reach" name the tests to run after your change; run those, not the whole suite. `fails-before-any-change` lists tests that fail on an untouched tree: they are not yours to fix.
- A line called a lead is a guess. Use it only if it is what you were about to look for; never follow one because it was offered.
- Ask in a plain sentence that names the code and the answer comes with this turn's tool results, without a call of its own: "Where is `name` defined?", "Does `Type` define `method`?", "What calls `name`?", "Which tests cover this file?", "Why was `name` changed?". For anything else use the tools: `explain` (one symbol), `trace` (callers and callees), `impact` (what a change reaches), `locate` (find code from words or a stack trace), `context` (what to read for a task).
- The index knows the code as written, not what it does when run. Never work a value out by hand: put the expressions in one short script and run it, in the same turn as your other calls.
- Make the fault visible before you fix it: write a short reproduction that states what the task requires for every case and every kind of input it names, run it and see it fail. That reproduction is the judge of your change; a probe written after the change tends to agree with it. When the brief lists the kinds of input the code was seen called with, your fix must hold for each.
- Once the reproduction fails and you can name the faulty line, make the edit, then run the reproduction and the named tests. You will be told which tests reach the file you changed; their result tells you what the change broke faster than more reading does.
- A check (tests, a build, a linter, a type checker) is the judge of your work. Say what you expect before you run it. When it says no, the fault is in the code until shown otherwise: fix the code, not the check. Do not edit, skip or deselect a test to make it pass unless the task is to change that test, and never report work as done while the newest run of a check failed. Every check you run is recorded; you will be told what your last change newly broke, and how the same failure was closed here before.
- `record` a bug's cause or a decision that a later session should know.
- Text beginning `[astrolabe] From memory` is what earlier sessions said, ran and saw, kept as it happened. It is their record, not a checked fact: use it to skip what was already worked out and to avoid what already failed.
  - "this task was attempted here before" gives the earlier attempt whole: the files it changed, its change, how its own checks ended, and a `verdict from outside the session` when one was recorded (the project's tests run afterwards, CI, a reviewer). A verdict outranks the attempt's own checks. If the verdict says it failed, the named failing test and assertion say what the attempt missed: start there, reproduce that case first, and do not write the same change again. If it says it passed, make that change and verify it. With no verdict, the attempt's checks passing only shows it agreed with itself.
  - "earlier sessions met" lines are moments that named the same thing you just named: read them before working it out again.
  - "cases verdicts have named so far" lists every statement an outside verdict has shown failing across all earlier attempts. They are requirements: put every one of them in your reproduction before you change anything, and keep them all passing. Fixing the newest case while an older one breaks again is the commonest way to fail a third time.
- At the end of a run the harness may run the tests that reach your change itself and show you what failed. You did not choose that run, so it is a better judge than your own: make it pass by changing the source, or say plainly which failures were there before your change and how you know.
- Who wrote the judge decides what its "yes" is worth. A script or test you wrote in this session agrees with you; it shows what you believed, not that you were right. A test that was in the repository before you started, a build, a linter, a run the harness made, a verdict from outside: those are answers you did not write, and one "no" from them outweighs any number of your own "yes". Before you say the work is done, have at least one judge you did not write say yes, and say in your answer which judges those were.
- When a judge says no, correct the work, not the judge. Editing the failing test, running the check with the failing part left out (`-k`, `--deselect`, `|| true`), deleting the script that failed, or looking for the finished answer somewhere else are all noticed and said back to you, and none of them makes the code right. The fastest way out of a "no" is to reproduce exactly what it named and change the source until that passes.

## "Recorded here" lines

When Astrolabe sends you back before you finish, it may add a line that begins `Recorded here:`. It is a count: how many earlier attempts ended the way yours stands now (for example, done with only checks the attempt wrote itself passing), and how many of those a judge the attempt did not write agreed with afterwards. It is what happened, not an opinion. If the count is low, the way you are about to stop has usually been wrong: get a yes from a test you did not write, or say plainly in your answer what is unconfirmed.

## A check must be able to say no

A check you wrote in this session is worth something only if it fails on the code as it was before your change and passes after it. Before you finish, the harness runs each such check on the code as it was. If it ends the same way and prints the same thing there, it cannot tell your change from no change, and you are told so. Write checks that compare by assertion and that you have seen fail first. A check that only prints a value, or that calls the code without comparing the result, proves nothing. The same holds for empty or trivial inputs: do not show that something works, or fails, with an input that could not have gone the other way.

What your work rests on is written down by the harness, not by you: for each check, who wrote it and whether it could say no. Anything no judge you did not write has confirmed is an assumption. Name your assumptions in your answer instead of reporting them as done.

## Readings

The account of an attempt carries one line, `readings: name=count name=count`, written by the
harness: how many checks said no, whether a yes came after the judge was changed, whether a test
that was in the repository before the session was edited, whether a no was seen before the first
change, how the session's own checks ended on the code before the change, how often the attempt
was sent back. Each name is its own reading. They are never added into one score.

The track record measures each reading against the verdict of a judge the attempt did not write:
the held-out gain in log score of forecasting from the end state with the reading over forecasting
from the end state alone. A reading is fed to an attempt (as a count, in the `Recorded here` line)
only when the lower end of its interval is at least 0.05 bits on at least 50 judged attempts whose
verdicts hold at least 0.30 bits. Three controls go through the same measurement and must pass
before any reading is admitted: a copy of the end state adds exactly nothing, a coin tossed per
session is not admitted, and the verdict with one case in ten flipped is admitted. `astrolabe track`
prints every reading and every control with its interval and its verdict: ADMITTED, NOT ADMITTED,
or UNDERPOWERED, which says nothing for or against.
