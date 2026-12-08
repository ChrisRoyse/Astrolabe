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
