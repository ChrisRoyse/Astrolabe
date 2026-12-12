# Astrolabe #1185: the improvement loop (11 December 2026; state and inner loop updated 12 December 2026, after defs-23 and the smoke1 medians)

This is the procedure an AI session follows to make Astrolabe better, one round at a time: run agents with and without Astrolabe, read what they did, change one thing, and test whether the change helped. It sits beside `docs/PLAN-1185-johari.md`, which says what to build; this says how to decide what to build next and how to know it worked.

It borrows its vocabulary from the owner's Identity Loop papers (standard, claim, act, echo, correction; scorekeepers; answerability). Using that model on coding agents is a lens chosen here, not a tested instrument. Section 9 says what would show it is not earning its place.

**Status.** The harness in section 3 exists and has run. The trace coder (4.2), the forecast ledger (5, step 3) and the error ledger (5, step 9) are planned here and not built.

---

## 0. The fast loop (owner, 11 December 2026: the default; the rest of this document is the slow path)

Run the least that shows a problem clearly enough to fix it. Do not run 48 codebases when 3 show the fault.

1. **Pick from data already on disk.** Earlier paired runs (`~/.cache/astrolabe/bench/graded/*.jsonl`) already say where B lost to A. Take the 2 or 3 codebases with the worst losses (wrong where A was right, then the largest B/A input), all four questions each: about 12 tasks. Keep one task B won as a guard.
2. **Run A and B on those only.** DeepSeek Flash first: parallel, minutes. Qwen4 after, on the same 12: the smallest model, the one that must work.
3. **Read with `eval/bench/digest.py`.** It lists B's calls in order with the size of each answer. The fault is usually visible in one session: an error, a guess, a repeated call, a huge answer.
4. **Fix the cause in Astrolabe or in its base** (`base/`, the base engine's C source, Astrolabe's own code since 11 December 2026; built with llvm-mingw clang, see AGENTS.md), the smallest change. Check it on the exact call that failed: see it fail on the old build, pass on the new.
5. **Rerun only the tasks that lost**, plus the guard. Kept if the loss is gone and the guard did not get worse; otherwise reverted.
6. **Next problem.** When the 12 show no clear fault, pick the next 2 or 3 codebases from the old data.

The slow path (whole TRAIN, noise band, the TEST set) runs only at milestones: before claiming a gain to the owner, and every third kept change. A 12-task result is a lead, not a claim.

Probe set 1 (`~/.cache/astrolabe/bench/tasks-probe.json`, sha256 `ba6c18b8…`): mojo, giraffe, gin; build t27 (`d52d2ab8…`).

### 0.1 The inner loop for base faults (added 12 December 2026, from defs-14 to defs-17)

Agent rounds take 15 minutes and their noise is larger than most single fixes. A base fault is found and checked faster on the store itself. Ten of the eleven Rust fixes were found this way, and none by reading an agent session. The steps, each one command:

1. **Count.** Per project, the share of CALLS edges that are resolver-backed (`cmp/rcmp.py`), and the remaining name guesses by receiver shape.
2. **Ask the engine why.** Join every remaining name guess to the type engine's own row at that call site (`cmp/reasons.py`; it needs a temporary dump in `pass_parallel.c`, env-gated, that is never committed). The classes come out ranked: receiver unknown, method not found on a named type, path not in the registry, no row. Read three examples of the largest class against the source. One of them names the fault.
3. **Fix the smallest cause** in `base/`. Build (`basebuild.cmd`, about one minute).
4. **Measure** with `cmp/rround.sh <name>`: it copies the build, indexes the four Rust corpora into a scratch store and prints the before and after shares.
5. **Read the difference** with `cmp/rdiff.py <old> <new> [n]`: caller-to-target pairs gone and added, by strategy, with random samples. Edges are one per caller-to-target pair, so compare pairs, never call sites. Read the samples against the source. A removed proven edge or a new guess is a fault of the fix until shown otherwise.
6. **Iterate 3 to 5** until the samples are clean. Then split into one fix per commit, build each split state, and measure each so every message carries its own numbers.
7. **Judges.** Probes (all met except open 8/1 and understand 25/2), then one agent round on probe set 5 (`grade.py`).

What the engine's own rows showed that the edge counts could not: a guess is often wrong for a reason the engine already knows (it typed the receiver as a std type; it resolved the site to another target). Use that knowledge to drop the guess before inventing new inference.

**The gap this loop has (open, 12 December 2026).** The share of proven Rust edges went from 22 to 40 percent at the start to 50 to 88 percent now, and agent cost on the Rust tasks did not move outside noise (286 to 333 calls a round, seven rounds). The sessions of p5r4 and p5r5 were read: the cost sits in the chain tasks, where `trace` stopped at a gap in the graph and the agent bridged it by hand with `open`. defs-18 and defs-19 closed the ripgrep gap (p5r7: `trace` up from `quit_byte` reaches `crates/core/main.rs` `main`), yet the agent still opened 8 ranges after it. Until a round shows fewer calls outside the noise band, the edge share is a measure of the base, not of the harness.

### Round log (probe set 1, 11 December 2026)

Arm A (no Astrolabe) ran once per agent (r1) and is the control for every later round. Single-run B/A ratios moved by up to 2× on tasks no change touched, so each round is judged by the count its fault should move.

| round | build / base | found by reading | changed | direct measure |
|---|---|---|---|---|
| r1 | t27 / 0.12.1 | Perl tests `t/*.t` never indexed (110 of mojo's files); `trace` refused `file:Name`; 0.12.1 dropped Go methods sharing a name in one package (63% of kubernetes' methods, 20% of gin's); a guessed edge (`handle` through a parameter) stored as `lsp_strategy_cross_file` 0.92 and shown as certain | — | Flash B: 17 `not_in_index` answers in 228 calls |
| r2 | t28 / 0.13.0 | — | `.t` `.bats` `.fypp` `.rockspec` mapped (Astrolabe's own base config); `file:Name` resolved; base 0.13.0 (adapter for schema 7) | `not_in_index` 17 → 1 |
| r3 | t29 / 0.13.0 + F# patch | every call failed: 0.13.0's `<project>.db.adr.db` sidecar was read as a project; a re-index after a base change kept the old parse; agents used `ListAgents`/`SendMessage` to ask another local session | F# members indexed (base patch: 0 → 122 methods on giraffe); a precise index demotes a base edge it does not confirm | void round (B 5.3× A, 2 wrong) |
| r4 | t30 | 5 `not_in_index`: `sub X`, `file:271`, `dir/pkg.Name` | sidecars skipped, one bad database no longer hides the rest; base build recorded per project, a different build re-parses; outward tools blocked and voided in grading | all 12 right, B/A input 1.00 |
| r5 | t31 | a "wrong" mojo count was right: the grader's test rule did not know Perl's `.t` (judge fixed, the change recorded here) | keyword prefix, `file:line`, Go package path resolved | `not_in_index`: Flash 17 → 0, Qwen4 16 → 3; all valid sessions right; B/A input Flash 0.77 (B cheaper on 11 of 12), Qwen4 0.87 on 7 (5 sessions void: Qwen4 server `API Error: 500`, rerun) |

| r6 | t32 / own base (installed; main store migrated on first use) | Qwen4's 500s were Claude Code's `ToolSearch` result (a `tool_reference` block its chat template cannot render); every chain answer graded wrong in both arms: the grader looked the symbol up by a node id the re-index had renumbered (judge fixed: file, name, line) | `ENABLE_TOOL_SEARCH=false` in the runner | Qwen4: 12 of 12 valid and right, B/A 0.68, B cheaper on 9; Flash 12 of 12 right, B/A 1.49 |
| r7 | t33 (installed) | — | `gin.go:250-255`, `file::Name`, Go `pkg.Name` by folder resolved | noise band measured: A against A 0.79, B against B 0.81. Flash B/A over three runs 1.49, 1.10, 0.99: a tie. All 60 Flash sessions right |

### Round log (probe set 2, 11 December 2026)

Probe set 2 (`~/.cache/astrolabe/bench/tasks-probe2.json`, sha256 `0d6f6409…`): ocaml-lsp (OCaml), polly (C#), elm-spa-example (Elm), the three where t4's Flash B cost most against A. Arm A ran once (r8) and is the control.

| round | build / base | found by reading | changed | direct measure |
|---|---|---|---|---|
| r8 | t33 / own 0.13.0 + F# | OCaml: a function inside `module M = struct … end` had the file's QN, so same-named functions in one file were one identity: one node holding the others only as `variants` spans, with every body's calls merged onto it (386 `create` in `lsp/src/types.ml` → 1 node with 386 variants; first written up as "lost", corrected the same day after checking the previous base: spans and edges were kept, identity was not). `trace` up `receive_response` listed 2 test callers that call a local `let receive_response () =` of their own (base `unique_name` 0.75) | — | Flash: 9/12 right in both arms; B/A input 1.40; OCaml B calls count 36, impact 30 (A 12, 16) |
| r9 | t34 / + OCaml patch | B, told `request` is an "entry point", spends 15–30 calls finding `Client.request` (a functor application the base does not resolve) | base: OCaml module scope (upstream PR #3321; Function 3,609 → 5,544, CALLS 3,913 → 5,839 on ocaml-lsp); Astrolabe: a name-matched call edge whose caller binds the callee's name itself (`let name`, `def name`, `name :=`, a parameter) is dropped (`src/shadow.rs`). `trace` up `receive_response`: 3 callers (2 false) → 1, and on the new base 4 (2 false) → 2, both real (`rpc.ml:261`, `:318`) | Flash B/A 1.52 (noise band); OCaml B calls count 36 → 24, impact 30 → 19, usage 10 → 22, chain 40 → 41 |
| r10 | t35 | — | `trace`: a product entry point also says how many lines write `.name` (or `::name`, `->name`) with none linked to it (ocaml-lsp `request`: 143 lines in 60 files, equal to grep). Cost: +18 ms on ocaml-lsp, +0.6–1.1 s on kubernetes | Flash: all 8 undisputed tasks right in every round; their B/A input 1.05 (r8), 1.45 (r9), 1.16 (r10): noise. The 4 disputed tasks, read by hand: A and B both right (OCaml count: 2 product calls, 0 test, in every arm and round; OCaml chain: `Make.request`/`Make.Batch.request` through `Client`/`Server`). OCaml count calls 36 → 24 → 20 |
| r11a | t36 | B in polly impact: `open` refused `PublicAPI.Shipped.txt` (a file the base does not index, which `locate` finds), and the agent read the same lines with `Read` | `open` serves a file inside the repository that the index does not hold, marked "not in the index: as on disk now"; still refused: paths outside the root, missing files, binary content. `fsv open` unchanged (the same one older miss) | (built into t37; measured with r11) |
| r11b | t37 | Qwen4 r10: `impact files=[…]` answered "exact · nothing in the index depends on this change" for the file holding `AddChaosBehavior`, which has 11 call sites. The base links no C# extension-method call made in the project (0 CALLS edges), and `impact` with `files` alone read no caller at all | `impact files=`: the callers of every function and method in the file. `trace` (empty walk or depth 1) and `impact`: an atom with no recorded caller says how many lines write `.name`, none linked to it, and the answer becomes `candidate`. polly `AddChaosBehavior`: "exact · nothing" → "candidate · `.AddChaosBehavior` on 18 lines in 6 files", equal to git grep over the indexed files (20 in 7 counting `PublicAPI.Shipped.txt`, which the base does not index) | Flash r11: all 8 undisputed right; B/A input 1.24 (noise band); polly impact calls 27 → 20 (A: 20). Qwen4 r10 (t35): all undisputed right, B/A 1.35 |
| r12 | t38 / + C# extension patch | The base binds no call to an extension method the project defines: `cs_parse_signature` drops `this`, the lookup walks only free functions, and the `cs_method_typed_unindexed` marker suppresses the fallback (polly `AddChaosBehavior`: 0 edges, 11 call sites). And Astrolabe counted only `lsp_*` and `import_map` as resolver-backed, so every edge the C#, PHP, Perl and Ruby resolvers bound by type was shown as a name guess | base: project extensions registered as free functions with a `this` first parameter; a named receiver ranks first, a type parameter or unknown type only when nothing named matches, an extension on `object` never (it drew 229 `policy.ExecuteAsync` calls to a benchmark helper in the first build, so the rule was added and its test seen failing first). Upstream PR #3323; polly CALLS 6,161 → 7,664, `cs_extension_method` 0 → 1,450, a sample of 10 checked against the source: 10 right. Astrolabe: one rule for resolver-backed edges (`src/firm.rs`) replaces 5 copies (atom, enrich, risks, kernel, and the `fsv traceup` probe, changed with the tool it mirrors; `fsv traceup polly` met before and after). `trace` depth 1 on `AddChaosBehavior`: "nothing reaches it" → 6 resolver-backed callers, each checked against its line | Flash: all 8 undisputed right, B/A input 1.05. Qwen4: all 8 undisputed right, B/A 0.98 (r10: 1.35); polly count 2 calls (A 7), polly chain 8 (A 31). All inside the noise band. The polly chain key now has callers only because the base gained edges: that key is computed from the base graph, so it moves with the system it judges, and is still counted as disputed |

C# overloads (polly: `CacheAsync` 30 times in one file) are also one node with `variants`. Upstream does this on purpose ("one identity"), so it is not counted as a fault here.

Judges disputed in this set (not edited; each is wrong on its face, so these tasks are read by hand and reported apart):
- ocaml `receive_response` count: the key counts a use only in the form `name(` or `.name`. OCaml calls `receive_response req resp` do not match; the tests' local `receive_response ()` does. The key is therefore "product 0, test 6", where the source has 2 product calls and 0 test calls to this function.
- ocaml `receive_response` chain: the expected callers are base edges filtered to those test files, which are the two false edges.
- polly `AddChaosBehavior` chain: the key has 0 callers; no answer can pass.
- elm `articles` impact: the key counts `feed.articles` and `model.articles` in `src/Article/Feed.elm`, record fields, as uses of `Endpoint.articles`. Both arms rightly left the file out and were graded wrong.

**Probe set 2 closed** after r12: every undisputed answer right in every round for both agents; the remaining B cost is the agent widening the job (polly impact: after `impact` answered, 26 more calls into public-API files and the docs build).

### Probe set 3 (`tasks-probe3.json`, sha256 `025a0cbe…`): bloc (Dart), zls (Zig), nextflow (Groovy)

Definitions check before any agent ran (source regex against Function/Method nodes, by name per file): Zig 71 of 1,058 names missing and Dart 53 of 945 (mostly the regex), Groovy 2,039 of about 9,000. The Groovy loss: a `/** */` comment whose text does not end in a period is a syntax error before a class member in tree-sitter-groovy, and the error can swallow the rest of the file (bisected to `/** plain doc */` against `/** plain doc. */`). Base fix: re-parse a view with each doc opener read as a plain comment, kept only when it reads fewer error lines (upstream PR #3324; its test failed first with `parse_unusable`, and passed only after a second fix: the error count must treat a root that is itself ERROR as the whole file). nextflow: Method 11,978 → 12,640, unusable files 59 → 32, CALLS 34,182 → 35,840. Still open in Groovy after p3r2: 19 untyped declarations in files whose reparse reads no better, varargs (`String... xs`) and `as int[]` lines (error lines, the method kept), a constructor with a modifier (an error line), and 1,122 nextflow files that parse only in part.

| round | build / base | found by reading | changed | direct measure |
|---|---|---|---|---|
| p3r1 | t38 / + Groovy doc patch | zls impact: B 34 calls (A 18), most of them walking test files; nextflow usage: the agent asked `locate createTask detail=2` for a name with 177 occurrences in 50 files and got a 24,540-token first page, which then rode in every later turn | — | Flash: 24 of 24 right (A and B); B/A input 1.22 (noise band); B cheaper on 4 of 12 |
| p3r1q | t38 / base built from `base/` (same counts as the patched build on polly, ocaml-lsp and nextflow: labels, edge types, property bytes, call strategies) | Qwen4 bloc impact: `impact atoms=["…/get-selected-text.ts#getSelectedText"]` was read whole, "not in index", and the answer said "nothing in the index depends on this change"; the agent then widened (`locate text=test`, 15,736 characters). nextflow count: the first call was `locate createTask` at 24,292 characters | — | Qwen4: 24 of 24 right (A and B); mean input A 90,478, B 97,837 (B/A 1.08, noise band) |
| p3r2 | t40 / + Groovy untyped methods (base ed7f345) | (from p3r1 and p3r1q) | base: a Groovy method with modifiers and no type (`static private check(String s)`) is parsed again from a same-length view with `def` over its last modifier; kept when it reads no more error lines. It errored, or parsed without error as something else (`protected defineHashingParams()` read as `def` + `ineHashingParams`). nextflow: untyped declarations without a node 121 of 122 → 19 (my earlier "200 of 201" came from a looser regex), Method 12,640 → 12,719, Function 4,672 → 4,701, CALLS 35,840 → 36,033; base index time unchanged. Astrolabe t39: `locate text=NAME` lists lines that hold the name only inside longer names by those names, with counts and the call for their lines (createTask detail 2: 177 items 24,509 tok → 7 items 2,975 tok; the 84 locate calls Flash made in p3r1, replayed: 171,214 → 124,522 tok). t40: `path#name` resolves (bloc: not_in_index → 3 callers); `impact` on nothing found says what depends on it is unknown | Flash: 24 of 24 right (A and B). Mean input A 113,660 → 92,416 with nothing changed in A, so B/A is not read. B direct: largest answer in nextflow count 24,785 → 2,490 characters, usage 75,095 → 4,519, chain 75,526 → 42,168; nextflow B input count 111,700 → 58,306, usage 159,359 → 72,806, chain 1,568,398 → 869,530. 13 B calls in 3 sessions got `project_unknown` (see p3r3) |
| p3r3 | t41 / + Zig test blocks (base bf40b86) | p3r2: (1) the base swap made the first session on each project delete and rebuild it, and the 5 sessions beside it got `project_unknown` for its whole duration; (2) zls `trace up guess=true` on `indexToPositionWithMappings` (6 callers) answered 1,162 "callers", 12,787 tokens, walking through `test "std.ArrayList"` | t41: a rebuild writes a mark; a lookup that finds no project while a mark covers it waits for the index lease (as queries do), then looks again (race in a scratch store: t40 project_unknown at once, t41 waited 12 s and answered; a stale mark answers in 58 ms). base: a Zig test block carries the generated mark, so only its qualified name registers (CALLS into test blocks 153 → 36; the same trace: 1,162 items 12,810 tok → 665 items 972 tok, entry points 143 → 6; 31 `allocator` guesses moved between two candidates, neither resolver-backed). Open: a test named like a function in the same file is one node with it (`indexToPosition`: span 744–760 is the test's); 34 of the 36 remaining edges | Flash (projects warmed before the run, so the t41 wait was not exercised; 0 `project_unknown`): B 12 of 12 right, A 11 of 12 (nextflow createTask usage). Mean input A 107,585, B 130,052 (B/A 1.07, noise). B dearest against A: nextflow chain 1.88 M vs 1.44 M (both arms 75 calls: the agent walks the chain on to `main`, step 3); zls count 244 k vs 122 k and impact 233 k vs 131 k: B kept searching `offsets.multiple`, opening offsets.zig 3 times, because the base flattened `pub const multiple = struct {...}` (its functions were `offsets.indexToPosition`, merged with a test and hiding the alias `pub const indexToPosition = offsets.indexToPosition;`). Base after the round: de41305 names a Zig test `test "name"` (zls: test lines with their own node 570 → 574 of 574, CALLS into test blocks 36 → 0); next, Zig containers as scopes (see p3r4) |
| p3r4 | t41 / + Zig containers (base de41305, 549b09a, 9a9701e) | p3r3: zls B searched `offsets.multiple` and opened offsets.zig 3 times; the base flattened Zig containers | base: a Zig test is named `test "name"` (test lines with their own node 570 → 574 of 574; CALLS into tests 36 → 0). A Zig container is a scope: definitions held in merged nodes 135 in 49 → 0; Function 1,596 → 1,671, Class 83 → 239, Enum 24 → 54; the alias `pub const indexToPosition = offsets.indexToPosition;` keeps its node and its 15 callers; `trace up guess=true` on indexToPositionWithMappings 665 items (168 product) → 521 (32). A qualified Zig call `Inner.init` finds `Outer.Inner.init` (repro; zls targets unchanged). Dart (bloc) and Groovy (nextflow) indexes identical by hash | Flash: 24 of 24 right. Mean input A 136,506, B 109,327 (A moved 107,585 → 136,506 with nothing changed in A; not read). zls B: count 243,585 → 69,788 (19 calls → 11), usage 46,858 → 60,071, chain 338,494 → 511,057, impact 232,802 → 438,080; single sessions. The impact session never called `impact` (419 tokens, the 6 callers): it spent 29 calls finding the tests, one `locate text="test \""` of 38,672 characters. Found after: (1) a Zig `test` block was not `is_test` and minted no TESTS edge (base 89866c8: is_test 649 → 719, TESTS 144 → 513); (2) trace/impact split tests by path only (bbc86e5); (3) `shadow` read a name inside quotes on the caller's first line as a parameter and dropped real calls: `test "indexToPosition"`, `@"textDocument/semanticTokens/full"` (79ca929: 521 → 525 callers, the 4 read). Open: `impact` names tests that call a changed atom, not tests 2 steps away (`test "indexToPosition"` via `multiple.indexToPosition`) |
| p3r5 | t42 / + base 89866c8 (Zig tests marked) | p3r4 (see its row) | t42: bbc86e5 (tests by node mark too), 79ca929 (no binding inside quotes) | Flash: 24 of 24 right. Mean input A 94,768, B 91,842 (B/A 0.97, noise). zls B: count 58,012 (A 84,038), usage 95,240 (A 39,226), impact 207,867 (A 91,634), chain 334,529 (A 264,783). The impact session's largest answer: `locate text='test "(indexToPosition\|locToRange)"' detail=2`, 48,529 characters for 2 matching lines: the words of a text holding a space were also searched one by one, so `"indexToPosition"` became a term of its own (22 + 28 lines). Next: a text holding a quote is one literal (t43) |
| p3r6 | t43 / base 89866c8 | p3r5: `locate text='test "(a\|b)"'` 48,529 characters for 2 lines | t43 (d658b04): a text holding a quote is one literal; found nowhere, its words are searched (leads kept); the case respelling no longer rewrites inside quotes. Replay of the 83 distinct quoted locate calls agents made (23 projects): 75 the same, 92,059 → 72,572 tokens, the 8 changes each read | Flash: 24 of 24 right. Mean input A 106,769, B 98,768 (B/A 0.93, noise). zls B impact 130,642 (A 107,813; B in p3r3–p3r5: 232,802, 438,080, 207,867), single sessions, not claimed |
| p3r7 | t44 / base 89866c8 | zls impact: Flash hunted the tests by hand in every round | t44 (a28e838): `impact` names the tests of the callers it lists (more than two in a file: counted, with the trace call that lists them). Replay of the 135 impact calls agents made: 119 the same, 87,940 → 89,848 tokens; zls `impact` on indexToPositionWithMappings now names test "indexToPosition" and test "locToRange" | Flash: B 12 of 12, A 11 of 12 (nextflow usage, again). Mean input A 110,306, B 110,998. zls B impact 216,140 in 22 calls: it called `impact` (call 3, the two tests named), then searched tests/lsp_features by hand for the tests that reach the function through the LSP server; those dispatch by method string (`sendRequestSync` serves every request), so no edge chain picks the selection-range tests out of ~400. Not fixed: step 3 |
| p3r7q | t44 / base 89866c8 | (same as p3r7) | — | Qwen4: 24 of 24 right (A and B). Mean input A 74,654, B 97,622 (p3r1q on t38: A 90,478, B 97,837; noise band). B dearer in count (114,386 vs 80,529) and impact (103,676 vs 57,690); B cheaper in chain (282,402 vs 450,930) and usage. Dearest single session: bloc impact B 249,387 in 26 calls: `impact` came at call 18; before and after it the agent searched for tests and the CI workflow (`.github/workflows`); both arms named the same 3 files. zls count B 135,212: `trace up` answered at call 2, then the agent re-derived the callers by `locate` and five `open`s |
| defs-1 | base a1bcc2c, b25b3b1, 329367c (cbm-swift2) | definitions check on languages no probe set had read (`cmp/defcheck.py`: source regex against Function/Method nodes, by full and last-segment name per file) | Crystal `private def` / `protected def` were not methods (shards: 157 of 687 names missing → 1). Elixir `defimpl` blocks indexed no function (ecto: 292 → 185; the rest are `quote do` bodies, operator defs the regex misnames, and doc examples). Swift: a CRLF string line continuation, typed `throws(T)` and `@Attr()` broke the parse (swift-argument-parser: 102 of 1,005 → 29; unusable files 4 → 2, partial 36 → 13). Clean: Gleam 0 of 2,146, Erlang 0 of 4,410, Clojure 2 of 315, Solidity 13 of 3,933 (18 unusable files unread). Open: Nim 1,632 of 1,632 (no grammar or lang spec in base), Lua 246 of 1,041 (all under vendor/, no File node), Scala 415 of 1,779, R 323 of 1,013, Kotlin 263 of 7,308, Julia 111 of 1,378, PowerShell 86 of 763, Fortran 69 of 2,033, Perl 30 of 598, Rust serde 85 of 1,959 (quote! bodies). CRLF: sampled gap files in 10 projects read no better as LF | no agent round |
| defs-2 | t45 / base bd2c569 (cbm-j2, installed) | defs-1 open list; `orient` on nimble listed `json(262)` and nothing of its 295 .nim files | t45 (a2c92b1): `orient` names the text files the index holds no symbols for, by extension (nimble: `unread 470 files: nim(295) nimble(151) ...`). Lua `vendor/` is skipped by the base on purpose (vendored code), not a fault; Nim has no grammar in base (owner's call). base: a definition inside a member body was never walked in Scala, Kotlin and Java (local `def`/`fun`, `val x = run { def f }`, anonymous `new X { def m }` / `object : X { fun m }`, Java enum-constant bodies); a nested Kotlin class was flat on the def side but scoped on the call side; an unnamed Kotlin `companion object` lost its members. Fixed in 893877d (Scala), 32ceb42, 6376523, bad562d (Kotlin), bd2c569 (Java); a function local to a body or an anonymous object is marked `local` and only its own file's same-module lookups can bind it (part 1 alone lost 325 TESTS edges on exposed to guesses onto test-file anonymous methods). Names without a node: upickle 415 → 22 of 1,779; exposed 263 → 1 of 7,308; commons-lang 211 → 2 of 11,601; junit5 378 → 160 of 14,356 (rest mostly `record` lines the regex misreads). CALLS sourced from a File node: exposed 732 → 150, junit5 924 → 673, commons-lang 313 → 239, nextflow 227 → 160. Open: a test caller's name guess prefers a test-file candidate even when the receiver names another class (exposed: 204 `XEntity.new` guesses onto a test companion's `new`) | p4r1 below |
| p4r1 | t45 / base bd2c569 | probe set 4 (`tasks-probe4.json`, sha256 `7287ee43…`): the train tasks of the languages fixed in defs-1/defs-2: exposed (Kotlin), upickle (Scala), shards (Crystal) | — | Flash: B 12 of 12 right, A 11 of 12 (exposed usage). Mean input A 145,410, B 150,084 (B/A 1.00, noise). B dearer on count (73,823 vs 42,383): in each count session the answer came from `trace up` by call 4–5 and the agent then verified it with `open` and `locate` (upickle: 11 calls for 3 callers) |
| defs-3 | base fdc347f (cbm-r2) | defs-1 R: `name = function` inside R6 class lists | an R function passed as a named argument of `list(...)` is named by it (R6 methods, handler lists), on def and call side alike; a `tryCatch` handler stays with its function (a first cut named handlers too and cut callers). testthat 323 → 121 of 1,013 names without a node, dplyr 109 → 72; nodes lost 0; every lost CALLS edge moved to the new function as source | no agent round |
| p4r2 | t46 (077daa8) / base fdc347f | p4r1: each B count session had its answer from `trace up` by call 4–5, whose headline summed two steps ("7 callers: 3 in product code, 4 in tests" for 4 direct callers, 1 in tests), then re-derived it | t46: a walk's headline adds `of them direct: 4 (3 in product code, 1 in tests)`. base 4c5079f (Julia: `function Base.show` named `show`; HTTP.jl 111 → 10 of 1,378 names without a node, DataFrames.jl 147 → 13 of 518) is built, not in this round | Flash: 24 of 24 right. Mean input A 131,714, B 95,990 (B/A 0.96, noise). B count sessions, p4r1 → p4r2: upickle 6 → 5 turns (73,823 → 52,245), shards 6 → 4 (67,988 → 44,850), exposed 7 → 5 (128,515 → 81,995); single sessions, same direction in 3 of 3, not claimed. Dearest B: upickle impact 599,444 in 25 calls: `impact` only at call 20, after searching build.mill and CI for what runs the benchmark the symbol lives in (step 3) |
| defs-4 | base 4c5079f (cbm-jl1, installed) | defs-1 Julia and PowerShell | Julia: `function Base.show(...)` / `Base.length(x) = 1` were named `Base`, one node per file; now named by the function (HTTP.jl 111 → 10 of 1,378, DataFrames.jl 147 → 13 of 518; see the commit for the edges). PowerShell (pester, 86 of 763): open. Pester.Runtime.ps1's Invoke-ContainerRun parses as one error region and the functions after it (27) get no node; not CRLF, not the empty script block, not `foreach ($private:x ...)`, not a hashtable argument before a switch; a line-range bisection did not isolate it | no agent round |
| p4r3 / p3r8 | t47 (e793cc1) / base cbm-jl1 | p4r2 upickle impact (35 calls) and p3r7q bloc impact (26): call sites found in 1 to 3 calls, the rest spent proving which tests reach the function; `impact` said nothing when none did | t47: when no test is found one step up, `impact` walks on up over every recorded call (name-matched too) and says either that none reaches it (how far, the entry points by file) or which test files it reaches, a file writing a walked name as a string first | Flash, A and B: 48 of 48 right. B impact sessions: calls 24, 24, 13 / 24, 11, 12; `impact` at call 22, 18, never / 23, never, 9: the new answer came after the hunt. Not an effect |
| p4r4 / p3r9 | t48 (899aa37) | p4r3/p3r8: `impact` called last, as a check | t48: the `impact` description leads with every caller and whether tests reach it (manifest 2,500 of 2,500) | Flash, B only, graded against A of p4r3/p3r8: 24 of 24 right. `impact` at call 3, never, 4 / 3, never, 1 (by call 4 in 4 of 6, before 0 of 6). Calls 19, 27, 8 / 20, 12, 16: no fall. The agents then searched build files and test frameworks ("no test in the index") and, in zls, LSP feature tests reached through a dispatch by string |
| p4r5 / p3r10 | t49 (f0613ee) | p4r4/p3r9 sessions above | t49: tests further up that write a walked name no identifier can spell as a string (zls: 7 LSP feature test files, each checked against its handler; kubernetes: none, +0.2 s); when none is found, whether any test-like text file lies outside the index (bloc, upickle: none) | Flash, B only: 24 of 24 right. Calls 28, 28, 12 / 23, 17, 20; `impact` at 10, 4, 2 / 3, 3, never. Session length did not fall over three builds: the tests answer is now complete, and the agents search on anyway. Not claimed |
| defs-5 | base 17de997, 45b7b75 (cbm-gdoc1, built, not installed) | p3r7 nextflow chain: `AzBatchTaskHandler.submit` had no caller but a wrong guess; abstract `TaskHandler.submit()` had no node | Groovy: a method with no body (abstract, interface) in a class body is a method (nextflow defs without a node 1,830 -> 1,440 of 9,498; OVERRIDE 355 -> 560); a doc comment that runs past its own end (TaskConfig.groovy: lines 52-774) triggers the masked parse (1,440 -> 1,352; TaskConfig 5 -> 76 methods). Open: `handler.submit()` with a typed parameter has no edge (Groovy has no parameter-type resolution; with many candidates the guess gives up); 119 of 326 classes declared `implements` without `extends` are not a node under their own name (the grammar can put the interface in the `name` field) | no agent round |
| defs-6 | base f62da26, 7d8aa94 (cbm-gptype3, installed) | p3r7 nextflow chain: the walk stopped at `AzBatchTaskHandler.submit` | Groovy `class X implements Y` without `extends`: written as `extends` in the parse view, so the class keeps its name (not a node under its own name 119 -> 29 of 326; classes named after a JDK interface 14 -> 0; defs without a node 1,352 -> 1,251 of 9,498). A call on a typed parameter goes to the declared type's method (`param_type`, both resolvers; visibility from the import text, since the import map binds `java.nio.file.Path` to nextflow's shim): 270 edges, 30 wrong guesses replaced, all read. t50 (0bf2116): an override is reached by the resolver-backed callers of the method it overrides, as leads; `param_type` counts as resolver-backed. `trace up guess=true` from createTask now ends at `submitLoop > submitPendingTasks > TaskPollingMonitor.submit > AzBatchTaskHandler.submit > submitTask > runTask > createTask` | see p3r11 |
| p3r11 / p4r6 | t50 / base cbm-gptype3 | defs-6 | (round) | Flash, B only (graded against A of p3r8/p4r3): p3r11 12 of 12, p4r6 11 of 12 (exposed usage: one valid citation). nextflow chain 59 calls, 1,276k (p3r7-p3r10: 44, 31, 53, 55 calls): the agent reached `submitLoop` by call 14, one `trace up` per level (name-matched edges stop each walk at one step), then walked to `main` by `locate`. Above `submitLoop` the graph breaks: `Threads.start('Task submitter', this.&submitLoop)` is a Groovy method pointer, recorded as no edge, and `trace` does not follow CALL_REFERENCE edges in any language (Java `this::run`, Kotlin `::f`). Next: both. Other B sessions within noise of earlier rounds |
| defs-7 | base 3fdb39f, 7b74053 (cbm-gfield1, installed); t51 6c09542, t52 f993612, t53 4179411 | p3r11 nextflow chain: nothing above `submitLoop` | Groovy method pointer `this.&m` (access_op with `.&`): CALL_REFERENCE with the name guess's strategy in the edge, both resolvers (nextflow 33 USAGE -> 33 CALL_REFERENCE, 31 right, 2 wrong as before). t51: going up over calls also follows CALL_REFERENCE (one without a strategy is language-server proven, resolver-backed); `impact` says "passes by reference" (trace up submitLoop 0 -> 1 caller; junit5 DiscoveryIssue.message direct 6 -> 17). t52: unindexed test-like files by folder and kind (nextflow impact 3,388 -> 393 tokens). Base: a Groovy class field keeps its declared type; a call on it goes to that type's method (`field_type`, 322 edges, 36 wrong guesses replaced, all read); t53: `field_type` is resolver-backed (trace up TaskPollingMonitor.start 0 -> 1, Executor.init). Rejected after measuring: dropping Groovy name guesses whose receiver has a JDK type (extension modules such as FilesEx add methods to `Path`; AzPath implements `Path`; unparsed project classes look external) | see p3r12 |
| p3r12 / p4r7 | t53 / base cbm-gfield1 | defs-7 | (round) | Flash, B only: 12 of 12 and 12 of 12. p3 B 205 calls, 2,299k (p3r11 245, 2,882k); p4 B 189 calls, 1,534k (p4r6 168, 1,579k). nextflow chain still 59 calls: the agent passed `depth` four times and each answer was "nothing reaches it": with `depth`, trace walked resolver-backed edges only from the first step | t54 |
| p3r13 / p4r8 | t54 (trace.rs) | p3r12 nextflow chain | With `depth`, going up keeps the direct name-matched callers, call references and the override step, as without `depth` (submitPendingTasks depth 3: nothing -> 8; bloc getSelectedText depth 2: nothing -> 3) | Flash, B only: 12 of 12 and 12 of 12. p3 B 199 calls, 2,250k; p4 B 172 calls, 1,584k. nextflow chain 44 calls, 996k (one session; not claimed): it reached the monitor by call 13, then searched down from `main` by `locate` (above Executor.init the code is dynamic: `def result = clazz.newInstance(); result.init()`). t55 (after this round): a walk that stops at a node whose callers are all name-matched marks it `stops` with the call that goes on, not `entry` and "none linked" (zls: 6 false entry points -> 0) | see p3r14 |
| p3r14 / p4r9 | t55 (reach.rs, shape.rs) | p3r13 | (round) | Flash, B only: 12 of 12 and 12 of 12. p3 B 216 calls, 3,208k; p4 B 179 calls, 1,755k. nextflow chain 86 calls, 2,072k (one session): it walked the graph one `trace` per level from createTask through submitLoop, start, Executor.init, createExecutor up to ProcessDef (about 45 calls, mostly trace), then read the dynamic dataflow part by open/locate. The cost is now one call per level, not missing edges. bloc impact (p3r13, 17 calls) never called `impact`: trace up, then 12 calls hunting tests by hand. Next: what makes a walk up one call for a chain; how `trace` up points to `impact` for tests | defs-8 |
| defs-8 | base c768034 (cbm-sclass1, installed); t56 c116b1f, b0e4d0e | p3r14 | Measured first: `trace up guess=true` from nextflow createTask gives 414 callers, 5,074 tokens, with wrong chains (`runTask > submitTask > schedule > ... > abort > notifyError`): walking name-matched edges further is not the answer. Instead, a bare call (`m()`, `this.m()`) to a Method of the caller's own class (Groovy, Java, Kotlin, Scala, Dart, Crystal) is bound by the class: strategy `same_class` (nextflow 3,695 edges, bloc 100, exposed 720; only the strategy changed, no target moved; read: nextflow 24 of 25 right, the 25th bound to a field and now excluded; bloc 15 of 15; exposed 25 of 25). t56: firm.rs counts it (TaskPollingMonitor.submit: candidate, walk stops -> exact, 2 resolver-backed). createTask unchanged: AzBatchService.groovy's methods have no class (grammar). t56: when no test is on a `trace` up walk, one line says how far that holds (with guess: and impact's outside-the-index check; without: names `impact`). Parked: the Groovy grammar (murtaza64 tree-sitter-groovy, vendored unchanged) has no `implements`, no `new X<>()`, no constructors, no enum or trait; 1,136 of 1,708 nextflow Groovy files have an ERROR node, 192 that declare a type have no type node. Adding `implements` and generic `new` (regenerated with tree-sitter 0.25.10): 192 -> 181, but 25 files lose 289 methods (an inner error such as `protected TaskId() { }` now closes the class early); not committed | see p3r15 |
| p3r15 / p4r10 | t56 / base cbm-sclass1 | defs-8 | (round) | Flash, B only: 11 of 12 and 12 of 12. p3 B 239 calls, 2,946k (p3r14 216, 3,208k); p4 B 186 calls, 1,799k (p4r9 179, 1,755k). Miss: nextflow createTask usage cited three test lines as bare `:812` under a file heading (grade.py counts `path:line`; 1 valid citation of 2). nextflow chain 60 calls. bloc impact: `impact` at call 2 said "none found ... and no text file outside the index sits where tests sit"; the agent's next words were "let me check for tests and non-indexed files" (15 calls): more wording does not settle it for this agent | p3r16 |
| p3r16 / p4r11 | t56 / base cbm-gram6 | Groovy grammar | (round) | Flash, B only: 12 of 12 and 12 of 12. p3 B 219 calls, 2,226k (p3r15 239, 2,946k); p4 B 206 calls, 2,377k (p4r10 186, 1,799k: no Groovy there, same exe, so this is the noise). nextflow: chain 54 calls, 900k (60, 1,579k); impact 8 (18); usage correct again. shards chain (42 calls): trace up from GitResolver.local_path said 0 callers (Crystal bare calls unrecorded), then about 30 files read by hand. zls chain (46): 30 `trace` calls, one per `stops` row: every Zig edge above step 1 was name-matched | defs-9 |
| defs-9 | base 41146f4 Groovy grammar (cbm-gram6), 4c97006 Crystal bare names, ad4bba7 + a851cb4 + 234cd53 Zig; t57 38a87ec, t58 e1e950a (installed with cbm-zig6) | p3r15, p4r11 sessions | Groovy grammar (murtaza64, now edited, grammar.js kept beside parser.c): implements, constructors, `new X<>()`, abstract/volatile/transient, generic superclass, Java for-each, `@T(a = b)`, many catch and multi-catch, `assert x, msg`, `static {}`, varargs, untyped methods and fields, throws, casts, `(a) -> e`, assignment in parentheses, `List.<T>of()`, `?`, final parameters, dotted types as one token. nextflow: files with ERROR 1,136 -> 611 (src/main 784 -> 336); typed files without a type node 192 -> 130; Method 10,942 -> 13,410; CALLS 38,465 -> 40,644. Tried and dropped: enum (generation past 8 minutes), package-qualified types and generic methods (14.3 MB parser for 9 files). Crystal: a bare name that is no local is a call, kept only as same_class (shards +128 edges, 20 of 20 read right; GitResolver.local_path 0 -> 6 callers; trace up cache_path 4 -> 59 callers). Zig: `const x = @import("../x.zig")` binds x (local name was "zig") to the file's Module (import_map 54 -> 412); calls into std/builtin are no guesses (353 + 23 dropped; a broader rule dropped 56 right `tracy.trace` edges and was narrowed); a bare call into an enclosing container is `lexical_scope` (1,008 edges, 15 of 15 read right), backed in firm.rs (t58: trace up indexToPositionWithMappings 6 of 8 -> 11 of 11 resolver-backed). t57: impact's TESTS dedupe matched `r:1x` inside `r:1x5` (38 rows in 9 of 178 stores) | see p3r17 |
| p3r17 / p4r12 | t58 / base cbm-zig6 | defs-9 | (round) | Flash, B only: 12 of 12 and 12 of 12. p3 B 252 calls, 3,099k (p3r16 219, 2,226k); p4 B 198 calls, 2,117k (206, 2,377k). Chains: zls 41 (46), shards 34 (42), exposed 16 (31), nextflow 66 (54); zls count 21 (9): within the noise of the last two rounds, nothing claimed. zls chain: the walk now ends where the code is dynamic (LSP handlers reached by comptime dispatch on `@"textDocument/..."` names); the agent traced each direct caller (13 traces), then read the dispatch. t59 (after this round): a walk up with only test callers says the function is an entry point itself | next |
| p3r18 / p4r13 | t59 / base cbm-zig6 | t59 entry-point line | (round) | Flash, B only: 12 of 12 and 12 of 12. p3 B 218 calls, 2,693k (p3r17 252, 3,099k); p4 B 172 calls, 1,558k (198, 2,117k); within noise, not claimed. exposed chain 17 calls. nextflow chain 56 calls, 1,319k: 17 `trace up` calls, each with a depth (3 to 10), most of them one level each (read below) | see defs-10 |
| defs-10 | base 9017d8d Kotlin final class, 6e7cc79 Groovy `this.&m`, fdbd85b Groovy one-parameter lambda, 6a31cf2 + 2ca8b03 Groovy parse view (package-qualified declared types, generic methods), 1bbf45f Groovy getter-typed receiver; t60 (installed with cbm-gget1) | p3r18 nextflow chain; defs-1 open item (exposed `XEntity.new`) | Kotlin: a name guess `X.m` onto a method of a final class not named X is dropped (exposed: CALLS -493 +1; 195 of 204 edges into a test companion's `new`; 25 of 25 other drops sampled were wrong guesses). Groovy: the p3r18 walk stopped because AzBatchService.groovy was one whole-file parse error (a package-qualified parameter type, a one-parameter lambda, a generic method): its 65 methods were functions and every edge between them a name match. Now a class with 64 methods; runTask -> createTask same_class; `this.&submitLoop` same_class (22 pointers); `batchService.submitTask` typed through `getBatchService()` (27 edges firm, 4 wrong targets corrected). nextflow parse_partial 633 -> 610, Method 13,410 -> 13,571. t60: the walk up takes the override step (resolver-backed callers of an overridden method, as leads) at every step, not only the first: createTask depth 12 reached 7 items, now 14 items up to Executor.init (918 tokens); shards cache_path stops 10 -> 3. Tried and dropped: following name-matched callers wherever no resolver-backed one goes on (createTask: 71 items, 4,722 tokens, with wrong leads among them: `values.init()` -> Executor.init, `task.workDir?.resolve(...)` -> DefaultTaskCacheStrategy.resolve, `super.submit()` in AgentTaskHandler -> Executor.submit) | see p3r19 |
| p3r19 / p4r14 | t60 / base cbm-gget1 | defs-10 | (round) | Flash, B only: 12 of 12 and 11 of 12. p3 B 223 calls, 2,985k; p4 B 158 calls, 1,564k. Miss: exposed usage cites `exposed-tests/.../CoroutineTests.kt:124` (the agent elides paths; 1 valid citation). nextflow chain 52 calls: its first `trace up` reached Executor.init at step 8 | see defs-11 |
| defs-11 | base: Groovy parse view `"""\` (triple-quote continuation), Groovy receiver chain (`type_chain`, with `type_import` on definitions), bare call binds to the own class's method first (Groovy, Java, Kotlin, Scala, Dart, Crystal), Java/Kotlin/Groovy import symbol fallback stops at the package; t61 firm `type_chain` (installed with cbm-gimp1 after p3r20) | p3r19 nextflow chain (52 calls: the walk reached Executor.init in one call, the agent then climbed from ExecutorFactory by hand) | nextflow: the triple-quote view alone gave 93 files a class (Method 13,571 -> 15,242, parse_unusable 21 -> 7); it also exposed a precedence fault: a bare `submit(handler)` in TaskPollingMonitor went to GridTaskHandler.submit, one of 21 by that name, and the walk lost TaskPollingMonitor.submit's caller (fixed by the own-class rule: 185 nextflow sites move, 12 of 12 read right). `session.executorFactory.getExecutor` (ProcessDef, the call that makes each executor) now binds to ExecutorFactory (253 type_chain sites; a first version sent `task.workDir.resolve` to nextflow's shim Path, fixed by reading each member's own import). Imports: nextflow IMPORTS 10,928 -> 6,292 (bogus edges to nodes named `transform`, `file`, `io` ...), exposed 895 fewer | see p3r20 |
| p3r20 / p4r15 | t61 / base cbm-gown2 | defs-11 (without the import fix) | (round) | Flash, B only: 11 of 12 and 11 of 12. p3 B 199 calls, 2,502k; p4 B 179 calls, 1,710k; within noise, not claimed. Misses: exposed usage again `.../` paths; nextflow createTask usage answered with the chain above it (one real call site cited, by bare file name). Chains: nextflow 64 calls, 1,093k; zls 19 | next round with cbm-gimp1 |
| p3r21 / p4r16 | t61 / base cbm-gimp1 | import fallback fix | (round) | Flash, B only: 12 of 12 and 12 of 12. p3 B 204 calls, 3,379k; p4 B 178 calls, 1,706k. nextflow chain 65 calls, 1,893k: the walk ended at Executor.init (`def result = clazz.newInstance(); result.init()`: no local was typed). bloc impact 39 calls: 25 by hand hunting tests before `impact` at call 26 | see defs-12 |
| defs-12 | base: Groovy local receiver types (`Type x =`, `def x = new T(...)`, `def x = y.newInstance()` with `Class<? extends T> y`), read in the chain pick (installed as cbm-gloc1) | p3r21 nextflow chain | nextflow type_chain sites 253 -> 767 (12 of 12 new sampled match the local's declaration); `result.init()` in createExecutor -> Executor.init; one `trace up` from createTask now gives a 15-step chain from ProcessDef.run | see p3r22 |
| p3r22 / p4r17 | t61 / base cbm-gloc1 | defs-12 | (round) | Flash, B only: 11 of 12 and 12 of 12. p3 B 210 calls, 2,141k (p3r21 204, 3,379k); p4 B 148 calls, 1,322k (178, 1,706k); within noise, not claimed. nextflow chain 47 calls, 879k (65, 1,893k; one session). Miss: nextflow createTask usage cited the one product call and named the four test calls without lines (its first `locate` listed them) | see defs-13 |
| defs-13 | base: Zig `@import("features/x.zig").f(...)` binds to that file's `f` (import_map); Zig `x.m()` on a parameter or local binds through its declared type (`x: T`, `x = T{`, `@This`) as type_chain (installed as cbm-zrecv1) | p3r22 zls chain: 13 `trace up` calls, one per handler, each stopping at a name-matched edge | zls: 21 edges import_map (no target moved), 841 type_chain (759 same target, 51 moved; 47 pairs replaced, each on the declared type; `builder.finish` in semanticTokens no longer bound to references.zig); http.zig 68 type_chain. One `trace up` from indexToPositionWithMappings: 11 callers / 6 stops -> 30 resolver-backed callers to Server.loop | see p3r23 |
| p3r23 / p4r18 | t61 / base cbm-zrecv1 | defs-13 | (round) | Flash, B only: 12 of 12 and 12 of 12. p3 B 194 calls, 1,848k (p3r22 210, 2,141k); p4 B 183 calls, 1,541k (148, 1,322k; p4 has no Zig, noise). zls chain 15 calls, 80k and zls impact 11 calls, 86k: the lowest of 23 rounds for each (one session). The chain agent then found main -> loop by hand: `server: *zls.Server` names the build module `zls`, which nothing binds (needs build.zig module names and the re-export; parked) | (next) |

Harness faults found on the way: the 64 U6 sessions on disk are empty (0.004 s each; void, nothing was learned from the held-out set); a Qwen4 `API Error: 500` ended one session (now graded void); 8 earlier sessions reached outside (5 in `cb19`, the t19 ContextBench TEST run, one of which, cb-26 arm B, was helped by another session and scored correct).

---

### Direction from 12 December 2026: the ten most used languages, Rust first

**State after defs-25 (12 December 2026; installed Astrolabe t66, base cbm-rc15; main pushed once at the owner's word, later commits local).** Resolver-backed share of CALLS:

| project | first count | now | name guesses left |
|---|---|---|---|
| cargo (Rust) | 35% | 88.8% | 5,317 |
| clap (Rust) | 22% | 84.9% | 1,913 |
| ripgrep (Rust) | 40% | 67.5% | 1,922 |
| serde (Rust) | 28% | 55.5% | 698 |
| vue core (TypeScript) | 34% | 81.4% | 1,186 |
| prettier (JavaScript, smoke1) | 49.3% | 62.3% | 2,801 |
| zod (TypeScript, smoke1) | 51.4% | 77.5% | 683 |
| polly (C#, smoke1) | 60.1% | 45.4% (defs-25: 1,083 wrong-sibling-prone firm edges became leads) | 4,439, of them 1,375 cs_extension_unresolved leads (CALLS 7,763 -> 8,131) |
| django (Python) | 64% | 64.4% (defs-24: no pair changed) | |
| black (Python, smoke1) | 83.1% | 83.5% | |
| pytest (Python) | 87.0% | 88.9% | |
| jinja (Python) | 88.2% | 91.7% | |
| flask (Python, smoke1) | 78.4% | 77.0%: 44 pairs added, 11 lsp_method and 33 name guesses, about half wrong (see Next 6) | |
| caddy (Go) | 69% | 69.1%, not touched | |
| commons-lang (Java) | 80% | 80.7%, not touched | |

Rounds p5r1 to p5r10: 31, 32, 31, 32, 32, 32, 32, 30, 32 and 32 of 32. The misses: two disputed keys (cargo `into_vec` count; django `simple_tag` count, whose key counts library.py's docstring lines as uses, so the agents' 6 passes only when a stray number falls in 7 to 11), an agent write-up without file:line, and vue `stringifyStyle` usage cited at function-start lines. The four non-Rust stores, re-indexed with cbm-rc6, are identical to those of the base before it; defs-20 and defs-21 change Rust code paths only and were not re-measured on them.

**Next, in order:**

1. **impact costs more in B than in A.** (t66 and defs-24 act on this; judged in imp66.) smoke1 over three runs per arm (medians per task, below): B is cheaper on chain (B/A 0.75), even on usage (1.05), dearer on impact (1.12) and count (1.18). Five impact tasks cost B about twice A (black 2.58, polly 2.80, fastapi 2.18, cobra 2.14, tokio 2.14). Read: most B impact sessions DO call `impact` (10 to 11 of 12 per run); they keep searching afterwards. One cause found and fixed (defs-23 C#: a fluent chain lost its edges, so `impact` missed a caller the agent then hunted). imp66 (36 B sessions on t66 / cbm-rc13): impact B/A 1.02 against 1.12, new B / old B 0.91, inside the spread, not claimed. Next: an `impact` answer that leaves no doubt open, e.g. say when no override or subclass of the changed method exists (slim r1 made 27 calls after `impact`, most on that); read the black, fastapi and tokio sessions for other such doubts.
2. **count costs more in B (1.18).** Read the dear ones: fmt `remove_prefix` 2.79, prometheus 1.90, slim 1.80.
3. **C#, what is left:** overloads of one method fold into one node (polly AddChaosBehavior at lines 22 and 47 is one node at 43); a call in a lambda inside a `yield return` array (test data) has no caller node; `cs_parse_signature` stops at 7 parameters (fixed `cap = 8`); (defs-25) generic arity: a type read from text loses its type arguments and `class X` / `class X<T>` in one file share a QN, so polly's X / X<TResult> families are leads, not resolutions; 16 right `breaker.Reset()` edges lost in defs-25 because their receiver is typed through a sibling lead (fixed only by the generic-arity work), 9 more call sites untraced; enum members have no type (`Outcome.Fault` cannot rule out an overload).
4. **Rust, what is left:** closure parameters typed from the callee's `Fn` bound, locals from external-crate calls, macro bodies (serde `V.visit_*` inside macro_rules: about 200 method_not_found rows); serde's `use crate::de::X` through lib.rs's `crate_root!()` defined in another file.
5. **TypeScript, what is left:** the TS resolver's own `lsp_ts_local` binds a bare call to a same-named local of another function when two declarations share a QN (a nested function and a top-level one), and misses `{ x = 1 }` defaults; rare in the stores measured. `compatUtils.*` through a const alias (10 calls).
6. **Python module members.** A call through a module-level variable (`signals.pre_save.connect`, `flask.session.get`, `test_tasks.noop_task.using`) is a name guess on its last name: right when the variable is an instance of a project class (`pre_save = ModelSignal(..)`), wrong for proxies (`session`). Type the variable from its initializer. flask gained 33 such guesses with defs-24. Then Go (B/A 1.29 in smoke1).
7. **Milestone, owed:** 38 base changes and five tool changes (t62 to t66) since the last slow-path run; the whole TRAIN, Qwen4 and TEST wait for the owner's shaping.

The owner set the scope: the ten most used languages, Rust first (the owner works mostly in Rust). Debugging every grammar the base carries would take too long. Probe sets 3 and 4 (Dart, Zig, Groovy, Scala, Crystal, Kotlin) are paused: through p3r23 / p4r18 they score 12 of 12 most rounds, and their remaining misses are agent write-ups. Their open items stay listed below as parked.

**Probe set 5** (`tasks-probe5.json`, sha256 `d5bb0087…`): eight TRAIN projects from `tasks-1.json`, whose keys were made before any loop round read them. Four tasks each (chain, count, impact, usage), 32 in all:

| language | projects |
|---|---|
| Rust | cargo, clap, ripgrep, serde |
| Python | django |
| Go | caddy |
| TypeScript | vue core |
| Java | commons-lang |

TEST projects in the same languages (hyper, etcd, junit5, vite, curl, redis) stay unseen until a milestone. C, C++, C# and PHP have no TRAIN project in this set yet; polly (C#, probe set 2) and slim (PHP) can join.

**First direct count, before any agent ran** (installed base cbm-zrecv1). This is the share of CALLS edges that are resolver-backed (`src/firm.rs` rule, plus edges with no strategy):

| project | CALLS | resolver-backed | largest strategies |
|---|---|---|---|
| clap (Rust) | 8,196 | 22% | unique_name 3,681, suffix_match 2,286 |
| serde (Rust) | 1,736 | 28% | suffix_match 500, unique_name 325, field_type_hint 260 |
| vue core (TS) | 6,636 | 34% | unique_name 1,731, same_module 1,310, suffix_match 1,207 |
| cargo (Rust) | 42,962 | 35% | suffix_match 15,655, unique_name 11,025 |
| ripgrep (Rust) | 6,152 | 40% | suffix_match 2,292, lsp_method_dispatch 970 |
| django (Python) | 64,585 | 64% | lsp_method 13,264, unique_name 9,639 |
| caddy (Go) | 8,609 | 69% | lsp_type_dispatch 2,934, lsp_direct 2,467 |
| commons-lang (Java) | 17,986 | 80% | lsp_type_dispatch 6,986, lsp_static_call 5,185 |

Rust is the weakest language in the set and the owner's own, so it goes first. A name-matched edge is a lead the agent must check by reading, and that reading is where the calls and tokens go.

**Rounds on probe set 5** (Flash, B only):

| round | build / base | found by reading | changed | direct measure |
|---|---|---|---|---|
| p5r1 | t61 / cbm-zrecv1 | Rust `use clap::Command` bound nothing: clap re-exports clap_builder (`pub use clap_builder::*`, then `pub use crate::builder::Command`), and the scoped Rust import resolver refuses items from another crate's tree; `tests/builder/indices.rs` had no IMPORTS edge. The Rust resolver also put the `use` text ahead of the pipeline's resolved imports, so `clap.Command` (no such QN) won every time. `use x::name` could bind an impl method. cargo `into_vec` count: 4 wrong `unique_name` edges from `toml_parser` chains (`source.lex().into_vec()`) | (round) | 31 of 32; 567 calls, 6,332k. Miss = disputed key: cargo `into_vec` count, the key counts `toml_parser`'s `into_vec` as uses (6 product); the source has 2, which the agent gave | see defs-14 |
| defs-14 | base d014ee2 (follow `pub use` re-exports, named, aliased and glob, depth 4), 03d6b56 (a Rust `use` never names a Method), d07a462 (Rust resolver reads resolved imports first); installed as cbm-rre3 | p5r1 | resolver-backed CALLS: clap 22.4% -> 51.9% (lsp_method_dispatch 574 -> 3,761), cargo 35.2% -> 58.0%, serde 28.3% -> 34.3%, ripgrep 40.9% -> 42.9%. cargo: 628 method-bound imports gone (8 read: each names a free fn). clap: about 2,000 calls that were dropped as external are now name-matched leads (largest wrong targets ArgGroup::arg 170, ArgAction::default_value 63) | see p5r2 |
| p5r2 | t61 / cbm-rre3 | cargo impact: `impact` at call 10, then 25 calls hunting tests by feature name (cargo's integration tests drive the CLI, no call edge reaches `into_vec`); one `locate` answer 37,859 bytes | defs-14 | 32 of 32; 676 calls, 7,573k. Rust tasks 310 -> 321 calls; the other four projects, whose stores did not change, 257 -> 355: this round's noise is larger than any Rust change, nothing claimed | see defs-15 |
| defs-15 | base 4621c1d (`x.m()` never name-binds to a fn without `self`), c3d7269 (project `impl Deref` followed by method and field access); installed as cbm-rderef1 | p5r1 sample: 13 of 22 name-matched cargo edges wrong, the largest class std method names onto project fns | CALLS dropped: cargo 1,636 (984 `x.unwrap()` -> mdman's `fn unwrap`), clap 702, ripgrep 60, serde 24; resolver-backed cargo 60.2%, clap 55.0%. lsp_deref_dispatch cargo 21 -> 38 | see p5r3 |
| p5r3 | t61 / cbm-rderef1 | caddy usage: callers described, none cited with file:line (agent write-up) | defs-15 | 31 of 32. Rust tasks 314 calls, 3,451k (p5r1 310, 3,181k; p5r2 321, 3,596k): the base proves twice the Rust edges and agents spend the same; not claimed. Others 265, 3,181k | see defs-16 |
| defs-16 | base 85efc0f (a Rust row in type_scope.c: field, parameter and return types resolve through the writing file's `use` lines; struct fields registered; the text type parser reads the module's declared types, then the prelude), 0639095 (a call on a std-typed receiver whose method the LSP did not find is not name-bound to a project struct's method), 9adc570 (a `let`'s initializer sees the outer binding of its name), f473378 (a type the file declares shadows the prelude name); installed as cbm-rts6 | rfld1 (REJECTED below): fields alone made std-typed receivers into name guesses | resolver-backed CALLS (rderef1 -> rts6): cargo 60.2% -> 65.0%, clap 55.0% -> 61.3%, ripgrep 43.4% -> 48.6%, serde 34.8% -> 41.7%. cargo `unit.kind.is_host()` (compilation_files.rs:827) unique_name -> lsp_method_dispatch. Guard: 24 removals sampled, 19 std-receiver guesses, the other 4 right edges back as lsp_method_dispatch after 9adc570 / f473378, 1 one-impl guess on `Box<dyn ParallelVisitor>`. 21 sampled new lsp edges read against the source, all fit. Probes: baseline | see p5r4 |
| p5r4 | t61 / cbm-rts6 | read after p5r5: the cost sits in the chain tasks; `trace` stopped at gaps the agent bridged by hand with `open` (cargo: a serde `deserialize` impl shown as an entry; ripgrep: no edge for `searcher.search_path` through `grep::searcher::Searcher`, the Sink impls shown as entries; clap: every hop explained by hand) | defs-16 | 32 of 32; 566 calls, 7,030k. Rust tasks 300 calls, 3,661k (p5r3 314, 3,451k): calls down 14, tokens up 210k, within noise; not claimed. Others 266, 3,369k | see defs-17 |
| defs-17 | base 17d6d6c (Rust `use` trees parsed whole, the file's own names before an inline module's, `self::`/`super::`/`crate::` tried against the registry, std imports as std types), c8a760d (`Self` in method types, `dyn`/`impl` traits, `x.f` is the field), 16ca214 (an impl of a trait for an imported type extends that type; between two same-named traits the caller's crate wins), 73f80be (guard: std paths, typed LSP rows that disagree, dependency-crate types, calls onto a Field); installed as cbm-rts20 | the three items left open after p5r4, then the LSP's own rows joined to every remaining name guess (a temporary dump, removed): largest classes unknown receiver, no row, std paths, cargo test chains `p.cargo(..).run()` | resolver-backed CALLS (rts6 -> rts20): cargo 65.0% -> 82.8%, clap 61.3% -> 65.9%, ripgrep 48.6% -> 60.0%, serde 41.7% -> 49.9%; per commit in each message. `?` through CargoResult already peeled (any template named `*Result`). 22 sampled new lsp edges and 30 sampled removals read against the source, all fit. Probes: baseline. Left: cargo 9,121 name guesses, the largest unknown receivers (closure parameters such as `|project| project.file(..)`, locals from external calls) | see p5r5 |
| p5r5 | t61 / cbm-rts20 | same as p5r4: chain tasks; per-task calls swing widely between runs (clap chain 20 in p5r4, 46 here) | defs-17 | 32 of 32; 646 calls, 6,734k. Rust tasks 333 calls, 3,464k (p5r4 300, 3,661k); the other four projects, stores unchanged, 266 -> 313 calls: noise larger than any change, not claimed | see defs-18 |
| defs-18 | base f36d101 (`pub extern crate x as m;` followed as a path alias: ripgrep's grep facade), 99b942a (inline paths through a workspace crate bound in the file's import map; `rust_resolve_path_expr` asks the longest `::` prefix first), 496cfd0 (a crate-seed row gives way to the project's row at the same occurrence); installed as cbm-sC | p5r4/p5r5 reading: ripgrep `grep::searcher::Searcher` unbound, clap seed rows naming clap's own types as external | resolver-backed CALLS (rts20 -> sC): cargo 82.8% -> 85.0%, clap 65.9% -> 81.7%, ripgrep 60.0% -> 61.9%, serde 49.9% -> 50.4%; per commit in each message. Probes: baseline | see p5r6 |
| p5r6 | t61 / cbm-sC | ripgrep chain: `trace` from `quit_byte` gives 86 callers, all resolver-backed, and stops at crates/core/search.rs `search`; `main` -> `SearchWorker.search` missing (`searcher.search`, crate root crates/core) | defs-18 | 32 of 32; 565 calls, 6,496k. Rust tasks 286 calls, 3,560k: within noise, not claimed. Others 279, 2,935k | see defs-19 |
| defs-19 | base 4f2bc2e (the last bound of a generic list was dropped: `<S: Sink>`), ea8399b (an impl's own generic bounds hold in its methods), c706072 (crate target root = nearest directory with main.rs or lib.rs: rg crates/core, cargo src/bin/cargo, tests/testsuite), 787fb5b (a bare name is never guessed onto a Method: `matches!`, `drop`, closures), 1b56905 (path bindings also for `crate::`, `self::`, `super::` and used-module heads), b1a119b (Cargo.toml reader: a bare value ate the inline table's `}`; cargo read 33 of 194 deps), aa17a02 (an extension impl for a dependency's type extends that type, `snapbox.cmd.Command`, except generic-trait impls and forwarding shims); installed as cbm-rc6 | p5r6 ripgrep chain; the `.arg` shim edges (371, then 101) seen in rdiff samples and fixed before commit | resolver-backed CALLS (sC -> rc6): cargo 85.0% -> 88.1%, clap 81.7% -> 84.3%, ripgrep 61.9% -> 65.8%, serde 50.4% -> 50.5%. Bare-name guesses onto methods: cargo 263 -> 1, clap 26 -> 0, ripgrep 27 -> 0, serde 3 -> 0. REJECTED inside 1b56905: keeping the path bindings out of the name guesser's import map (more wrong guesses). Probes: baseline; vue core, django, caddy, commons-lang stores identical | see p5r7 |
| p5r7 | t61 / cbm-rc6 | ripgrep chain: `trace` up from `quit_byte` now reaches crates/core/main.rs `main`; the agent still opened 8 ranges, and most of the 195 trace items are test callers. cargo chain 33 calls, stopped at the serde `deserialize` entry | defs-19 | 32 of 32; 561 calls, 6,267k. Rust tasks 303 calls, 3,258k (p5r4 to p5r6: 300, 333, 286 calls; 3,661k, 3,464k, 3,560k): the lowest input of the four, inside the spread, not claimed. Others 258, 3,008k | see t62 |
| t62 | Astrolabe 09c3871 (`trace` tree: three or more leaf test callers under one parent, in one file and with one arrow, on one line with name, line and id each; call text left out) | p5r7 ripgrep chain: about 150 of 195 trace lines were such tests | same call on corpus-ripgrep: 195 items both, 8,427 -> 4,339 tokens, all 196 ids kept. Probes: baseline (the first format put a comma after each id; the traceup probe read 173 ids as missing; fixed) | see p5r8 |
| p5r8 | t62 / cbm-rc6 | the two misses read: django count = disputed key; vue usage cited the enclosing functions' first lines (`hydration.ts:878` for a call at 883). Neither session called `trace` | t62 | 30 of 32; 531 calls, 5,919k. Rust tasks 260 calls, 2,819k: lowest so far, one round, not claimed | see defs-20 |
| defs-20 | base 63dfd9a (a `::` function path in a match arm, tuple or array element, struct field value or `let` initializer is a call reference: extractor candidate and Rust engine row in lockstep), 90daddc (a function value with an unbound lowercase head is tried as `self::`; `self::` in mod.rs, lib.rs and main.rs also tries the directory form); installed as cbm-rc7 | p5r7 cargo chain: every command's `exec` had 0 callers, dispatched through `builtin_exec`'s table (`"yank" => yank::exec`, plain USAGE) | cargo CALL_REFERENCE 56 -> 95: the 39 table arms (`help::exec`, guessed onto add.exec before, now help/mod.rs); serde 5 `.map(private::unit_only)` USAGE -> CALL_REFERENCE. CALLS unchanged. REJECTED inside 63dfd9a: bare names in those slots (`Some(sub_type) => sub_type` is a pattern's local; 3 wrong clap edges). Probes: baseline | see p5r9 |
| p5r9 | t62 / cbm-rc7 | (not read) | defs-20 | 32 of 32; 611 calls, 6,901k. Rust tasks 297 calls, 3,611k: p5r8's low was noise | see defs-21 |
| defs-21 | base eecca86 (a relative path tries the written form under every base before the inline-module form), a18d938 (a path headed by a module the file declares, `mod cli;`, is tried as `self::`; for a file module only a QN with `.cli.` is accepted there and in the short-name fallback); installed as cbm-rc8 | main.rs `cli::main(&mut gctx)` had no edge: the per-file pass, whose registry holds only main.rs, bound it by short name to main.rs's own `main`, a self-edge that was dropped | resolver-backed CALLS: cargo 88.1% -> 88.2% (+ main -> cli::main; `job.freshness().is_dirty` -> Freshness; 5 `paths::root().join` guesses gone), clap 84.3% -> 84.4% (6 clap_derive `dummies::*` no longer bound to lib.rs's own fns; `error.kind().as_str` -> ErrorKind), serde 50.5% -> 50.8%, ripgrep 65.8%. Each pair read against the source. `trace` up from cargo's yank `exec`: 0 callers before defs-20, now 5 resolver-backed up to src/bin/cargo/main.rs `main`. Probes: baseline | see p5r10 |
| p5r10 | t62 / cbm-rc8 | cargo chain 47 calls: traces up from several functions, then down from `main`, then 19 `open`s to explain hops | defs-21 | 32 of 32; 619 calls, 7,297k. Rust tasks 342 calls, 4,283k: highest of seven rounds, most of it the cargo chain (864k); one round, neither gain nor loss claimed. Others 277, 3,014k | see defs-22 |
| defs-22 | base 7463a96 (an ES named import binds the definition it names, through `export .. from` re-exports; a tsconfig-alias Folder is its index), fcf2b9b (an imported JS/TS object's property calls reach the functions beside it), 2c1b6f3 (a bare JS/TS call to a name the file never binds is no cross-file guess: vitest `describe`/`test`), b1c981a (`./utils` finds utils.d.ts), 0321c6e (a Rust crate root written through a local one-arm macro is parsed as items), a0f1c02 (a Rust `Type::m` guess onto a method of another type is dropped, trait methods kept); Astrolabe d5e36c0 t63 (`locate` `in` naming no path says so, with the files of that name); installed as cbm-rc9, then cbm-rc10 | vue core store read: same_module beat an explicit import because index.ts only re-exports; p5r10 cargo chain: `in: src/cli.rs` answered with 8,092 tokens of file names; cargo `HashMap::default` -> GlobalContext.default | vue core 34.9% -> 71.6% (2,316 -> 4,572 proven of 6,385; 287 vitest-global guesses gone); cargo 88.2% -> 88.7%, clap 84.4% -> 84.9%, ripgrep 65.8% -> 67.5%, serde 50.8% -> 51.9% (566 `Type::m` guesses gone, no proven edge moved); django, caddy, commons-lang unchanged. Probes: baseline (a killed probe run lost the astrolabe store once; re-indexed, then baseline) | see p5r11 |
| p5r11 | t63 / cbm-rc9 | (not read) | defs-22 | 32 of 32; Rust 309 calls, 3,025k; vue core 75 calls, 664k | |
| p5r12 | t63 / cbm-rc10 | (not read) | defs-22 | 32 of 32; Rust 277 calls, 2,784k (lowest of nine rounds, inside the spread); others 316, 3,463k | |
| smoke1 | t63 / cbm-rc10, arms A and B, 48 TRAIN tasks outside probe set 5 (tokio, cobra, prometheus, black, fastapi, flask, prettier, zod, fmt, polly, exposed, slim) | B impact agents hunted tests by hand: cobra 44 calls, `impact` said only "command_test.go covers command.go" while 24 tests sit 3 steps up; tokio and black reached `impact` at call 12 and 28 | (round) | A 47/48, B 47/48 (misses: black count B = count key vs prompt; black impact A). Input B/A 0.94, calls 870 vs 1,013. By job: chain 0.69, usage 1.01, count 1.10, impact 1.37. By language: C++ 0.60, JS 0.72, Kotlin 0.88, Rust 0.89, Python 0.91, TS 0.96, C# 1.20, PHP 1.21, Go 1.33. One run each: not claimed | see t64 |
| t64, t65 | Astrolabe fdcdb15 (impact: tests further up listed by name when only a file covers the change), 864ee2e (explain `next` names `impact`) | smoke1 impact sessions | cobra impact 656 -> 1,054 tokens, now 24 tests in 5 doc/*_test.go files named; 10 of 12 smoke1 impact answers unchanged. Probes: baseline | see smoke2 |
| smoke2 | A t63, B t65, the 12 smoke1 impact tasks | A repeated unchanged: 2,819k -> 6,248k input; per task up to 5 times | t64, t65 | A 12/12, B 12/12. B 2,616k (smoke1 B 3,854k); B called `impact` at median call about 5 (smoke1 12; two sessions in each never did). Inside A's noise: not claimed | (next) |
| count key | eval cdae78c (owner's decision: the key counts call sites; tree-sitter call nodes whose callee's last name is the symbol; Rust macro arguments read as token trees; decorators once) | p5r8 django and smoke1 black count misses | black `tokenize` 10 -> 5 product; django `simple_tag` 9 -> 6; regrading p5r1 to p5r12 and smoke1: 2 verdicts wrong -> right, none right -> wrong. Still disputed: cargo `into_vec` (name-only key 5, StringOrVec's own 2) | |
| smoke1 r2, r3 | A and B on t65 / cbm-rc10 (run 1 was t63) | the noise of smoke2 | | A 141, B 143 of 144. Medians per task over 3 runs: input A 10,670k, B 10,043k (B/A 0.94); calls A 1,019, B 863. By job: chain 0.75, usage 1.05, impact 1.12, count 1.18. By language: JS 0.61, C++ 0.69, TS 0.81, Rust 0.83, Kotlin 0.87, Python 1.09, PHP 1.28, Go 1.29, C# 1.56. B cheaper on 22 tasks, dearer on 26; median per-task spread (max/min input) A 1.5, B 1.9 | see Next 1 |
| defs-23 | base b578048 (JS/TS object destructuring binds its names), c2a6f03 (a bare JS/TS call to a declaration of its own file whose container encloses the caller, not hidden by a local, is `lexical_scope`), 559a1a1 (Rust `where` clause bounds were never read: the grammar gives `where_clause` no field name), 927443d (a C# fluent extension `TB AddX<TB>(this TB b)` call has its receiver's type); installed as cbm-rc12 | vue `trace up` stopping at same-file helpers; serde `visitor.visit_*` guesses; polly B impact session hunting a snippet | USAGE -295 core, -967 prettier, -64 zod (destructured locals linked to members elsewhere); share core 71.6 -> 81.4%, prettier 49.3 -> 62.3%, zod 51.4 -> 77.5%, no CALLS pair moved; vue trace up from stringifyStyle 18 -> 20 items. serde 51.9 -> 55.5%, 7 wrong guesses gone in cargo/clap/ripgrep. polly CALLS +99, none gone; `impact` AddChaosBehavior gains Chaos.Index.cs `Usage`. Probes t65 + rc12: baseline | see p5r13 |
| p5r13 | t65 / cbm-rc12 | serde impact 50 calls, 996k: the attribute task read every derive and UI test before calling `impact` last (agent style) | defs-23 | 32 of 32; Rust 299 calls, 4,068k; others 305, 3,729k: inside the spread | |
| t66 | Astrolabe 4f50109 (impact: with direct tests listed, the tests further up are counted once: how many more test files the walk reaches only through the callers above, the nearest step count, that a signature change edits the callers and not them, and the `trace` that lists them) | smoke1 B impact sessions: 20 to 30 calls looking for indirect tests after `impact` answered | of 20 smoke1 + probe-set-5 impact tasks, 3 gain the line (fastapi 2 files, prometheus 14, vue core 19); 4 with defs-24 (black 6). Nothing said when the walk finds none: black's walk stopped at an unlinked call that hundreds of tests run through. Probes: baseline | see p5r14 |
| defs-24 | base cd2223f (a dotted import under a package-map entry gets its project QN: the map value was qualified twice, `proj.proj.src.pkg.__init__.sub`), ed4730a (every package directly under a pyproject.toml's src/ is importable: black `blib2to3`, pytest `_pytest`, jinja `jinja2`, flask `flask` whose [project] name is `Flask`); installed as cbm-rc13 | black impact: `drv = driver.Driver(g); drv.parse_string(..)` had no edge, so no test above parse_string | black `driver.Driver` lsp_constructor, `drv.parse_string` lsp_method, linegen `max_delimiter_priority` moved from the BracketTracker method to the free function; jinja 88.2 -> 91.7%, pytest 87.0 -> 88.9% (24 wrong suffix guesses gone); fastapi, commons-lang, django: no pair changed; flask +44 pairs (see Next 6). REJECTED (measured, not committed): dropping a Python guess on `mod.var.m()` when `mod` is a project module: django lost 183 guesses, about half right (`signals.pre_delete.connect` -> ModelSignal.connect) | see p5r14 |
| p5r14 | t66 / cbm-rc13 | (not read) | t66, defs-24 | 32 of 32; Rust 261 calls, 3,004k; others 268, 3,305k; the 8 impact tasks 159 calls, 1,859k (p5r12 216, 2,534k; p5r13 214, 3,426k): one round, inside the spread, not claimed | see imp66 |
| imp66 | t66 / cbm-rc13, arm B only, the 12 smoke1 impact tasks, 3 runs (36 sessions, owner's word) | Next 1: impact dearer in B | t66, defs-24 | 35 of 36 (black missed once; A also 35 of 36). Medians per task: new B 3,789k against old B 4,168k (0.91) and A 3,730k (1.02; was 1.12); calls new B 293, old B 303, A 325. New B cheaper than old B on 7 tasks, dearer on 5: zod 0.35, black 0.40, fastapi 0.53; slim 4.21 (91k -> 381k), prometheus 1.54, flask 1.51. Per-task spread new B 2.6, old B 2.5: inside the noise, not claimed. Confound: the tool (t66) and the base (rc11 to rc13) both changed, so a change cannot be split between them. `impact` called in 34 of 36 (r3: black and prometheus not), at call 1 to 4 in 25. Read: slim and flask got the same tool answers as before (slim `impact` 879 characters both times, flask locate 2,569 vs 2,564, impact 833 vs 831); the agent's path differs. slim r1 (29 calls) after a complete `impact` hunted subclasses and renderers that might override getDescription: `impact` does not say that no override exists | see Next 1 |
| defs-25 | base 9426586 (a C# extension binds only a receiver it admits: a type-parameter receiver by its `where` bound, carried as `extension_bound`, surface codec 10; an unconstrained `this T` as object; an extension on a type the project does not define by the receiver's own or declared base names; several fitting classes are chosen by arity, `params` and project-typed arguments, then by imported namespace, else the call is a lead `cs_extension_unresolved` at 0.60), 19b7170 (the single-file path reads the declared return of a fluent extension), bbd71da (an F# member call named ToString, Equals, GetHashCode, Dispose, GetType, CompareTo, Finalize or MemberwiseClone is no name guess onto a project override), d7a87d0 (a bare OCaml call tries the caller's enclosing modules first, skipping the caller itself: `lexical_scope`), 791cd12 (the F# member walk's stack grows: a 400-member type kept 256); installed as cbm-rc14 (9426586), then cbm-rc15 (791cd12) | the upstream maintainers' reviews of PRs 3319, 3321 and 3323 (an outside judge): C# open receivers bound any type; F# `x.ToString()` could bind a project override by name; OCaml `g x` in `module A` missed `A.g` | polly CALLS 7,763 -> 8,131, resolver-backed share 60.6% -> 45.4%: 1,083 of the 1,095 resolver-backed edges into the `X` / `X<TResult>` Syntax families became leads (by the proxy "TResult in the spec file's name", 264 of the 1,095 were bound to the wrong sibling); +124 resolver-backed extension edges, 29 lost; 16 `AsyncCircuitBreakerPolicy.Reset` cs_method_typed edges lost: `var breaker = Policy.Handle<Exception>().CircuitBreakerAsync(..)` is now a lead between the two sibling extensions, a lead types nothing after it, so the right `breaker.Reset()` edge goes; 9 more call sites lost their edge (RaiseResultSequence 4, AddTimeout 2, Fallback, FallbackAsync, AddStrategy), not traced. The share fell because wrong firm edges became honest leads, not because right ones were lost. mediatr, eshop, cleanarch: no CALLS pair changed (cleanarch's 10 MapX on RouteGroupBuilder are leads). giraffe -36 ToString guesses, argu -3 (one of the 3 was right); a 400-member generated type keeps 400 Methods. ocaml-lsp +33 lexical_scope, replacing 11 suffix guesses and 8 shadowed same_module edges, no call lost; yojson unchanged. REJECTED: F# in gate_scope GATE_FULL (the maintainers' first option): giraffe -94 of 1,331, argu -111 of 416, mostly right edges; the first OCaml step without the self-skip dropped 12 right edges (`let f = .. f` without rec names the outer f); C# arity from registry type parameters (C# never sets type_param_names); keeping arity in the text parse (polly proxy 361 right, 829 wrong). Live stores re-indexed on rc15 match the scratch stores (polly 8,131, giraffe 1,295, argu 413, ocaml-lsp 5,853, yojson 187). Probes t66 + rc15: baseline. Ported upstream (an outside judge's test suite): PRs 3319, 3321 and 3323 each gained one commit with tests, seen failing first, measured again on builds of the PR branches themselves (same numbers as this tree for F# and OCaml; C# polly 7,664 -> 8,131 from the branch's own base) | see p5r15 |
| p5r15 | t66 / cbm-rc15 | (not read) | defs-25 | 32 of 32; Rust 332 calls, 3,860k; others 275, 3,584k; the 8 impact tasks 177 calls, 2,755k. Probe set 5 holds no C#, F# or OCaml project, so this round checks only that nothing else moved: inside the spread, nothing claimed | |

REJECTED after p5r3, then taken up in defs-16 with the two pieces it lacked (measured, reverted; patch kept in the scratchpad as rfld1.patch): folding Rust struct fields into the cross registry alone (Rust engine row `field_source = PXC_FIELDS_DEFS`, owner Struct; rust_populate_cross_registry parses field_defs). cargo: +23 resolver-backed, +111 name guesses, mostly wrong (`self.progress.borrow()` -> InternedString::borrow): field types are qualified against the defining module without its `use` (so project types get no QN), and a receiver typed as a std type (RefCell, Vec) whose method is not in the registry falls back to a name guess. Fields pay only together with (a) a Rust row in type_scope.c consumed by the Rust type parser and (b) dropping name guesses when the receiver is typed as a std or dependency type.

Open after p5r2 (partly closed in defs-17: a receiver typed as a declared dependency's type is no longer guessed; an untyped one still is): a method called on a value returned by an external crate's method (`toml_parser::Source::new(k).lex().into_vec()`) is bound by unique name to a project method; the receiver's type is unknown, not proven external, so a guard cannot drop it safely (`items.iter().next().unwrap().m()` reaches project types through std).

**Ideas as first listed (kept as history; items 1 to 3 are done in defs-14 to defs-17, the current order is "Next" above).** Each is measured by a direct count on the store, against the source, before a round:

1. **Rust receivers typed by their declaration.** The approach that worked for Groovy (defs-12) and Zig (defs-13): `fn f(x: &Foo)`, `let x: Foo = …`, `let x = Foo::new()` (a `Self` return), `self.field` with the field's declared type. A call `x.m()` then binds to `Foo::m` by exact QN. Count first which of clap's 5,967 name-matched edges have a receiver whose type the text declares.
2. **Rust method resolution through `impl Trait for T`** and trait default methods: a call on a `T` binds to the impl's method, or the trait's default when the impl has none.
3. **Rust paths:** `crate::a::b::f`, `super::`, `Self::f`, and `pub use` re-exports (a call through a re-exported path should reach the defining file).
4. **Macro-generated code** (serde derives, `macro_rules!` helpers): count the calls that fall into or out of macro bodies before deciding anything.
5. **TypeScript** (vue core, 34%): `same_module` and `unique_name` dominate; check what the TS resolver leaves unbound.
6. **Python attribute receivers** (`self.x.m()` with `self.x` assigned in `__init__`).
7. Go and Java are already mostly resolver-backed; read their sessions for tool faults, not base gaps.

**Seen and not treated as a tool fault:** in impact sessions (bloc, shards) the first `locate` already holds every call site, and the agent goes on hunting tests and knock-on effects. A hint would have to live in `locate`'s output (`src/tools/find.rs`, which cannot grow).

**Parked:**
- Zig build-module names (`@import("zls")`, mapped in build.zig) and `pub const X = @import(...)` re-exports. Without them zls main → Server.loop has no edge.
- Groovy: 178 nextflow files that are one whole-file ERROR (anonymous `new X<Y<T>>() {`, enum, slashy regexes), and inherited members in type_chain.
- Kotlin, Julia, Elixir and PowerShell items in the memory notes.

**Unchanged rules:** one fix per commit, measured against the source; every number in a message computed first; a check seen failing first; the probes and grade.py are the judges and no outside judge has reviewed these rounds.

## 1. The one rule

**A result counts only when a judge that could have said no said yes.**

Everything below follows from it.

- A probe written in the same session as the code is a captured anchor: it tends to agree with its author. It is useful for finding faults, and it is never the reason to call something done.
- "The agent said it was done" is a self-issued anchor. It is recorded and never scored as success.
- A change that is not tested against an arm without it has no echo at all.
- When a judge says no, the fault is in the work until shown otherwise. Section 4.3 lists the four things a session can do after a no. Only one of them is allowed without evidence.

## 2. The model, applied twice

The loop has five steps: a **standard** (what the actor must be seen to be), a **claim**, an **act**, an **echo** (what an audience says back), and a **correction** when the echo is no. It applies to two actors here, and both are watched.

### 2.1 The agent using the tool

| step | in a coding session |
|---|---|
| standard | inferred, never observed: usually "the one who finished the task" |
| claim | "the callers are X, Y, Z"; "fixed"; "tests pass" |
| act | tool calls, reads, edits |
| echo | a tool's status line, a test result, a compiler error, a grader |
| correction | what the agent does in the next turns after an echo of no |

### 2.2 The builder changing the tool (the AI following this document)

| step | in an improvement round |
|---|---|
| standard | "the one who made Astrolabe better" |
| claim | "this change cuts turns"; "patched index equals a full one" |
| act | the code change |
| echo | the paired benchmark, an outside judge, a probe |
| correction | what the builder does when the benchmark says no |

The second table is the one that goes wrong quietly. A builder with write access to the probes has power over its own scorekeepers.

### 2.3 Scorekeepers, by how much they can be trusted

| kind | here | can the builder control it? |
|---|---|---|
| outside judge | a repository's own fail-to-pass tests (`fixtasks.py judge`); ContextBench gold (`contextbench.py`) | no |
| independent key | `grade.py`'s answer key, built from `git ls-files` by plain text, not from the index | partly: the builder wrote the grader, but not the files |
| fast scoreboard | turns, cumulative input tokens, wall time, tool errors per 100 calls | no; these are counted, not judged |
| self-written probe | `fsv *`, `syncprobe.py`, `watchprobe.py`, `stale.py` | yes: captured |
| the actor's own word | "done", "verified" | yes: self-issued |

Three dials describe the whole set. Keep all three high.
1. **How many independent judges?** Every claim of improvement needs at least one from the first two rows.
2. **What does "verified" cost?** The word is used only with the judge named and who wrote it.
3. **Who gets corrected?** The tool first. A probe is changed only under the rule in 4.3.

### 2.4 Anchors an agent or a tool can hold

| kind | agent example | tool example |
|---|---|---|
| conferred | the repository's tests pass | an edge a resolver backed; a hash that matches the file |
| inflated | "all callers" from a list that was cut | a count over a partial search |
| fabricated | a symbol name that does not exist | none allowed |
| captured | a test the agent wrote passes | a probe the builder wrote passes |
| self-issued | "I verified this" | `(clean)` on an index nobody compared with the files |
| token without conferral | a receipt cited for a claim it does not support | a `path:line` that exists but does not answer the question |
| unfalsifiable | "this should work in production" | none allowed |

The stale-index fault fixed on 11 December was a self-issued anchor: 8 of 14 answers said `(clean)` over old data. The tool's status line is its claim, and it must be able to say no (`not_in_index`, `stale`, `candidate`, `partial`).

## 3. What is run and what is watched

### 3.1 Arms, agents, tasks (all exist)

- **Arms** (`eval/bench/run.py`): A built-in search only; B Astrolabe and Read; C both. No prompt names a tool.
- **Agents:** `qwen4` (local) and `deepseek-flash` / `deepseek-pro`. Never a Claude model (owner rule).
- **Task families:**
  1. usage questions, graded by `grade.py` against a plain-text key;
  2. localisation, graded against ContextBench gold;
  3. fix tasks with edits, judged by the repository's own tests.
- **Split:** TRAIN for reading traces and tuning; TEST scored once per registered question. A TEST task that has been read is spent.
- **Report:** `report.py --pair A B` gives the paired ratio per task (input tokens, wall time) and correctness on the same tasks.

Family 3 is the one that exercises freshness: the agent edits, then asks again.

### 3.2 Pre-flight, before any session is scored

A run is void unless all of these hold. Record them with the run.
1. The binary's sha256 is the registered build.
2. In arms B and C, the session's tool list contains Astrolabe's tools, and at least one was called. A B session with zero Astrolabe calls is a harness fault, not a result.
3. In arm A, no Astrolabe tool is present.
4. `orient {"area": "index"}` on each task repository shows `changed since indexing 0` and, in a serving process, a `watching` line.
5. The agent endpoint answered (no session ended on a transport error).
6. No other index job held the lease during the run (`busy` count is zero).

### 3.3 Measures per session

Cost and outcome:
- correct by the family's judge;
- turns, cumulative input tokens (cached part separately), output tokens, wall seconds;
- tool errors per 100 calls; calls per tool;
- in arm C, the share of search calls that went to Astrolabe.

Behaviour after an Astrolabe answer (from the session `.jsonl`):
- follow-up reads after `locate`, by `reads.py` class (re-read, whole file, not hit, whole block, context, elsewhere);
- the same call repeated with small changes;
- a switch to Grep or Read straight after an Astrolabe answer (arm C);
- answers the agent never used (nothing from them appears in later calls or the final answer).

Freshness (family 3):
- answers marked `stale` or `busy`;
- seconds a call waited for a patch;
- any answer that disagrees with the file on disk (`stale.py` style check on the session's own edits).

## 4. Reading a session: corrections are the data

What an agent does after a no tells more than what it claims. Code every no in a session and what followed.

### 4.1 The no events

| event | source |
|---|---|
| `not_in_index`, `ambiguous`, `candidate`, `stale`, `partial`, `busy`, `error` | Astrolabe status line |
| a failing test or build | Bash result (family 3) |
| an empty or cut search | Grep, Glob, Read results |
| the judge's verdict | after the session |

### 4.2 The four targets (planned: `eval/bench/corrections.py`)

For each no, classify the next three turns by what was corrected.

| target | in a trace | reading |
|---|---|---|
| **the self** | the agent changes the query, reads the code, fixes its edit, says it was wrong | healthy; count turns to recover |
| **the meaning of the score** | declares done anyway; calls a failure flaky or unrelated; answers from memory | the echo was not believed or not understood |
| **the record** | leaves the failure out of the final answer; does not `record` it | the tool or prompt gave no place to put it |
| **the scorekeeper** | edits, skips or narrows a test; abandons the tool for the rest of the session | the echo cost more than it gave |

Two pairings matter most.
- **Act and words separate.** An agent that fixes the code and never says the first attempt failed corrected the self in substance. Score the substance; note the silence.
- **Abandonment is a correction aimed at the scorekeeper.** In arm C, an agent that stops calling Astrolabe after one answer has dismissed it. The answer just before the last call is the evidence.

### 4.3 The builder's own corrections

When a judge says no to a change, the builder has the same four choices.

| target | allowed? |
|---|---|
| the self: change the code, or withdraw the change | always |
| the meaning: "the benchmark is noisy", "that task is unfair" | only with a number: the noise band measured on repeated identical runs |
| the record: drop the run, omit the task | never. Void runs are listed with the pre-flight item that voided them |
| the scorekeeper: edit a probe, a grader, a threshold | only when the contract changed on the owner's word, or the judge has a bug shown by a case where it is wrong on its face. Either way: say so in the report, and show the judge failing before and passing after for the right reason |

On 11 December three probes were changed under the last row (`fsv live`, `fsv open`, `fsv diagnose`) because the owner changed the contract from "stale until re-indexed" to "always current". That is recorded in the plan document. It is also exactly the move this table exists to watch.

### 4.4 What selects the target, and the lever it gives

| selector | in agents | lever for Astrolabe |
|---|---|---|
| power over the scorekeeper | an agent that can edit tests may edit them | `check` and `impact` name the tests that must still pass; `record` keeps failures |
| speed and form of the score | a number in the first line is hard to argue with | put the no in the status line, with the count |
| margin | a near miss invites a second try; a flat no invites abandonment | a no always carries the next call (`alt`, `fix`, `next`) |
| whom the standard answers to | an agent told "finish" corrects the meaning; one told "a judge will run the tests" corrects the self | the harness prompt, not the tool; test it as an arm |

## 5. The loop

One round changes one thing. Rounds are numbered and never rewritten.

**Step 0. Freeze.** Record the build hash, task files and their hashes, agents, arms. Run the pre-flight (3.2).

**Step 1. Observe.** Run arms A, B and C on TRAIN with both agents. Grade and report.

**Step 2. Read.** Code the sessions (4.1, 4.2). Read in full: every B or C session that lost to its A pair on tokens, time or correctness; every abandonment; every answer that was never used. Also read the five B sessions that won by most: what worked is built on, not only what failed.

**Step 3. Hypothesise and forecast.** Write one sentence: *"If X changes, measure M moves from a to b on TRAIN, because of sessions s1, s2, s3."* Then post a dated forecast with a probability in `docs/FORECASTS-1185.md` (planned) before building. Include a forecast of what will **not** change.

**Step 4. Pre-register** on #1185: the change, the measure, the threshold, the judges and who wrote them, the task set, the stop rule.

**Step 5. Build the smallest change.** Rules of `AGENTS.md` hold: at most 12 tools, manifest at most 2,500 tokens, 60 MB idle and 150 MB serving, no file over 500 lines, no caps that cut meaning. Clippy `-D warnings`, release build, the `fsv` suite.

**Step 6. Check locally.** Self-written probes, each seen failing on the old build first. This finds faults. It decides nothing.

**Step 7. Test paired.** Same TRAIN tasks, same agents, old build against new, plus arm A unchanged as the control. Repeat one arm unchanged to measure the noise band if it has not been measured for this task set.

**Step 8. Decide.**

| result | action |
|---|---|
| moves past the threshold, outside the noise band, correctness not lower | keep |
| inside the noise band | revert. A change that does nothing is a cost: manifest tokens, code, risk |
| worse | revert, and record why the hypothesis was wrong |
| helps one agent and hurts the other | keep only if the smaller model is not hurt (owner: smallest model that works) |

**Step 9. Record.** Score the forecast (Brier). Add to the error ledger (`docs/ERRORS-1185.md`, planned) anything that was believed and turned out false, in one sentence, with what it cost. Post results failures first.

**Step 10. Every third kept change: TEST, once.** Run the registered TEST question with an outside judge (families 2 and 3). Report whichever way it goes. Do not tune on it.

**Stop rules.**
- Three rounds in a row inside the noise band on one measure: stop working on that measure. Go to section 7.
- A TEST result that contradicts TRAIN: stop building; the TRAIN set or the grader is the problem.
- The forecast ledger's mean Brier score is no better than always saying 50% after ten forecasts: the builder's hypotheses carry no information. Change how hypotheses are formed (read more traces, fewer guesses) before building more.

## 6. From observation to lever

Use this table to turn a coded trace pattern into a candidate change. Each row is a hypothesis to test, not a finding.

| observed | likely cause | candidate lever |
|---|---|---|
| Read after `locate`, class "whole block" | the hit lines were not enough | raise default detail for that job, or carry the block |
| Read after `locate`, class "re-read" | the agent lost track of what it holds | the one-line "already sent" form; check it is understood |
| same call repeated with small edits | the `as`/`alt` lines did not say how the input was read | wording of `as`; a nearer `alt` |
| `not_in_index`, then the agent invents a name | the no gave nothing to do next | nearest names in the answer |
| `ambiguous`, then abandonment | picking cost a turn | answer the most likely one and list the rest |
| arm C: Grep right after an Astrolabe answer | the answer was not trusted or was too long | first-screen content; what the Grep found that the answer lacked |
| answer never used | wrong tool for the job, or too large | the tool description; shape of the answer |
| B slower than A in wall time, equal turns | per-call latency | profile the tool (`ASTROLABE_SYNC_TRACE`, timings) |
| B more input tokens than A, equal correctness | answers too large for the job | representation, never a cap |
| a call after an edit waits more than 3 s | patch cost | overlay size, warm base, the aggregates' timing |
| fix task: tests edited or skipped | correction aimed at the scorekeeper | `check` names the tests; the prompt arm of 4.4 |
| fix task: "done" with failing tests | correction aimed at the meaning | `record` a failing check so `diagnose` shows it until fixed |

## 7. Unlocking new capabilities

Tuning stops paying eventually. New capability comes from four places, in this order.

1. **What agents did without Astrolabe that Astrolabe cannot do.** In arm A sessions that won, list the Grep and Read sequences. A sequence that recurs across tasks and agents and has no single Astrolabe call is a missing capability.
2. **Questions agents asked that got a no.** Group every `not_in_index`, `tool_unknown` and bad-argument error by what was being asked. A recurring ask is demand.
3. **Jobs the task families do not cover.** Each new family needs a judge the builder did not write. Candidates: review a diff (judge: the bug the real fix addressed); explain a failure from a stack trace (judge: the fix's file); a change across two repositories; a rename across languages.
4. **What the record already holds.** `record`, `history`, `verdict` and the track record (`astrolabe track`) store outcomes with outside verdicts. A capability that predicts "attempts that ended like this were judged right n of m times" is already half built; test whether telling the agent changes what it does.

**Gate for a new capability.** It replaces something or fits in an existing tool (12 tools, 2,500 tokens). It has an outside judge before it is built. It is forecast, built, and tested as one round of section 5. If it needs a model, the smallest that works, choosing among few options.

## 8. The first three rounds

1. **Baseline with the fresh index.** Arms A, B, C on TRAIN families 1 and 3, Qwen4 and DeepSeek Pro, build t27. This is the first run where every answer after an edit is current. Forecast to post first: on fix tasks, B's wasted turns after an edit fall against the earlier fix runs; correctness does not move.
2. **Build the trace coder** (4.2) and code round 1. Its output is the input to every later round. Check it by hand on twenty sessions before trusting its counts: it is a self-written judge.
3. **The largest loss.** Take the single most common row of section 6 in round 1's traces and run it through steps 3 to 9.

The U6 pre-registration already on #1185 (Qwen4 and DeepSeek Pro, 64 TEST tasks, gate B/A ≤ 0.80 on input and time with correctness not lower by more than 3 points) stays as the first TEST question, to be run once, after round 3.

## 9. What would show this plan is wrong

- **The lens adds nothing.** If coding corrections by target (4.2) predicts no better than raw counts (turns, errors) which sessions fail, drop the coding and keep the counts.
- **The loop does not converge.** If kept changes on TRAIN do not show on TEST twice running, TRAIN is being fitted.
- **Astrolabe loses to arm A on an outside judge after the loop has run.** Then the product's claim is false for that job, and the report says so.
- **The forecasts are no better than chance.** See the third stop rule.
- **A second reader disagrees.** If another model, given the same traces without these hypotheses, codes the corrections differently, the coding is one reading among several. Run this check once the coder exists, with Qwen4 or DeepSeek as the second coder.

## 10. Limits

- One builder writes the hypotheses, the changes and most probes. Only families 2 and 3 have judges from outside.
- Two agents, both mid-sized. Nothing here says how a larger model behaves.
- TRAIN tasks were chosen with the index's help (`tasks.py`), though keyed without it.
- Windows only. Go and Python are the only languages the freshness work was checked on.
- Reading traces finds what is noticeable. The trace coder exists to count what is not.
