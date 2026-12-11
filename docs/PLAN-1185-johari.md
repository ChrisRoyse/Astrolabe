# Astrolabe #1185: Johari window and plan (10 December 2026)

**Goal, in the owner's words.** Agents solve problems as fast as possible, using as few tokens as possible, with full meaning and understanding. An agent trying to understand a codebase should not want any tool but Astrolabe.

**Owner decisions this plan follows.**
- No trained layer-2 model for choosing which groups of an answer to expand. It is too hard for a small model.
- It is fine if agents never use `ask`.
- No hard caps: answers carry full meaning; only the agent's own budget cuts one.
- Nothing is called done on our own say-so: pre-register, name the judges, score sealed sets once.

**How to read this.** Part 1 is the Johari window. Part 2 is what the evidence changes. Part 3 is the plan, workstream by workstream, each with what to build, how it is measured and what would stop it. Part 4 is the order of work. Part 5 lists sources.

---

## Part 1. Johari window

"We" are the builders. "Others" are the agents that use the tools, and the field (published research and vendor practice).

### 1.1 Open: known to us and visible in the evidence

| # | Fact | Evidence |
|---|---|---|
| O1 | `locate` with statements for every group meets its two powered replay jobs. | m10 replay: several names 29,106 vs 30,638 tokens, coverage 0.953; definition 12,148 vs 20,662, coverage 0.967. |
| O2 | The `locate` need model failed its sealed test. Nothing is installed. | #1185 comment 7608058417: every arm exceeded the 87,122-token ceiling (134,745 to 310,817). |
| O3 | All 315 catalog questions answer correctly against SQL. | `fsv askall`: 0 failures on seven real indexes that together instantiate all 315. |
| O4 | Shaped answers cut the largest `ask` answers with no row lost. | django callers 52,652 to 1,774 tokens; kubernetes transitive callers 104,149 to 22,908. |
| O5 | One harness drives DeepSeek, Qwen4 and Claude through headless Claude Code. | `agents.py usage`; 24 DeepSeek sessions and 4 Qwen4 sessions completed. |
| O6 | DeepSeek Flash sessions are cheap. | 24 sessions moved the balance from $128.71 to $128.47: about $0.01 a session. |
| O7 | 64 repositories in 32 more languages are cloned at pinned commits and indexed. | `/d/astrolabe-corpus/index.log`: 64 of 64 indexed. |
| O8 | Manifest is 12 tools and 2,491 of 2,500 tokens. | `fsv manifest`. |

### 1.2 Blind: what agents and the field show that we were not acting on

These come from the pilot (23 DeepSeek Flash sessions, 386 tool calls, Astrolabe plus Read only) and from the sources in Part 5.

| # | Blind spot | Evidence | Why it matters |
|---|---|---|---|
| B1 | **Calls cost more than answer size.** Tool results are about 7% of what a session pays for. The rest is the conversation re-sent on every turn. | Pilot: 3,756,510 cumulative input tokens; tool results sum to 265,186. Impact tasks: 293,860 cumulative input for 20,277 tokens of tool results, over 23.8 calls. | We have been shrinking answers. The larger lever is removing calls. A bigger first answer that saves three follow-up calls is a net win. |
| B2 | **Half of all calls are follow-up reads.** | 185 of 386 calls are `open` or `Read`. `open` followed by `open` 87 times. 49 opens re-open a file already opened. | `locate` finds the place; the agent then pays several more turns to read it. One call does not yet return what the job needs. |
| B3 | **Agents re-search with variants.** | `locate` followed by `locate` 34 times; 44 of 120 `locate` calls use regex characters; one session tried `\.Copy\(`, `Copy(`, a five-way alternation and `Copy()`. | Either the first answer did not look complete, or the agent could not tell that it was. |
| B4 | **Agents ignore receipts.** | `open` by receipt 4 times, by file and lines 114 times, whole file 25 times. `explain` by name 41, by receipt 1. Only `trace` uses receipts (23 of 37). | Receipts cost bytes on every row (1.6% of output) and are the handle our "expand" hints rely on. Anthropic reports that agents handle meaningful names far better than cryptic identifiers. |
| B5 | **Agents pass the wrong thing as `project`.** | 8 of the 14 errors: `project` given as a filesystem path ("no indexed project is named `C:\…\gin`"). | Each error costs a full turn. A path is an unambiguous way to name a project and should be accepted. |
| B6 | **Other avoidable errors.** | `orient`: "no current sidecar" (2), "another index job holds the lease" (3). `locate` `mean` used as free text (2). | 14 errors in 386 calls is 3.6% of turns wasted. |
| B7 | **Tests are not always noise.** | Replay: 1 of 128 read locations was in a test file. Pilot: 16 of 42 test groups had code opened, because impact tasks ask which tests must change. | Folding tests is right for some jobs and wrong for others. The job decides, and only the agent knows the job. |
| B8 | **Agents default to two tools.** | First call is `locate` in 19 of 23 sessions. `impact` was called 4 times in 6 impact tasks; `ask` twice in 386 calls; `context` once. | Twelve tools overlap. Anthropic's guidance is few, consolidated tools matched to workflows. |
| B9 | **Most languages have no resolver-backed call edges.** | C# Polly 0 of 9,343; PHP guzzle 0 of 8,477; Swift Alamofire 4 of 7,233; Elixir, Erlang, Ruby about 0. C++ fmt 1,654 of 5,028; Kotlin moshi 2,949 of 5,364. | Outside a handful of languages, "callers" are name matches. Upward walks return nothing. In the gin pilot the agent had to open and reject three false callers by hand. |
| B10 | **The field finds no retrieval method that wins everywhere.** | ContextBench: elaborate scaffolding gives marginal retrieval gains; models favour recall over precision; aggressive retrieval mainly raises tokens. JioHotstar: added retrieval layers did not consistently cut tokens or raise completion; measure tool-use traces. Agent Retrieval Bench: best retriever varies by task; hybrids win. | Claims of "fewer tokens than grep" must be proven end to end, per task type, against the filesystem baseline. |
| B11 | **Claude Code itself moved from RAG to agent-driven search.** | Anthropic, "Seeing like an agent": a pre-indexed vector store was replaced by a Grep tool, because the model builds its own context well when given the right tools. | An index must earn its place by answering in one call what grep needs many calls for. Being an index is not an advantage by itself. |
| B12 | **Tool responses over 25,000 tokens are restricted in Claude Code**, with a warning at 10,000. | Anthropic, "Writing tools for agents"; Claude Code MCP docs. | Any answer above that is not delivered intact. Shapes and continuation handles are required, not optional. |

### 1.3 Hidden: known to us, not visible to the owner, the agents or the record

| # | Hidden fact | Risk |
|---|---|---|
| H1 | **`ask` is broken in the installed build.** No catalog model is installed (`train/decide/model.json` holds a null hash), so `query ask=…` returns `decide_model_missing`. | A real agent calling `ask` today gets an error and loses a turn. |
| H2 | The catalog model's accuracy has never been measured on real questions. The interim model read "What calls `HandleError`?" as a THROWS question. | Even installed, `ask` may misroute. |
| H3 | The sealed need-model gold is spent. Any new `locate` decision needs a new sealed set. | Reusing it would break rule 5. |
| H4 | Every check this session was written by the same hand that wrote the code (`fsv askall`, the Python cross-check, the pilot extractor). | They show faithfulness to the index, not that the design helps agents. |
| H5 | Fourteen commits are unpushed (a0e4e22 to e0551cc). The harness files, the language corpus list and the collection switch are uncommitted. | Work can be lost; nobody else can review it. |
| H6 | The installed binary is the 9 December build. None of this session's twelve `locate` fixes, the cap removal or the shaped answers are in it. | What agents use is not what we measured. |
| H7 | The manifest has 9 tokens of room. Any new argument needs something else shortened or removed. | Blocks batch reads and job arguments until tools are consolidated. |
| H8 | Caps remain outside `ask`: `context.rs` (SEEDS 8, FILES 6, NAME_LEADS 40, EXPAND 4, FAN 25, JOINED 6, BODIES 3, BODY_BYTES 1500), `explain` 12 parents, `impact` 30/60/20, `check` 10, `query text` limit 20 to 100, and a 1,500-token default budget on six tools. | Rule 1 is not yet met outside `locate`, `open`, `explain`, `trace` and `ask`. |
| H9 | The DeepSeek key was pasted into the chat. It is in Infisical, but it is also in the transcript. | Rotate it after the runs. |
| H10 | The layer-2 pre-registration was drafted and never posted. | No obligation exists; the draft should be withdrawn, not left ambiguous. |
| H11 | The earlier Claude runs with built-in tools available showed Astrolabe shares of 0.00, 0.02, 0.05 and 0.14. | When grep is on the table, agents mostly do not pick Astrolabe. The pilot removed grep, so it says nothing about preference. |

### 1.4 Unknown: nobody knows yet

| # | Unknown | How to find out |
|---|---|---|
| U1 | Does Astrolabe beat the built-in tools end to end: fewer cumulative tokens, fewer turns, less time, and at least equal correctness? | W1: same tasks, same agent, three arms. |
| U2 | Were the pilot's answers correct? Nothing graded them. | W1: answer keys from the graph plus a grep cross-check, and tasks with tests. |
| U3 | Why do agents open code after `locate`? Missing lines, habit, or verification of name matches? | W2.1: compare each opened range with what `locate` had already shown. |
| U4 | Would agents use a job argument or a batch read if offered? | W2 and W3 arms; Anthropic reports `response_format` enums work. |
| U5 | How precise are name-matched call edges, per language? | W5: sample against a language server or a SCIP index. |
| U6 | Do results on DeepSeek and Qwen4 carry to Claude and to GPT-class agents? | W1 runs a small Claude sample on the same tasks. |
| U7 | How does prompt caching change the cost picture? Cached input is cheaper, but each turn still adds latency and output. | W1 records cached and uncached input separately, and wall time. |
| U8 | What happens during editing sessions, when files change and the index is stale? | W8: tasks that edit, with `live` and without. |
| U9 | Latency and memory on repositories far larger than kubernetes, and on monorepos. | W8. |
| U10 | Do fewer tools raise adoption when grep is available? | W4 arms. |

---

## Part 2. What the evidence changes

1. **The unit of cost is the turn.** Cost of a task is roughly the sum, over turns, of the whole conversation so far. So the measure of a tool is: turns to a correct answer, cumulative input tokens, output tokens and wall time. Tokens per answer is a secondary measure that matters only through those.
2. **The agent knows the job; the tool does not.** We tried to infer the job from the search text with a small model and failed (O2), and the owner has ruled out a second such model. The alternative is to let the agent say it, in one short argument with a few values, and to make every value deterministic. This follows Anthropic's own guidance (a `response_format` enum) and matches the owner's rule that small choices among few options work, with the large model making the choice.
3. **The safe default must be the recall-first shape.** ContextBench finds models prefer recall. Our default should give totals for everything, list what most jobs read, and count the rest with a handle that is one call away and that agents actually use: a file path and line range, or a name. Not a receipt (B4).
4. **Fewer tools, each shaped to a job.** Twelve overlapping tools, of which two carry 63% of calls, is a routing problem we created.
5. **Truth of edges comes before compression of answers.** If a "caller" may be false, the agent must open it, and no shape saves that turn. In most languages every caller is a guess (B9).
6. **Every claim is proven against the filesystem baseline**, per task type and per language, by judges we did not write.

---

## Part 3. The plan

Each workstream lists: what to build, how it is verified (Full State Verification on real indexes, as AGENTS.md requires), the measure, and the stop condition. Constraints throughout: at most 12 tools, manifest at most 2,500 tokens, no file over 500 lines, 60 MB idle and 150 MB serving, builds at below-normal priority, commits by exact path with `#1185`, nothing pushed until the owner says.

### W0. Close out and make the record honest (first, half a day)

1. Post the owner's decisions on #1185: no layer-2 model; `ask` usage is not a goal; the drafted layer-2 pre-registration is withdrawn before posting.
2. Commit the uncommitted work by exact path: `eval/decide/langcorpus.json`, `langclone.sh`, `usagetasks.py`, `usagelabels.py`, the `usage` mode in `agents.py`, the `ASTROLABE_SHAPE` switch in `src/ask/run.rs`, and this document.
3. Fix H1 at once, one of two ways (see W7 for the decision): install the interim catalog model with its hash recorded, or make `ask` say "not available in this build" in its description. An error that costs a turn is the worst of the options.
4. Ask the owner to rotate the DeepSeek key when the runs end.
5. Ask the owner whether to push the 14 commits.

### W1. The benchmark that decides everything (first real work)

**Purpose.** Answer U1, U2, U6, U7. Every later workstream is accepted or rejected by this benchmark.

**Arms**, same task, same agent, same prompt, nothing in the prompt naming a tool:
- **A. Built-in only:** Grep, Glob, Read, Bash (read-only).
- **B. Astrolabe only:** Astrolabe plus Read.
- **C. Both available:** the real-world case; also gives the Astrolabe share (H11).

**Agents.** DeepSeek V4.1 Flash as the workhorse (about $0.01 a session, so 3,000 sessions is about $30). Qwen4 locally. DeepSeek V4 Pro and Claude Sonnet 5.5 on a subset to test carry-over (U6).

**Tasks, three families.**
1. **Graph-keyed questions** (exists today, `usagetasks.py`): impact, usage, chain, count for chosen symbols in every repository of the corpus (23 existing, 64 new, 32 more languages). The answer key is computed from the index and cross-checked with a plain-text search of the tree, so a key never rests on the index alone.
2. **Localisation with published gold.** ContextBench (1,136 instances with gold context at file, block and line level, released by its authors) and Agent Retrieval Bench. These are judges we did not write. Measure recall and precision of what the agent read against the gold.
3. **Fix tasks with tests.** A sample from SWE-bench Pro or the ContextBench source tasks where the repository's own tests decide success. This is the only family that measures "solved".

**Measures per session.** Correct or not (by the key, the gold or the tests); turns; tool calls by tool; cumulative input tokens split into cached and uncached; output tokens; wall time; errors; Astrolabe share in arm C.

**Split.** By repository. TEST repositories are fixed now: the existing six (curl, etcd, hyper, junit5, redis, vite) and the second repository of each language in `langcorpus.json`. Development uses TRAIN repositories only. TEST is scored once per release candidate.

**Build.** Extend `agents.py` with an `arm` argument and a grader per family; a `bench.py` that prints one table per agent, family and language. Write the trace reader once (`usagelabels.events` already parses sessions).

**Gate to pass before any claim.** On TEST, arm B against arm A, per agent: correctness not lower (within the run-to-run interval, estimated by running a subset three times), and cumulative input tokens and wall time both lower by at least 20% on the median task. Reported per family and per language, failures first.

**Stop condition.** If arm B does not beat arm A on a family after W2 to W5, say so on #1185 and narrow the product's claim to the families it wins.

### W2. Remove follow-up calls (the largest lever, B1 to B3)

**W2.1 Find out why agents open after locating (U3).** From existing and new sessions, for each `open` or `Read` after a `locate`, compare the opened range with the lines `locate` had shown for that group. Classify: (a) lines not shown at all, (b) lines shown but more context wanted (how many lines either side), (c) a whole body, (d) a file `locate` did not hit. This is a measurement, not a model. It tells us what the deterministic default should include.

**W2.2 An agent-chosen level of detail on `locate`.** One argument, a few values, each deterministic:
- `count`: totals by file and folder only.
- `lines` (default): today's statements.
- `context`: each hit with its enclosing block header and N lines either side, N set from W2.1's median.
- `bodies`: the whole enclosing function for each hit, identical bodies merged.

The agent, a large model that knows its job, makes the choice the failed need model tried to guess. Verify by replay on a new sealed set built from W1 sessions: for each value, coverage of what agents read and tokens.

**W2.3 Batch reads.** `open` accepts a list of ranges or names in one call (`files: [{file, start, end}, …]`), with identical overlapping ranges merged and each range labelled. Today 87 `open`-after-`open` pairs each cost a turn.

**W2.4 Do not send what the agent already has.** The server keeps, per session, the ranges it has sent. A range sent before is answered with one line saying which earlier call holds it, unless `resend: true`. `explain` already does this. 49 of 185 opens were re-opens. Risk: after the client compacts its context the earlier text is gone; the line must say how to get it again.

**W2.5 Make a complete answer look complete.** Agents re-searched with variants (B3). Each `locate` answer should state what was searched (every reading of the pattern, already in the `as` line), how many files were scanned, and that the count is exhaustive for the tree as it is on disk. If a pattern is a regex the tool reads differently from grep, say so in the answer.

**Measure.** Calls per task and cumulative input in arm B, before and after, on TRAIN; then TEST once.

### W3. Job-shaped answers, chosen by the agent, not by a model (B7, owner's question groups)

The four jobs behind "what reaches X" each get a deterministic shape. The agent picks with one argument on `trace` (or the consolidated tool of W4):

| value | what the answer lists | what it counts, with a path-and-line handle |
|---|---|---|
| `change` | every direct caller in product code **and in tests**, each with its call line, grouped by file; arity and argument text at each call | transitive callers per folder |
| `usage` | three to five call sites from different folders with the call line and two lines either side; the most common argument patterns with counts | all other callers per folder |
| `path` | entry points with the chain down to X | rows in between, per folder |
| `count` | totals by product or test, folder, and resolver-backed or name-matched | nothing else |
| (none) | today's shape (e92e86c, e0551cc) | as today |

Rules:
- Every folded group names a call the agent already uses to list it: `locate text=<name> in=<folder>` (53 of 120 `locate` calls already pass `in`). No receipts needed.
- The same job values apply to `locate` when the text is a single known symbol.
- Verified by extending `fsv askall`: for each value, listed rows and counted rows against SQL, on the seven indexes plus one per new language.

**Measure.** W1 family 1, per job: correctness and calls, shape on against shape off (`ASTROLABE_SHAPE=off` already exists as the control).

### W4. Fewer tools (B8, H7)

**Hypothesis.** Agents route better among about six tools than twelve, and the freed manifest tokens pay for W2 and W3 arguments.

**Candidate consolidation**, to be tested as arms, not assumed:

| new tool | absorbs | job |
|---|---|---|
| `locate` | `locate`, `query text` | find text or names; detail argument |
| `open` | `open` | read ranges, batched |
| `explain` | `explain`, `history` (as a section on request) | one symbol or file |
| `trace` | `trace`, `impact`, `ask`'s edge, reach and path questions | what reaches X, what X reaches, path; job argument |
| `orient` | `orient`, `context`, `diagnose` | start here; what to read for a task |
| `record` | `record`, `check` | remember; verify after editing |

`query cypher` stays reachable through the CLI for programmatic use, not the manifest.

**Arms.** Twelve tools; six tools; six tools with descriptions rewritten by an agent against TRAIN tasks (Anthropic reports held-out gains from this). Measure in arm C: Astrolabe share, correctness, calls.

**Stop condition.** If six tools do not improve arm C on TRAIN, keep twelve and free manifest tokens only by shortening descriptions (`record`'s is the longest).

### W5. Truth of edges in every language (B9, U5)

The base records resolver-backed calls in few languages. Three steps, cheapest first.

1. **Measure.** For each language in the corpus, sample 100 name-matched call edges and check them against a language server or SCIP index where one exists, or by hand-auditable rules where none does. Report precision per language. This is the number that says how much an agent can trust a caller list.
2. **Verify at answer time, by syntax.** For a name-matched edge, read the call line from disk with the base's own tree-sitter grammar and keep it only when: the line holds a call expression of that name; the argument count fits the definition's parameters (allowing defaults and variadics); the receiver, when written, is not a different known type; the callee's file or package is imported or in scope by the language's rules. Each surviving edge is marked with which checks it passed. This is syntax, so it is code, not a model.
3. **Import precise indexes where they exist.** SCIP indexers exist for TypeScript and JavaScript, Python, Java, Kotlin and Scala, Go, Rust (rust-analyzer), C and C++ (clang), Ruby and C#. `astrolabe index` gains an optional step: if the indexer is on the machine, run it and upgrade matching edges to resolver-backed. No new always-on process; memory limits unchanged. Language servers (as Serena uses) are the fallback for languages without an indexer, run once at index time, not while serving.

**Verify.** `fsv edges <project>`: precision of name-matched edges before and after step 2, against step 3's edges where available, read through a separate SQLite connection.

**Measure.** W1 family 1 correctness per language; share of sessions where the agent opened a row only to reject it.

### W6. Errors that cost a turn (B5, B6)

1. `project` accepts a filesystem path (the project whose root is that path or contains it), as well as a name.
2. `orient` with no sidecar builds it, or answers from the base with a line saying what is missing. Never an error.
3. A held index lease answers from the current index with a line saying a refresh is running, not `busy`.
4. `locate` `mean` given free text: treat it as words describing the code, which `locate` already accepts in `text`, and say so in the `as` line.
5. Every error message names the exact call that would have worked, with the agent's own values filled in.

**Verify.** A probe replays every erroring call from the W1 traces against the new build; each must return a non-error status. **Measure.** Errors per 100 calls, target under 0.5.

### W7. `ask` (H1, H2; owner: unused is fine)

`ask` took 2 of 386 calls. Decision by measurement, with a default:

- **Default:** fold its useful questions into `trace` with the job argument (W3, W4), keep the 23 executors and `fsv askall` as the engine behind it, and remove the free-text `ask` argument and its decision model from the manifest. This removes a model, a 20 MB artifact, an error path and manifest tokens.
- **Alternative:** if the owner wants free-text questions kept, install the interim model now so it stops erroring, and measure its accuracy on the questions agents actually asked in W1 before any further training.

Either way H1 ends this week.

**Decided (owner, 2026-12-10): fold.** Done in the working tree, not yet committed (the owner holds commits until a stable release):

- `trace direction=up` with neither `to` nor `depth` now walks everything that reaches the atom and gives the shaped answer. Direct callers include name-matched edges, marked `~>`; the walk beyond them follows resolver-backed edges unless `guess` is set. The answer names a listing call (`trace … depth=<n>`) that lists every row.
- `via` takes any edge type the index records (`tests`, `usage`, `writes`, …), as well as the four groups. `depth` has no upper clamp.
- Removed:
  - the `ask` argument;
  - the catalog and its compiled-in JSON;
  - the decision model and its loader;
  - `astrolabe decide`;
  - `fsv decide`;
  - `fsv askall`;
  - the `not_in_corpus` status.
- `query` is `text` or `cypher`.
- Departure from the default above: the whole-index questions (`top`, `filter`, `none_in`, `list`, `count`) and the property questions were not kept as executors. `diagnose`, `explain` and `query cypher` answer them.
- `fsv traceup <project>` replaces `fsv askall`. For every edge type, it traces the atom with the most incoming edges and the median atom through the tool, and checks them against a walk done in SQL on a separate connection.

### W8. Sizes, caps and scale (H8, B12, U8, U9)

1. **Remaining caps.** Replace each constant in `context.rs`, `explain`, `impact`, `check` and `query text` with the list-or-count shape and a path-and-line handle, and remove the 1,500-token default budget from the six tools that still have it. One probe per tool in the style of `fsv askall`: totals and listed rows against SQL.
2. **Ceiling.** Every answer is built to stay under 25,000 tokens by structure. When the structure cannot (324 direct callers in kubernetes), the answer ends with a continuation call that returns the next part: stated, never silent. Declare `_meta["anthropic/maxResultSizeChars"]` on tools whose answers are legitimately large.
3. **Stale index (U8).** Run W1 fix tasks with edits. After each edit the agent's next Astrolabe call must reflect the file on disk (`live` overlay); measure how often an answer is marked stale and whether the agent recovers without a wasted turn.

   **Owner, 2026-12-11:** re-indexing on every change is not acceptable if it takes more than about 20 seconds. After the first index, the index must stay current automatically, in near real time.

   **What was measured first** (kubernetes clone, 32,103 files):
   - A first index takes 57 s, plus 11.6 s for the sidecar.
   - The base re-indexes the whole repository after a one-line edit: 63 s through `ensure`, 39–43 s for the base alone. Its own incremental path logged `delta.fallback reason=delta_failed full_rebuild`. Even on gin it renumbered every row.
   - The base's watcher, switched on in a scratch store, picked up none of 3 edits within 150 s.
   - The `live` overlay took 5 s, but only `explain` read it.
   - Graph tools answered from the old index, and most such answers said `(clean)`.

   **Built instead: `src/sync/`. Astrolabe patches its index itself.**
   - **Overlay.** The changed files are indexed with the files around them: their folder's other files, and the files their symbols had edges to. The base resolves calls only to definitions in the same run; kubelet.go alone kept 66 of its 669 calls.
   - **Patch.** The overlay's rows for the changed files are written into the index in one transaction:
     - A symbol whose body tokens and signature are unchanged keeps its row id and the full index's edges; call lines move with it.
     - A changed symbol takes the overlay's edges. Where it still calls a name it called before, it keeps the full index's target for that name.
     - New symbols are added, with search rows.
     - Removed symbols go, with their edges.
     - File hashes, coverage rows and the sidecar's spans follow.
   - **Generation.** The index generation gains `+n` after the n-th patch. Precise calls are set aside until rebuilt.
   - **Watching.** In `astrolabe serve`, a watcher (ReadDirectoryChangesW through `notify`) patches 150 ms after the last save. Every tool call waits for a patch due or under way.
   - **Other entry points.** `astrolabe call`, `ensure` and `orient refresh` compare and patch before answering. `astrolabe sync` does it on demand.
   - **Large changes.** Above 4,000 files to parse, a full re-index runs instead.
   - **Locking.** A file lock per project means one patch at a time across processes. The machine-wide index lease is not taken for a patch.

   **Checked with probes I wrote** (`eval/bench/syncprobe.py`, `eval/bench/watchprobe.py`); no outside judge.
   - The edits added and changed methods, added a cross-file call to a new method, renamed a function, deleted one, and added and deleted a file.
   - Each probe compares, row by row, the stale index, the patched index and a full index the base built from a copy of the edited tree.
   - The stale index differs from the full one in both scenarios, so the check can fail.

   | scenario | sync | nodes of changed files vs full | edges of changed files: missing / extra (stale) | missing / extra (patched) |
   |---|---|---|---|---|
   | gin, 5 files | 3.5 s | equal (311) | 39 / 21 | 19 / 0 of 4,730 |
   | kubernetes, 4 files | 5.1 s (8.3 s with the aggregates inline, the command line's final run) | equal (414) | 19 / 23 | 2 / 8 of 5,388 |

   - The 19 missing in gin are calls from unchanged test files, which the full index of the edited tree resolves differently. Two full indexes of the same tree differ only in `SEMANTICALLY_RELATED`. Why the edits move calls between unchanged files is not explained.
   - The first patch version replaced every edge of a changed file with the overlay's. On kubernetes that gave 719 missing and 650 extra, worse than not patching at all. Keeping the full index's edges for unchanged bodies fixed it.
   - **Several agents:** three `astrolabe serve` processes (two on gin, one on jinja), edited at the same moment. All 12 answers were right after add, rename and restore. The slowest right answer came 5.0 s after the save, and both databases passed `integrity_check`.
   - **Per-call cost on kubernetes:** `explain` takes 0.24 s once the watcher vouches for the index (it was 1.2 s with a full comparison after every answer).
   - **Warm base.** A serving process keeps one base MCP server as a child for patches: an overlay of 84 kubernetes files takes 0.37 s there, against 2.1 s through a one-shot child. The base settings are now read from `_config.db` instead of four `config set` children (0.53 s each).
     - On kubernetes, a save reaches a right `explain` answer in 1.5–2.4 s.
     - In the multi-agent probe, the slowest right answer came 2.7 s after a save (5.0 s before the warm base).
     - `fsv open` checks that no child outlives the server.
   - **Aggregates.** The sidecar aggregates computed from the graph (most-called, entry points, risks, near-duplicates) take 4.3 s to recompute on kubernetes. A serving process recomputes them 2 s after the last save; the command line recomputes them inline. Debt markers of changed files are recounted in the patch itself.
   - **Branch switch, kubernetes `HEAD~30`** (66 files changed, 1,647 parsed):
     - patched in 12.2 s;
     - nodes equal the full index;
     - edges 72 missing / 146 extra of about 50,000 (stale index: 262 / 861).
   - **Branch switch, kubernetes `HEAD~400`** (2,086 files, 12,338 to parse): this goes past the 4,000-file threshold.
     - A full re-index took 56 s and equals the full index.
     - Forced through the patch path, it took 59.5 s and was less accurate (134 nodes and about 16,000 edges missing), so the threshold stays.
     - A change this large costs about a minute, the base's full speed.
   - **`eval/bench/stale.py`** (14 tool calls after add, rename and delete; the file on disk is the judge):
     - build t25: 4 current, 2 marked stale, 8 silently stale;
     - this build: 14 current.
   - **Existing probes changed** because their contract changed (the index is patched before an answer):
     - `fsv live`: rewritten around the patch.
     - `fsv open`: an edited file now returns its bytes as they are now, a new file is patched in, and a deleted file is `not_in_index`.
     - `fsv diagnose`: `ensure` now prints `patched`.
   - **Probe bugs fixed:**
     - `fsv open` did not strip the line-number prefix `open` has added since an earlier change.
     - `fsv parts` read the wrong JSON once a "narrow the call" suggestion followed the next-part call.
     - `stale.py` broke on CRLF files and read-only git objects.
   - **Still failing, from before this work** (the same misses on build t26):
     - `fsv open`: a 60-token budget, below the 80-token minimum;
     - `fsv understand`: two checks.
   - **Memory:** a serving process on jinja used 9.2 MB after six calls, 11.4 MB at peak.

   **Not confirmed by anyone:**
   - whether agents waste fewer turns (the U6 runs);
   - branch switches past 4,000 files;
   - languages other than Go and Python;
   - Linux and macOS (the watcher is cross-platform, but untested there).
4. **Scale (U9).** Index two repositories several times kubernetes' size; record index time, memory, and p95 per tool. Limits stay 60 MB idle, 150 MB serving.

### W9. Adoption when grep is on the table (H11, U10)

Arm C is the product's real test. Levers, each an arm:
1. Six tools against twelve (W4).
2. Server instructions and descriptions rewritten against TRAIN traces.
3. Always-loaded tool schemas against deferred ones (deferred tools cost a `ToolSearch` turn; the earlier `alwaysload` runs exist as a baseline).
4. A Claude Code plugin whose hook, on a Grep or Glob call inside an indexed repository, adds one line naming the Astrolabe call that answers the same thing. It suggests; it does not block.

**Measure.** Astrolabe share in arm C, and whether arm C's cost approaches arm B's.

### W10. Programmatic use

Agents increasingly call tools from code (Anthropic's programmatic tool calling keeps intermediate results out of context). Give that path a clean surface: `astrolabe call <tool> <json>` already exists; add `format: json` with a stable schema to every tool and an MCP `outputSchema`, so a script can filter rows without the model reading them. Verify with a probe that parses each tool's JSON against its schema.

### W11. Evidence and review

1. Each workstream is pre-registered on #1185 before its TEST run: measure, threshold, judges.
2. Judges we did not write: ContextBench gold, Agent Retrieval Bench, repository tests, language servers or SCIP for edges. Checks we wrote are labelled as such.
3. Results are posted failures first. A missed threshold is reported, not retuned on TEST.

---

## Part 4. Order of work

| step | work | depends on | cost | produces |
|---|---|---|---|---|
| 1 | W0 close-out; H1 fix | none | half a day | honest record; `ask` no longer errors |
| 2 | W6 error fixes | none | one day | 3.6% of turns recovered |
| 3 | W1 benchmark, arms A, B, C, family 1 on TRAIN | step 1 | two days; about $10 of DeepSeek | the first real answer to "do we beat grep" |
| 4 | W2.1 open-after-locate analysis | step 3 traces | half a day | the numbers that set W2.2's default |
| 5 | W2.2 to W2.5 and W3 | step 4 | three to four days | fewer calls per task |
| 6 | W4 consolidation arms | step 5 (needs manifest room) | two days | tool count decided by data |
| 7 | W5 edge truth: measure, then syntax checks | step 3 | three days; SCIP import after | callers an agent can trust, per language |
| 8 | W1 families 2 and 3 (ContextBench, tests) | step 3 | two days | outside judges |
| 9 | W7 `ask` decision | step 6 | half a day | one fewer model and error path |
| 10 | W8 caps, ceiling, stale index, scale | step 5 | three days | rule 1 met in every tool |
| 11 | W9 adoption arms | steps 6, 8 | two days | share with grep available |
| 12 | TEST run, once; install; push when the owner says | all | one day | the claim, with its evidence |

**First three things to do tomorrow:** post the decisions and commit (W0), fix the eight path-as-project errors and the `ask` error (W6, H1), and run arms A, B and C on the 24 pilot tasks to get the first number for U1.

---

## Part 5. Sources

- Anthropic, [Writing effective tools for agents](https://www.anthropic.com/engineering/writing-tools-for-agents): few consolidated tools; a `response_format` enum; meaningful names over cryptic identifiers; pagination, filtering and truncation with defaults; Claude Code restricts tool responses to 25,000 tokens; evaluate with held-out tasks and read the traces.
- Anthropic, [Seeing like an agent: how we design tools in Claude Code](https://www.claude.com/blog/seeing-like-an-agent): the move from a pre-indexed vector store to agent-driven search; progressive disclosure.
- Anthropic, [Advanced tool use](https://www.anthropic.com/engineering/advanced-tool-use) and [programmatic tool calling](https://platform.claude.com/docs/en/agents-and-tools/tool-use/programmatic-tool-calling): tools called from code keep intermediate results out of context. Token figures quoted elsewhere are third-party and unverified here.
- [ContextBench](https://arxiv.org/abs/2602.05892) (1,136 instances with gold context): scaffolding gives marginal retrieval gains; models favour recall over precision; aggressive retrieval mainly raises tokens; agents often read gold code and fail to use it.
- [Agent Retrieval Bench](https://huggingface.co/papers/2607.24882.md): no single retriever wins; call-graph and path following beat text similarity on some tasks; hybrids score highest.
- [CORE-Bench](https://arxiv.org/pdf/2606.11864): embedding retrievers drop sharply on agentic code retrieval.
- [Deep agentic search for repository-level code QA](https://arxiv.org/pdf/2608.01507): raw exploration output fills the context and raises tokens and latency.
- InfoQ, [JioHotstar benchmarks knowledge bases for AI coding agents](https://infoq.com/news/2026/11/jiohotstar-codingagent-retrieval): six approaches; added retrieval layers did not consistently cut tokens or raise completion; keep filesystem tools as the baseline; measure tool-use traces.
- [LOCA-bench](https://arxiv.org/html/2602.07962): agents degrade as context grows through tool calls.
- Claude Code [MCP documentation](https://code.claude.com/docs/en/mcp?frame=0) and [issue 42869](https://claudeissues.com/issue/42869-docs-mcp-docs-missing-meta-anthropic-maxresultsizechars-result-size-override): the 10,000-token warning, `MAX_MCP_OUTPUT_TOKENS`, and the per-result `anthropic/maxResultSizeChars` override. Behaviour past the cap is described differently by different sources.
- [Serena](https://github.com/oraios/Serena) and the Thoughtworks Radar entry on [code intelligence as agentic tooling](https://www.thoughtworks.com/radar/techniques/code-intelligence-as-agentic-tooling): language-server-backed symbol tools as the main alternative design. Vendor token-saving claims in this area (for example [Semble](https://dev.to/onsen/semble-code-search-for-ai-agents-using-98-fewer-tokens-than-grep-3eij)) are unverified.

**Pilot data behind Part 1.** `~/.cache/astrolabe/decide/runs/usage-deepseek-flash/` (23 sessions) and `usage-qwen4/` (4 sessions), eval build m14, 10 December 2026. The pilot is small, has no built-in-tools arm and no grading; its counts are observations, not results.
