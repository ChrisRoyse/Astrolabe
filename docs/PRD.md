# Astrolabe: product requirements

Version 1.0 · 7 December 2026 · owner: Chris Royse

This document is written for the implementing agent and is self-contained. It says what Astrolabe is and the order in which to build it. An earlier build under the same name was removed completely on 7 December 2026 (§8); nothing from it is reused. Working rules are in `AGENTS.md` and the pinned doctrine issue.

Tags used throughout: **[measured]** is a number read from disk, a repository or a published source on 7 December 2026. **[projected]** is an estimate that a milestone must replace with a measurement. **[to verify at M0]** marks a fact about the upstream base that I did not confirm against the current upstream source.

---

## 1. Summary

**Astrolabe is a small MCP server that gives any AI model the most understanding of a codebase for the fewest tokens, while using almost no memory.**

It starts again from `codebase-memory-mcp` (the upstream code-graph engine) and adds one thin layer on top. Calyx is removed completely. Everything learned since the earlier build about applying the calculus of association to structured data goes into that layer, because a code graph is structured data.

Four properties define it:

1. **Meaning per token.** Every answer is a compact packet built to a token budget the caller sets. The headline metric is tokens spent per correct answer.
2. **Light, and no GPU needed.** Astrolabe installs, indexes and serves in full on a machine with no GPU (decision #1169). One process. No daemon, no background workers, no GPU by default. Idle memory under 60 MB. Anything that touches the GPU fits in 1 GiB of VRAM, so it runs beside a local model that fills the rest of the card.
3. **Grounded.** Every fact carries a receipt (file, byte span, content hash, commit). Every answer has a typed status. When the index cannot support an answer, the tool says so instead of guessing.
4. **General.** It serves every coding task (finding, understanding, changing, reviewing, debugging, testing) in every language the base parses, for any model that speaks MCP.

### 1.1 Why the earlier build was retired

| Fact about the earlier build | Value |
|---|---|
| Rust in `crates/` (15 crates) | 247,763 lines [measured] |
| Rust in the vendored `calyx/` (24 crates) | 473,085 lines [measured] |
| Commits / highest issue number | 1,690 / 1,151 [measured] |
| Vendored base version | codebase-memory-mcp 0.8.1; upstream is now 0.12.1 [measured] |
| Commits that modified the vendored base | 310 [measured] |
| Peak memory for one large repository | 52.2 GiB (kernel-farm assessment, 12 Aug 2026) [measured] |
| First farming wave | 74% of repositories failed [measured] |
| Fleet store on `D:\astrolabe-fleet` | 105 stores, 116.3 GB (12 Aug 2026) [measured] |
| Installed copy | 3.7 GB across 12 generations [measured] |
| Local store `~/.cache/codebase-memory-mcp` | 7.4 GB [measured] |
| Server processes running right now | 10 [measured] |
| MCP tools | 40 |

The owner's assessment was that the earlier build was heavy, gave the model little it could use, and spawned processes that consumed memory. The numbers agree. The cause was the design: a general database engine was bolted under a code graph before it was known which measurements help a coding agent.

### 1.2 What was learned after the earlier build was designed

Each row becomes a requirement later in this document.

| Lesson | Source | Requirement |
|---|---|---|
| A structured record gains meaning from small instruments trained on its own associations. A text embedder over a serialised row scored at chance (0.6% against 88.9%) | *Calculus of Association* §5.7 | Code-graph lenses are small encoders trained on graph relations (§6) |
| Train the relation the question asks about. Same data, right objective: 4.7% to 100% | same | One lens objective per question family (§6.3) |
| Identity is not behaviour. A lens perfect at identity scored 3.7% on behaviour | same, the mirror test | Each view has a who-and-how form and a how-only form (§6.2) |
| Flattening the views into one vector destroys the signal (15.9% against 88.9%) | same | Views stay separate; fusion is per question (§6.5) |
| Equal weights dilute the best lens. Rosters are chosen per question | same §2.7 | Per-tool rosters fixed on development data (§6.5) |
| A system needs an absolute calibration to be able to return nothing | same | Global calibrated cutoffs (§6.6) |
| Embeddings of code carried 0.46 of the 1 bit needed to predict test outcomes. They measure what code looks like, not what it does | ME-JEPA-Code | Behaviour comes from execution-derived anchors, not from text (§6.4) |
| Answers that are fields in the source can be served with zero model tokens and a receipt | Verbatim | Exact route first; learned route only when exact fails (§5) |
| A receipt proves origin, not correctness. Verbatim: 100% of receipts verify, 88.9% of answers correct | Verbatim sealed test | Statuses separate `exact` from ranked answers (§7) |
| A typed status carries measurable information about correctness (0.25 to 0.73 bits against 0 for plain retrieval) | Verbatim paper pack | Gate information reported in bits (§10.4) |
| Controls with known answers decide whether an estimate counts. Three verdicts: met, missed, underpowered | *Bits of Grounded Information* | Evaluation rules (§10.1) |
| The hot path reads compiled artifacts and never queries a heavy side store | kernelweights K11 | Everything is precomputed at index time; queries are table reads (§4.3) |
| Admit work against a ledger of declared peaks, not a reading of free memory | kernelweights K10 | Resource leases (§4.5) |
| Atoms must respect the structure of the thing measured | kernelweights K1 | Atoms are symbols, files, commits and tests, never lines or tokens (§6.1) |
| When a pre-registered result fails, find out why before changing course | kernelweights owner directive | Failure audits are part of each milestone (§12) |
| Numbers are never typed into prose; each is a reference to an opened source | Poly | Packets carry receipts, and counts are computed (§5.2) |
| Keep the observation, publication and capture clocks apart | Poly | Author time, commit time and index time are separate (§6.1) |
| Evidence already shown in a session is referenced, not resent | Verbatim CM-4 | Session ledger (§5.4) |

### 1.3 Goals

| ID | Goal |
|---|---|
| G1 | Give the model the most meaning and understanding it needs to fully understand its question and act on it, in the fewest tokens that carry it, at equal or better task success than the unmodified base. The reduction achieved is reported, not targeted (decision #1167). |
| G2 | Stay inside the resource budgets of §4.5 on every supported repository size. |
| G3 | Serve all eleven task families of §3 through at most 12 tools whose combined descriptions cost at most 2,500 tokens. |
| G4 | Release no `exact` answer that is wrong about the indexed bytes, and report the measured error rate of every other status. |
| G5 | Work unchanged with a local model (Qwen4 under llama.cpp) and with hosted models. |
| G6 | Track upstream releases of the base within one week, with no patches to the base. |

### 1.4 Non-goals

- No general database, no vault, no hash-chained ledger of every operation. One SQLite file per project is the store.
- No fleet, no farming of GitHub, no cross-repository kernel. One repository at a time. Cross-repository work is a later product.
- No generation of code. Astrolabe informs the model; the model writes.
- No prediction sold without evidence. Risk scores appear only where §6.6 admits them.
- No Windows-only machinery (launcher generations, detach runners, lock reclaimers). The binary runs where the base runs.

---

## 2. Decisions in force

| # | Decision | State |
|---|---|---|
| D1 | Repository | `ChrisRoyse/Astrolabe`, restarted from one fresh commit on 7 December 2026. No archive of the earlier build is kept, by owner direction. |
| D2 | How the base is used | As an unmodified pinned release, beside Astrolabe. No fork, no vendored copy, no patches. See §4.1. |
| D3 | Lens training corpus | Acquired fresh at M5 from a manifest of public repositories pinned by commit, shallow-cloned into a bounded directory (cap 20 GB), and removed after training. Nothing from the earlier fleet exists. |
| D4 | Verification | Full State Verification only, as in the owner's other projects. No unit-test suite and no hosted CI. Budgets and gates are checked by FSV probes built into the binary and run locally (§9). |
| D5 | Implementation language | Rust, one static binary, no async runtime, SQLite through a bundled build. Offline lens training is Python and is not shipped. |
| D6 | Licence | Apache-2.0 for Astrolabe. The base keeps MIT. Owner may change this before the first release. |
| D7 | Issue tracker | Four context issues (three pinned), one issue per milestone, and task, bug, decision and discovery issues as needed. State lives in issues; tracked markdown does not grow. |

---

## 3. Who uses it and for what

The user is an AI model connected through MCP. A person benefits through the model.

| # | Task family | The question the model has | Tool (§5) |
|---|---|---|---|
| 1 | Orient | What is this repository and where do I start? | `orient` |
| 2 | Locate | Where is the code that does X, or where should X go? | `locate` |
| 3 | Understand | What does this symbol do, who relies on it, why is it this way? | `explain`, `history` |
| 4 | Gather context | What is the least I must read to do this task? | `context` |
| 5 | Follow | How does control or data get from A to B? | `trace` |
| 6 | Find precedent | How is this kind of thing done elsewhere here? | `similar` |
| 7 | Change safely | What else must change with this, and what can break? | `impact` |
| 8 | Test | Which tests cover this and which should I run? | `impact` |
| 9 | Review | Does this diff fit the repository's conventions, and what did it miss? | `check` |
| 10 | Debug | Given this failure, where should I look first? | `locate`, `trace`, `history` |
| 11 | Remember | Record what happened so later sessions know it | `record` |

---

## 4. Architecture

### 4.1 The base

`codebase-memory-mcp` (DeusData, MIT) parses 158 languages with tree-sitter, resolves types for ten language families without a language server, and stores a graph of nodes and edges in one SQLite file per project [measured from the 0.8.1 README and source]. Version 0.12 added documentation, architecture records, diagrams, API specifications, infrastructure files, test selection in `detect_changes`, and `SPAWNS` and `MENTIONS` edges [measured from the 0.12.0 release notes].

Tables present in the 0.8.1 store: `projects`, `file_hashes`, `nodes`, `edges`, `project_summaries`, `node_vectors`, `token_vectors`, `nodes_fts` (FTS5), `config` [measured]. The 0.12.1 schema is [to verify at M0].

**Requirement B-1.** Astrolabe uses a pinned upstream release as it ships. It does not fork, vendor or patch it. The earlier build made 310 commits inside its vendored copy and fell four minor versions behind.

**Requirement B-2.** Astrolabe reads the base's project database directly, opened read-only. A schema adapter per supported base version maps tables to Astrolabe's internal view. Startup refuses a base version with no adapter and names the versions it supports.

**Requirement B-3.** Astrolabe runs the base only to index, as a short-lived child process, one at a time. It does not start the base's daemon, watcher or UI.

**Requirement B-4.** At M0, measure the base at the pinned version on three repositories (small, medium, large): binary size, index wall time, peak memory while indexing, database size, and whether any process stays alive afterwards. The 0.12.0 release notes put the binary at 331 to 335 MB [measured from the notes]. If the base cannot index without leaving a daemon running, or its peak memory breaks §4.5, stop and report before M1. The fallbacks, in order, are an older pinned release, then a minimal fork with a patch series of at most ten patches.

### 4.2 Processes and files

```
  AI model (any MCP client)
        │ stdio
        ▼
  ┌──────────────────────────────────────────────┐
  │ astrolabe  (one process, the only resident)  │
  │  tools → packet builder → status gate        │
  │  reads:  <project>.db        (base, read-only)│
  │          <project>.astro.db  (sidecar)       │
  │          <project>.vec       (memory-mapped) │
  └───────────────┬──────────────────────────────┘
                  │ only when the index is stale, one at a time
                  ▼
     base indexer (child, exits)  →  astrolabe enrich (same process, bounded)
```

- **`<project>.db`**: the base's graph. Astrolabe never writes to it.
- **`<project>.astro.db`**: the sidecar. One SQLite file holding everything Astrolabe derives (§4.4).
- **`<project>.vec`**: lens readings as fixed-width `int8` rows, memory-mapped. Pages are loaded by the operating system on demand and are not counted as resident memory until touched.
- **`lenses/`**: the shipped lens weights, a few megabytes in total (§6.2).

All three live in one directory per project under a cache root that Astrolabe owns and names `astrolabe`, not `codebase-memory-mcp`. The earlier build reused the base's name for its own store, which made cleanup by name dangerous.

### 4.3 The lowering rule

Everything expensive happens once, when the index changes. The query path does table lookups and a little arithmetic.

- **Index time** (the *enrich* step): read the base graph, read git history, compute exact views, run lenses, build the kernel, mine conventions, calibrate thresholds, write the sidecar.
- **Query time**: resolve the request, read rows, build a packet, apply the gate. One optional model call encodes a natural-language query, on the CPU (§6.7).

A query that would need work the sidecar does not hold returns a typed status. It never starts that work in the background.

### 4.4 Sidecar schema (outline)

| Table | Contents |
|---|---|
| `meta` | Base version, schema adapter, repository commit, enrich version, lens hashes, calibration hashes |
| `atoms` | One row per atom: kind, base node ID, file, byte span, blob hash, signature hash |
| `views` | Exact per-atom facts as compact integer lists: callers, callees, types used, importers, tests reaching, co-change partners with counts |
| `commits` | Hash, parent, author role (hashed), author time, commit time, class (fix, feature, refactor, revert, other), files and symbols touched |
| `anchors` | Grounded outcomes: source, atom, outcome, value, clock, confidence |
| `kernel` | Kernel members with rank and the recall measurement that admitted the set |
| `motifs` | Conventions: a pattern, its exemplars, its support count, its exceptions |
| `cards` | Pre-rendered packets per atom at each detail level, with token counts |
| `calibration` | Per tool and per lens roster: threshold, measured precision at that threshold, sample size, interval |
| `ledger` | Per session: receipts already sent (pruned when the session ends) |
| `notes` | Records written through `record` |

As built (decisions #1168, #1170): the sidecar holds `meta`, `spans`, `facts`, the history tables (`commits`, `hfiles`, `touches`, `cochange`, `hunks`), `kernel`, `motifs`, `recipes` and `names`; notes are in their own file so that re-indexing keeps them. Exact views are read from the base's edge indexes, cards are rendered per call (under 8 ms p95 on the largest qualification repository), and the session ledger is in the server's memory. A table from the list above is added only with a measurement that shows the query path needs it.

### 4.5 Resource budgets (binding)

| Resource | Budget | How it is enforced |
|---|---|---|
| Resident processes | 1 | No daemon, no watcher, no helper. A child exists only while indexing |
| Concurrent index jobs on the machine | 1 | A lock file under the cache root; a second request returns `busy` |
| Memory, idle | at most 60 MB | FSV budget probe before every commit |
| Memory, serving a query | at most 150 MB | FSV budget probe on the largest qualification repository |
| Memory, query encoder loaded | at most 200 MB more, released after 60 s idle | Lazy load, measured by the budget probe |
| Memory, base index child (transient) | declared from the file count; system RAM and CPU are free to use while indexing, default ceiling 32 GiB (decisions #1166, #1169) | The lease refuses to start the child above the ceiling. Measured at M0: 0.10 GB, 0.19 GB and 3.07 GB on the three qualification repositories |
| Memory, enrich | at most 1 GiB by default, configurable | Streaming passes over SQLite; no whole-graph structure in memory; a declared-peak lease refuses work that would exceed it |
| VRAM, serving | 0 | No GPU code in the serving path |
| VRAM, optional lens training | at most 1 GiB declared and enforced | Fixed small batch, a pre-flight allocation check, refusal if the device has less than the declared peak free. CPU is the default |
| Sidecar size | at most 30% of the base database, hard cap 2 GB | Enrich drops the lowest-yield view first and records what it dropped |
| Query latency, warm | p95 at most 20 ms for exact tools, 60 ms with query encoding | FSV budget probe |
| Enrich time | at most 2× the base's own index time | Measured at each milestone |
| Tool manifest | at most 12 tools, at most 2,500 tokens of descriptions | FSV probe with the tokenizer of the smallest supported model |

The lease rule comes from kernelweights: admission is decided against the declared peak of the job, not a reading of free memory at the moment. A job that cannot state its peak does not run.

Indexing is requested by the model (`status` reports staleness and the model or the client calls for a refresh) or by a git hook the user installs. Nothing watches the file system by default.

---

## 5. The tool surface

### 5.1 Tools

Twelve tools. Every tool accepts `budget_tokens` (default 1,500) and `detail` (0 to 3), and returns a packet (§5.2).

| Tool | Input | Returns |
|---|---|---|
| `orient` | optional area | Purpose, languages, entry points, build and test commands, kernel symbols grouped by area, conventions, hot spots |
| `locate` | a name, a description of behaviour, an error message or a stack trace | Ranked atoms with the reason each matched and which view matched |
| `explain` | an atom | Its card: signature, role, what it uses, who uses it, tests, conventions it follows, risk notes |
| `context` | a task description and optional focus atoms | The smallest set of spans to read for that task, ordered, within the budget |
| `trace` | two atoms, or one atom and a direction | Paths over calls, data, imports or deployment, each hop with its edge type |
| `similar` | an atom or a snippet, and a respect: `structure`, `usage`, `behaviour`, `history` | Precedents elsewhere in the repository in that respect |
| `impact` | a diff, or a set of atoms | Affected atoms, co-change partners absent from the diff, tests to run with the reason for each |
| `check` | a diff | Deviations from mined conventions, missing companion changes, changed code with no reaching test |
| `history` | an atom | The commits that shaped it, classified, with fixes and reverts first |
| `query` | a graph query or a text search | Pass-through to the base's query language over the same database |
| `open` | a receipt or a file span | The exact bytes, re-hashed against the receipt |
| `record` | an outcome or a note | Stores an anchor (a test result, a review verdict, a bug cause) or a decision; returns its receipt |

`status` is folded into `orient` with `area: "index"`: index freshness, base version, admitted lenses, and budgets in force.

As built (decision #1171): the twelfth tool is `diagnose`, not `similar`. `diagnose` says where the problems are, repository-wide, for an area or for named files: failures recorded and not yet marked fixed, files that keep needing fixes, heavily called code no test reaches, the parser's performance signals, the most complex and longest functions, near-identical functions and debt markers. Every line is a recorded count. `similar` waits on an admitted lens (M5, M6) and would need a slot; near-identical functions, its exact part, are a section of `diagnose`. `record` also holds working knowledge about the repository, one row per distinct text: `howto` (a command that worked here) and `baseline` (something that fails on an unchanged tree). `context` returns both, so a later session starts knowing how tests are run and which failures are not its own.

The 14 base tools and the earlier build's 40 tools are not exposed. The model sees twelve.

### 5.2 The packet

A packet is plain text in a fixed line format, not nested JSON. Field names cost tokens on every call; a line format costs them once in the tool description.

```
status exact · 7 items · 412 tok · index a1b2c3d (clean)
F  src/router/plan.rs:88-141  resolve_plan(q:&Query)->Result<Plan>     r:9f2c
   uses  parse_query  validate  Catalog::lookup
   used  handle_ask(2)  handle_lookup(1)  tests: plan_roundtrip, plan_rejects_unknown
   note  changes with src/router/grammar.rs in 14 of 17 commits
next  explain r:9f2c · impact r:9f2c
```

**Requirements**

- PK-1. The first line always carries the status, the item count, the token count and the index commit with its freshness.
- PK-2. Every item carries a receipt ID. A receipt resolves to file, byte span, blob hash and commit. `open` returns the bytes and fails with `stale` if the hash no longer matches the working tree.
- PK-3. Counts and percentages in a packet are computed from sidecar rows at build time. The packet builder has no path for free text from a model.
- PK-4. Detail levels: 0 is names only, 1 adds signatures, 2 adds the one-line role and neighbours, 3 adds body spans. The builder fills the budget with the highest level that fits, most important items first, and states how many items it left out.
- PK-5. A `next` line names at most three follow-up calls. It is omitted when the budget is tight.
- PK-6. A JSON form of the same packet is available through a `format` argument for programmatic clients. It is not the default.
- PK-7 (decision #1182). When a tool interpreted its input, the second line is `as  <tool> <reading> · <grade> · u:<id>`, rendered from what ran. Grades: `whole`, `chosen` (an `alt` line follows, ready to run), `partial` (unused words, each with its reason), `pinned` (decided by a kept correction). Input that needed no reading (a receipt, a path, a name found as written) gets no line. `u:<id>` is SHA-256 over the tool and the reading, first 8 hex digits.
- PK-8 (decision #1182). `corrects: u:<id>` marks a reading as not meant; it is kept as a `misread` note and pins the same input to the reading meant (`mean` for `locate`, a receipt for an atom). `mean` and receipts override a pin. A reading passed back as `mean` gives the same id and receipts (`astrolabe fsv understand`).

### 5.3 The exact route comes first

Most questions about code are questions about recorded structure: who calls this, where is this defined, what implements this interface, which tests reach this. The base graph already answers them, and the answer is a fact about the indexed bytes.

- EX-1. Every tool first tries to answer from exact views. An answer built only from exact views has status `exact`.
- EX-2. The learned route (§6) runs only when the exact route cannot answer, or to rank and trim an exact result that exceeds the budget.
- EX-3. Ranking by a learned lens never changes the status of the facts ranked. It changes their order and which ones fit.

### 5.4 Session ledger

- SL-1. Each MCP session has a ledger of receipts already sent.
- SL-2. A span the model already holds is replaced by its receipt ID and one line, unless the caller passes `resend`.
- SL-3. The ledger is bounded (default 2,000 receipts) and is dropped when the session ends.
- SL-4. The cost meter in every packet reports tokens sent and tokens saved by the ledger.

---

## 6. The intelligence layer

This is where the calculus of association is applied. It is deliberately small, and every part has to earn its place by measurement (§6.6).

### 6.1 Atoms, clocks and anchors

**Atoms.** A symbol (function, method, class, type), a file, a package, a commit, a test, a route or resource, a documentation section. Each keeps its exact byte span. Lines and tokens are not atoms.

**Clocks.** Three, kept apart: author time (when the change was written), commit time (when it entered history), index time (when Astrolabe read it). No tool infers one from another.

**Actors on events.** A commit is an event. It carries the files and symbols it touched, a hashed author role, its class and its clocks. The structured-data programme's largest single gain (8% to 72% on team identification) came from binding actors to events, so commits are stored that way from the start.

**Present, empty and missing are different.** A function with no callers in the index (a recorded zero), a function whose callers could not be resolved (unknown), and a function in a file the base did not parse (missing) are three states with three encodings.

**Anchors.** A grounded outcome is something that happened and was recorded by something other than a lens:

| Anchor | Source | Available |
|---|---|---|
| Later co-change | Symbols changed together in commits after the training cut | Any repository with history |
| Later fix | A symbol touched by a later commit classified as a fix or a revert | Any repository with history |
| Test reach | A test statically reaches a symbol | From the base graph |
| Test outcome | A test passed or failed at a commit | When recorded through `record` or imported from CI |
| Build or type-check outcome | Success or failure at a commit | When recorded |
| Review outcome | A change accepted, changed or rejected | When recorded |
| Runtime trace | A call observed in execution | When ingested |

Every split is by time: fit on the past, score on the future. A lens never reads the record its anchor came from.

ME-JEPA-Code showed that form-only sensors carry about half a bit about whether code passes its tests. Astrolabe therefore makes no claim about behaviour from text or structure alone. Claims about behaviour need execution-derived anchors (test outcomes, traces), and where a repository has none, the tools say `underpowered`.

### 6.2 Views

Two kinds, and the difference matters.

**Exact views** are read straight from the graph and history: the callee list, the caller list, types used, importers, tests reaching, co-change partners, documentation mentions, deployment links. They are the evidence channel. In the terms of the papers they are rulers: each states one declared fact exactly. They carry every `exact` answer.

**Lenses** are small encoders trained on the associations among code-graph atoms. A lens reads one kind of token set for an atom and returns a 64-number vector stored as `int8`.

| Lens | Reads (a set of up to 80 tokens) | What two atoms close in this lens share |
|---|---|---|
| `uses` | Callees and types used, as hashed qualified names with roles | They are built from the same parts |
| `used-by` | Callers and their packages | They play the same role for the rest of the code |
| `shape` | The sequence of syntax-node kinds in the body, with identifiers removed | They have the same structure |
| `names` | Identifier sub-words in the signature and body | They talk about the same things |
| `types` | Parameter and return types, generic bounds, implemented interfaces | They have the same contract |
| `history` | Commits that touched the atom: class, companions, clocks | They change for the same reasons |
| `tests` | Tests that reach the atom and what else those tests reach | They are exercised together |
| `docs` | Documentation sections that mention the atom | They are explained together |

Each lens has two forms. The **who-and-how** form includes identity tokens (hashed names of the specific callees, files, authors). The **how-only** form replaces identities with roles and kinds. The mirror test showed that an identity-carrying lens can be perfect at finding the same thing and useless at finding another thing that behaves alike. `similar` with respect `behaviour` or `structure` uses how-only forms; `locate` uses who-and-how forms.

**Size.** A lens is a two-layer set transformer with a 64-number output, the recipe that worked twelve times in the structured-data programme. Each is on the order of 10⁵ parameters; all sixteen forms together are a few megabytes [projected]. Inference is implemented directly in Rust for this one architecture, on the CPU, with no ONNX or PyTorch runtime in the serving binary.

**Storage.** 16 forms × 64 bytes is 1,024 bytes per symbol. A repository of 100,000 symbols has about 100 MB of readings on disk, memory-mapped [projected]. The sidecar cap in §4.5 applies: lenses that are not admitted for any tool are not stored.

### 6.3 How lenses are trained

By contrast, on the relation each question asks about, and never on outcomes.

| Objective | Positive pairs | Serves |
|---|---|---|
| Same role | Two implementations of one interface; two handlers registered the same way | `similar` (usage), `check` |
| Changes together | Two symbols in the same commit, before the cut | `impact`, `context` |
| Tested together | Two symbols reached by the same test | `impact` |
| Same structure | Two functions with the same node-kind skeleton after normalisation | `similar` (structure) |
| Described by | A commit message or issue title and the symbols that commit changed | `locate`, `context` |

**Shipped lenses.** The default lenses are trained once, offline, on a corpus of public repositories (D3) and shipped with the binary. They are frozen and identified by the hash of their weights. A user never has to train anything.

**Per-repository calibration.** Enrich fits thresholds only (§6.6). It does not change weights.

**Optional per-repository tuning.** `astrolabe tune` trains a small adapter on one repository's own history. It is an explicit command, CPU by default, GPU only on request within the 1 GiB lease. It never runs inside an MCP session.

### 6.4 The kernel, conventions and recipes

**Kernel.** The smallest set of symbols from which the rest of the graph's neighbour structure can be recovered, accepted only if kernel-first search recovers at least 0.95 of the true neighbours on queries not used to build it. On six earlier corpora the kernel was 10% to 14% of the records. `orient` is built from the kernel, and `context` routes through it first. As built (decision #1170): a neighbour is recovered when it is a kernel member or adjacent to one; the graph is symbols joined by resolver-backed calls, method ownership, inherits, implements and overrides; measured on kubernetes the kernel is 11.3% of linked symbols with held-out recall 0.953 [measured]. Where the gate is not met `orient` shows the most-called symbols.

**Conventions (motifs).** A pattern that recurs with high support: "every handler in `api/` registers in `routes.rs`", "every public type in this package has a `Display` implementation", "a change to a migration always comes with a change to the schema file". Each is stored with its support count, its exemplars and its exceptions, all as receipts. `check` compares a diff against them.

**Recipes.** A group of conventions that recur together in commits: "adding an endpoint" touches a handler, a route registration, a test and a documentation section. A recipe is a constellation of constellations: an ordered list of steps, each with an exemplar. `context` returns the matching recipe when a task description matches one.

Conventions and recipes are mined from exact views and history by counting. No lens is required to state one; lenses only help match a task description to one.

### 6.5 Fusion per question

- FU-1. Lens readings are never concatenated into one vector and never averaged.
- FU-2. Each tool has a roster: the lenses it uses and their weights. The roster is chosen on development data by adding one lens at a time while held-out precision rises, with a redundancy limit of 0.6 rank correlation between any two members.
- FU-3. Rankings are combined by reciprocal rank fusion with the roster's weights.
- FU-4. Each ranked item reports which views put it there (`matched: used-by, history`). The model sees why.

### 6.6 Admission, calibration and refusal

**Admission.** A lens joins a tool's roster only if, on held-out repositories and later commits, it raises that tool's task metric beyond the roster without it, with the lower end of a paired bootstrap interval above zero. The information version of the same test (at least 0.05 bits beyond the roster about the anchor, measured with the stacked held-out estimator and its known-zero controls) is reported beside it. Three verdicts are possible: admitted, not admitted, underpowered.

**Two baselines every lens must beat.** A lexical search over identifiers and documentation (the base's FTS5), and the exact views alone. If a lens does not beat both, it is not shipped, and that result goes in the register of refusals.

**The fingerprint control.** For every identity-style question, an exact key lookup is run as a control. Where the lookup is already perfect, the lens has shown only that it carries the key.

**Absolute calibration.** For each tool and roster, one global score cutoff is learned on training data across all corpus repositories, so the tool can return nothing. Cutoffs relative to the best result are not used; in the structured-data programme one collapsed to 1 of 2,376.

**Risk and prediction.** `impact` may attach a probability (for example, that a change here is followed by a fix within 30 days) only for a relation that passed a relation-level admission rule: the lower Clopper–Pearson bound on calibrated precision is at or above the declared level with at least 30 development cases. Otherwise it lists the evidence without a number.

**An honest expectation.** In the meaning-native programme, fourteen text embedders reduced to two admitted senses, and four dense text lenses were correlated 0.76 to 0.98. Code lenses trained on graph relations are a different case and the structured-data results favour them, but it is possible that only a few add anything beyond exact views plus lexical search. The product does not depend on them: M1 to M4 deliver the exact route, packets, kernel and conventions with no lens at all. Lenses are M5 and later.

### 6.7 Natural-language queries

A task description is text and a symbol is a graph atom. Two mechanisms connect them.

1. **Lexical.** Identifier sub-words, documentation and commit messages through FTS5. No model. Always on.
2. **A small query encoder.** A frozen pretrained sentence encoder of the MiniLM class (about 23 million parameters, quantised to `int8`, about 25 MB on disk) [to verify at M5] with a trained projection into the `described-by` space of §6.3. Symbol-side vectors are precomputed at enrich. The encoder loads on first use, runs on the CPU, and unloads after 60 seconds idle.

The encoder is optional. With it disabled, every tool still works through the lexical route and exact views.

---

## 7. Statuses

| Status | Meaning | What the model may do |
|---|---|---|
| `exact` | Every item is a recorded fact of the indexed bytes, with a receipt | Rely on it, subject to freshness |
| `ranked` | Exact facts, ordered or trimmed by an admitted roster above its calibrated cutoff; the measured precision is stated | Read the top items first |
| `candidate` | Produced by a lens route below the cutoff or by a roster not yet admitted | Treat as a lead to verify |
| `ambiguous` | Several atoms match and none dominates; the candidates are listed | Choose one and call again |
| `not_in_index` | No matching atom exists in this index. This is a statement about the index, not about the world | Do not invent one; search or re-index |
| `stale` | The working tree differs from the index for files in this answer; the files are named | Re-index or read the files directly |
| `underpowered` | The repository lacks the anchors or history this answer needs | Use the exact tools |
| `partial` | The base did not parse or resolve part of what was asked; the gap is named | Read the named files directly |
| `busy` | An index job holds the lease | Retry |
| `error` | A typed failure with a remediation line | Follow the remediation |

Freshness is checked on every call for the files in the answer by comparing file size and modification time, then the blob hash only where those differ. This costs microseconds per file and is what makes `exact` trustworthy during an editing session.

Verbatim's sealed test is the reason for the split between `exact` and `ranked`: all receipts verified while one answer in nine was wrong, because a receipt cannot detect a misunderstood question. An `exact` status here promises only that the listed facts are in the indexed bytes. Whether they answer the model's actual need is reported separately, as measured precision per tool, and per call by the `as` line (PK-7): the status grades the facts, the `as` grade grades the reading, and the calling model is the reader who checks it.

---

## 8. Starting state (7 December 2026)

The earlier build was removed by owner direction. This is the record of what was done, so that no later session looks for things that no longer exist.

| Item | Action taken |
|---|---|
| Ten running server processes from the old install | Stopped |
| `%LOCALAPPDATA%\Programs\Astrolabe` (3.7 GB, 12 generations) | Deleted |
| `%USERPROFILE%\.cache\codebase-memory-mcp` (7.4 GB, the old build's store) | Deleted |
| `D:\astrolabe-fleet` (stores, 116 clones, catalog) | Deleted |
| MCP entry `astrolabe` in Claude Code and Codex | Removed (a backup of the Codex file is at `~/.codex/config.toml.bak-astrolabe-20261207`) |
| Repository `main` | Replaced by one fresh commit; every other branch deleted |
| GitHub issues | All deleted permanently; labels and milestones rebuilt |
| WSL | Checked; nothing was installed there |
| Scheduled tasks, startup entries, environment variables | Checked; none existed |

What remains on the machine: the upstream `codebase-memory-mcp` release installed on its own (see the Environment issue for the path and version), and this repository.

The old build's store directory name, `~/.cache/codebase-memory-mcp`, is the upstream base's own default. Astrolabe's files go under a cache root named `astrolabe` (§4.2), so the two never mix.

---

## 9. Repository layout

```
astrolabe/
  Cargo.toml  README.md  LICENSE
  AGENTS.md    working rules (binding)
  docs/        PRD.md, packet-format.md (reference only; status lives in issues)
  src/
    main.rs            CLI and stdio MCP loop (no async runtime)
    base/              version detection, schema adapters, read-only access, index child
    sidecar/           schema, migrations, writers
    enrich/            exact views, history, anchors, kernel, motifs, cards, calibration
    lens/              set-transformer inference, weights loader, mmap readings
    query/             resolve, exact route, ranked route, fusion
    packet/            builder, token counting, detail levels, ledger
    gate/              statuses, freshness, receipts
    tools/             one file per tool
    lease.rs           declared-peak admission
  lenses/              shipped weights with hashes
  train/               offline lens training (Python, not shipped in the binary)
  eval/                suites, baselines, runner, report
  src/fsv/             probes: budgets, readback, boundaries (run as `astrolabe fsv <probe>`)
  evidence/            compact FSV evidence referenced from issues (hashes, small JSON)
```

Rules for the implementing agent:

- No file over 500 lines.
- No dependency that starts a thread pool or a runtime at startup.
- No background work of any kind in the serving process.
- Every number in a milestone report is tagged measured or projected, and measured means read back from persisted output.
- A failed gate is recorded with its cause before any change of plan.

---

## 10. Evaluation

### 10.1 Rules

- Plans are written and their hash committed before a test split is opened.
- Splits are by repository and by time. Tuning uses development repositories and earlier commits only.
- Every rate has a Clopper–Pearson interval; every difference a paired bootstrap interval.
- Every target gets one of three verdicts: met, missed, underpowered.
- Every estimator run includes a known-zero control and a label-permutation control.
- Failed and superseded runs are kept and listed.

### 10.2 Suites

| Suite | Question and ground truth | Measures |
|---|---|---|
| A1 Structure | Callers, definitions, implementations, against a language server or compiler on repositories where one is available | Accuracy of `exact` answers |
| A2 Localisation | Issue or commit message to the files and functions that the real change edited; from the corpus history after the cut and from a public issue benchmark | `locate` and `context`: recall within budget |
| A3 Co-change | Given the first file of a later commit, the other files in it | `impact`: precision and recall |
| A4 Test selection | Given a later change, the tests that the base's own reach analysis and recorded CI say are affected | `impact`: recall, and tests avoided |
| A5 Precedent | Given one implementation of an interface, find the others; given a function, find its structural twins | `similar` |
| A6 Conventions | Later commits that violated a mined convention and were then fixed | `check`: precision |
| A7 Abstention | Invented symbols, deleted files, edited-but-not-indexed files | `not_in_index` and `stale` recall |
| A8 Agent tasks | A model solves real tasks with four tool sets: file tools only, the base alone, Astrolabe exact-only, Astrolabe full. Run with Qwen4 locally and with one hosted model | Task success and total tokens per solved task |
| A9 Resources | Idle, query and enrich memory; VRAM; process count; latency; sidecar size, on small, medium and large repositories | The budgets of §4.5 |
| A10 Manifest | Tool descriptions through the smallest supported tokenizer | Manifest tokens |

### 10.3 Headline metrics

- **Tokens per solved task** (A8). The number the product exists to lower.
- **Recall within budget** (A2): the share of truly needed spans present in a `context` packet of 1,500 tokens.
- **Meaning compression ratio**: tokens a file-reading agent consumed to reach the same answer, divided by packet tokens.
- **Wrong-`exact` rate** (A1). Must be explained item by item.

### 10.4 Gate information

For each tool, report how many bits its status carries about whether the answer was correct, with the permutation control beside it, as the Verbatim paper pack does. A tool whose statuses carry no information about correctness is not helping the model decide what to trust.

### 10.5 Acceptance targets

| Target | Threshold |
|---|---|
| Resident processes after any operation | 1 |
| Idle memory | at most 60 MB |
| Query memory, largest test repository | at most 150 MB |
| Enrich peak memory | at most 1 GiB |
| VRAM in serving | 0 |
| VRAM in optional training | at most 1 GiB |
| Tool manifest | at most 2,500 tokens |
| Wrong-`exact` rate, A1 | at most 1%, upper 95% bound at most 2% |
| `stale` and `not_in_index` recall, A7 | at least 98% |
| Tokens per solved task, A8, against the base alone | reported beside task success; success equal or better (decision #1167) |
| Recall within a 1,500-token budget, A2 | reported; at least 20 points above the base's search |
| Each admitted lens | beats lexical and exact-only baselines with the interval above zero |

Targets are reported as met, missed or underpowered. None is met by loosening a status rule.

---

## 11. Milestones

Each milestone has one GitHub issue. It closes only with FSV evidence posted on it: commands, hashes, measured numbers, and what failed. Compact evidence files go under `evidence/`.

| # | Milestone | Deliverables | Acceptance |
|---|---|---|---|
| M0 | Base qualification | Pinned base release; measurements of B-4; schema adapter for that version; `host.md` | The base indexes three repositories leaving no process; adapter reads every table; stop conditions checked |
| M1 | Skeleton and budgets | The binary, stdio MCP, read-only base access, the lease, the budget probes, `query` and `open` | Idle memory, process count and manifest checks pass; `open` re-hashes and detects a changed file |
| M2 | Exact route and packets | Sidecar, exact views, cards at four detail levels, packet builder, statuses, freshness, session ledger; `explain`, `trace`, `locate` (lexical), `orient` (basic) | Suites A1 and A7 run; A8 in the exact-only arm shows a token reduction against the base, or the miss is reported |
| M3 | History and anchors | Commits as events, clocks, classification, co-change, anchors, `history`, `impact` (exact), `record` | A3 and A4 run on the corpus with exact views only |
| M4 | Kernel, conventions, recipes | Recall-gated kernel, motif mining, recipes, `check`, kernel-based `orient`, `context` (exact plus lexical) | Kernel recall at least 0.95 on held-out queries; A6 runs; **A8 exact-only arm scored. This is the first shippable release** |
| M5 | Lenses | Training code, corpus manifest, the eight lenses in both forms, CPU inference, mapped readings, query encoder | Each lens has an admission verdict against both baselines; controls pass; memory budgets hold with lenses loaded |
| M6 | Ranked route | Rosters per tool, fusion, absolute calibration, `similar`, ranked `locate`, `context` and `impact` | A2, A3, A5 show the roster against exact-only with intervals; the fingerprint control is reported |
| M7 | Sealed evaluation | Registered plans, one sealed run per suite, the §10.5 table filled in, the register of refusals | Every target marked met, missed or underpowered; the report regenerates from stored run files |
| M8 | Release | Install script, client configuration snippets for Claude Code, Codex and llama.cpp clients, README, optional `tune` | A new user indexes a repository and gets a first packet in under five minutes on a machine with the GPU fully occupied |

M1 to M4 are the critical path and contain no machine learning. If M5 or M6 produces nothing that passes admission, the product from M4 still ships, and the result is recorded.

---

## 12. Risks

| Risk | Handling |
|---|---|
| The base at 0.12 runs a daemon or exceeds the memory budget | B-4 measures it at M0 with a stop condition and two fallbacks |
| The base's schema changes between releases | Adapters per version; startup refuses unknown versions; G6 gives a week to add one |
| Lenses add nothing beyond exact views and lexical search | Stated in §6.6 as possible; M4 ships without them; the result is published either way |
| Scope grows back toward the earlier build | The non-goals, the 12-tool cap, the manifest cap and the file-size rule are FSV probes that fail closed |
| Small repositories lack history for anchors | `underpowered` status; shipped lenses need no per-repository training |
| Token counts differ between models | Budgets are counted with a conservative byte-based estimate and checked against two real tokenizers by a probe |
| A stale index gives confident wrong answers during editing | Per-call freshness check and the `stale` status; receipts fail on hash mismatch |
| Optional training disturbs the local model | CPU by default; the GPU path needs a flag, declares 1 GiB and refuses if it cannot get it |
| A pre-registered result fails and the plan is changed without understanding why | Each milestone report must contain a cause analysis for every missed gate before the next milestone starts |

---

## 13. Definition of done

- M0 to M8 each have a closed issue with FSV evidence.
- The §10.5 table is filled in with every target marked.
- Astrolabe runs as one process, within every budget of §4.5, on a machine whose GPU memory is otherwise full.
- The A8 comparison is published with all four arms and both models, including any arm where Astrolabe lost.
- A register lists every lens and feature that was tried and not shipped, with the measurement that excluded it.
