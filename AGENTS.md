# Astrolabe working rules (binding)

Read this file, then the four context issues (label `type:context`), then the issue that owns your task. If anything else conflicts with this file, this file wins. The product is specified in `docs/PRD.md`.

Repository and tracker: `ChrisRoyse/Astrolabe`. Work from `C:\code\Astrolabe` on `main`.

## 1. The cardinal rule

A return value is a claim. The bytes on disk are the truth. Read the bytes.

**Full State Verification (FSV)** is the only acceptance:

1. Name the persisted source of truth (a SQLite row, a file, a process list, a measured counter).
2. Record its state before.
3. Run the real path: the real binary, a real repository, the real base engine.
4. Read the source of truth back through a different code path from the one that wrote it.
5. Audit at least three meaningful boundaries (empty input, malformed input, stale index, over-budget request, missing base, and so on) with before, action and after for each.
6. Post the evidence on the owning issue: commands, hashes, measured numbers, and what failed.

The same session may write, run and accept the work. No second reviewer is required. A passing build, a printed number or a tool's own success message is never acceptance.

There is no unit-test suite and no hosted CI. Verification code lives in the binary as probes (`astrolabe fsv <probe>`), which run the real path and read back. `cargo build` and `cargo clippy -- -D warnings` are supporting gates only.

## 2. What Astrolabe must stay

These are product invariants. A change that breaks one is rejected whatever else it achieves.

- **One resident process.** No daemon, no watcher, no helper, no background thread pool. A child process exists only while the base indexes, one at a time.
- **Memory.** The resident server: at most 60 MB idle, 150 MB serving a query. Indexing is a burst and may use system RAM and CPU freely (the base child as it needs, enrich 1 GiB by default); fast indexing matters.
- **GPU. This is the hard limit. Astrolabe never needs a GPU** to install, index or serve; it must run in full on a machine with none. None in the serving path. Optional training declares at most 1 GiB of VRAM and refuses if it cannot have it. The owner's local model fills the rest of the card.
- **Twelve tools at most**, with all descriptions under 2,500 tokens.
- **The base is Astrolabe's own code.** Its C source is `base/`, imported from codebase-memory-mcp 0.13.0 (MIT; its `LICENSE` and `THIRD_PARTY.md` stay with it) and no longer linked to that project. Fix a base fault there, one fix per commit, and say what the fix changed in direct counts (nodes, edges, unusable files). Build it with llvm-mingw clang: `mingw32-make -f Makefile.cbm cbm CC=clang CXX=clang++ BUILD_DIR=build/clang` in `base/`, then copy `base/build/clang/codebase-memory-mcp.exe` to the cache's `bin/`. Astrolabe reads the base's database read-only.
- **Exact first.** Answer from recorded graph facts before any learned ranking. Learned parts must beat lexical search and exact views on held-out data before they ship.
- **Every fact carries a receipt** (file, byte span, content hash, commit) and every answer a typed status.
- **Meaning per token is the product.** Any change to a packet states its token cost before and after.

## 3. Cost is a correctness property

Before writing or extending any path that touches the graph or history:

- State its cost against real N (symbols, edges, commits) on the largest qualification repository. An unknown N is a tracked gap, never a guess.
- State its declared peak memory. Work is admitted against declared peaks, not a reading of free memory.
- Stream. Never hold a whole graph, a whole history or a whole file set in memory.
- Never raise a budget, a timeout or a cap to make something pass. Memoise, hoist, narrow or drop the work.
- Never reach for concurrency before proving the path is CPU-bound, and never inside the serving process.
- Never remove a fail-closed check to gain speed.

## 4. Fail closed

- Every failure returns `{code, message, remediation}`.
- No silent fallback, no mock data, no synthesised success, no "close enough".
- Missing, stale, malformed, unparsed or over-budget input produces a typed status that names the gap.
- An unsupported base version is refused at startup with the supported versions listed.

## 5. Measurement

- Every number is tagged **measured** (read back from persisted output) or **projected**.
- Thresholds are written before the result is seen. Moving one needs a `type:decision` issue.
- Three verdicts only: met, missed, underpowered. A point estimate does not meet a target; its interval does.
- Every estimator run includes a known-zero control and a label-permutation control. A run whose controls fail is invalid.
- Splits are by repository and by time, frozen before any score is read. A sealed test is opened once.
- Failed, invalid and superseded results are kept and listed beside what replaced them.
- When a pre-registered result fails, find out why and record the cause before changing the plan.
- "Author-checked" means the author read it back. "Verified" is reserved for independent replication.

## 6. Code

- Rust for the binary. No async runtime. No dependency that starts threads at load.
- No code file over 500 lines in Astrolabe's Rust (`src/`). Split it first. `base/` keeps its imported layout.
- Deterministic: seeded randomness, content-addressed artifacts, stable ordering in every output.
- Small diffs, one concern per commit, the issue number in the commit subject.
- Commit only your own paths. Never `git add -A`.
- No file created outside the repository except under Astrolabe's own cache root, named `astrolabe`.
- Run long local jobs at below-normal priority.

## 7. GitHub is the memory

- **Start here:** the current work queue is issue #1177 (handoff of 8 December 2026). The exact commands, and anything private, are in the owner's local start file named there, not in this repository.

- **Context issues** (Doctrine #1153, You-are-here #1154, Environment and ops #1155, Landmines #1156; the first three are pinned, which is GitHub's limit) are current-state snapshots. Edit them to the new truth; do not append contradictions.
- One issue per milestone (`type:epic`). Tasks, bugs, decisions and discoveries get their own issues only when they need a record. Search before creating.
- Claim an issue (`status:in-progress`) before working on it. Close it only with FSV evidence in a comment.
- Labels: `type:context|epic|task|bug|decision|discovery`, `p0`–`p3`, `status:in-progress|blocked`, `area:base|sidecar|enrich|packet|tools|lens|eval|ops`.
- Tracked markdown does not grow. `docs/PRD.md` changes only by a `type:decision` issue. Status, logs and reports go in issues; compact evidence files go under `evidence/`.
- An issue is a claim. The bytes are the truth.

## 8. Do not

- Bring back anything from the removed build: no Calyx, no vault, no ledger of every operation, no fleet, no launcher generations, no detach machinery.
- Add a tool, a table, a lens or a dependency without the measurement that justifies it.
- Type a number into a packet or a report by hand.
- Start background work from an MCP session.
- Delete anything by name. Delete by exact path, after reading what is there.
- Use subagents unless the owner asks.

## Private details never enter this repository

This repository is public. How to reach any private machine (its name, address, user, key file) must never be in a file, a file name, a commit message, an issue or a comment. `scripts/private_guard.py` enforces it from a list of hashes, so the guard does not disclose what it guards. After cloning, run `git config core.hooksPath .githooks` once: the hooks stop a commit, a commit message or a push that holds a forbidden word before it leaves the machine. There is no hosted CI: nothing in this repository may use GitHub Actions or any service that costs money. Before posting an issue or comment, pass its text through `python scripts/private_guard.py --text`. To forbid another word: `echo <word> | python scripts/private_guard.py --add` and commit the changed list.
