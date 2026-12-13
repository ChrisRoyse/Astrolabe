//! The tool surface: the manifest the model sees and the dispatch behind it.

pub mod check;
pub mod context;
pub mod diagnose;
pub mod explain;
pub mod extent;
pub mod history;
pub mod impact;
pub mod find;
pub mod fresh;
pub mod findgroups;
pub mod grepterms;
pub mod longer;
pub mod need;
pub mod scope;
pub mod locate;
pub mod open;
pub mod orient;
pub mod parts;
pub mod query;
pub mod reach;
pub mod record;
pub mod shape;
pub mod keyed;
pub mod registry;
pub mod sites;
pub mod tally;
pub mod six;
pub mod trace;

use crate::base::{self, adapter::Project};
use crate::fail::{Fail, Res};
use crate::session::Session;
use crate::sidecar::{self, Side};
use serde_json::{json, Map, Value};

pub const MAX_TOOLS: usize = 12;
pub const MAX_MANIFEST_TOKENS: usize = 2500;

/// One call's view of a project: the base graph and, when current, the sidecar.
pub struct Ctx {
    pub p: Project,
    pub side: Option<Side>,
}

impl Ctx {
    pub fn open(args: &Value) -> Res<Ctx> {
        let p = base::resolve(args["project"].as_str()).map_err(crate::refresh::hint)?;
        // No sidecar for this index yet, or one built from an older index: build it now, once,
        // rather than answer an error. If another job holds the index lease, go on without it.
        let side = match sidecar::open(&p) {
            Ok(s) => Some(s),
            Err(f) if f.code == "sidecar_stale" => crate::enrich::run(&p).ok().and_then(|_| sidecar::open(&p).ok()),
            Err(_) => None,
        };
        Ok(Ctx { p, side })
    }
}

/// The budget the agent set, or none (#1185 rule 1: only the agent's own budget cuts an answer).
pub fn budget_of(args: &Value) -> Res<usize> {
    let Some(b) = args["budget_tokens"].as_u64().map(|b| b as usize) else { return Ok(usize::MAX) };
    if b < 80 {
        return Err(Fail::new("over_budget", format!("budget_tokens {b} is too small for any answer"), "pass at least 80"));
    }
    Ok(b)
}

/// The budget the agent set, or none: for answers that are what was asked for (a file range, a
/// symbol, a tree), which only a budget the agent sets may cut.
pub fn budget_or_all(args: &Value) -> Res<usize> {
    match args["budget_tokens"].as_u64() {
        Some(_) => budget_of(args),
        None => Ok(usize::MAX),
    }
}

pub fn detail_of(args: &Value, default: u8) -> u8 {
    args["detail"].as_u64().map(|d| d.min(3) as u8).unwrap_or(default)
}

fn tool(name: &str, description: &str, required: &[&str], props: Value) -> Value {
    let mut p: Map<String, Value> = props.as_object().cloned().unwrap_or_default();
    p.insert("project".into(), json!({"type": "string"}));
    p.insert("budget_tokens".into(), json!({"type": "integer"}));
    // `anthropic/alwaysLoad`: Claude Code (2.1.285 and later) loads the tool with the session
    // instead of deferring it behind a tool search; a deferred tool is one round-trip further
    // away than the built-in search and read tools. `anthropic/maxResultSizeChars` lifts Claude
    // Code's 25,000-token cap on a result of this tool (#1185 rule 1: an answer arrives whole; a
    // 151,455-character answer arrived intact with it and was replaced by a file path without it,
    // Claude Code 2.1.341). On a result's own `_meta` it had no effect. The model never sees `_meta`.
    json!({"name": name, "description": description, "inputSchema": {"type": "object", "required": required, "properties": p}, "_meta": {"anthropic/alwaysLoad": true, "anthropic/maxResultSizeChars": 100_000}})
}

/// Every tool with its description and input schema. The packet format and the shared
/// arguments are explained once, in `orient`, because every session pays for every word.
/// What every session is told once, at `initialize` (MCP `instructions`): which tool does the
/// work of grep and file reads, and the answer format all tools share. Counted with the tool
/// descriptions against `MAX_MANIFEST_TOKENS`.
pub const INSTRUCTIONS: &str = "Astrolabe indexes this repository. Use `locate` instead of grep and file reads: one call gives every occurrence as the files are now, under its enclosing function.\nAll Astrolabe tools: answers start `status <s> · <n> items · <t> tok · index <id> (clean|stale:<n>)`. Statuses: exact (recorded facts), candidate (leads to verify), ambiguous (pick one and call again), not_in_index (absent; do not invent it), stale (the named files changed since indexing), partial (search was cut off), busy (retry), error (follow the `fix` line). `r:xxxx` is a receipt: pass it wherever an atom is expected. `as`: how your input was read; `alt`: other readings, ready to call. Misread? Call again with a receipt or locate `mean`, plus `corrects: u:<id>`; it is kept. Shared arguments: `project` (default: the working directory's), `budget_tokens`, `format: json`. Answers over 25,000 tokens come in parts, each naming the next part's call.";

pub fn manifest() -> Vec<Value> {
    if six::on() {
        return six::manifest(tool);
    }
    let s = || json!({"type": "string"});
    let i = || json!({"type": "integer"});
    let b = || json!({"type": "boolean"});
    vec![
        tool("orient", "Start here. What the repository is: size, languages, likely build commands, areas, entry points, the kernel symbols (everything else is one step from them) or most-called ones, most-changed files. `area`: a folder to zoom into, or `index` for index freshness; with `refresh: true` it indexes the repository now.",
            &[], json!({"area": s(), "refresh": b()})),
        tool("locate", "Every occurrence, each under its enclosing function's signature. `text`: what you would grep (names, `a|b`, a string, `func Name`), words describing code, or a stack trace. `in`: file, folder or glob. `detail`: 0 hit lines, 1 statements (default), 2 with 15 lines around, 3 whole enclosing definitions.",
            &["text"], json!({"text": s(), "in": s(), "detail": i(), "limit": i(), "mean": s(), "corrects": s()})),
        tool("explain", "One symbol or file: signature, doc line, what it uses, who uses it, tests, implementations. A `?` after a line label marks name-matched (unverified) call edges. `atom`: receipt, name, `Type.method` or file path. `detail`: 0 name, 1 signature, 2 neighbours (default), 3 with body.",
            &["atom"], json!({"atom": s(), "file": s(), "detail": i(), "resend": b(), "corrects": s()})),
        tool("context", "Before starting a task: what to read, in order. `task`: what you are about to do, in words. `focus`: atoms you already know matter. Returns the best-matching code with bodies for the top ones, atoms joined to it by calls, the tests that reach it, files that change with it, and a recipe when past commits made the same kind of change.",
            &[], json!({"task": s(), "focus": {"type": "array", "items": {"type": "string"}}})),
        tool("trace", "Follow edges from an atom. With `to`: the shortest path between two atoms. Without: the tree it reaches (`direction: down`); `up` without `depth`: all that reaches it, direct callers and entry points listed, the rest counted per folder. `via`: calls (default), imports, types, deploy, or an edge type. `->` is a resolver-backed edge, `~>` a name-matched one (shown only with `guess: true`).",
            &["from"], json!({"from": s(), "to": s(), "direction": s(), "via": s(), "depth": i(), "guess": b()})),
        tool("history", "The commits that shaped an atom: those whose hunks sat inside it first (`[in it]`), fixes and reverts ahead of the rest, then other commits to its file; files that change with it; recorded notes. Or `recall`: words, to get what earlier sessions said, ran and saw about them.",
            &[], json!({"atom": s(), "file": s(), "recall": s()})),
        tool("impact", "Before or after a change: every caller, with its call line; the tests that reach it or that none do; files that usually change with it and are absent. Pass `atoms`, `files` or `diff` (a unified diff).",
            &[], json!({"diff": s(), "files": {"type": "array", "items": {"type": "string"}}, "atoms": {"type": "array", "items": {"type": "string"}}})),
        tool("check", "After editing, before you finish: what the change leaves out. Pass `diff` (unified diff text) or `files`. Lists files that usually change with these and are absent, departures from this repository's conventions, and changed functions no test reaches, each with the count behind it.",
            &[], json!({"diff": s(), "files": {"type": "array", "items": {"type": "string"}}})),
        tool("diagnose", "Where the problems are: unfixed recorded failures, files that keep needing fixes, most-called untested code, scans and allocations in loops, unguarded recursion, the most complex and longest functions, TODO/FIXME, near-duplicates. `area` (a folder) or `files` narrows it.",
            &[], json!({"area": s(), "files": {"type": "array", "items": {"type": "string"}}})),
        tool("record", "Remember for later sessions: a check as run (`command`, `output`, `exit`: read, kept, compared with the last run of that command), or `text` (a verdict, bug cause, decision). `kind`: test, build, review, bug, perf, decision, note, howto (a working command), baseline (fails on an unchanged tree); `outcome`: fail, pass, fixed, slow. `diagnose` lists a failure until a later record says pass or fixed.",
            &[], json!({"text": s(), "kind": s(), "atom": s(), "outcome": s(), "command": s(), "output": s(), "exit": i()})),
        tool("open", "Exact bytes, re-hashed against the index. `r`: receipts, or `file` with `start` and `end`, or several `path:start-end` joined by commas. A span already sent and unchanged comes back as one line unless `resend`.",
            &[], json!({"r": s(), "file": s(), "start": i(), "end": i(), "resend": b()})),
        tool("query", "`text`: words, ranked by the full-text index. `cypher`: base-engine Cypher. Pass one.",
            &[], json!({"text": s(), "cypher": s(), "limit": i()})),
    ]
}

pub fn call(name: &str, args: &Value, sess: &mut Session) -> Res<String> {
    call_within(name, args, sess, parts::CEILING)
}

/// `call` with the answer ceiling given: `fsv parts` asks for the whole answer to compare.
pub fn call_within(name: &str, args: &Value, sess: &mut Session, ceiling: usize) -> Res<String> {
    // A correction is kept before the call, so the call itself already reads the corrected way.
    let kept = match args["corrects"].as_str() {
        Some(u) => Some(crate::understand::correct(name, args, u.trim(), sess)?),
        None => None,
    };
    let name = if six::on() { six::route(name, args) } else { name };
    let key = parts::key(name, args);
    let later = args["part"].as_u64().is_some_and(|k| k > 1);
    let held = sess.paged.as_ref().filter(|(k, _)| later && *k == key).map(|(_, w)| w.clone());
    let was_held = held.is_some();
    let mut out = match held {
        Some(whole) => whole,
        None => {
            // The index is brought up to the files before it answers (#1185 freshness).
            crate::sync::before_call(args);
            dispatch(name, args, sess)?
        }
    };
    if let Some(k) = kept {
        out = crate::packet::insert_line(&out, &k);
    }
    if !was_held {
        out = fresh::mark(name, args, out);
    }
    if crate::packet::tokens(out.len()) > ceiling {
        sess.paged = Some((key, out.clone()));
    }
    out = parts::page(name, args, out, ceiling);
    if let Some((tool, plan, uid)) = crate::understand::parse_as(&out) {
        sess.tell(uid, crate::session::Told { tool, input: crate::understand::input_of(name, args), plan });
    }
    sess.tokens_sent += crate::packet::tokens(out.len());
    Ok(out)
}

fn dispatch(name: &str, args: &Value, sess: &mut Session) -> Res<String> {
    let out = match name {
        "orient" => orient::call(args),
        "locate" => locate::call(args),
        "explain" => explain::call(args, sess),
        "context" => context::call(args),
        "check" => check::call(args),
        "diagnose" => diagnose::call(args),
        "trace" => trace::call(args),
        "history" => history::call(args),
        "impact" => impact::call(args),
        "record" => record::call(args),
        "open" => open::call(args, sess),
        "query" => query::call(args),
        other => Err(Fail::new(
            "tool_unknown",
            format!("there is no tool named `{other}`"),
            format!("use one of: {}", manifest().iter().filter_map(|t| t["name"].as_str()).collect::<Vec<_>>().join(", ")),
        )),
    }?;
    Ok(out)
}
