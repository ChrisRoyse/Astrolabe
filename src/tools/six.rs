//! Six tools in place of twelve (#1185 W4), behind `ASTROLABE_TOOLS=6`: an arm of the benchmark,
//! not yet the product. Each of the six takes the arguments of the tools it absorbs, and a call is
//! routed by its arguments to the tool that has always answered it, so answers are the same bytes:
//!   orient  + context (`task`) + diagnose (`problems: true`)
//!   locate  + query (`cypher`)
//!   explain + history (`history: true` or `recall`)
//!   trace   + impact (`diff`, `files` or `atoms`)
//!   record  + check (`diff` or `files` with no `text` or `command`)
//!   open

use serde_json::{json, Value};

pub fn on() -> bool {
    static ON: std::sync::OnceLock<bool> = std::sync::OnceLock::new();
    *ON.get_or_init(|| std::env::var("ASTROLABE_TOOLS").is_ok_and(|v| v.trim() == "6"))
}

/// The tool that answers this call.
pub fn route<'a>(name: &'a str, args: &Value) -> &'a str {
    let has = |k: &str| !args[k].is_null();
    match name {
        "orient" if has("task") || has("focus") => "context",
        "orient" if args["problems"].as_bool() == Some(true) => "diagnose",
        "locate" if has("cypher") => "query",
        "explain" if args["history"].as_bool() == Some(true) || has("recall") => "history",
        "trace" if has("diff") || has("files") || has("atoms") => "impact",
        "record" if (has("diff") || has("files")) && !has("text") && !has("command") => "check",
        other => other,
    }
}

pub fn manifest(tool: impl Fn(&str, &str, &[&str], Value) -> Value) -> Vec<Value> {
    let s = || json!({"type": "string"});
    let i = || json!({"type": "integer"});
    let b = || json!({"type": "boolean"});
    let list = || json!({"type": "array", "items": {"type": "string"}});
    vec![
        tool("orient", "Start here: size, languages, build commands, areas, entry points, core symbols, most-changed files. `area`: a folder to zoom into, or `index` for freshness (`refresh: true` re-indexes). `task`: what you are about to do, for what to read in order (`focus`: atoms you know matter). `problems: true`: unfixed failures, fix-prone files, untested hot code, scans and allocations in loops, recursion, complexity, TODO/FIXME (`area` or `files` narrows).",
            &[], json!({"area": s(), "refresh": b(), "task": s(), "focus": list(), "problems": b(), "files": list()})),
        tool("locate", "Every occurrence, each under its enclosing function's signature. `text`: what you would grep (names, `a|b`, a string, `func Name`), words describing code, or a stack trace. `in`: file, folder or glob. `detail`: 0 hit lines, 1 statements (default), 2 with 15 lines around, 3 whole enclosing definitions. `cypher`: base-engine Cypher instead.",
            &[], json!({"text": s(), "in": s(), "detail": i(), "limit": i(), "mean": s(), "corrects": s(), "cypher": s()})),
        tool("explain", "One symbol or file: signature, doc line, what it uses, who uses it, tests, implementations. `atom`: receipt, name, `Type.method` or file path. `detail`: 0 name, 1 signature, 2 neighbours (default), 3 with body. `history: true`: the commits that shaped it, fixes first, and files that change with it. `recall`: words, for what earlier sessions said about them.",
            &[], json!({"atom": s(), "file": s(), "detail": i(), "resend": b(), "corrects": s(), "history": b(), "recall": s()})),
        tool("trace", "Follow edges from an atom. With `to`: the shortest path. Without: the tree it reaches (`direction: down`); `up` without `depth`: all that reaches it, direct callers and entry points listed, the rest counted per folder. `via`: calls (default), imports, types, deploy, or an edge type. `->` resolver-backed, `~>` name-matched (`guess: true`). For a change, pass `diff`, `files` or `atoms` instead: callers outside it, files that usually change with it, tests to run.",
            &[], json!({"from": s(), "to": s(), "direction": s(), "via": s(), "depth": i(), "guess": b(), "diff": s(), "files": list(), "atoms": list()})),
        tool("record", "Remember for later sessions: a check as run (`command`, `output`, `exit`), or `text` (a verdict, bug cause, decision); `kind`, `outcome`, `atom`. After editing, pass only `diff` or `files`: what the change leaves out (files that change with these, conventions, untested functions).",
            &[], json!({"text": s(), "kind": s(), "atom": s(), "outcome": s(), "command": s(), "output": s(), "exit": i(), "diff": s(), "files": list()})),
        tool("open", "Exact bytes, re-hashed against the index. `r`: receipts, or `file` with `start` and `end`, or several `path:start-end` joined by commas. A span already sent and unchanged comes back as one line unless `resend`.",
            &[], json!({"r": s(), "file": s(), "start": i(), "end": i(), "resend": b()})),
    ]
}
