//! The tool surface: the manifest the model sees and the dispatch behind it.

pub mod open;
pub mod query;

use crate::fail::{Fail, Res};
use serde_json::{json, Value};

pub const MAX_TOOLS: usize = 12;
pub const MAX_MANIFEST_TOKENS: usize = 2500;

/// Every tool with its description and input schema. Field names cost tokens on every
/// session, so descriptions are short and the packet format is stated once, in `open`.
pub fn manifest() -> Vec<Value> {
    let common = |mut props: serde_json::Map<String, Value>| {
        props.insert("project".into(), json!({"type": "string", "description": "Indexed project name; default is the one containing the working directory."}));
        props.insert("budget_tokens".into(), json!({"type": "integer", "description": "Most tokens to return (default 1500)."}));
        props
    };
    let obj = |v: Value| v.as_object().cloned().unwrap_or_default();
    vec![
        json!({
            "name": "open",
            "description": "Exact bytes of a file span from the indexed project, re-hashed against the index. Every Astrolabe answer starts `status <s> · <n> items · <t> tok · index <id> (clean|stale:<n>)`. Statuses: exact (recorded fact), candidate (a lead to verify), not_in_index (absent from the index, do not invent it), stale (file changed since indexing; re-index or read it directly), busy (retry), error (follow the `fix` line).",
            "inputSchema": {"type": "object", "required": ["file"], "properties": common(obj(json!({
                "file": {"type": "string", "description": "Path relative to the project root."},
                "start": {"type": "integer", "description": "First line, 1-based (default 1)."},
                "end": {"type": "integer", "description": "Last line, inclusive (default end of file)."}
            })))}
        }),
        json!({
            "name": "query",
            "description": "Escape hatch. `text`: lexical search over symbol names, paths and bodies; returns `<kind> <file>:<lines> <name>` lines. `cypher`: a graph query in the base engine's Cypher dialect over nodes (Function, Method, Class, File, ...) and edges (CALLS, IMPORTS, IMPLEMENTS, TESTS, ...). Pass exactly one.",
            "inputSchema": {"type": "object", "properties": common(obj(json!({
                "text": {"type": "string"},
                "cypher": {"type": "string"},
                "limit": {"type": "integer", "description": "Most rows (default 20 text, 50 cypher)."}
            })))}
        }),
    ]
}

pub fn call(name: &str, args: &Value) -> Res<String> {
    match name {
        "open" => open::call(args),
        "query" => query::call(args),
        other => Err(Fail::new(
            "tool_unknown",
            format!("there is no tool named `{other}`"),
            format!("use one of: {}", manifest().iter().filter_map(|t| t["name"].as_str()).collect::<Vec<_>>().join(", ")),
        )),
    }
}
