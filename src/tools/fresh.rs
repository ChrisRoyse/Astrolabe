//! #1185 W8.3: an answer drawn from the graph says when the files behind the graph have changed.
//!
//! The graph is the index's, as of its last pass; an agent that edits a file and asks again would
//! otherwise get the old callers and the old definitions with `(clean)` on the status line.
//! After a graph tool answers, the project's files are compared with the index (size and time,
//! then the hash only when those differ, as `gate::file_state` does), and files the index does not
//! hold that git sees as new are added. When any differ, the status line says `stale:<n>` and a
//! line after it names them, says what in the answer they affect, and gives the call that
//! re-indexes. Text tools (`locate`, `open`, `query text`) read the files themselves and are left
//! as they are.

use crate::base::adapter::Project;
use serde_json::Value;

/// Tools whose answers come from the graph rather than from the files on disk.
const GRAPH: [&str; 7] = ["explain", "trace", "impact", "check", "history", "diagnose", "context"];

/// Indexed files whose bytes differ from the index, and new files of the index's languages.
pub fn changed(p: &Project) -> Vec<String> {
    crate::sync::changed(p)
}

/// Marks a graph tool's text answer stale when files changed since indexing; any other answer,
/// or one already marked, is returned as it is.
pub fn mark(tool: &str, args: &Value, out: String) -> String {
    if !GRAPH.contains(&tool) {
        return out;
    }
    if out.starts_with('{') {
        return mark_json(args, out);
    }
    if !out.starts_with("status ") {
        return out;
    }
    let head_end = out.find('\n').unwrap_or(out.len());
    if !out[..head_end].ends_with("(clean)") {
        return out;
    }
    let Ok(p) = crate::base::resolve(args["project"].as_str()) else { return out };
    if crate::sync::watch::settled(&p.name) {
        return out;
    }
    let ch = changed(&p);
    if ch.is_empty() {
        return out;
    }
    let cited: Vec<&String> = ch.iter().filter(|f| out.contains(f.as_str())).collect();
    let names = |v: &[&String]| v.iter().map(|s| s.as_str()).collect::<Vec<_>>().join(", ");
    let mut line = format!("stale  {} file(s) changed since indexing: {}", ch.len(), listed(&ch));
    if !cited.is_empty() {
        line.push_str(&format!(" · this answer cites {}: its rows from them are as of the index", names(&cited)));
    }
    line.push_str(" · calls to and from changed code, and code they add, are not in this answer · the index is patched as files are saved; if this stays, orient {\"area\": \"index\", \"refresh\": true}\n");
    let head = out[..head_end].replace("(clean)", &format!("(stale:{})", ch.len()));
    let with = format!("{head}{}", &out[head_end..]);
    crate::packet::insert_line(&with, &line)
}

/// The changed files by name, or by folder with a count when there are more than twenty.
fn listed(ch: &[String]) -> String {
    if ch.len() <= 20 {
        return ch.join(", ");
    }
    let mut by: std::collections::BTreeMap<&str, usize> = std::collections::BTreeMap::new();
    for f in ch {
        *by.entry(f.rsplit_once('/').map(|(d, _)| d).unwrap_or(".")).or_default() += 1;
    }
    by.iter().map(|(d, n)| format!("{d}/ {n}")).collect::<Vec<_>>().join(", ")
}

fn mark_json(args: &Value, out: String) -> String {
    let Ok(mut v) = serde_json::from_str::<Value>(&out) else { return out };
    if v["stale"].as_array().is_some_and(|a| !a.is_empty()) {
        return out;
    }
    let Ok(p) = crate::base::resolve(args["project"].as_str()) else { return out };
    if crate::sync::watch::settled(&p.name) {
        return out;
    }
    let ch = changed(&p);
    if ch.is_empty() {
        return out;
    }
    v["stale"] = Value::from(ch);
    v.to_string()
}
