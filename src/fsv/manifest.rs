//! Probe: the tool manifest as an MCP client receives it, against the tool and token caps.

use super::{check, record, Server};
use crate::fail::Res;
use crate::packet::tokens;
use crate::tools::{MAX_MANIFEST_TOKENS, MAX_TOOLS};
use serde_json::{json, Value};

pub fn run() -> Res<Value> {
    let mut s = Server::start(None)?;
    let listed = s.rpc("tools/list", json!({}))?;
    s.stop();
    let tools = listed["tools"].as_array().cloned().unwrap_or_default();
    let mut rows = Vec::new();
    let mut total_bytes = 0usize;
    for t in &tools {
        let bytes = t.to_string().len();
        total_bytes += bytes;
        rows.push(json!({"name": t["name"], "bytes": bytes, "tokens_estimate": tokens(bytes)}));
    }
    let est = tokens(total_bytes);
    let checks = vec![
        check("tool count", !tools.is_empty() && tools.len() <= MAX_TOOLS, json!(tools.len()), json!(format!("1..={MAX_TOOLS}"))),
        check("manifest tokens (bytes / 3, rounded up)", est <= MAX_MANIFEST_TOKENS, json!(est), json!(MAX_MANIFEST_TOKENS)),
    ];
    Ok(record("manifest", checks, json!({"source": "tools/list over stdio from a spawned server", "bytes": total_bytes, "tools": rows})))
}
