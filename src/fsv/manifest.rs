//! Probe: the tool manifest as an MCP client receives it, against the tool and token caps.

use super::{check, record, Server};
use crate::fail::Res;
use crate::packet::tokens;
use crate::tools::{MAX_MANIFEST_TOKENS, MAX_TOOLS};
use serde_json::{json, Value};

pub fn run() -> Res<Value> {
    let mut s = Server::start(None)?;
    // The instructions every session is shown, as `initialize` returns them.
    let init = s.rpc("initialize", json!({"protocolVersion": "2025-06-18", "capabilities": {}, "clientInfo": {"name": "fsv", "version": "0"}}))?;
    let instructions = init["instructions"].as_str().unwrap_or("").len();
    let listed = s.rpc("tools/list", json!({}))?;
    s.stop();
    let tools = listed["tools"].as_array().cloned().unwrap_or_default();
    let mut rows = Vec::new();
    let mut total_bytes = 0usize;
    let mut meta_bytes = 0usize;
    for t in &tools {
        // `_meta` is for the client (e.g. whether to load the tool upfront); it is not given to the model.
        let mut shown = t.clone();
        if let Some(o) = shown.as_object_mut() {
            meta_bytes += o.remove("_meta").map(|m| m.to_string().len() + "\"_meta\":,".len()).unwrap_or(0);
        }
        let bytes = shown.to_string().len();
        total_bytes += bytes;
        rows.push(json!({"name": t["name"], "bytes": bytes, "tokens_estimate": tokens(bytes)}));
    }
    let est = tokens(total_bytes + instructions);
    let checks = vec![
        check("tool count", !tools.is_empty() && tools.len() <= MAX_TOOLS, json!(tools.len()), json!(format!("1..={MAX_TOOLS}"))),
        check("manifest tokens: tool descriptions and server instructions (bytes / 3, rounded up)", est <= MAX_MANIFEST_TOKENS, json!(est), json!(MAX_MANIFEST_TOKENS)),
    ];
    Ok(record("manifest", checks, json!({"source": "tools/list over stdio from a spawned server", "bytes": total_bytes, "instructions_bytes": instructions, "meta_bytes_not_shown_to_the_model": meta_bytes, "tools": rows})))
}
