//! The stdio MCP loop: newline-delimited JSON-RPC, one request at a time, one thread.

use crate::session::Session;
use crate::tools;
use serde_json::{json, Value};
use std::io::{BufRead, Write};

const PROTOCOL: &str = "2024-11-05";

fn reply(id: &Value, result: Value) -> Value {
    json!({"jsonrpc": "2.0", "id": id, "result": result})
}

fn error(id: &Value, code: i64, message: &str) -> Value {
    json!({"jsonrpc": "2.0", "id": id, "error": {"code": code, "message": message}})
}

/// Handles one message. Returns `None` for notifications.
pub fn handle(msg: &Value, sess: &mut Session) -> Option<Value> {
    let id = msg.get("id")?;
    let method = msg["method"].as_str().unwrap_or("");
    Some(match method {
        "initialize" => {
            let wanted = msg["params"]["protocolVersion"].as_str().unwrap_or(PROTOCOL);
            reply(id, json!({
                "protocolVersion": wanted,
                "capabilities": {"tools": {}},
                "serverInfo": {"name": "astrolabe", "version": env!("CARGO_PKG_VERSION")},
                "instructions": crate::tools::INSTRUCTIONS
            }))
        }
        "ping" => reply(id, json!({})),
        "tools/list" => reply(id, json!({"tools": tools::manifest()})),
        "tools/call" => {
            let name = msg["params"]["name"].as_str().unwrap_or("");
            let empty = json!({});
            let args = msg["params"].get("arguments").unwrap_or(&empty);
            match tools::call(name, args, sess) {
                Ok(text) => reply(id, json!({"content": [{"type": "text", "text": text}]})),
                Err(f) => reply(id, json!({"content": [{"type": "text", "text": f.packet()}], "isError": true})),
            }
        }
        _ => error(id, -32601, "method not found"),
    })
}

pub fn serve() -> i32 {
    let stdin = std::io::stdin();
    let mut out = std::io::stdout().lock();
    let mut sess = Session::default();
    // Files saved while the session runs are patched into the index as they change (`sync`).
    crate::sync::watch::start();
    for line in stdin.lock().lines() {
        let Ok(line) = line else { break };
        let line = line.trim();
        if line.is_empty() {
            continue;
        }
        let answer = match serde_json::from_str::<Value>(line) {
            Ok(msg) => handle(&msg, &mut sess),
            Err(_) => Some(error(&Value::Null, -32700, "parse error")),
        };
        if let Some(a) = answer {
            if writeln!(out, "{a}").and_then(|_| out.flush()).is_err() {
                break;
            }
        }
    }
    0
}
