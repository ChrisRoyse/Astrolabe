//! A base kept running for patches, in a serving process only.
//!
//! A one-shot base child spends about 1.7 s starting before it indexes anything: an overlay of 84
//! kubernetes files took 2.1 s that way and 0.37 s through a base already running as an MCP server
//! (measured 2026-12-11). A serving process therefore keeps one base MCP server as a child, started
//! at its first patch and talked to over stdio. It ends when Astrolabe ends (its stdin closes).
//! Any failure drops it, and the patch goes through the one-shot child instead. Measured cost: about
//! 11 MB for the server and 13 MB for the daemon it keeps alive.

use crate::fail::Res;
use serde_json::{json, Value};
use std::io::{BufRead, BufReader, Write};
use std::path::Path;
use std::process::{Child, ChildStdin, ChildStdout, Stdio};
use std::sync::{Mutex, OnceLock};

struct Warm {
    child: Child,
    stdin: ChildStdin,
    out: BufReader<ChildStdout>,
    n: u64,
}

impl Drop for Warm {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

static WARM: OnceLock<Mutex<Option<Warm>>> = OnceLock::new();

/// Lets this process keep a base running (called when serving).
pub fn enable() {
    let _ = WARM.set(Mutex::new(None));
}

fn rpc(w: &mut Warm, method: &str, params: Value) -> Option<Value> {
    w.n += 1;
    let msg = json!({"jsonrpc": "2.0", "id": w.n, "method": method, "params": params});
    writeln!(w.stdin, "{msg}").ok()?;
    w.stdin.flush().ok()?;
    let mut line = String::new();
    loop {
        line.clear();
        if w.out.read_line(&mut line).ok()? == 0 {
            return None;
        }
        if let Ok(v) = serde_json::from_str::<Value>(line.trim()) {
            if v["id"].as_u64() == Some(w.n) {
                return Some(v);
            }
        }
    }
}

fn start() -> Option<Warm> {
    let mut c = super::child::command_at(false).ok()?;
    c.stdin(Stdio::piped()).stdout(Stdio::piped()).stderr(Stdio::null());
    let mut child = c.spawn().ok()?;
    let stdin = child.stdin.take()?;
    let out = BufReader::new(child.stdout.take()?);
    let mut w = Warm { child, stdin, out, n: 0 };
    rpc(&mut w, "initialize", json!({"protocolVersion": "2024-11-05", "capabilities": {}, "clientInfo": {"name": "astrolabe", "version": env!("CARGO_PKG_VERSION")}}))?;
    writeln!(w.stdin, "{}", json!({"jsonrpc": "2.0", "method": "notifications/initialized"})).ok()?;
    Some(w)
}

/// Indexes `dir` as `name` through the running base. `None` when this process keeps no base or the
/// base failed (the caller then runs the one-shot child); otherwise the base's payload.
pub fn index(dir: &Path, name: &str) -> Option<Res<Value>> {
    let lock = WARM.get()?;
    let mut g = lock.lock().ok()?;
    if g.is_none() {
        *g = start();
    }
    let w = g.as_mut()?;
    let args = json!({"repo_path": dir.to_string_lossy(), "name": name, "mode": "full"});
    let Some(r) = rpc(w, "tools/call", json!({"name": "index_repository", "arguments": args})) else {
        *g = None;
        return None;
    };
    let text = r["result"]["content"][0]["text"].as_str().unwrap_or("");
    match serde_json::from_str::<Value>(text) {
        Ok(v) => Some(Ok(v)),
        Err(_) => {
            *g = None;
            None
        }
    }
}
