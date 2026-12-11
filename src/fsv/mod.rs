//! Full State Verification probes. Each runs the real binary on the real path, reads the
//! source of truth back through a different route, and prints a JSON record with verdicts.

mod budget;
mod checksprobe;
mod needprobe;
mod diagnoseprobe;
mod enrichprobe;
mod guard;
mod historyprobe;
mod jsonprobe;
mod liveprobe;
mod manifest;
mod observeprobe;
mod openprobe;
mod partsprobe;
mod traceup;
mod understandprobe;

use crate::fail::{io, Fail, Res};
use serde_json::{json, Value};
use std::io::{BufRead, BufReader, Write};
use std::path::{Path, PathBuf};
use std::process::{Child, ChildStdin, ChildStdout, Command, Stdio};

pub fn run(args: &[String]) -> i32 {
    let name = args.first().map(String::as_str).unwrap_or("");
    let rest = if args.is_empty() { args } else { &args[1..] };
    if name == "remember" {
        return match remember_files(rest) {
            Ok(n) => {
                println!("remembered {n} verification records");
                0
            }
            Err(f) => {
                eprintln!("{}", f.json());
                2
            }
        };
    }
    let result = match name {
        "budget" => budget::run(rest),
        "manifest" => manifest::run(),
        "open" => openprobe::run(),
        "guard" => guard::run(),
        "enrich" => enrichprobe::run(rest),
        "history" => historyprobe::run(),
        "diagnose" => diagnoseprobe::run(),
        "observe" => observeprobe::run(rest),
        "checks" => checksprobe::run(),
        "live" => liveprobe::run(),
        "understand" => understandprobe::run(),
        "need" => needprobe::run(rest),
        "traceup" => traceup::run(rest),
        "json" => jsonprobe::run(rest),
        "parts" => partsprobe::run(rest),
        _ => Err(Fail::new("probe_unknown", format!("no probe named `{name}`"), "use one of: budget, manifest, open, guard, enrich, history, diagnose, observe, checks, live, understand, need, traceup, json")),
    };
    match result {
        Ok(record) => {
            let missed = record["checks"].as_array().map(|c| c.iter().any(|x| x["verdict"] != "met")).unwrap_or(true);
            let at = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map(|d| d.as_secs()).unwrap_or(0);
            let _ = remember(&record, &format!("fsv-{name}-{at}"));
            println!("{}", serde_json::to_string_pretty(&record).unwrap_or_default());
            i32::from(missed)
        }
        Err(f) => {
            eprintln!("{}", f.json());
            2
        }
    }
}

/// One verification record as a moment of memory: the probe, how many checks were met, and
/// every check that was missed with what was measured against what was required.
fn remember(record: &Value, session: &str) -> Res<bool> {
    let (Some(probe), Some(checks)) = (record["probe"].as_str(), record["checks"].as_array()) else { return Ok(false) };
    let met = checks.iter().filter(|c| c["verdict"] == "met").count();
    let mut text = format!("verification probe `{probe}` (astrolabe {}): {met} of {} checks met\n", record["version"].as_str().unwrap_or("?"), checks.len());
    for c in checks.iter().filter(|c| c["verdict"] != "met") {
        text.push_str(&format!("missed: {}; measured {}; required {}\n", c["check"].as_str().unwrap_or(""), c["measured"], c["threshold"]));
    }
    for c in checks.iter().filter(|c| c["verdict"] == "met") {
        text.push_str(&format!("met: {}\n", c["check"].as_str().unwrap_or("")));
    }
    let text: String = text.chars().take(4000).collect();
    crate::memory::add("astrolabe-fsv", session, "fsv", &format!("fsv verification probe {probe}"), &text)?;
    Ok(true)
}

/// `astrolabe fsv remember <file or folder>...`: read kept verification records into the memory.
/// A file read twice is stored once.
fn remember_files(paths: &[String]) -> Res<usize> {
    let mut files: Vec<PathBuf> = Vec::new();
    for p in paths {
        let p = PathBuf::from(p);
        if p.is_dir() {
            let rd = std::fs::read_dir(&p).map_err(|e| io("probe_io", "list the folder", e, "check the path"))?;
            files.extend(rd.filter_map(|e| e.ok().map(|e| e.path())).filter(|f| f.extension().is_some_and(|x| x == "json")));
        } else {
            files.push(p);
        }
    }
    files.sort();
    let mut n = 0;
    for f in files {
        let Ok(text) = std::fs::read_to_string(&f) else { continue };
        let Ok(v) = serde_json::from_str::<Value>(&text) else { continue };
        let name = f.file_name().map(|x| x.to_string_lossy().to_string()).unwrap_or_default();
        n += usize::from(remember(&v, &name)?);
    }
    Ok(n)
}

pub fn check(name: &str, met: bool, measured: Value, threshold: Value) -> Value {
    json!({"check": name, "verdict": if met { "met" } else { "missed" }, "measured": measured, "threshold": threshold})
}

pub fn record(probe: &str, checks: Vec<Value>, extra: Value) -> Value {
    json!({"probe": probe, "version": env!("CARGO_PKG_VERSION"), "checks": checks, "detail": extra})
}

fn exe() -> Res<PathBuf> {
    std::env::current_exe().map_err(|e| io("no_exe", "find the running binary", e, "run the installed binary"))
}

/// The real server as a child process, spoken to over stdio like any MCP client.
pub struct Server {
    child: Child,
    stdin: ChildStdin,
    stdout: BufReader<ChildStdout>,
    next: u64,
}

impl Server {
    pub fn start(cwd: Option<&Path>) -> Res<Server> {
        let mut c = Command::new(exe()?);
        c.arg("serve").stdin(Stdio::piped()).stdout(Stdio::piped()).stderr(Stdio::null());
        if let Some(d) = cwd {
            c.current_dir(d);
        }
        let mut child = c.spawn().map_err(|e| io("probe_spawn_failed", "start the server", e, "check the binary"))?;
        let stdin = child.stdin.take().ok_or_else(|| Fail::new("probe_spawn_failed", "no stdin", "retry"))?;
        let stdout = BufReader::new(child.stdout.take().ok_or_else(|| Fail::new("probe_spawn_failed", "no stdout", "retry"))?);
        let mut s = Server { child, stdin, stdout, next: 1 };
        s.rpc("initialize", json!({"protocolVersion": "2024-11-05", "capabilities": {}, "clientInfo": {"name": "fsv", "version": "0"}}))?;
        Ok(s)
    }

    pub fn pid(&self) -> u32 {
        self.child.id()
    }

    pub fn rpc(&mut self, method: &str, params: Value) -> Res<Value> {
        let id = self.next;
        self.next += 1;
        let msg = json!({"jsonrpc": "2.0", "id": id, "method": method, "params": params});
        writeln!(self.stdin, "{msg}").and_then(|_| self.stdin.flush()).map_err(|e| io("probe_io", "write to the server", e, "retry"))?;
        let mut line = String::new();
        self.stdout.read_line(&mut line).map_err(|e| io("probe_io", "read from the server", e, "retry"))?;
        let v: Value = serde_json::from_str(line.trim())
            .map_err(|e| Fail::new("probe_io", format!("the server answered `{}`: {e}", line.trim()), "retry"))?;
        Ok(v["result"].clone())
    }

    /// Calls one tool and returns the packet text.
    pub fn call(&mut self, tool: &str, args: Value) -> Res<String> {
        let r = self.rpc("tools/call", json!({"name": tool, "arguments": args}))?;
        Ok(r["content"][0]["text"].as_str().unwrap_or("").to_string())
    }

    pub fn stop(mut self) {
        drop(self.stdin);
        let _ = self.child.wait();
    }
}

/// Runs this binary once with arguments and environment; returns (exit code, stdout, stderr).
pub fn run_self(args: &[&str], env: &[(&str, &str)]) -> Res<(i32, String, String)> {
    let mut c = Command::new(exe()?);
    c.args(args).stdin(Stdio::null());
    for (k, v) in env {
        c.env(k, v);
    }
    let o = c.output().map_err(|e| io("probe_spawn_failed", "run the binary", e, "check the binary"))?;
    Ok((o.status.code().unwrap_or(-1), String::from_utf8_lossy(&o.stdout).to_string(), String::from_utf8_lossy(&o.stderr).to_string()))
}

/// A scratch directory under the cache root, removed by exact path when the probe ends.
pub struct Scratch {
    pub dir: PathBuf,
}

impl Scratch {
    pub fn new(tag: &str) -> Res<Scratch> {
        let dir = crate::paths::root()?.join("fsv").join(format!("{tag}-{}", std::process::id()));
        std::fs::create_dir_all(&dir).map_err(|e| io("cache_unwritable", "create a scratch directory", e, "check ASTROLABE_HOME"))?;
        Ok(Scratch { dir })
    }

    pub fn write(&self, rel: &str, text: &str) -> Res<PathBuf> {
        let p = self.dir.join(rel);
        if let Some(d) = p.parent() {
            std::fs::create_dir_all(d).map_err(|e| io("cache_unwritable", "create a scratch folder", e, "check ASTROLABE_HOME"))?;
        }
        std::fs::write(&p, text).map_err(|e| io("cache_unwritable", "write a scratch file", e, "check ASTROLABE_HOME"))?;
        Ok(p)
    }
}

impl Drop for Scratch {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.dir);
    }
}

pub fn status_of(packet: &str) -> String {
    packet.split_whitespace().nth(1).unwrap_or("").to_string()
}
