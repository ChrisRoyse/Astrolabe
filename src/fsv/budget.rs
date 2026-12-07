//! Probe: resident process count, idle memory, memory while serving, and warm latency.
//! The server is a separate process; its counters are read from the operating system here.

use super::{check, record, status_of, Server};
use crate::fail::{Fail, Res};
use crate::os;
use serde_json::{json, Value};
use std::time::{Duration, Instant};

const IDLE_MB: f64 = 60.0;
const QUERY_MB: f64 = 150.0;
const P95_MS: f64 = 20.0;

fn p95(samples: &mut [f64]) -> f64 {
    samples.sort_by(|a, b| a.partial_cmp(b).unwrap_or(std::cmp::Ordering::Equal));
    let i = ((samples.len() as f64) * 0.95).ceil() as usize;
    samples[i.clamp(1, samples.len()) - 1]
}

/// `fsv budget <project> <file> [words...]`: the project and file to exercise, and search words.
pub fn run(args: &[String]) -> Res<Value> {
    let (Some(project), Some(file)) = (args.first(), args.get(1)) else {
        return Err(Fail::new("bad_args", "usage: fsv budget <project> <file> [search words]", "name an indexed project and one of its files"));
    };
    let words: Vec<String> = if args.len() > 2 { args[2..].to_vec() } else { vec!["config".into(), "error".into(), "test".into()] };
    let mut s = Server::start(None)?;
    let pid = s.pid();
    s.rpc("tools/list", json!({}))?;
    std::thread::sleep(Duration::from_millis(1500));
    let idle = os::mem(pid).ok_or_else(|| Fail::new("probe_os", "could not read the server's memory", "retry"))?;
    let idle_children = os::descendants(pid);

    // Receipts to exercise come from the server's own overview.
    let overview = s.call("orient", json!({"project": project}))?;
    let receipts: Vec<String> = overview.split_whitespace().filter(|w| w.starts_with("r:")).map(str::to_string).collect();
    if receipts.is_empty() {
        return Err(Fail::new("probe_no_receipts", format!("orient returned no receipts: {}", overview.lines().next().unwrap_or("")), "run `astrolabe enrich <project>`"));
    }
    let mut open_ms = Vec::new();
    let mut text_ms = Vec::new();
    let (mut explain_ms, mut trace_ms, mut locate_ms, mut orient_ms) = (Vec::new(), Vec::new(), Vec::new(), Vec::new());
    let (mut history_ms, mut impact_ms, mut impact_file_ms) = (Vec::new(), Vec::new(), Vec::new());
    let (mut check_ms, mut context_ms) = (Vec::new(), Vec::new());
    let (mut diagnose_ms, mut diagnose_file_ms) = (Vec::new(), Vec::new());
    let mut statuses: Vec<String> = Vec::new();
    for round in 0..40u64 {
        let r = &receipts[(round as usize) % receipts.len()];
        let timed = |s: &mut Server, tool: &str, args: Value, into: &mut Vec<f64>| -> Res<String> {
            let t = Instant::now();
            let pk = s.call(tool, args)?;
            into.push(t.elapsed().as_secs_f64() * 1000.0);
            Ok(status_of(&pk))
        };
        statuses.push(timed(&mut s, "explain", json!({"project": project, "atom": r, "resend": true}), &mut explain_ms)?);
        statuses.push(timed(&mut s, "trace", json!({"project": project, "from": r, "direction": "up", "depth": 2}), &mut trace_ms)?);
        statuses.push(timed(&mut s, "locate", json!({"project": project, "text": format!("{} {}", words[(round as usize) % words.len()], words[(round as usize + 1) % words.len()])}), &mut locate_ms)?);
        statuses.push(timed(&mut s, "orient", json!({"project": project}), &mut orient_ms)?);
        statuses.push(timed(&mut s, "history", json!({"project": project, "atom": r}), &mut history_ms)?);
        statuses.push(timed(&mut s, "impact", json!({"project": project, "atoms": [r]}), &mut impact_ms)?);
        statuses.push(timed(&mut s, "impact", json!({"project": project, "files": [file]}), &mut impact_file_ms)?);
        statuses.push(timed(&mut s, "check", json!({"project": project, "files": [file]}), &mut check_ms)?);
        let task = format!("change how the {} handles a {} when the {} fails", words[(round as usize) % words.len()], words[(round as usize + 1) % words.len()], words[(round as usize + 2) % words.len()]);
        statuses.push(timed(&mut s, "context", json!({"project": project, "task": task}), &mut context_ms)?);
        statuses.push(timed(&mut s, "diagnose", json!({"project": project}), &mut diagnose_ms)?);
        statuses.push(timed(&mut s, "diagnose", json!({"project": project, "files": [file]}), &mut diagnose_file_ms)?);
        let t = Instant::now();
        let pk = s.call("open", json!({"project": project, "file": file, "start": 1 + round * 5, "end": 60 + round * 5}))?;
        open_ms.push(t.elapsed().as_secs_f64() * 1000.0);
        statuses.push(status_of(&pk));
        let w = &words[(round as usize) % words.len()];
        let t = Instant::now();
        let pk = s.call("query", json!({"project": project, "text": w, "limit": 50}))?;
        text_ms.push(t.elapsed().as_secs_f64() * 1000.0);
        statuses.push(status_of(&pk));
    }
    // The ledger: the same card twice in one session.
    let mut first = String::new();
    let mut second = String::new();
    for r in &receipts {
        first = s.call("explain", json!({"project": project, "atom": r, "resend": true}))?;
        if first.len() > 600 {
            second = s.call("explain", json!({"project": project, "atom": r}))?;
            break;
        }
    }
    let saved: usize = second.split("saved ").nth(1).and_then(|t| t.split_whitespace().next()).and_then(|t| t.parse().ok()).unwrap_or(0);
    let ledger_ok = second.contains("already sent") && saved > 0 && second.len() < first.len();
    let served = os::mem(pid).ok_or_else(|| Fail::new("probe_os", "could not read the server's memory", "retry"))?;
    let after_children = os::descendants(pid);
    s.stop();

    statuses.sort();
    statuses.dedup();
    let open_first = open_ms[0];
    let (open_p95, text_p95) = (p95(&mut open_ms[1..]), p95(&mut text_ms[1..]));
    let round1 = |v: f64| (v * 100.0).round() / 100.0;
    let checks = vec![
        check("idle working set MB", os::mb(idle.working_set) <= IDLE_MB, json!(os::mb(idle.working_set)), json!(IDLE_MB)),
        check("child processes while idle", idle_children.is_empty(), json!(idle_children.len()), json!(0)),
        check("peak working set while serving MB", os::mb(served.peak_working_set) <= QUERY_MB, json!(os::mb(served.peak_working_set)), json!(QUERY_MB)),
        check("child processes after serving", after_children.is_empty(), json!(after_children.len()), json!(0)),
        check("open warm p95 ms", open_p95 <= P95_MS, json!(round1(open_p95)), json!(P95_MS)),
        check("text query warm p95 ms", text_p95 <= P95_MS, json!(round1(text_p95)), json!(P95_MS)),
        check("explain warm p95 ms", p95(&mut explain_ms[1..]) <= P95_MS, json!(round1(p95(&mut explain_ms[1..]))), json!(P95_MS)),
        check("trace (up, depth 2) warm p95 ms", p95(&mut trace_ms[1..]) <= P95_MS, json!(round1(p95(&mut trace_ms[1..]))), json!(P95_MS)),
        check("locate warm p95 ms", p95(&mut locate_ms[1..]) <= P95_MS, json!(round1(p95(&mut locate_ms[1..]))), json!(P95_MS)),
        check("orient warm p95 ms", p95(&mut orient_ms[1..]) <= P95_MS, json!(round1(p95(&mut orient_ms[1..]))), json!(P95_MS)),
        check("history warm p95 ms", p95(&mut history_ms[1..]) <= P95_MS, json!(round1(p95(&mut history_ms[1..]))), json!(P95_MS)),
        check("impact (one atom) warm p95 ms", p95(&mut impact_ms[1..]) <= P95_MS, json!(round1(p95(&mut impact_ms[1..]))), json!(P95_MS)),
        check("impact (one file) warm p95 ms", p95(&mut impact_file_ms[1..]) <= P95_MS, json!(round1(p95(&mut impact_file_ms[1..]))), json!(P95_MS)),
        check("check (one file) warm p95 ms", p95(&mut check_ms[1..]) <= P95_MS, json!(round1(p95(&mut check_ms[1..]))), json!(P95_MS)),
        check("context (a task sentence) warm p95 ms", p95(&mut context_ms[1..]) <= P95_MS, json!(round1(p95(&mut context_ms[1..]))), json!(P95_MS)),
        check("diagnose (repository) warm p95 ms", p95(&mut diagnose_ms[1..]) <= P95_MS, json!(round1(p95(&mut diagnose_ms[1..]))), json!(P95_MS)),
        check("diagnose (one file) warm p95 ms", p95(&mut diagnose_file_ms[1..]) <= P95_MS, json!(round1(p95(&mut diagnose_file_ms[1..]))), json!(P95_MS)),
        check("a card already sent is replaced by its receipt", ledger_ok, json!({"saved_tokens": saved, "first_bytes": first.len(), "second_bytes": second.len()}), json!("saved > 0")),
    ];
    Ok(record("budget", checks, json!({
        "project": project, "file": file, "calls": 443,
        "idle_private_mb": os::mb(idle.private), "served_private_mb": os::mb(served.private),
        "served_working_set_mb": os::mb(served.working_set),
        "open_first_call_ms": round1(open_first), "statuses_seen": statuses,
        "source": "operating-system process counters read by the probe process",
    })))
}
