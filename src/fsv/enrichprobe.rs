//! Probe: enrich as a separate process, its peak memory and wall time read from outside.

use super::{check, record};
use crate::fail::{io, Fail, Res};
use crate::os;
use serde_json::{json, Value};
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

const PEAK_MB: f64 = 1024.0;

/// `fsv enrich <project> <base index seconds>`: the budget is twice the base's own index time.
pub fn run(args: &[String]) -> Res<Value> {
    let (Some(project), Some(base_s)) = (args.first(), args.get(1).and_then(|v| v.parse::<f64>().ok())) else {
        return Err(Fail::new("bad_args", "usage: fsv enrich <project> <base index seconds>", "pass the project and the base's measured index time"));
    };
    let exe = std::env::current_exe().map_err(|e| io("no_exe", "find the running binary", e, "run the installed binary"))?;
    let t = Instant::now();
    let mut child = Command::new(exe)
        .args(["enrich", project])
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .map_err(|e| io("probe_spawn_failed", "start enrich", e, "check the binary"))?;
    let pid = child.id();
    let (mut peak, mut private_peak, mut most_children) = (0u64, 0u64, 0usize);
    loop {
        if let Some(m) = os::mem(pid) {
            peak = peak.max(m.peak_working_set);
            private_peak = private_peak.max(m.private);
        }
        most_children = most_children.max(os::descendants(pid).len());
        match child.try_wait() {
            Ok(Some(_)) => break,
            Ok(None) => std::thread::sleep(Duration::from_millis(25)),
            Err(e) => return Err(io("probe_io", "wait for enrich", e, "retry")),
        }
    }
    let wall = t.elapsed().as_secs_f64();
    let out = child.wait_with_output().map_err(|e| io("probe_io", "read enrich output", e, "retry"))?;
    let result: Value = serde_json::from_slice(&out.stdout).unwrap_or(Value::Null);
    let side_bytes = result["sidecar_bytes"].as_f64().unwrap_or(0.0);
    let base_bytes = std::fs::metadata(crate::paths::base_store()?.join(format!("{project}.db"))).map(|m| m.len() as f64).unwrap_or(0.0);
    let share = if base_bytes > 0.0 { (side_bytes / base_bytes * 10000.0).round() / 100.0 } else { 100.0 };
    let checks = vec![
        check("enrich exits cleanly", out.status.success() && result["spans"].as_i64().unwrap_or(0) > 0, json!(out.status.code()), json!(0)),
        check("enrich peak working set MB", os::mb(peak) <= PEAK_MB, json!(os::mb(peak)), json!(PEAK_MB)),
        check("enrich wall seconds", wall <= 2.0 * base_s, json!((wall * 100.0).round() / 100.0), json!(2.0 * base_s)),
        check("sidecar size as % of the base database", share <= 30.0, json!(share), json!(30.0)),
    ];
    Ok(record("enrich", checks, json!({"project": project, "result": result, "peak_private_mb": os::mb(private_peak), "most_child_processes": most_children,
        "source": "process counters of the enrich process polled every 25 ms by the probe; file sizes from the file system"})))
}
