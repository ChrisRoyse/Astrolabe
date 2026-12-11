//! Probe: the `locate` need model (#1185).
//!
//! `fsv need <need.bin> <selfcheck.jsonl>`: the self-check holds group lines (`needmodel.text`),
//! the entries syntax allows, and what the trainer's own reader (`needmodel.H`) decided, with its
//! logits. This side must decide the same and give the same logits, within the time budget per
//! decision (load included); a malformed or missing file must be refused with a typed status.

use super::{check, record};
use crate::fail::{io, Fail, Res};
use crate::tools::need::{read, NAMES};
use serde_json::{json, Value};

pub fn run(args: &[String]) -> Res<Value> {
    let (Some(model), Some(selfcheck)) = (args.first(), args.get(1)) else {
        return Err(Fail::new("bad_args", "usage: fsv need <need.bin> <selfcheck.jsonl>", "write the self-check with needmodel.py selfcheck"));
    };
    let text = std::fs::read_to_string(selfcheck).map_err(|e| io("probe_input", selfcheck, e, "write the self-check with needmodel.py selfcheck"))?;
    let cases: Vec<Value> = text.lines().filter_map(|l| serde_json::from_str(l).ok()).collect();
    let mut checks = Vec::new();
    let t0 = std::time::Instant::now();
    let m = read(std::path::Path::new(model), false)?;
    let load_ms = t0.elapsed().as_secs_f64() * 1000.0;
    let (mut same, mut worst, mut times, mut diffs) = (0usize, 0f32, Vec::new(), Vec::new());
    for c in &cases {
        let t = c["text"].as_str().unwrap_or("");
        let ok: [bool; 5] = std::array::from_fn(|i| c["ok"][i].as_bool().unwrap_or(false));
        let s = std::time::Instant::now();
        let d = m.decide_text(t, ok);
        times.push(s.elapsed().as_secs_f64() * 1000.0);
        let z = m.logits(t);
        for (i, x) in z.iter().enumerate() {
            worst = worst.max((x - c["logits"][i].as_f64().unwrap_or(f64::NAN) as f32).abs());
        }
        if c["expect"].as_str() == Some(NAMES[d]) {
            same += 1;
        } else if diffs.len() < 5 {
            diffs.push(json!({"text": t, "python": c["expect"], "rust": NAMES[d]}));
        }
    }
    checks.push(check("rust_decides_as_trainer", !cases.is_empty() && same == cases.len(), json!({"same": same, "of": cases.len(), "first_differences": diffs}), json!("every case")));
    checks.push(check("logits_match", worst <= 1e-3, json!({"max_abs_difference": worst}), json!("<= 0.001")));
    times.sort_by(|a, b| a.partial_cmp(b).unwrap_or(std::cmp::Ordering::Equal));
    let p95 = times.get(times.len() * 95 / 100).copied().unwrap_or(f64::MAX);
    checks.push(check("decision_p95_ms", p95 <= 1.0, json!({"p95_ms": p95, "load_ms": load_ms}), json!("<= 1 ms per group")));
    // Boundaries: a file that is not a need model, and a missing one, are refused with their status.
    let dir = std::env::temp_dir().join(format!("astrolabe-needprobe-{}", std::process::id()));
    std::fs::create_dir_all(&dir).map_err(|e| io("probe_scratch", &dir.display().to_string(), e, "check the temp folder"))?;
    let bad = dir.join("bad.bin");
    std::fs::write(&bad, b"ASTNEED1\nnot a model").map_err(|e| io("probe_scratch", &bad.display().to_string(), e, "check the temp folder"))?;
    let refused = |p: &std::path::Path| matches!(read(p, false), Err(f) if f.code == "need_model_missing");
    checks.push(check("malformed_refused", refused(&bad), json!({"file": bad.display().to_string()}), json!("need_model_missing")));
    checks.push(check("missing_refused", refused(&dir.join("absent.bin")), json!({}), json!("need_model_missing")));
    let _ = std::fs::remove_file(&bad);
    let _ = std::fs::remove_dir(&dir);
    Ok(record("need", checks, json!({"model": model, "selfcheck": selfcheck, "cases": cases.len()})))
}
