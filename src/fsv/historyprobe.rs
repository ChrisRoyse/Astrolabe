//! Probe: the boundaries of `history`, `impact`, `record`, `check` and `context`. A repository with no git
//! history, an unknown atom, an empty change, an over-long note, and a note that must survive
//! a re-index. The notes file is read back directly, not through the server.

use super::{check, record, run_self, status_of, Scratch, Server};
use crate::base::child;
use crate::fail::{io, Fail, Res};
use crate::paths;
use serde_json::{json, Value};
use std::time::Instant;

const P95_MS: f64 = 20.0;

fn notes_rows(file: &std::path::Path) -> Vec<(String, String, String)> {
    let Ok(con) = rusqlite::Connection::open_with_flags(file, rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY) else { return Vec::new() };
    let Ok(mut st) = con.prepare("select kind, subject, body from notes order by id") else { return Vec::new() };
    let rows = st.query_map([], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?))).map(|it| it.filter_map(Result::ok).collect()).unwrap_or_default();
    rows
}

pub fn run() -> Res<Value> {
    let scratch = Scratch::new("history")?;
    let me = std::process::id();
    scratch.write("repo/app.py", "def helper(x):\n    return x + 1\n\n\ndef handler(x):\n    return helper(x)\n")?;
    scratch.write("repo/test_app.py", "from app import handler\n\n\ndef test_handler():\n    assert handler(1) == 2\n")?;
    let repo = scratch.dir.join("repo").to_string_lossy().to_string();
    let name = format!("fsv-history-{me}");
    let notes_file = paths::root()?.join("side").join(format!("{name}.notes.db"));
    let db = paths::base_store()?.join(format!("{name}.db"));
    let mut checks = Vec::new();
    let mut audits = Vec::new();
    let first_line = |pk: &str| pk.lines().next().unwrap_or("").to_string();

    let (code, out, err) = run_self(&["index", &repo, "--name", &name], &[])?;
    if code != 0 {
        return Err(Fail::new("probe_index_failed", format!("index exited {code}: {err}"), "run `astrolabe fsv guard`"));
    }
    let commits = serde_json::from_str::<Value>(out.trim()).ok().and_then(|v| v["enrich"]["commits"].as_u64()).unwrap_or(u64::MAX);
    let mut s = Server::start(None)?;
    let arg = |extra: Value| {
        let mut m = extra.as_object().cloned().unwrap_or_default();
        m.insert("project".into(), json!(name));
        Value::Object(m)
    };

    // Boundary 1: a repository with no git history.
    let pk = s.call("history", arg(json!({"atom": "handler"})))?;
    audits.push(json!({"boundary": "no git history", "before": {"commits_read_by_enrich": commits}, "action": "history handler", "after": first_line(&pk)}));
    checks.push(check("history without git history is underpowered", commits == 0 && status_of(&pk) == "underpowered", json!(status_of(&pk)), json!("underpowered")));
    let pk = s.call("impact", arg(json!({"files": ["app.py"]})))?;
    audits.push(json!({"boundary": "no git history", "before": {"commits_read_by_enrich": commits}, "action": "impact files=[app.py]", "after": pk}));
    checks.push(check("impact without git history says co-change is unknown", pk.contains("no git history was read"), json!(first_line(&pk)), json!("names the gap")));

    // Boundary 2: an atom that does not exist.
    let pk = s.call("history", arg(json!({"atom": "no_such_symbol_zq"})))?;
    let pk2 = s.call("impact", arg(json!({"atoms": ["no_such_symbol_zq"]})))?;
    audits.push(json!({"boundary": "unknown atom", "before": "absent from the index", "action": "history and impact", "after": [first_line(&pk), first_line(&pk2)]}));
    checks.push(check("an unknown atom is not_in_index in history and impact", status_of(&pk) == "not_in_index" && status_of(&pk2) == "not_in_index", json!([status_of(&pk), status_of(&pk2)]), json!("not_in_index")));

    // Boundary 3: an empty change.
    let pk = s.call("impact", arg(json!({"diff": ""})))?;
    audits.push(json!({"boundary": "empty diff", "before": "no files, no atoms", "action": "impact diff=\"\"", "after": pk}));
    checks.push(check("an empty diff is refused", status_of(&pk) == "error" && pk.contains("bad_args"), json!(first_line(&pk)), json!("error bad_args")));

    // The same boundaries for `check` and `context`.
    let pk = s.call("check", arg(json!({})))?;
    let pk2 = s.call("context", arg(json!({})))?;
    audits.push(json!({"boundary": "no arguments", "before": "nothing passed", "action": "check and context", "after": [first_line(&pk), first_line(&pk2)]}));
    checks.push(check("check and context refuse an empty request", status_of(&pk) == "error" && status_of(&pk2) == "error" && pk.contains("bad_args") && pk2.contains("bad_args"), json!([first_line(&pk), first_line(&pk2)]), json!("error bad_args")));
    let pk = s.call("check", arg(json!({"files": ["no/such/file.py"]})))?;
    let pk2 = s.call("context", arg(json!({"task": "zqxv wkjq"})))?;
    audits.push(json!({"boundary": "nothing known", "before": "file and words absent from the index", "action": "check and context", "after": [first_line(&pk), first_line(&pk2)]}));
    checks.push(check("an unknown file or task is not_in_index", status_of(&pk) == "not_in_index" && status_of(&pk2) == "not_in_index", json!([status_of(&pk), status_of(&pk2)]), json!("not_in_index")));
    let pk = s.call("check", arg(json!({"files": ["app.py"]})))?;
    audits.push(json!({"boundary": "no git history", "before": {"commits_read_by_enrich": commits}, "action": "check files=[app.py]", "after": pk}));
    checks.push(check("check without git history says companions are unknown", pk.contains("no git history was read"), json!(first_line(&pk)), json!("names the gap")));
    let pk = s.call("context", arg(json!({"task": "handler", "budget_tokens": 10})))?;
    audits.push(json!({"boundary": "budget of 10 tokens", "before": "default is 1500", "action": "context", "after": first_line(&pk)}));
    checks.push(check("a budget too small for any answer is refused", status_of(&pk) == "error" && pk.contains("over_budget"), json!(first_line(&pk)), json!("error over_budget")));
    let pk = s.call("context", arg(json!({"task": "handler helper", "budget_tokens": 120})))?;
    let stated: usize = pk.split(" tok").next().and_then(|h| h.rsplit(' ').next()).and_then(|t| t.parse().ok()).unwrap_or(usize::MAX);
    audits.push(json!({"boundary": "budget of 120 tokens", "before": "default is 1500", "action": "context", "after": {"first_line": first_line(&pk), "bytes": pk.len()}}));
    checks.push(check("context stays within a small budget", stated <= 120 && pk.len().div_ceil(3) <= 120, json!({"stated_tokens": stated, "bytes": pk.len()}), json!(120)));

    // Boundary 4: a note over the limit writes nothing.
    let before = notes_rows(&notes_file).len();
    let pk = s.call("record", arg(json!({"text": "x".repeat(601)})))?;
    let after = notes_rows(&notes_file).len();
    audits.push(json!({"boundary": "note of 601 bytes", "before": {"rows": before}, "action": "record", "after": {"rows": after, "packet": first_line(&pk)}}));
    checks.push(check("a note over 600 bytes is refused and nothing is written", status_of(&pk) == "error" && pk.contains("bad_args") && after == before, json!({"status": status_of(&pk), "rows": after}), json!({"status": "error", "rows": before})));

    // Boundary 5: a note is stored, read back from the file, and survives a re-index.
    let text = format!("handler must stay pure; probe {me}");
    let pk = s.call("record", arg(json!({"text": text, "kind": "decision", "atom": "handler"})))?;
    let rows = notes_rows(&notes_file);
    let stored = rows.iter().any(|(k, subj, body)| k == "decision" && subj.ends_with("handler") && body == &text);
    audits.push(json!({"boundary": "note stored", "before": {"rows": after}, "action": "record", "after": {"packet": first_line(&pk), "rows_in_file": rows}}));
    checks.push(check("a recorded note is in the notes file", status_of(&pk) == "exact" && stored, json!(rows.len()), json!(1)));
    let mut ms = Vec::new();
    for i in 0..20 {
        let t = Instant::now();
        s.call("record", arg(json!({"text": format!("timing note {i}"), "kind": "note"})))?;
        ms.push(t.elapsed().as_secs_f64() * 1000.0);
    }
    ms.sort_by(|a, b| a.partial_cmp(b).unwrap_or(std::cmp::Ordering::Equal));
    let p95 = (ms[18] * 100.0).round() / 100.0;
    checks.push(check("record p95 ms", p95 <= P95_MS, json!(p95), json!(P95_MS)));
    let gen_before = first_line(&s.call("explain", arg(json!({"atom": "handler"})))?);
    s.stop();
    scratch.write("repo/app.py", "def helper(x):\n    return x + 1\n\n\ndef handler(x):\n    return helper(x)\n\n\ndef added(x):\n    return handler(x) * 2\n")?;
    let (code, _, err) = run_self(&["index", &repo, "--name", &name], &[])?;
    let mut s = Server::start(None)?;
    let pk = s.call("explain", arg(json!({"atom": "handler"})))?;
    let added = s.call("explain", arg(json!({"atom": "added"})))?;
    s.stop();
    audits.push(json!({"boundary": "re-index after an edit", "before": gen_before, "action": "edit app.py, index again, explain handler",
                       "after": {"exit": code, "err": err.trim(), "packet": pk, "new_symbol": first_line(&added)}}));
    checks.push(check("the note is shown after a re-index", code == 0 && pk.contains(&text) && status_of(&added) == "exact" && first_line(&pk) != gen_before, json!(pk.contains(&text)), json!(true)));

    child::delete(&name)?;
    if notes_file.is_file() {
        std::fs::remove_file(&notes_file).map_err(|e| io("probe_io", "remove the probe's notes file", e, "delete it by hand"))?;
    }
    checks.push(check("probe files are removed", !db.exists() && !notes_file.exists(), json!([db.exists(), notes_file.exists()]), json!([false, false])));
    Ok(record("history", checks, json!({"audits": audits, "record_ms_sorted": ms.iter().map(|v| (v * 100.0).round() / 100.0).collect::<Vec<_>>(),
        "source": "packets from the server; rows of the notes file read directly; files in the base store"})))
}
