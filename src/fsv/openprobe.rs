//! Probe: `open` on a scratch repository indexed by the real base. The returned bytes are
//! compared with an independent read, then the working tree is changed under the index.

use super::{check, record, run_self, status_of, Scratch, Server};
use crate::base::child;
use crate::fail::{Fail, Res};
use crate::{gate, os, paths};
use serde_json::{json, Value};

const CALC: &str = "\"\"\"Small calculator used by the open probe.\"\"\"\n\n\ndef add(a, b):\n    return a + b\n\n\ndef sub(a, b):\n    return a - b\n\n\ndef mean(values):\n    total = 0\n    for v in values:\n        total = add(total, v)\n    return total / len(values)\n";
const UTIL: &str = "from app.calc import mean\n\n\ndef report(values):\n    return f\"mean={mean(values)}\"\n";

fn body_after_header(packet: &str) -> String {
    packet.splitn(3, '\n').nth(2).unwrap_or("").to_string()
}

pub fn run() -> Res<Value> {
    let scratch = Scratch::new("open")?;
    let name = format!("fsv-open-{}", std::process::id());
    let calc = scratch.write("repo/app/calc.py", CALC)?;
    let util = scratch.write("repo/app/util.py", UTIL)?;
    scratch.write("repo/README.md", "# Probe repository\n\nIndexed by the open probe.\n")?;
    let repo = scratch.dir.join("repo");
    let db = paths::base_store()?.join(format!("{name}.db"));
    let before_db = db.exists();

    let (code, out, err) = run_self(&["index", &repo.to_string_lossy(), "--name", &name], &[])?;
    if code != 0 {
        return Err(Fail::new("probe_index_failed", format!("index exited {code}: {out} {err}"), "check the base install"));
    }
    let indexed: Value = serde_json::from_str(out.trim()).unwrap_or_default();
    let mut s = Server::start(None)?;
    let pid = s.pid();
    let mut checks = Vec::new();
    let mut audits = Vec::new();

    // Happy path: lines 4 to 9, compared with an independent read of the same file.
    let pk = s.call("open", json!({"project": name, "file": "app/calc.py", "start": 4, "end": 9}))?;
    let want: String = CALC.split_inclusive('\n').skip(3).take(6).collect();
    let disk_sha = gate::hash_file(&calc)?;
    let good = status_of(&pk) == "exact" && body_after_header(&pk) == want && pk.contains(&disk_sha[..8]);
    checks.push(check("open returns the exact bytes with the file's hash", good, json!(status_of(&pk)), json!("exact, bytes equal to an independent read")));

    // Boundary 1: same bytes rewritten (new modification time). The hash must clear it.
    std::fs::write(&util, UTIL).map_err(|e| crate::fail::io("probe_io", "rewrite a file", e, "retry"))?;
    let pk = s.call("open", json!({"project": name, "file": "app/util.py"}))?;
    audits.push(json!({"boundary": "same bytes, new mtime", "before": "indexed", "action": "rewrite identical content", "after": status_of(&pk)}));
    checks.push(check("unchanged bytes with a new mtime stay exact", status_of(&pk) == "exact", json!(status_of(&pk)), json!("exact")));

    // Boundary 2: the file changes after indexing.
    std::fs::write(&calc, format!("{CALC}\n\ndef mul(a, b):\n    return a * b\n")).map_err(|e| crate::fail::io("probe_io", "edit a file", e, "retry"))?;
    let now_sha = gate::hash_file(&calc)?;
    let pk = s.call("open", json!({"project": name, "file": "app/calc.py", "start": 4, "end": 9}))?;
    let stale = status_of(&pk) == "stale" && pk.contains("stale  app/calc.py") && !pk.contains("return a + b");
    audits.push(json!({"boundary": "file edited after indexing", "before": &disk_sha[..12], "action": "append a function", "after": status_of(&pk), "disk_sha_now": &now_sha[..12]}));
    checks.push(check("an edited file returns stale and no bytes", stale, json!(status_of(&pk)), json!("stale")));

    // Boundary 3: a file created after indexing.
    scratch.write("repo/app/new.py", "x = 1\n")?;
    let pk = s.call("open", json!({"project": name, "file": "app/new.py"}))?;
    audits.push(json!({"boundary": "file not in the index", "before": "absent from file_hashes", "action": "open it", "after": status_of(&pk)}));
    checks.push(check("an unindexed file returns not_in_index", status_of(&pk) == "not_in_index", json!(status_of(&pk)), json!("not_in_index")));

    // Boundary 4: a path that leaves the project.
    let pk = s.call("open", json!({"project": name, "file": "../../outside.txt"}))?;
    let refused = status_of(&pk) == "error" && pk.contains("path_outside_project");
    audits.push(json!({"boundary": "path outside the project", "before": "-", "action": "open ../../outside.txt", "after": pk.lines().next()}));
    checks.push(check("a path outside the project is refused", refused, json!(status_of(&pk)), json!("error path_outside_project")));

    // Boundary 5: a file deleted after indexing.
    std::fs::remove_file(&util).map_err(|e| crate::fail::io("probe_io", "delete a file", e, "retry"))?;
    let pk = s.call("open", json!({"project": name, "file": "app/util.py"}))?;
    audits.push(json!({"boundary": "file deleted after indexing", "before": "indexed", "action": "delete it, then open", "after": status_of(&pk)}));
    checks.push(check("a deleted file returns stale", status_of(&pk) == "stale", json!(status_of(&pk)), json!("stale")));

    // Boundary 6: a budget smaller than the span.
    let pk = s.call("open", json!({"project": name, "file": "README.md", "budget_tokens": 60}))?;
    let tok: usize = pk.split(" · ").nth(2).and_then(|t| t.split_whitespace().next()).and_then(|t| t.parse().ok()).unwrap_or(usize::MAX);
    audits.push(json!({"boundary": "budget of 60 tokens", "before": "3-line file", "action": "open with budget_tokens 60", "after": pk.lines().next()}));
    checks.push(check("the packet stays inside its token budget", tok <= 60, json!(tok), json!(60)));

    let children = os::descendants(pid);
    s.stop();
    child::delete(&name)?;
    checks.push(check("no child process is left by the server", children.is_empty(), json!(children.len()), json!(0)));
    let side = crate::sidecar::path(&name)?;
    checks.push(check("the scratch project and its sidecar are removed", !db.exists() && !before_db && !side.exists(), json!([db.exists(), side.exists()]), json!([false, false])));
    Ok(record("open", checks, json!({"indexed": indexed, "audits": audits, "source": "working-tree files read and hashed by the probe; packets from the spawned server"})))
}
