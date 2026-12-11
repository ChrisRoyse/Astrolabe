//! Probe: `open` on a scratch repository indexed by the real base. The returned bytes are
//! compared with an independent read, then the working tree is changed under the index.

use super::{check, record, run_self, status_of, Scratch, Server};
use crate::base::child;
use crate::fail::{Fail, Res};
use crate::{gate, os, paths};
use serde_json::{json, Value};

const CALC: &str = "\"\"\"Small calculator used by the open probe.\"\"\"\n\n\ndef add(a, b):\n    return a + b\n\n\ndef sub(a, b):\n    return a - b\n\n\ndef mean(values):\n    total = 0\n    for v in values:\n        total = add(total, v)\n    return total / len(values)\n";
const UTIL: &str = "from app.calc import mean\n\n\ndef report(values):\n    return f\"mean={mean(values)}\"\n";

/// The bytes after the two header lines, each line's number prefix (`<n> `, added to `open`'s
/// answers in an earlier change) taken off.
fn body_after_header(packet: &str) -> String {
    let body = packet.splitn(3, '\n').nth(2).unwrap_or("");
    body.split_inclusive('\n').map(|l| l.split_once(' ').filter(|(n, _)| n.parse::<u64>().is_ok()).map(|(_, rest)| rest).unwrap_or(l)).collect()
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

    // Boundary 2: the file changes after indexing. Since #1185 freshness the index is patched
    // before the call answers, so the bytes are the file's as it is now, with its new hash.
    let edited = format!("# moved down a line\n{CALC}\n\ndef mul(a, b):\n    return a * b\n");
    std::fs::write(&calc, &edited).map_err(|e| crate::fail::io("probe_io", "edit a file", e, "retry"))?;
    let now_sha = gate::hash_file(&calc)?;
    let pk = s.call("open", json!({"project": name, "file": "app/calc.py", "start": 4, "end": 9}))?;
    let want_now: String = edited.split_inclusive('\n').skip(3).take(6).collect();
    let fresh = status_of(&pk) == "exact" && body_after_header(&pk) == want_now && pk.contains(&now_sha[..8]);
    audits.push(json!({"boundary": "file edited after indexing", "before": &disk_sha[..12], "action": "add a first line, append a function", "after": status_of(&pk), "disk_sha_now": &now_sha[..12]}));
    checks.push(check("an edited file returns its bytes as they are now, with the new hash", fresh, json!(status_of(&pk)), json!("exact, bytes equal to an independent read of the edited file")));

    // Boundary 3: a file created after indexing.
    scratch.write("repo/app/new.py", "x = 1\n")?;
    let pk = s.call("open", json!({"project": name, "file": "app/new.py"}))?;
    audits.push(json!({"boundary": "file not in the index", "before": "absent from file_hashes", "action": "open it", "after": status_of(&pk)}));
    checks.push(check("a file created after indexing is patched in and returned", status_of(&pk) == "exact" && body_after_header(&pk) == "x = 1\n", json!(status_of(&pk)), json!("exact, x = 1")));

    // Boundary 4: a path that leaves the project.
    let pk = s.call("open", json!({"project": name, "file": "../../outside.txt"}))?;
    let refused = status_of(&pk) == "error" && pk.contains("path_outside_project");
    audits.push(json!({"boundary": "path outside the project", "before": "-", "action": "open ../../outside.txt", "after": pk.lines().next()}));
    checks.push(check("a path outside the project is refused", refused, json!(status_of(&pk)), json!("error path_outside_project")));

    // Boundary 5: a file deleted after indexing.
    std::fs::remove_file(&util).map_err(|e| crate::fail::io("probe_io", "delete a file", e, "retry"))?;
    let pk = s.call("open", json!({"project": name, "file": "app/util.py"}))?;
    audits.push(json!({"boundary": "file deleted after indexing", "before": "indexed", "action": "delete it, then open", "after": status_of(&pk)}));
    checks.push(check("a deleted file is gone from the index and returns no bytes", status_of(&pk) == "not_in_index" && !pk.contains("def "), json!(status_of(&pk)), json!("not_in_index")));

    // Boundary 6: a budget smaller than the span.
    let pk = s.call("open", json!({"project": name, "file": "README.md", "budget_tokens": 60}))?;
    let tok: usize = pk.split(" · ").nth(2).and_then(|t| t.split_whitespace().next()).and_then(|t| t.parse().ok()).unwrap_or(usize::MAX);
    audits.push(json!({"boundary": "budget of 60 tokens", "before": "3-line file", "action": "open with budget_tokens 60", "after": pk.lines().next()}));
    checks.push(check("the packet stays inside its token budget", tok <= 60, json!(tok), json!(60)));

    // A serving process keeps a base running for patches (`base::warm`); none may outlive it.
    let children = os::descendants(pid);
    s.stop();
    let until = std::time::Instant::now() + std::time::Duration::from_secs(10);
    let mut left: Vec<(u32, String)> = children.clone();
    while !left.is_empty() && std::time::Instant::now() < until {
        std::thread::sleep(std::time::Duration::from_millis(200));
        let now = os::processes();
        left.retain(|(p, n)| now.iter().any(|(q, _, m)| q == p && m == n));
    }
    child::delete(&name)?;
    audits.push(json!({"boundary": "server stopped", "children_while_serving": children, "left_after_10s": left}));
    checks.push(check("no child process outlives the server", left.is_empty(), json!(left.len()), json!(0)));
    let side = crate::sidecar::path(&name)?;
    checks.push(check("the scratch project and its sidecar are removed", !db.exists() && !before_db && !side.exists(), json!([db.exists(), side.exists()]), json!([false, false])));
    Ok(record("open", checks, json!({"indexed": indexed, "audits": audits, "source": "working-tree files read and hashed by the probe; packets from the spawned server"})))
}
