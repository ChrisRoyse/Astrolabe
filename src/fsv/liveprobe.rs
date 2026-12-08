//! Probe: what keeps the index in step with a session, and what is remembered from one.
//! The overlay of changed files: a function that moved and changed its signature, a function
//! added after the index, and a tree put back as it was. Memory: a moment stored in one
//! session is found from another by a name it holds, is not handed back to the session that
//! lived it, and is found from another project.

use super::{check, record, run_self, Scratch, Server};
use crate::base::child;
use crate::fail::{io, Fail, Res};
use crate::paths;
use serde_json::{json, Value};

const APP: &str = "def helper(x):\n    return x + 1\n\n\ndef handler(x):\n    return helper(x)\n";

pub fn run() -> Res<Value> {
    let scratch = Scratch::new("live")?;
    scratch.write("repo/app.py", APP)?;
    scratch.write("repo/other.py", "def untouched():\n    return 0\n")?;
    scratch.write("second/lib.py", "def far_away():\n    return 1\n")?;
    let repo = scratch.dir.join("repo").to_string_lossy().to_string();
    let second = scratch.dir.join("second").to_string_lossy().to_string();
    let me = std::process::id();
    let (name, name2) = (format!("fsv-live-{me}"), format!("fsv-live2-{me}"));
    let (mut checks, mut audits) = (Vec::new(), Vec::new());
    for (dir, n) in [(&repo, &name), (&second, &name2)] {
        let (code, _, err) = run_self(&["index", dir, "--name", n], &[])?;
        if code != 0 {
            return Err(Fail::new("probe_index_failed", format!("index exited {code}: {err}"), "run `astrolabe fsv guard`"));
        }
    }
    let ask = |atom: &str| -> Res<String> {
        let mut s = Server::start(None)?;
        let pk = s.call("explain", json!({"project": name, "atom": atom, "detail": 1}))?;
        s.stop();
        Ok(pk)
    };

    // 1. Edit: handler moves down and takes a new argument; a new function appears.
    scratch.write("repo/app.py", &format!("# a new first line\n{}\n\ndef added_later(y):\n    return y * 2\n", APP.replace("def handler(x):", "def handler(x, strict=False):")))?;
    let before = ask("handler")?;
    let t = std::time::Instant::now();
    let (code, said, _) = run_self(&["live", &repo], &[])?;
    let ms = t.elapsed().as_millis();
    let after = ask("handler")?;
    let new = ask("added_later")?;
    let same = ask("untouched")?;
    audits.push(json!({"step": "edit, then overlay", "before": before, "action": said.trim(), "after": {"handler": after, "added_later": new}}));
    checks.push(check("before the overlay a changed file is reported as stale", before.starts_with("status stale"), json!(before.lines().next()), json!("status stale")));
    checks.push(check("the overlay is built from the one changed file", code == 0 && said.contains("1 changed files"), json!(said.trim()), json!("1 changed files")));
    checks.push(check("the moved, changed function is answered as it is now", after.starts_with("status exact") && after.contains("app.py:6") && after.contains("strict=False") && after.contains("overlay of changed files"), json!(after), json!("exact, app.py:6, strict=False, says it is from the overlay")));
    checks.push(check("a function added after the index is found, and said to be new", new.contains("added_later(y)") && new.contains("not in the full index yet"), json!(new), json!("added_later(y), not in the full index yet")));
    checks.push(check("an unchanged file is answered from the full index as before", same.starts_with("status exact") && !same.contains("overlay"), json!(same.lines().next()), json!("status exact, no overlay")));
    checks.push(check("building the overlay takes seconds, not a full index", ms < 15_000, json!(ms), json!("< 15000 ms")));

    // 2. The tree goes back: the overlay goes away.
    scratch.write("repo/app.py", APP)?;
    let (_, said, _) = run_self(&["live", &repo], &[])?;
    let gone = !crate::base::project_names()?.iter().any(|n| *n == crate::live::overlay_name(&name));
    checks.push(check("with nothing changed the overlay is removed", said.contains("nothing changed") && gone, json!([said.trim(), gone]), json!(["nothing changed", true])));

    // 3. Memory across sessions and projects.
    let mut s = Server::start(None)?;
    let kept = s.call("record", json!({"project": name, "experience": "handler returned 3 for 2 because helper adds one.\n== what came back ==\n1 passed", "session": "one", "keys": "handler helper"}))?;
    let other = s.call("history", json!({"project": name, "recall": "handler", "session": "two"}))?;
    let own = s.call("history", json!({"project": name, "recall": "handler", "session": "one"}))?;
    let far = s.call("history", json!({"project": name2, "recall": "handler", "session": "three"}))?;
    let none = s.call("history", json!({"project": name, "recall": "zqxvwk", "session": "two"}))?;
    s.stop();
    audits.push(json!({"step": "remember and recall", "action": "record experience in session one; recall from sessions two, one, and another project", "after": {"kept": kept, "other_session": other, "same_session": own, "other_project": far}}));
    checks.push(check("a moment is found from another session by a name it holds", other.contains("met before") && other.contains("because helper adds one"), json!(other), json!("met before ... because helper adds one")));
    checks.push(check("it is not handed back to the session that lived it", own.starts_with("status not_in_index"), json!(own.lines().next()), json!("status not_in_index")));
    checks.push(check("it is found from another project, and says where it happened", far.contains("met before") && far.contains(&format!("in {name}")), json!(far), json!("met before ... in the first project")));
    checks.push(check("a name never met recalls nothing", none.starts_with("status not_in_index"), json!(none.lines().next()), json!("status not_in_index")));

    child::delete(&name)?;
    child::delete(&name2)?;
    let side = paths::root()?.join("side");
    for n in [&name, &name2] {
        let f = side.join(format!("{n}.memory.db"));
        if f.is_file() {
            std::fs::remove_file(&f).map_err(|e| io("probe_io", "remove the probe's memory", e, "delete it by hand"))?;
        }
    }
    // The shared memory keeps rows of every project; the probe's rows are taken out by project name.
    if let Ok(con) = rusqlite::Connection::open(side.join("all.memory.db")) {
        let _ = con.execute("delete from moments where project = ?1 or project = ?2", rusqlite::params![name, name2]);
    }
    checks.push(check("probe projects are removed", !crate::base::project_names()?.iter().any(|n| n.starts_with(&format!("fsv-live-{me}")) || n.starts_with(&format!("fsv-live2-{me}"))), json!(true), json!(true)));
    Ok(record("live", checks, json!({"audits": audits, "overlay_ms": ms, "source": "packets from the server; output and timing of `astrolabe live`; the list of projects in the base store"})))
}
