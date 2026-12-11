//! Probe: the boundaries of `diagnose`, `ensure`, matching by file name, and a method that a
//! type inherits rather than defines. A repository with
//! nothing wrong, an unknown file, a failure that is recorded and later fixed, a debt marker,
//! an index that is current and one that has fallen behind, and a task that names a file only
//! by part of a word. The notes file is read back directly, not through the server.

use super::{check, record, run_self, status_of, Scratch, Server};
use crate::base::child;
use crate::fail::{io, Fail, Res};
use crate::paths;
use serde_json::{json, Value};

fn outcomes(file: &std::path::Path) -> Vec<(String, String)> {
    let Ok(con) = rusqlite::Connection::open_with_flags(file, rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY) else { return Vec::new() };
    let Ok(mut st) = con.prepare("select kind, outcome from notes order by id") else { return Vec::new() };
    let rows = st.query_map([], |r| Ok((r.get(0)?, r.get(1)?))).map(|it| it.filter_map(Result::ok).collect()).unwrap_or_default();
    rows
}

pub fn run() -> Res<Value> {
    let scratch = Scratch::new("diagnose")?;
    let me = std::process::id();
    scratch.write("repo/app.py", "def helper(x):\n    return x + 1\n\n\ndef handler(x):\n    return helper(x)\n")?;
    scratch.write("repo/payment_gateway.py", "def charge(amount):\n    return amount\n")?;
    scratch.write("repo/settings.py", "LIMIT = 3\n")?;
    scratch.write("repo/shapes.py", "class Base:\n    def area(self):\n        return 0\n\n\nclass Mid(Base):\n    pass\n\n\nclass Leaf(Mid):\n    def label(self):\n        return 'leaf'\n")?;
    scratch.write("repo/test_app.py", "from app import handler\n\n\ndef test_handler():\n    assert handler(1) == 2\n")?;
    let repo = scratch.dir.join("repo").to_string_lossy().to_string();
    let name = format!("fsv-diagnose-{me}");
    let notes_file = paths::root()?.join("side").join(format!("{name}.notes.db"));
    let db = paths::base_store()?.join(format!("{name}.db"));
    let mut checks = Vec::new();
    let mut audits = Vec::new();
    let first_line = |pk: &str| pk.lines().next().unwrap_or("").to_string();

    let (code, _, err) = run_self(&["index", &repo, "--name", &name], &[])?;
    if code != 0 {
        return Err(Fail::new("probe_index_failed", format!("index exited {code}: {err}"), "run `astrolabe fsv guard`"));
    }
    let mut s = Server::start(None)?;
    let arg = |extra: Value| {
        let mut m = extra.as_object().cloned().unwrap_or_default();
        m.insert("project".into(), json!(name));
        Value::Object(m)
    };

    // Boundary 1: a file with nothing recorded against it, and a file that is not indexed.
    let pk = s.call("diagnose", arg(json!({"files": ["settings.py"]})))?;
    audits.push(json!({"boundary": "nothing wrong", "before": "one constant, no functions, no notes, no history", "action": "diagnose files=[settings.py]", "after": pk}));
    checks.push(check("a clean file is reported as clean, not padded", status_of(&pk) == "exact" && pk.contains("nothing recorded against it"), json!(first_line(&pk)), json!("exact, nothing recorded")));
    let pk = s.call("diagnose", arg(json!({"files": ["no/such/file.py"]})))?;
    audits.push(json!({"boundary": "unknown file", "before": "absent from the index", "action": "diagnose", "after": pk}));
    checks.push(check("an unknown file is not_in_index", status_of(&pk) == "not_in_index", json!(status_of(&pk)), json!("not_in_index")));

    // Boundary 1b: a method asked for on a type that inherits it, defines it, or has none.
    let up = s.call("explain", arg(json!({"atom": "Leaf.area", "detail": 1})))?;
    let own = s.call("explain", arg(json!({"atom": "Leaf.label", "detail": 1})))?;
    let none = s.call("explain", arg(json!({"atom": "Leaf.volume", "detail": 1})))?;
    let stranger = s.call("explain", arg(json!({"atom": "Nowhere.area", "detail": 1})))?;
    audits.push(json!({"boundary": "inherited method", "before": "Leaf(Mid), Mid(Base); Base defines area, Leaf defines label, nothing defines volume",
                       "action": "explain Leaf.area, Leaf.label, Leaf.volume, Nowhere.area", "after": [up, own, none, stranger]}));
    checks.push(check("an inherited method is answered with the type that defines it and the chain", status_of(&up) == "exact" && up.contains("has no method `area` of its own") && up.contains("Leaf -> Mid -> Base") && up.contains("shapes.py:2"),
        json!(up.lines().nth(1).unwrap_or("")), json!("`Leaf` has no method `area` of its own in the index; the nearest type above it that defines one is Base (Leaf -> Mid -> Base)")));
    checks.push(check("a method the type defines is answered directly", status_of(&own) == "exact" && !own.contains("has no method"), json!(first_line(&own)), json!("exact, no inheritance note")));
    checks.push(check("a method no type above defines is not_in_index and says where it looked", status_of(&none) == "not_in_index" && none.contains("records no method `volume`") && none.contains("Mid") && none.contains("Base"),
        json!(none.lines().nth(1).unwrap_or("")), json!("names Mid and Base")));
    checks.push(check("an unknown type is plain not_in_index", status_of(&stranger) == "not_in_index" && stranger.contains("no atom named"), json!(status_of(&stranger)), json!("not_in_index")));

    // Boundary 2: a failure is recorded, shown, then marked fixed and no longer shown.
    let before = outcomes(&notes_file);
    let text = format!("pytest test_app.py :: AssertionError probe {me}");
    s.call("record", arg(json!({"kind": "test", "outcome": "fail", "atom": "handler", "text": text})))?;
    let shown = s.call("diagnose", arg(json!({})))?;
    let in_file = s.call("diagnose", arg(json!({"files": ["app.py"]})))?;
    let mid = outcomes(&notes_file);
    s.call("record", arg(json!({"kind": "test", "outcome": "fixed", "atom": "handler", "text": "passes"})))?;
    let gone = s.call("diagnose", arg(json!({})))?;
    let after = outcomes(&notes_file);
    audits.push(json!({"boundary": "failure recorded then fixed", "before": {"notes": before}, "action": "record fail; diagnose; record fixed; diagnose",
                       "after": {"notes_after_fail": mid, "diagnose_after_fail": shown, "diagnose_file_after_fail": in_file, "notes_after_fixed": after, "diagnose_after_fixed": gone}}));
    checks.push(check("a recorded failure is listed for the repository and for its file", shown.contains(&text) && in_file.contains(&text) && mid.len() == before.len() + 1, json!([shown.contains(&text), in_file.contains(&text)]), json!([true, true])));
    checks.push(check("once marked fixed it is no longer listed, and both notes are kept", !gone.contains(&text) && after.len() == before.len() + 2, json!({"listed": gone.contains(&text), "notes": after.len()}), json!({"listed": false, "notes": before.len() + 2})));

    // Boundary 3: ensure on a current index does nothing; after an edit it patches the index.
    let (c1, out1, _) = run_self(&["ensure", &repo], &[])?;
    s.stop();
    scratch.write("repo/app.py", "def helper(x):\n    return x + 1\n\n\ndef handler(x):\n    return helper(x)\n\n\n# TODO: remove\ndef added(x):\n    return handler(x) * 2\n")?;
    let (c2, out2, err2) = run_self(&["ensure", &repo], &[])?;
    let mut s = Server::start(None)?;
    let added = s.call("explain", arg(json!({"atom": "added"})))?;
    let marks = s.call("diagnose", arg(json!({"files": ["app.py"]})))?;
    audits.push(json!({"boundary": "ensure", "before": {"exit": c1, "line": out1.trim()}, "action": "edit app.py (new function, one TODO); ensure",
                       "after": {"exit": c2, "line": out2.trim(), "err": err2.trim(), "new_symbol": first_line(&added), "diagnose": marks}}));
    checks.push(check("ensure leaves a current index alone", c1 == 0 && out1.contains("is current"), json!(out1.trim()), json!("index of <project> is current")));
    // Since #1185 freshness, ensure patches the changed files into the index rather than re-indexing.
    checks.push(check("ensure patches the index after an edit and the new symbol is found", c2 == 0 && out2.starts_with("patched") && status_of(&added) == "exact", json!([out2.trim(), status_of(&added)]), json!(["patched ...", "exact"])));
    checks.push(check("a debt marker in the file is counted", marks.contains("debt markers  1"), json!(marks.contains("debt markers  1")), json!(true)));

    // Boundary 4: a task that names a file by part of a word finds it; nonsense finds nothing.
    let pk = s.call("context", arg(json!({"task": "change how the gateway charges a payment"})))?;
    let none = s.call("context", arg(json!({"task": "zqxv wkjq"})))?;
    s.stop();
    audits.push(json!({"boundary": "file named by its words", "before": "payment_gateway.py is indexed", "action": "context task=\"change how the gateway charges a payment\"", "after": {"packet": pk, "nonsense": first_line(&none)}}));
    checks.push(check("the file is found from words of its name", pk.contains("payment_gateway.py"), json!(pk.contains("payment_gateway.py")), json!(true)));
    checks.push(check("words in no name find nothing", status_of(&none) == "not_in_index", json!(status_of(&none)), json!("not_in_index")));

    child::delete(&name)?;
    if notes_file.is_file() {
        std::fs::remove_file(&notes_file).map_err(|e| io("probe_io", "remove the probe's notes file", e, "delete it by hand"))?;
    }
    checks.push(check("probe files are removed", !db.exists() && !notes_file.exists(), json!([db.exists(), notes_file.exists()]), json!([false, false])));
    Ok(record("diagnose", checks, json!({"audits": audits, "source": "packets from the server; rows of the notes file read directly; exit codes and output of `astrolabe ensure`; files in the base store"})))
}
