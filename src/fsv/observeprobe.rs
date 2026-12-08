//! Probe: what `astrolabe observe` records and how `explain` reports it. A small Python
//! repository with a function tests reach, one no test reaches, one that raises, and a method
//! called through its parent type. The observations file is read back directly. Then the
//! observed function is moved without change (still current), changed (flagged), and observed
//! again (current, with the new result). Needs a Python 3.12+ with pytest: pass its path, or
//! set ASTROLABE_FSV_PYTHON; `python` is tried otherwise.

use super::{check, record, run_self, Scratch, Server};
use crate::base::child;
use crate::fail::{io, Fail, Res};
use crate::paths;
use serde_json::{json, Value};

const CALC: &str = "class Shape:\n    def area(self):\n        return 0\n\n\nclass Square(Shape):\n    def __init__(self, side):\n        self.side = side\n\n    def area(self):\n        return self.side * self.side\n\n\ndef total(shapes):\n    return sum(s.area() for s in shapes)\n\n\ndef scale(x, k):\n    if k < 0:\n        raise ValueError('negative factor')\n    return x * k\n\n\ndef unused(x):\n    return x\n";
const TESTS: &str = "import pytest\nfrom calc import Square, scale, total\n\n\ndef test_scale():\n    assert scale(3, 2) == 6\n\n\ndef test_scale_refuses():\n    with pytest.raises(ValueError):\n        scale(3.5, -1)\n\n\ndef test_total():\n    assert total([Square(2), Square(3)]) == 13\n";

fn rows(file: &std::path::Path) -> Vec<(String, i64, String)> {
    let Ok(con) = rusqlite::Connection::open_with_flags(file, rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY) else { return Vec::new() };
    let Ok(mut st) = con.prepare("select name, calls, examples from seen order by name") else { return Vec::new() };
    let got = st.query_map([], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?))).map(|it| it.filter_map(Result::ok).collect()).unwrap_or_default();
    got
}

pub fn run(args: &[String]) -> Res<Value> {
    let python = args.first().cloned().or_else(|| std::env::var("ASTROLABE_FSV_PYTHON").ok()).unwrap_or_else(|| "python".to_string());
    let scratch = Scratch::new("observe")?;
    scratch.write("repo/calc.py", CALC)?;
    scratch.write("repo/test_calc.py", TESTS)?;
    let repo = scratch.dir.join("repo").to_string_lossy().to_string();
    let name = format!("fsv-observe-{}", std::process::id());
    let file = paths::root()?.join("side").join(format!("{name}.observed.db"));
    let (mut checks, mut audits) = (Vec::new(), Vec::new());
    let (code, _, err) = run_self(&["index", &repo, "--name", &name], &[])?;
    if code != 0 {
        return Err(Fail::new("probe_index_failed", format!("index exited {code}: {err}"), "run `astrolabe fsv guard`"));
    }
    let observe = |checks: &mut Vec<Value>, what: &str| -> Res<String> {
        let (code, out, err) = run_self(&["observe", &name, "--python", &python, "--", "test_calc.py"], &[])?;
        checks.push(check(what, code == 0 && out.contains("pytest exit 0"), json!(format!("{} {}", out.trim(), err.trim())), json!("exit 0, pytest exit 0")));
        Ok(out)
    };
    let explain = |s: &mut Server, atom: &str| s.call("explain", json!({"project": name, "atom": atom, "detail": 1, "resend": true}));
    let seen = |pk: &str| pk.lines().filter(|l| l.trim_start().starts_with("seen")).map(|l| l.trim().to_string()).collect::<Vec<_>>();

    // 1. Observe, and read the file back by another route.
    let out = observe(&mut checks, "the tests run under the observer and a report is stored")?;
    let stored = rows(&file);
    let names: Vec<&str> = stored.iter().map(|r| r.0.as_str()).collect();
    audits.push(json!({"step": "observe", "before": "no observations file", "action": "astrolabe observe -- test_calc.py", "after": {"said": out.trim(), "rows": names}}));
    checks.push(check("the functions the tests reached are stored, the unreached one is not", names.contains(&"scale") && names.contains(&"Square.area") && names.contains(&"total") && !names.contains(&"unused") && !names.contains(&"Shape.area"), json!(names), json!("scale, Square.area, total; not unused, not Shape.area")));
    let scale_row = stored.iter().find(|r| r.0 == "scale").map(|r| r.2.clone()).unwrap_or_default();
    checks.push(check("a stored example holds the arguments and the result", scale_row.contains("\"args\":\"3, 2\"") && scale_row.contains("\"returned\":\"6\""), json!(scale_row), json!("args 3, 2 returned 6")));

    // 2. What explain says.
    let mut s = Server::start(None)?;
    let pk = explain(&mut s, "scale")?;
    audits.push(json!({"step": "explain a reached function", "action": "explain scale", "after": pk}));
    let lines = seen(&pk);
    checks.push(check("explain shows the call that returned", lines.iter().any(|l| l.contains("(3, 2 : int, int) -> 6") && l.contains("[test_scale]")), json!(lines), json!("seen  (3, 2 : int, int) -> 6  [test_scale]")));
    checks.push(check("explain shows the call that raised", lines.iter().any(|l| l.contains("(3.5, -1 : float, int) raised ValueError: negative factor")), json!(lines), json!("raised ValueError: negative factor")));
    checks.push(check("the observation is marked as current", lines.first().is_some_and(|l| l.contains("text unchanged since") && l.contains("reached by 2 tests")), json!(lines.first()), json!("text unchanged since, 2 tests")));
    let pk = explain(&mut s, "unused")?;
    checks.push(check("a function no test reached has no observation lines", seen(&pk).is_empty() && pk.contains("unused"), json!(seen(&pk)), json!([])));
    let pk = explain(&mut s, "Square.area")?;
    let lines = seen(&pk);
    audits.push(json!({"step": "a call through the parent type", "before": "total() calls s.area() on a Shape; the tests pass Square", "action": "explain Square.area", "after": pk}));
    checks.push(check("the caller that really ran the method is recorded", lines.iter().any(|l| l.starts_with("seen called from") && l.contains("calc.py:15")), json!(lines), json!("seen called from calc.py:15")));

    // 3. Moved without change: still current. Changed: flagged. Observed again: current, new result.
    scratch.write("repo/calc.py", &format!("# moved down\n\n{CALC}"))?;
    let moved = seen(&explain(&mut s, "scale")?);
    checks.push(check("text that only moved is still current", moved.first().is_some_and(|l| l.contains("text unchanged since")), json!(moved.first()), json!("text unchanged since")));
    scratch.write("repo/calc.py", &CALC.replace("return x * k", "return x * k + 1"))?;
    let changed = seen(&explain(&mut s, "scale")?);
    audits.push(json!({"step": "change the function", "before": "return x * k", "action": "return x * k + 1, then explain scale", "after": changed}));
    checks.push(check("changed text is flagged, and the old result is not presented as current", changed.first().is_some_and(|l| l.contains("THE TEXT HAS CHANGED SINCE")), json!(changed.first()), json!("THE TEXT HAS CHANGED SINCE")));
    s.stop();
    scratch.write("repo/test_calc.py", &TESTS.replace("== 6", "== 7"))?;
    observe(&mut checks, "observing again after the change succeeds")?;
    let mut s = Server::start(None)?;
    let again = seen(&explain(&mut s, "scale")?);
    s.stop();
    audits.push(json!({"step": "observe again", "action": "astrolabe observe, then explain scale", "after": again}));
    checks.push(check("after observing again the new result replaces the old", again.first().is_some_and(|l| l.contains("text unchanged since")) && again.iter().any(|l| l.contains("-> 7")) && !again.iter().any(|l| l.contains("-> 6 ")), json!(again), json!("current, -> 7, no -> 6")));

    child::delete(&name)?;
    if file.is_file() {
        std::fs::remove_file(&file).map_err(|e| io("probe_io", "remove the probe's observations file", e, "delete it by hand"))?;
    }
    checks.push(check("probe files are removed", !file.exists(), json!(file.exists()), json!(false)));
    Ok(record("observe", checks, json!({"audits": audits, "python": python, "source": "rows of the observations file read directly; packets from the server; output of `astrolabe observe`"})))
}
