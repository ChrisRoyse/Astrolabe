//! Probe: the ledger of checks. Runs of a linter, a compiler, a type checker and a test runner
//! are handed to `record` as they would be seen in a terminal; the ledger file is read back
//! directly. Covered: what counts as a check and what does not, the shapes of output that are
//! read, a finding that only moved, what is new and what is gone since the run before, a check
//! that passes again, the same command typed from another directory, and the CI files.

use super::{check, record, run_self, Scratch, Server};
use crate::base::child;
use crate::fail::{io, Fail, Res};
use crate::paths;
use serde_json::{json, Value};

fn rows(file: &std::path::Path) -> Vec<(String, String, i64, String)> {
    let Ok(con) = rusqlite::Connection::open_with_flags(file, rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY) else { return Vec::new() };
    let Ok(mut st) = con.prepare("select kind, command, pass, findings from runs order by id") else { return Vec::new() };
    let got = st.query_map([], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?))).map(|it| it.filter_map(Result::ok).collect()).unwrap_or_default();
    got
}

pub fn run() -> Res<Value> {
    let scratch = Scratch::new("checks")?;
    scratch.write("repo/app.py", "import os\n\n\ndef handler(x):\n    return x + 1\n")?;
    scratch.write("repo/util.py", "def same(a):\n    return a == None\n")?;
    scratch.write("repo/.github/workflows/ci.yml", "name: ci\non: [push]\njobs:\n  test:\n    runs-on: ubuntu-latest\n    steps:\n      - uses: actions/checkout@v4\n      - run: pip install pytest ruff\n      - run: ruff check .\n      - name: tests\n        run: |\n          python -m pytest -q\n")?;
    let repo = scratch.dir.join("repo").to_string_lossy().replace('\\', "/");
    let name = format!("fsv-checks-{}", std::process::id());
    let file = paths::root()?.join("side").join(format!("{name}.checks.db"));
    let (mut checks, mut audits) = (Vec::new(), Vec::new());
    let (code, _, err) = run_self(&["index", &repo, "--name", &name], &[])?;
    if code != 0 {
        return Err(Fail::new("probe_index_failed", format!("index exited {code}: {err}"), "run `astrolabe fsv guard`"));
    }
    let mut s = Server::start(None)?;
    let say = |s: &mut Server, command: &str, output: &str, exit: i64| s.call("record", json!({"project": name, "command": command, "output": output, "exit": exit}));

    // 1. A linter fails for the first time.
    let pk = say(&mut s, "ruff check .", "app.py:1:8: F401 `os` imported but unused\nutil.py:2:14: E711 comparison to None\nFound 2 errors.", 1)?;
    let stored = rows(&file);
    audits.push(json!({"step": "first failing run", "before": "no ledger", "action": "record command=`ruff check .` exit=1 with two findings", "after": {"packet": pk, "rows": stored.len()}}));
    checks.push(check("the run is stored as a failing lint check with two findings", stored.len() == 1 && stored[0].0 == "lint" && stored[0].2 == 0 && stored[0].3.matches("\"what\"").count() == 2, json!(stored), json!("one row: lint, pass 0, 2 findings")));
    checks.push(check("a first run is said to be the first", pk.contains("first run of this command"), json!(pk.lines().nth(2)), json!("first run of this command recorded here")));
    let d = s.call("diagnose", json!({"project": name, "files": ["app.py"]}))?;
    checks.push(check("the file's finding is reported against the file", d.contains("recorded lint check FAIL") && d.contains("app.py:1  F401") && !d.contains("E711"), json!(d), json!("app.py:1 F401, not util.py's E711")));

    // 2. The same command from another directory; one finding moved, one is new, one is gone.
    let pk = say(&mut s, &format!("cd {repo} && ruff check . 2>&1 | tail -20"), "app.py:2:8: F401 `os` imported but unused\napp.py:9:1: E501 line too long\nFound 2 errors.", 1)?;
    audits.push(json!({"step": "second run", "before": "F401 at app.py:1, E711 at util.py:2", "action": "the same check typed with a cd and a pipe: F401 now at line 2, E501 new, E711 gone", "after": pk}));
    checks.push(check("the command is recognised as the same check", !pk.contains("first run") && rows(&file).iter().all(|r| r.1 == "ruff check ."), json!(rows(&file).iter().map(|r| r.1.clone()).collect::<Vec<_>>()), json!("ruff check . twice")));
    checks.push(check("new, gone and still-there are counted; a finding that moved is not new", pk.contains("1 new, 1 gone, 1 still there") && pk.contains("new  app.py:9  E501") && !pk.contains("new  app.py:2"), json!(pk), json!("1 new (E501), 1 gone, 1 still there")));

    // 3. It passes: nothing stays recorded against the file.
    let pk = say(&mut s, "ruff check .", "All checks passed!", 0)?;
    let d = s.call("diagnose", json!({"project": name, "files": ["app.py"], "resend": true}))?;
    audits.push(json!({"step": "the check passes", "action": "record exit=0, then diagnose app.py", "after": {"packet": pk, "diagnose": d}}));
    checks.push(check("a passing run clears the file", pk.contains("check lint pass") && pk.contains("2 gone") && !d.contains("check FAIL"), json!([pk, d]), json!("pass, 2 gone, no FAIL line")));

    // 4. Commands that only mention a tool are not checks.
    let before = rows(&file).len();
    let a = say(&mut s, "pip install pytest mypy", "Successfully installed", 0)?;
    let b = say(&mut s, "cat mypy.ini && grep -n pytest setup.cfg", "[mypy]", 0)?;
    checks.push(check("mentioning a tool is not running it", a.contains("not a check") && b.contains("not a check") && rows(&file).len() == before, json!([a.lines().nth(1), b.lines().nth(1), rows(&file).len()]), json!("not a check twice, no new rows")));

    // 5. Other shapes of output: rustc, tsc, pytest.
    let rustc = say(&mut s, "cargo build", "error[E0308]: mismatched types\n  --> src/main.rs:12:5\n   |\nerror: could not compile `x`", 101)?;
    let tsc = say(&mut s, "npx tsc --noEmit", "src/a.ts(7,3): error TS2322: Type 'string' is not assignable to type 'number'.", 2)?;
    let py = say(&mut s, "PYTHONPATH=. \"C:/venv/Scripts/python.exe\" -m pytest -q test_app.py", "FAILED test_app.py::test_handler - assert 3 == 2\n1 failed in 0.1s", 1)?;
    let stored = rows(&file);
    let of = |cmd: &str| stored.iter().rev().find(|r| r.1.contains(cmd)).map(|r| (r.0.clone(), r.3.clone())).unwrap_or_default();
    audits.push(json!({"step": "three other tools", "after": {"cargo": rustc, "tsc": tsc, "pytest": py}}));
    checks.push(check("a compiler error is read with its place", of("cargo build").0 == "build" && of("cargo build").1.contains("\"file\":\"src/main.rs\"") && of("cargo build").1.contains("\"line\":12") && of("cargo build").1.contains("E0308"), json!(of("cargo build")), json!("build, src/main.rs:12, E0308")));
    checks.push(check("a type error is read with its place", of("tsc").0 == "types" && of("tsc").1.contains("\"file\":\"src/a.ts\"") && of("tsc").1.contains("\"line\":7"), json!(of("tsc")), json!("types, src/a.ts:7")));
    checks.push(check("a failed test is read by its id, behind an interpreter path", of("pytest").0 == "test" && of("pytest").1.contains("test failed: test_app.py::test_handler"), json!(of("pytest")), json!("test, test_app.py::test_handler")));

    // 5b. A failure, the change that closed it, and the same failure met again.
    let git = |args: &[&str]| std::process::Command::new("git").arg("-C").arg(&repo).args(args).output().map(|o| o.status.success()).unwrap_or(false);
    let committed = git(&["init", "-q"]) && git(&["add", "-A"]) && git(&["-c", "user.name=fsv", "-c", "user.email=fsv@example.invalid", "commit", "-q", "-m", "start"]);
    let first = say(&mut s, "mypy util.py", "util.py:2: error: Non-overlapping equality check (left operand type: \"int\", right operand type: \"None\")  [comparison-overlap]", 1)?;
    scratch.write("repo/util.py", "def same(a):\n    return a is None\n")?;
    let fixed = say(&mut s, "mypy util.py", "Success: no issues found in 1 source file", 0)?;
    let again = say(&mut s, "mypy other.py", "other.py:9: error: Non-overlapping equality check (left operand type: \"str\", right operand type: \"None\")  [comparison-overlap]", 1)?;
    audits.push(json!({"step": "a failure closed, then met again elsewhere", "before": "util.py: return a == None; committed", "action": "mypy fails; util.py changed to `a is None`; mypy passes; the same error is reported in other.py", "after": {"first": first, "fixed": fixed, "again": again}}));
    checks.push(check("a first failure has nothing to recall", committed && !first.contains("closed here before"), json!([committed, first.contains("closed here before")]), json!([true, false])));
    checks.push(check("the same kind of failure in another file is answered with the change that closed it", again.contains("closed here before") && again.contains("util.py: ") && again.contains("+    return a is None"), json!(again), json!("closed here before ... util.py: +    return a is None")));

    // 6. Repository view: newest result of each check, and what CI runs.
    let d = s.call("diagnose", json!({"project": name}))?;
    s.stop();
    audits.push(json!({"step": "repository view", "before": "ci.yml runs pip install, ruff check ., python -m pytest -q", "action": "diagnose", "after": d}));
    let ci: Vec<&str> = d.lines().skip_while(|l| !l.starts_with("checks the CI files run")).skip(1).take_while(|l| l.starts_with("  ")).collect();
    checks.push(check("the newest result of each check is listed", d.contains("lint pass") && d.contains("build FAIL") && d.contains("test FAIL"), json!(d.lines().filter(|l| l.contains(" pass ") || l.contains(" FAIL ")).collect::<Vec<_>>()), json!("lint pass, build FAIL, test FAIL")));
    checks.push(check("the CI files' checks are listed, the install step is not", ci.len() == 2 && ci.iter().any(|l| l.contains("`ruff check .`") && !l.contains("not run here yet")) && ci.iter().any(|l| l.contains("python -m pytest -q")) && !d.contains("pip install"), json!(ci), json!("ruff check . (run here) and python -m pytest -q")));

    child::delete(&name)?;
    if file.is_file() {
        std::fs::remove_file(&file).map_err(|e| io("probe_io", "remove the probe's ledger", e, "delete it by hand"))?;
    }
    checks.push(check("probe files are removed", !file.exists(), json!(file.exists()), json!(false)));
    Ok(record("checks", checks, json!({"audits": audits, "source": "rows of the ledger file read directly; packets from the server"})))
}
