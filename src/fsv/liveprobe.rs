//! Probe: what keeps the index in step with a session, and what is remembered from one.
//! The index patched before a call answers (`sync`): a function that moved and changed its
//! signature, a function added after the index, and a tree put back as it was. Memory: a moment stored in one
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

    // 1. Edit: handler moves down and takes a new argument; a new function appears. Since #1185
    // freshness the index is patched before a call answers (`sync`); the row the index holds is read
    // directly before and after, so the probe sees the index behind the file first.
    scratch.write("repo/app.py", &format!("# a new first line\n{}\n\ndef added_later(y):\n    return y * 2\n", APP.replace("def handler(x):", "def handler(x, strict=False):")))?;
    let row = || -> Res<(i64, String)> {
        let db = paths::base_store()?.join(format!("{name}.db"));
        let con = rusqlite::Connection::open_with_flags(&db, rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY).map_err(|e| crate::fail::sql("open the probe index", e))?;
        con.query_row("select start_line, coalesce(json_extract(properties, '$.signature'), '') from nodes where project = ?1 and name = 'handler'", [&name], |r| Ok((r.get(0)?, r.get(1)?)))
            .map_err(|e| crate::fail::sql("read handler", e))
    };
    let before = row()?;
    let t = std::time::Instant::now();
    let after = ask("handler")?;
    let ms = t.elapsed().as_millis();
    let new = ask("added_later")?;
    let same = ask("untouched")?;
    let row_after = row()?;
    audits.push(json!({"step": "edit, then ask", "index_row_before": before, "index_row_after": row_after, "after": {"handler": after, "added_later": new}}));
    checks.push(check("before any call the index still holds the old handler", before.0 == 5 && !before.1.contains("strict"), json!(before), json!([5, "(x)"])));
    checks.push(check("the first call answers the changed function as it is now, from a patched index", after.starts_with("status exact") && after.contains("app.py:6") && after.contains("strict=False") && after.lines().next().is_some_and(|l| l.contains('+') && l.ends_with("(clean)")), json!(after), json!("exact, app.py:6, strict=False, index <gen>+<n> (clean)")));
    checks.push(check("the index row itself was patched", row_after.0 == 6 && row_after.1.contains("strict"), json!(row_after), json!([6, "(x, strict=False)"])));
    checks.push(check("a function added after the index is found", new.starts_with("status exact") && new.contains("added_later(y)"), json!(new.lines().take(2).collect::<Vec<_>>()), json!("exact, added_later(y)")));
    checks.push(check("an unchanged file is answered as before", same.starts_with("status exact") && same.contains("untouched"), json!(same.lines().next()), json!("status exact")));
    checks.push(check("the first answer after the edit, patch included, takes seconds, not a full index", ms < 15_000, json!(ms), json!("< 15000 ms")));

    // 2. The tree goes back: what was added is gone, and handler is back where it was.
    scratch.write("repo/app.py", APP)?;
    let gone = ask("added_later")?;
    let back = ask("handler")?;
    checks.push(check("with the edit undone the added function is gone and handler is back", gone.starts_with("status not_in_index") && back.contains("app.py:5") && !back.contains("strict"), json!([gone.lines().next(), back.lines().nth(1)]), json!(["status not_in_index", "app.py:5, no strict"])));

    // 3. Memory across sessions and projects.
    let mut s = Server::start(None)?;
    let kept = s.call("record", json!({"project": name, "experience": "handler returned 3 for 2 because helper adds one.\n== what came back ==\n1 passed", "session": "one", "keys": "handler helper"}))?;
    let other = s.call("history", json!({"project": name, "recall": "handler", "session": "two"}))?;
    let own = s.call("history", json!({"project": name, "recall": "handler", "session": "one"}))?;
    let far = s.call("history", json!({"project": name2, "recall": "handler", "session": "three"}))?;
    let none = s.call("history", json!({"project": name, "recall": "zqxvwk", "session": "two"}))?;
    // 4. A whole attempt at a task: rewritten as the session goes on, given back for the same task with its verdict.
    let task = "Make handler reject negative numbers when strict is set";
    let none_yet = s.call("record", json!({"project": name, "experience": "the project's own tests failed afterwards", "kind": "verdict"}))?;
    s.call("record", json!({"project": name, "experience": "task: first account\nfiles changed: none", "session": "one", "kind": "episode", "keys": task}))?;
    s.call("record", json!({"project": name, "experience": "task: second account\nfiles changed: app.py\nthe change it made:\n+    if strict and x < 0: raise ValueError", "session": "one", "kind": "episode", "keys": task}))?;
    let tied = s.call("record", json!({"project": name, "experience": "the project's own tests failed afterwards: test_handler_zero", "kind": "verdict"}))?;
    let again = s.call("history", json!({"project": name, "task": format!("{task}."), "session": "two"}))?;
    let mine = s.call("history", json!({"project": name, "task": task, "session": "one"}))?;
    let unlike = s.call("history", json!({"project": name, "task": "Rename the configuration loader and document every option", "session": "two"}))?;
    // A verdict's failing statements are gathered as cases; `astrolabe verdict` runs a command as the outside judge.
    s.call("record", json!({"project": name, "experience": "tests failed: FAILED t.py::test_h | the failure as the test run printed it: > assert handler(-1, strict=True) == 0 | E assert 1 == 0 | t.py:9: AssertionError", "kind": "verdict"}))?;
    let cased = s.call("history", json!({"project": name, "task": task, "session": "two"}))?;
    checks.push(check("statements a verdict showed failing are listed as cases a change must hold for", cased.contains("cases verdicts have named so far (1)") && cased.contains("case  assert handler(-1, strict=True) == 0   (then: assert 1 == 0)"), json!(cased.lines().skip(1).take(2).collect::<Vec<_>>()), json!("1 case, the statement and what it compared")));
    let me_exe = std::env::current_exe().map(|p| p.to_string_lossy().to_string()).unwrap_or_default();
    let (vc, vsaid, _) = run_self(&["verdict", &repo, "--", &me_exe, "no-such-command"], &[])?;
    let (_, vpass, _) = run_self(&["verdict", &repo, "--", &me_exe, "version"], &[])?;
    let after_cli = s.call("history", json!({"project": name, "task": task, "session": "two"}))?;
    checks.push(check("a command run as the outside judge is kept with the attempt, failing or passing", vc == 0 && vsaid.contains(": fail; kept with the newest attempt") && vpass.contains(": pass; kept with the newest attempt") && after_cli.contains("run after the session ended, failed") && after_cli.contains("run after the session ended, passed"), json!([vsaid.lines().next(), vpass.lines().next()]), json!("fail and pass, each kept with the newest attempt")));
    // An account longer than the budget is cut, never dropped.
    let long: String = (0..90).map(|i| format!("+    line {i} of a long change, long enough to fill the budget of the answer
")).collect();
    s.call("record", json!({"project": name, "experience": format!("task: third account
the change it made:
{long}"), "session": "four", "kind": "episode", "keys": task}))?;
    let cut = s.call("history", json!({"project": name, "task": task, "session": "two", "budget_tokens": 600}))?;
    checks.push(check("an account longer than the budget is given cut, not dropped", cut.starts_with("status exact") && cut.contains("third account") && cut.contains("cut for the budget") && !cut.contains("line 89 of"), json!(cut.lines().take(2).collect::<Vec<_>>()), json!("exact, third account, cut for the budget")));
    let named_only = s.call("history", json!({"project": name, "recall": "strict", "session": "two"}))?;
    audits.push(json!({"step": "an attempt and its verdict", "action": "record an account twice in one session, then a verdict; ask from another session for the same task", "after": {"verdict_before_any_attempt": none_yet, "tied": tied, "same_task": again, "another_task": unlike}}));
    checks.push(check("a verdict with no attempt to tie it to is refused", none_yet.starts_with("status not_in_index"), json!(none_yet.lines().next()), json!("status not_in_index")));
    checks.push(check("the same task gets the newest account of the earlier attempt, once", again.matches("attempt  ").count() == 1 && again.contains("second account") && !again.contains("first account") && again.contains("x < 0"), json!(again), json!("one attempt, the second account, with its change")));
    checks.push(check("the verdict from outside comes with it", tied.contains("verdict kept") && again.contains("verdict from outside the session  the project's own tests failed afterwards: test_handler_zero"), json!(again.lines().nth(2)), json!("verdict from outside the session ...")));
    checks.push(check("the session that made the attempt is not handed it", mine.starts_with("status not_in_index"), json!(mine.lines().next()), json!("status not_in_index")));
    checks.push(check("a different task gets no attempt", unlike.starts_with("status not_in_index"), json!(unlike.lines().next()), json!("status not_in_index")));
    checks.push(check("attempts are not mixed into recall by name", !named_only.contains("second account"), json!(named_only.lines().next()), json!("no attempt text")));

    // 5. A verification record is remembered and found by the probe's name from any project.
    let rec = scratch.write("kept/sample-fsv.json", &json!({"probe": "zzprobe", "version": "0", "checks": [{"check": "the widget count is exact", "verdict": "missed", "measured": 3, "threshold": 4}, {"check": "it starts", "verdict": "met", "measured": 1, "threshold": 1}]}).to_string())?;
    let rec_path = rec.to_string_lossy().to_string();
    let (c1, said1, _) = run_self(&["fsv", "remember", &rec_path], &[])?;
    let (_, _, _) = run_self(&["fsv", "remember", &rec_path], &[])?;
    // 5. The track record: attempts that ended in one state, each judged from outside; the next attempt in that state is told the count.
    let own_state = "done, only checks it wrote itself passed";
    let judged = || -> (i64, i64) {
        rusqlite::Connection::open(paths::root().unwrap().join("side").join("track.db")).ok()
            .and_then(|c| c.query_row("select count(*), coalesce(sum(outcome), 0) from attempts where state = ?1 and outcome is not null", rusqlite::params![own_state], |r| Ok((r.get(0)?, r.get(1)?))).ok())
            .unwrap_or((0, 0))
    };
    let (n0, yes0) = judged();
    let account = |state: &str| format!("task: track
state: {state}
files changed: app.py
its own checks, newest run of each: `python check_it.py` passed [a check the session wrote itself]");
    let done = "the session finished and reported its work as done";
    for k in 0..10 {
        s.call("record", json!({"project": name, "experience": account(done), "session": format!("track-{k}"), "kind": "episode", "keys": format!("track record probe task number {k}")}))?;
        s.call("record", json!({"project": name, "experience": if k % 5 == 0 { "the project's own tests passed afterwards" } else { "the project's own tests failed afterwards: FAILED t.py::test_x" }, "kind": "verdict"}))?;
    }
    let open_still = s.call("record", json!({"project": name, "experience": account("the session was still working when this was last written (it may have been stopped)"), "session": "track-next", "kind": "episode", "keys": "track record probe task next"}))?;
    let (n1, yes1) = judged();
    // Sent back once while only its own checks had passed; afterwards a check it did not write passes.
    let asked = s.call("record", json!({"project": name, "experience": "nothing it did not write had said yes", "session": "track-next", "kind": "ask"}))?;
    s.call("record", json!({"project": name, "experience": account(done).replace("[a check the session wrote itself]", "[a check the session did not write]"), "session": "track-next", "kind": "episode", "keys": "track record probe task next"}))?;
    let (tc, tsaid, _) = run_self(&["track"], &[])?;
    let ask_row = tsaid.lines().find(|l| l.starts_with("nothing it did not write had said yes |")).unwrap_or("").to_string();
    let cells: Vec<i64> = ask_row.split(" | ").skip(1).filter_map(|c| c.trim().parse().ok()).collect();
    checks.push(check("a sending-back is kept with what followed it", asked.contains("kept in the track record") && cells.len() == 4 && cells[0] >= 1 && cells[1] >= 1, json!(ask_row), json!("the kind | times >= 1 | changed afterwards >= 1 | judged | judged right")));
    let want = format!("Recorded here: of {} earlier attempts that ended as this one stands ({own_state}), a judge the attempt did not write agreed afterwards with {}.", n0 + 10, yes0 + 2);
    audits.push(json!({"step": "the track record", "action": "ten attempts end done with only their own checks passing; two are judged right and eight wrong from outside; another, still open, keeps its account", "before": {"judged": n0, "right": yes0}, "after": {"judged": n1, "right": yes1, "said": open_still, "report": tsaid}}));
    checks.push(check("an attempt is told how attempts that ended as it stands were judged from outside", (n1, yes1) == (n0 + 10, yes0 + 2) && open_still.contains(&want), json!(open_still.lines().nth(2)), json!(want)));
    checks.push(check("the layer's forecasts are scored beside the attempt's own claim", tc == 0 && tsaid.contains("Brier score, lower is better: the layer") && tsaid.contains(own_state) && tsaid.contains("bits the end state carries about the outside verdict") && tsaid.contains("UNDERPOWERED"), json!(tsaid.lines().rev().take(2).collect::<Vec<_>>()), json!("a table by state and three Brier scores")));
    // 6. Readings: what the harness observed is kept per reading and measured against the verdict.
    // Sixty attempts end the same way; one reading follows the verdict (nine in ten), one does not.
    let with = |k: usize| format!("{}\nreadings: planted-probe={} noise-probe={}", account(done).replace("[a check the session wrote itself]", "[a check the session did not write]"), k % 2, (k / 2) % 2);
    for k in 0..60usize {
        s.call("record", json!({"project": name, "experience": with(k), "session": format!("rd-{k}"), "kind": "episode", "keys": format!("readings probe task number {k}")}))?;
        let right = (k % 2 == 1) != (k % 10 == 4);
        s.call("record", json!({"project": name, "experience": if right { "the project's own tests passed afterwards" } else { "the project's own tests failed afterwards: FAILED t.py::test_y" }, "kind": "verdict"}))?;
    }
    let fed = s.call("record", json!({"project": name, "experience": with(1).replace(done, "the session was still working when this was last written (it may have been stopped)"), "session": "rd-next", "kind": "episode", "keys": "readings probe task next"}))?;
    let (_, rsaid, _) = run_self(&["track"], &[])?;
    let row = |start: &str| rsaid.lines().find(|l| l.trim_start().starts_with(start)).unwrap_or("").to_string();
    let (planted, noise) = (row("planted-probe |"), row("noise-probe |"));
    let ctl: Vec<String> = rsaid.lines().filter(|l| l.trim_start().starts_with("control, ")).map(str::to_string).collect();
    audits.push(json!({"step": "readings", "action": "sixty judged attempts carry two readings: one follows the verdict nine times in ten, one does not follow it; a further attempt, still open, has the first reading at 1", "after": {"planted": planted, "noise": noise, "controls": ctl, "said": fed}}));
    checks.push(check("a reading that follows the verdict is admitted and fed to the attempt", planted.contains("| ADMITTED | fed to the attempt") && fed.contains("also stood as this one does on `planted probe` (1), and the judge agreed with"), json!([planted, fed.lines().nth(2)]), json!("ADMITTED, and the next attempt is told the count at its level")));
    checks.push(check("a reading that does not follow the verdict is not fed", !noise.is_empty() && !noise.contains("fed to the attempt") && !noise.contains("| ADMITTED"), json!(noise), json!("not admitted")));
    checks.push(check("the three controls pass through the same measurement", ctl.len() == 3 && ctl.iter().all(|l| l.ends_with("| passed")) && ctl[0].contains("+0.000 [+0.000, +0.000]"), json!(ctl), json!("a copy adds exactly nothing; a coin is not admitted; the planted verdict is admitted")));
    let seen = s.call("history", json!({"project": name2, "recall": "zzprobe widget", "session": "x"}))?;
    checks.push(check("a kept verification record is remembered, once, with what was missed", c1 == 0 && said1.contains("remembered 1") && seen.matches("met before").count() == 1 && seen.contains("1 of 2 checks met") && seen.contains("missed: the widget count is exact"), json!([said1.trim(), seen]), json!("remembered 1; one row; 1 of 2 checks met; the missed check")));
    s.stop();
    audits.push(json!({"step": "remember and recall", "action": "record experience in session one; recall from sessions two, one, and another project", "after": {"kept": kept, "other_session": other, "same_session": own, "other_project": far}}));
    checks.push(check("a moment is found from another session by a name it holds", other.contains("met before") && other.contains("because helper adds one"), json!(other), json!("met before ... because helper adds one")));
    // Other projects' sessions may hold the same word in the shared memory; what must not come back is this session's own moment.
    checks.push(check("it is not handed back to the session that lived it", !own.contains("because helper adds one"), json!(own.lines().next()), json!("the session's own moment is not in the answer")));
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
        let _ = con.execute("delete from moments where session = 'sample-fsv.json'", []);
    }
    if let Ok(con) = rusqlite::Connection::open(side.join("track.db")) {
        let _ = con.execute("delete from attempts where project = ?1 or project = ?2", rusqlite::params![name, name2]);
        let _ = con.execute("delete from asks where project = ?1 or project = ?2", rusqlite::params![name, name2]);
        let _ = con.execute("delete from readings where project = ?1 or project = ?2", rusqlite::params![name, name2]);
    }
    if let Ok(con) = rusqlite::Connection::open(side.join("astrolabe-fsv.memory.db")) {
        let _ = con.execute("delete from moments where session = 'sample-fsv.json'", []);
    }
    checks.push(check("probe projects are removed", !crate::base::project_names()?.iter().any(|n| n.starts_with(&format!("fsv-live-{me}")) || n.starts_with(&format!("fsv-live2-{me}"))), json!(true), json!(true)));
    Ok(record("live", checks, json!({"audits": audits, "overlay_ms": ms, "source": "packets from the server; output and timing of `astrolabe live`; the list of projects in the base store"})))
}
