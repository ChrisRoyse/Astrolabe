//! The track record: what the layer predicted about each attempt, and what a judge the attempt
//! did not write said afterwards. An attempt ends in a state that can be read off its account
//! (it reported done, and what had said yes to it: only checks it wrote itself, a check it did
//! not write, nothing, or a check still failing). Each time an account is kept, the layer
//! forecasts the outside verdict from how earlier attempts in the same state were judged; when
//! the verdict arrives the forecast is scored. The table holds no task and no code, so it is
//! kept when a project's memory is wiped, and what it says is a count of what happened.
//!
//! The layer is right to the degree its forecasts are: `report` scores them in the order they
//! were made (each from the rows before it only) beside the attempt's own claim and a coin.

use crate::fail::{Fail, Res};
use crate::paths;
use rusqlite::{params, Connection};

fn e(what: &str, err: rusqlite::Error) -> Fail {
    Fail::new("track_failed", format!("{what}: {err}"), "check the cache root is writable")
}

fn open() -> Res<Connection> {
    let dir = paths::root()?.join("side");
    std::fs::create_dir_all(&dir).map_err(|err| crate::fail::io("cache_unwritable", "create the sidecar folder", err, "check ASTROLABE_HOME"))?;
    let con = Connection::open(dir.join("track.db")).map_err(|err| e("open", err))?;
    con.execute_batch("create table if not exists attempts(session text not null, project text not null, state text not null, forecast real not null, seen integer not null, outcome integer, at integer not null, primary key(session, project));")
        .map_err(|err| e("create", err))?;
    // Where the attempt would stand if it stopped now, and what the harness sent it back with.
    let _ = con.execute("alter table attempts add column standing text not null default ''", []);
    con.execute_batch("create table if not exists asks(session text not null, project text not null, kind text not null, standing text not null, at integer not null);").map_err(|err| e("create", err))?;
    con.execute_batch(crate::readings::TABLE).map_err(|err| e("create", err))?;
    Ok(con)
}

/// The state an attempt is in, read from its account (the lines `episode.ts` writes).
pub fn state(account: &str) -> &'static str {
    if !account.contains("state: the session finished and reported its work as done") {
        return "unfinished";
    }
    state_if_done(account)
}

/// The state the attempt would end in if it stopped now.
fn state_if_done(account: &str) -> &'static str {
    let checks = account.lines().find(|l| l.starts_with("its own checks, newest run of each:")).unwrap_or("");
    let outside = checks.contains("passed [a check the session did not write]") || checks.contains("passed [run by the harness");
    if checks.contains("` failed") {
        "done, a check still failing"
    } else if outside {
        "done, a check it did not write passed"
    } else if checks.contains("passed [a check the session wrote itself] (it fails on the code as it was before the change)") {
        "done, its own check fails before the change and passes after"
    } else if checks.contains("passed [a check the session wrote itself]") {
        "done, only checks it wrote itself passed"
    } else {
        "done, no check passed"
    }
}

/// (judged, judged right) among attempts that ended in this state, other than `not_session`.
fn counts(con: &Connection, state: &str, not_session: &str) -> (i64, i64) {
    con.query_row("select count(*), coalesce(sum(outcome), 0) from attempts where state = ?1 and outcome is not null and session <> ?2", params![state, not_session], |r| Ok((r.get(0)?, r.get(1)?))).unwrap_or((0, 0))
}

/// Keeps the attempt's state with the forecast for it; returns the record as one sentence, or
/// nothing when fewer than `MIN` attempts in that state have been judged.
pub fn note(project: &str, session: &str, account: &str) -> Res<String> {
    if session.is_empty() {
        return Ok(String::new());
    }
    let con = open()?;
    let s = state(account);
    let (n, yes) = counts(&con, s, session);
    let forecast = (yes as f64 + 1.0) / (n as f64 + 2.0);
    let at = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map(|d| d.as_secs() as i64).unwrap_or(0);
    con.execute(
        "insert into attempts(session, project, state, forecast, seen, at) values (?1,?2,?3,?4,?5,?6) on conflict(session, project) do update set state = ?3, forecast = ?4, seen = ?5, at = ?6 where outcome is null",
        params![session, project, s, forecast, n, at],
    )
    .map_err(|err| e("note", err))?;
    // Said while the attempt is still open: what the record holds for stopping as it stands.
    let now = state_if_done(account);
    con.execute("update attempts set standing = ?1 where session = ?2 and project = ?3", params![now, session, project]).map_err(|err| e("note", err))?;
    // What the harness observed about the attempt, each kept as its own reading.
    crate::readings::store(&con, project, session, &crate::readings::parse(account));
    let (n, yes) = counts(&con, now, session);
    let said = sentence(now, n, yes);
    Ok(if said.is_empty() { said } else { format!("{said}{}", crate::readings::sentence(&con, project, session, now)) })
}

/// Fewest judged attempts in a state before its count is said to an attempt. A count is a
/// fact at any size; below this it is too few to be worth a line of the attempt's context.
const MIN: i64 = 10;
/// The floors of the owner's measurement contract ("Bits of Grounded Information"): a reading
/// is admitted when the lower end of its interval is at least 0.05 bits about a grounded
/// outcome, on at least 50 judged cases, against an outcome whose entropy is at least 0.30
/// bits. They are constants; they are not tuned toward a result.
const FLOOR_BITS: f64 = 0.05;
const FLOOR_CASES: usize = 50;
const FLOOR_ENTROPY: f64 = 0.30;

fn hb(p: f64) -> f64 {
    if p <= 0.0 || p >= 1.0 { 0.0 } else { -(p * p.log2() + (1.0 - p) * (1.0 - p).log2()) }
}

/// How many bits the state an attempt ends in carries about the outside verdict, measured the
/// way that cannot flatter itself: each attempt is forecast from the attempts judged before it
/// only (so every forecast is held out), once from its state and once from nothing but the
/// overall rate so far, and the gain in log score is averaged. By the Barber-Agakov bound the
/// mean gain is a lower estimate of I(state; verdict). The verdict of the measurement is one of
/// three: admitted, not admitted, or underpowered (which says nothing for or against).
fn bits_report(scored: &[(String, f64, i64)]) -> String {
    let n = scored.len();
    let yes = scored.iter().filter(|r| r.2 == 1).count();
    let h = hb(yes as f64 / n as f64);
    let mut by_state: std::collections::HashMap<&str, (f64, f64)> = std::collections::HashMap::new();
    let (mut all_n, mut all_yes) = (0.0f64, 0.0f64);
    let mut gains: Vec<f64> = Vec::new();
    let mut surprises: Vec<String> = Vec::new();
    for (k, (state, _, outcome)) in scored.iter().enumerate() {
        let (sn, sy) = by_state.get(state.as_str()).copied().unwrap_or((0.0, 0.0));
        let q = (sy + 1.0) / (sn + 2.0);
        let base = (all_yes + 1.0) / (all_n + 2.0);
        let y = *outcome == 1;
        let (pq, pb) = if y { (q, base) } else { (1.0 - q, 1.0 - base) };
        gains.push(pq.log2() - pb.log2());
        // A surprise: the record was fairly sure (at least 5 earlier cases) and wrong.
        if sn >= 5.0 && ((q >= 0.7 && !y) || (q <= 0.3 && y)) {
            surprises.push(format!("attempt {} ({state}): forecast {q:.2}, judged {}", k + 1, if y { "right" } else { "wrong" }));
        }
        let e = by_state.entry(state.as_str()).or_insert((0.0, 0.0));
        e.0 += 1.0;
        e.1 += f64::from(y);
        all_n += 1.0;
        all_yes += f64::from(y);
    }
    let mean = gains.iter().sum::<f64>() / n as f64;
    let sd = if n > 1 { (gains.iter().map(|g| (g - mean).powi(2)).sum::<f64>() / (n as f64 - 1.0)).sqrt() } else { 0.0 };
    let half = 1.96 * sd / (n as f64).sqrt();
    let (lo, hi) = (mean - half, mean + half);
    let verdict = if n < FLOOR_CASES {
        format!("UNDERPOWERED: {n} judged attempts, the floor is {FLOOR_CASES}; this says nothing for or against the reading")
    } else if h < FLOOR_ENTROPY {
        format!("DEGENERATE TARGET: the verdicts hold {h:.2} bits, under the {FLOOR_ENTROPY:.2} floor; almost every attempt was judged the same way")
    } else if lo >= FLOOR_BITS {
        "ADMITTED: the state an attempt ends in is a reading of whether it is right".to_string()
    } else if hi < FLOOR_BITS {
        "NOT ADMITTED: the state an attempt ends in does not say whether it is right".to_string()
    } else {
        "UNDERPOWERED: the interval spans the floor".to_string()
    };
    let mut out = format!(
        "bits the end state carries about the outside verdict (held-out log-score gain over the overall rate): {mean:.3} [{lo:.3}, {hi:.3}] of {h:.3} the verdicts hold; floor {FLOOR_BITS}\n  {verdict}\n"
    );
    for s in surprises.iter().rev().take(5) {
        out.push_str(&format!("  surprise  {s}\n"));
    }
    out
}

fn sentence(state: &str, n: i64, yes: i64) -> String {
    if n < MIN {
        return String::new();
    }
    format!("Recorded here: of {n} earlier attempts that ended as this one stands ({state}), a judge the attempt did not write agreed afterwards with {yes}.")
}

/// A verdict from outside on a session's attempt: scores the forecast made for it. A verdict
/// that says neither is left out.
pub fn settle(project: &str, session: &str, verdict: &str) -> Res<()> {
    let low = verdict.to_lowercase();
    let no = low.contains("fail") || low.contains("not solved") || low.contains("rejected");
    let yes = !no && (low.contains("pass") || low.contains("solved") || low.contains("accepted"));
    if !no && !yes {
        return Ok(());
    }
    open()?.execute("update attempts set outcome = ?1 where session = ?2 and project = ?3", params![i64::from(yes), session, project]).map_err(|err| e("settle", err))?;
    Ok(())
}

/// The harness sent the attempt back, with these kinds of "no" (comma list). Kept with where
/// the attempt stood, so the report can say whether anything changed after each kind.
pub fn ask(project: &str, session: &str, kinds: &str) -> Res<usize> {
    let con = open()?;
    let standing: String = con.query_row("select standing from attempts where session = ?1 and project = ?2", params![session, project], |r| r.get(0)).unwrap_or_default();
    let at = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map(|d| d.as_secs() as i64).unwrap_or(0);
    let mut n = 0;
    for kind in kinds.split(',').map(str::trim).filter(|k| !k.is_empty()) {
        n += con.execute("insert into asks(session, project, kind, standing, at) values (?1,?2,?3,?4,?5)", params![session, project, kind, standing, at]).map_err(|err| e("ask", err))?;
    }
    Ok(n)
}

/// What each kind of sending-back was followed by: the layer's record of its own "no".
fn asks_report(con: &Connection) -> Res<String> {
    let mut st = con
        .prepare("select k.kind, count(*), sum(a.standing <> k.standing), sum(a.outcome is not null), coalesce(sum(a.outcome), 0) from asks k join attempts a on a.session = k.session and a.project = k.project group by k.kind order by count(*) desc")
        .map_err(|err| e("report", err))?;
    let rows: Vec<(String, i64, i64, i64, i64)> = st.query_map([], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?, r.get(4)?))).map_err(|err| e("report", err))?.filter_map(Result::ok).collect();
    if rows.is_empty() {
        return Ok(String::new());
    }
    let mut out = String::from("what the harness sent an attempt back with | times | where the attempt stood changed afterwards | judged | judged right\n");
    for (kind, n, moved, judged, yes) in rows {
        out.push_str(&format!("{kind} | {n} | {moved} | {judged} | {yes}\n"));
    }
    Ok(out)
}

/// The table, and how well the forecasts did: `astrolabe track`.
pub fn report() -> Res<String> {
    let con = open()?;
    let mut out = String::from("state at the end of the attempt | judged | judged right | forecast for the next\n");
    let mut st = con.prepare("select state, count(*), coalesce(sum(outcome), 0) from attempts where outcome is not null group by state order by count(*) desc").map_err(|err| e("report", err))?;
    let rows: Vec<(String, i64, i64)> = st.query_map([], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?))).map_err(|err| e("report", err))?.filter_map(Result::ok).collect();
    for (s, n, yes) in &rows {
        out.push_str(&format!("{s} | {n} | {yes} | {:.2}\n", (*yes as f64 + 1.0) / (*n as f64 + 2.0)));
    }
    let mut st = con.prepare("select state, forecast, outcome from attempts where outcome is not null order by at, rowid").map_err(|err| e("report", err))?;
    let scored: Vec<(String, f64, i64)> = st.query_map([], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?))).map_err(|err| e("report", err))?.filter_map(Result::ok).collect();
    let waiting: i64 = con.query_row("select count(*) from attempts where outcome is null", [], |r| r.get(0)).unwrap_or(0);
    if scored.is_empty() {
        out.push_str(&format!("no attempt has been judged from outside yet ({waiting} waiting for a verdict)\n"));
        return Ok(out);
    }
    let n = scored.len() as f64;
    let brier = |f: &dyn Fn(&(String, f64, i64)) -> f64| scored.iter().map(|r| (f(r) - r.2 as f64).powi(2)).sum::<f64>() / n;
    let layer = brier(&|r| r.1);
    let claim = brier(&|r| if r.0 == "unfinished" { 0.0 } else { 1.0 });
    out.push_str(&format!(
        "{} forecasts scored, each made from the attempts judged before it ({waiting} more waiting for a verdict)\nBrier score, lower is better: the layer {layer:.3} | the attempt's own claim (done means right) {claim:.3} | a coin 0.250\n",
        scored.len()
    ));
    let half = scored.len() / 2;
    if half >= 5 {
        let part = |rows: &[(String, f64, i64)]| rows.iter().map(|r| (r.1 - r.2 as f64).powi(2)).sum::<f64>() / rows.len() as f64;
        out.push_str(&format!("the layer's score, first half then second half: {:.3} then {:.3}\n", part(&scored[..half]), part(&scored[half..])));
    }
    out.push_str(&bits_report(&scored));
    out.push_str(&crate::readings::report(&con));
    out.push_str(&asks_report(&con)?);
    Ok(out)
}
