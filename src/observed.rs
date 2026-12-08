//! What the code was seen to do while the repository's tests ran: which tests reached a
//! function, which lines really called it, and a few calls with their arguments and what came
//! back. Written by an observer run (`astrolabe observe`), kept in its own file per project so
//! re-indexing never loses it. Every row carries a hash of the function's text as it was when
//! observed; a reader is told whether the text is still the same.

use crate::base::adapter::hex;
use crate::fail::{io, Fail, Res};
use crate::paths;
use rusqlite::{params, Connection};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::path::Path;

/// Tests, callers and examples kept per function after merging runs.
const KEEP: usize = 24;
const KEEP_EXAMPLES: usize = 16;

pub struct Seen {
    pub at: i64,
    pub calls: i64,
    pub tests: Vec<String>,
    pub more_tests: bool,
    pub callers: Vec<String>,
    /// (arguments with their types, "-> value (type)" or "raised ...", test)
    pub examples: Vec<(String, String, String)>,
    /// The function's text is the text that was observed.
    pub current: bool,
}

fn e(what: &str, err: rusqlite::Error) -> Fail {
    Fail::new("observed_failed", format!("{what}: {err}"), "check the cache root is writable")
}

fn open(project: &str, create: bool) -> Res<Option<Connection>> {
    let dir = paths::root()?.join("side");
    let file = dir.join(format!("{project}.observed.db"));
    if !file.is_file() && !create {
        return Ok(None);
    }
    std::fs::create_dir_all(&dir).map_err(|err| io("cache_unwritable", "create the sidecar folder", err, "check ASTROLABE_HOME"))?;
    let con = Connection::open(&file).map_err(|err| e("open observations", err))?;
    con.execute_batch(
        "create table if not exists seen(file text not null, name text not null, line integer not null, last integer not null,
         hash text not null, at integer not null, calls integer not null, more_tests integer not null,
         tests text not null, callers text not null, examples text not null, primary key(file, name));",
    )
    .map_err(|err| e("create observations", err))?;
    Ok(Some(con))
}

fn strings(v: &Value) -> Vec<String> {
    v.as_array().map(|a| a.iter().filter_map(|x| x.as_str().map(str::to_string)).collect()).unwrap_or_default()
}

fn union(old: Vec<String>, new: Vec<String>, keep: usize) -> (Vec<String>, bool) {
    let mut all = new;
    for o in old {
        if !all.contains(&o) {
            all.push(o);
        }
    }
    let over = all.len() > keep;
    all.truncate(keep);
    (all, over)
}

/// Stores one observer report. A function whose text is unchanged since an earlier run keeps
/// what that run saw (tests, callers, examples are merged); one whose text changed is replaced.
/// Returns (functions stored, examples stored).
pub fn ingest(project: &str, report: &Value) -> Res<(usize, usize)> {
    let rows = report["functions"].as_array().ok_or_else(|| Fail::new("bad_report", "the observer report has no `functions` list", "run `astrolabe observe` again"))?;
    let mut con = open(project, true)?.ok_or_else(|| Fail::new("observed_failed", "could not create the observations file", "check the cache root is writable"))?;
    let at = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map(|d| d.as_secs() as i64).unwrap_or(0);
    let tx = con.transaction().map_err(|err| e("begin", err))?;
    let (mut functions, mut examples) = (0, 0);
    for r in rows {
        let (Some(file), Some(name), Some(hash)) = (r["file"].as_str(), r["name"].as_str(), r["hash"].as_str()) else { continue };
        let old: Option<(String, i64, String, String, String, i64)> = tx
            .query_row("select hash, calls, tests, callers, examples, more_tests from seen where file = ?1 and name = ?2", params![file, name], |q| {
                Ok((q.get(0)?, q.get(1)?, q.get(2)?, q.get(3)?, q.get(4)?, q.get(5)?))
            })
            .ok();
        let mut tests = strings(&r["tests"]);
        let mut callers = strings(&r["callers"]);
        let mut ex: Vec<Value> = r["examples"].as_array().cloned().unwrap_or_default();
        let mut more = r["more_tests"].as_bool().unwrap_or(false);
        let mut calls = r["calls"].as_i64().unwrap_or(0);
        if let Some((h, c, t, cl, x, m)) = old {
            if h == hash {
                let parse = |s: &str| serde_json::from_str::<Value>(s).unwrap_or(Value::Null);
                let (t2, over) = union(strings(&parse(&t)), tests, KEEP);
                tests = t2;
                more = more || over || m != 0;
                callers = union(strings(&parse(&cl)), callers, KEEP).0;
                for o in parse(&x).as_array().cloned().unwrap_or_default() {
                    if !ex.iter().any(|n| n["args"] == o["args"]) {
                        ex.push(o);
                    }
                }
                calls = calls.max(c);
            }
        }
        ex.truncate(KEEP_EXAMPLES);
        examples += ex.len();
        functions += 1;
        tx.execute(
            "insert or replace into seen(file, name, line, last, hash, at, calls, more_tests, tests, callers, examples) values (?1,?2,?3,?4,?5,?6,?7,?8,?9,?10,?11)",
            params![file, name, r["line"].as_i64().unwrap_or(0), r["last"].as_i64().unwrap_or(0), hash, at, calls, more as i64, json!(tests).to_string(), json!(callers).to_string(), Value::Array(ex).to_string()],
        )
        .map_err(|err| e("write an observation", err))?;
    }
    tx.commit().map_err(|err| e("commit", err))?;
    Ok((functions, examples))
}

/// Hash of lines `first..=last` (1-based), each stripped on the right: the observer's own form.
pub fn hash_of(lines: &[&str], first: usize, last: usize) -> Option<String> {
    if first == 0 || last < first || last > lines.len() {
        return None;
    }
    let text = lines[first - 1..last].iter().map(|l| l.trim_end()).collect::<Vec<_>>().join("\n");
    Some(hex(&Sha256::digest(text.as_bytes()))[..16].to_string())
}

/// Whether the text observed is still in the file: at the same lines, or moved as a whole.
fn unchanged(root: &Path, file: &str, line: i64, last: i64, hash: &str) -> bool {
    let Ok(text) = std::fs::read_to_string(root.join(file)) else { return false };
    let lines: Vec<&str> = text.lines().collect();
    let (first, last) = (line.max(0) as usize, last.max(0) as usize);
    if hash_of(&lines, first, last).as_deref() == Some(hash) {
        return true;
    }
    let len = last.saturating_sub(first);
    (1..=lines.len().saturating_sub(len)).any(|s| hash_of(&lines, s, s + len).as_deref() == Some(hash))
}

/// What was observed of the function `name` (its qualified name ends with the observed one)
/// in `file`. `near` is the atom's first line, used when several observed names fit.
pub fn about(project: &str, root: &Path, file: &str, qualified: &str, near: i64) -> Res<Option<Seen>> {
    let Some(con) = open(project, false)? else { return Ok(None) };
    let mut st = con
        .prepare_cached("select name, line, last, hash, at, calls, more_tests, tests, callers, examples from seen where file = ?1")
        .map_err(|err| e("read observations", err))?;
    let rows = st
        .query_map(params![file], |q| {
            Ok((q.get::<_, String>(0)?, q.get::<_, i64>(1)?, q.get::<_, i64>(2)?, q.get::<_, String>(3)?, q.get::<_, i64>(4)?, q.get::<_, i64>(5)?, q.get::<_, i64>(6)?, q.get::<_, String>(7)?, q.get::<_, String>(8)?, q.get::<_, String>(9)?))
        })
        .map_err(|err| e("read observations", err))?;
    let dotted = qualified.replace("::", ".");
    let mut best: Option<(i64, _)> = None;
    for row in rows.filter_map(Result::ok) {
        let plain = row.0.replace(".<locals>", "");
        if dotted == plain || dotted.ends_with(&format!(".{plain}")) {
            let d = (row.1 - near).abs();
            if best.as_ref().is_none_or(|(b, _)| d < *b) {
                best = Some((d, row));
            }
        }
    }
    let Some((_, (_name, line, last, hash, at, calls, more, tests, callers, examples))) = best else { return Ok(None) };
    let parse = |s: &str| serde_json::from_str::<Value>(s).unwrap_or(Value::Null);
    let examples = parse(&examples)
        .as_array()
        .map(|a| {
            a.iter()
                .map(|x| {
                    let kind = x["returned_type"].as_str().filter(|t| !x["returned"].as_str().is_some_and(|v| v.contains(t))).map(|t| format!(" ({t})")).unwrap_or_default();
                    let out = x["returned"].as_str().map(|v| format!("-> {v}{kind}")).or_else(|| x["raised"].as_str().map(|v| format!("raised {v}"))).unwrap_or_default();
                    (format!("{}{}", x["args"].as_str().unwrap_or(""), x["types"].as_str().map(|t| format!(" : {t}")).unwrap_or_default()), out, x["test"].as_str().unwrap_or("").rsplit("::").next().unwrap_or("").to_string())
                })
                .collect()
        })
        .unwrap_or_default();
    Ok(Some(Seen { at, calls, tests: strings(&parse(&tests)), more_tests: more != 0, callers: strings(&parse(&callers)), examples, current: unchanged(root, file, line, last, &hash) }))
}

/// Lines for a card: one that says what was watched and whether it still applies, then examples.
pub fn lines(s: &Seen, examples: usize) -> Vec<String> {
    let when = crate::notes::day(s.at);
    let state = if s.current { format!("tests run {when}; text unchanged since") } else { format!("tests run {when}; THE TEXT HAS CHANGED SINCE, so this may no longer hold") };
    let tests = format!("{}{} test{}", s.tests.len(), if s.more_tests { "+" } else { "" }, if s.tests.len() == 1 && !s.more_tests { "" } else { "s" });
    let mut out = vec![format!("   seen running ({state}): reached by {tests}, {} calls watched", s.calls)];
    if !s.callers.is_empty() {
        out.push(format!("   seen called from  {}", s.callers.iter().take(6).cloned().collect::<Vec<_>>().join(", ")));
    }
    if s.examples.is_empty() && !s.tests.is_empty() {
        // Coverage knows which tests reached the function, not what it was given.
        let more = if s.tests.len() > 5 || s.more_tests { " and others" } else { "" };
        out.push(format!("   seen reached by  {}{more}", s.tests.iter().take(5).cloned().collect::<Vec<_>>().join(", ")));
    }
    // Every combination of argument types it was given, in one line: what a change must hold for.
    let mut kinds: Vec<&str> = Vec::new();
    for (args, _, _) in &s.examples {
        if let Some((_, types)) = args.rsplit_once(" : ") {
            if !kinds.contains(&types) {
                kinds.push(types);
            }
        }
    }
    if kinds.len() > 1 {
        out.push(format!("   seen with  {}", kinds.iter().take(12).map(|k| format!("({k})")).collect::<Vec<_>>().join(" ")));
    }
    // Calls that produced a value say more than calls that declined.
    let mut ordered: Vec<&(String, String, String)> = s.examples.iter().collect();
    ordered.sort_by_key(|e| e.1.contains("NotImplemented"));
    for (args, outcome, test) in ordered.into_iter().take(examples) {
        out.push(format!("   seen  ({args}) {outcome}  [{}]", if test.is_empty() { "outside a test" } else { test }));
    }
    out
}
