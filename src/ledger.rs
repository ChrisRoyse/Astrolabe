//! The ledger of checks run in a repository: each run of a test, build, lint, type or format
//! check with what it reported. Kept per project beside the notes. The newest run of a command
//! is the truth about that check now; comparing it with the run before says what the changes
//! in between broke and what they fixed.

use crate::checks::Finding;
use crate::fail::{io, Fail, Res};
use crate::paths;
use rusqlite::{params, Connection};
use serde_json::{json, Value};

pub struct Run {
    pub at: i64,
    pub kind: String,
    pub command: String,
    pub pass: bool,
    pub findings: Vec<Finding>,
}

/// What a run changed against the run of the same command before it.
pub struct Delta {
    pub first: bool,
    pub new: Vec<Finding>,
    pub gone: usize,
    pub still: usize,
    /// For findings of this run that were closed here before: (finding, day, the change that closed it).
    pub closed_before: Vec<(String, String, String)>,
}

/// A finding with what varies from case to case taken out (names in quotes, numbers), so that
/// the same kind of failure is recognised in another place. A failed test keeps its id.
pub fn kind_key(what: &str) -> String {
    if what.starts_with("test failed: ") {
        return what.to_string();
    }
    let mut out = String::new();
    let mut quote: Option<char> = None;
    for c in what.chars() {
        match quote {
            Some(q) if c == q => {
                quote = None;
                out.push('_');
            }
            Some(_) => {}
            None if matches!(c, '`' | '\'' | '"') => quote = Some(c),
            None if c.is_ascii_digit() => {
                if !out.ends_with('#') {
                    out.push('#');
                }
            }
            None => out.push(c),
        }
    }
    out.split_whitespace().collect::<Vec<_>>().join(" ")
}

/// Lines the working tree gained between two snapshots of `git diff`, with the file each is in.
fn gained(before: &str, after: &str) -> String {
    let old: std::collections::HashSet<&str> = before.lines().filter(|l| l.starts_with('+') || l.starts_with('-')).collect();
    let (mut file, mut out, mut said) = ("", String::new(), "");
    for l in after.lines() {
        if let Some(f) = l.strip_prefix("+++ b/") {
            file = f;
        } else if (l.starts_with('+') || l.starts_with('-')) && !l.starts_with("+++") && !l.starts_with("---") && !old.contains(l) && l.len() > 1 {
            if said != file {
                out.push_str(&format!("{file}: "));
                said = file;
            }
            out.push_str(&format!("{}  ", l.trim_end().chars().take(140).collect::<String>()));
            if out.len() > 700 {
                break;
            }
        }
    }
    out.trim_end().to_string()
}

fn e(what: &str, err: rusqlite::Error) -> Fail {
    Fail::new("ledger_failed", format!("{what}: {err}"), "check the cache root is writable")
}

fn open(project: &str, create: bool) -> Res<Option<Connection>> {
    let dir = paths::root()?.join("side");
    let file = dir.join(format!("{project}.checks.db"));
    if !file.is_file() && !create {
        return Ok(None);
    }
    std::fs::create_dir_all(&dir).map_err(|err| io("cache_unwritable", "create the sidecar folder", err, "check ASTROLABE_HOME"))?;
    let con = Connection::open(&file).map_err(|err| e("open the ledger", err))?;
    con.execute_batch(
        "create table if not exists runs(id integer primary key autoincrement, at integer not null, kind text not null,
         command text not null, pass integer not null, findings text not null, tree text not null default '');
         create index if not exists runs_command on runs(command);
         create table if not exists closed(id integer primary key autoincrement, at integer not null, key text not null, what text not null, fix text not null);
         create index if not exists closed_key on closed(key);",
    )
    .map_err(|err| e("create the ledger", err))?;
    let _ = con.execute("alter table runs add column tree text not null default ''", []);
    Ok(Some(con))
}

fn parse(text: &str) -> Vec<Finding> {
    serde_json::from_str::<Value>(text)
        .ok()
        .and_then(|v| v.as_array().cloned())
        .unwrap_or_default()
        .iter()
        .map(|f| Finding { file: f["file"].as_str().unwrap_or("").to_string(), line: f["line"].as_i64().unwrap_or(0), what: f["what"].as_str().unwrap_or("").to_string() })
        .collect()
}

/// Stores a run and says how it differs from the run of the same command before it.
pub fn add(project: &str, kind: &str, command: &str, pass: bool, findings: &[Finding], tree: &str) -> Res<Delta> {
    let con = open(project, true)?.ok_or_else(|| Fail::new("ledger_failed", "could not create the ledger", "check the cache root is writable"))?;
    let before: Option<(String, String)> = con.query_row("select findings, tree from runs where command = ?1 order by id desc limit 1", params![command], |r| Ok((r.get(0)?, r.get(1)?))).ok();
    // What this run reports that was closed here before, and how.
    let mut closed_before = Vec::new();
    for f in findings.iter().take(6) {
        let hit: Option<(i64, String)> = con.query_row("select at, fix from closed where key = ?1 order by id desc limit 1", params![kind_key(&f.what)], |r| Ok((r.get(0)?, r.get(1)?))).ok();
        if let Some((when, fix)) = hit {
            closed_before.push((line(f), crate::notes::day(when), fix));
        }
    }
    let at = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map(|d| d.as_secs() as i64).unwrap_or(0);
    let stored = Value::Array(findings.iter().map(|f| json!({"file": f.file, "line": f.line, "what": f.what})).collect()).to_string();
    con.execute("insert into runs(at, kind, command, pass, findings, tree) values (?1,?2,?3,?4,?5,?6)", params![at, kind, command, pass as i64, stored, tree]).map_err(|err| e("write a run", err))?;
    // Keep the ledger small: the newest eight runs of each command.
    con.execute("delete from runs where command = ?1 and id not in (select id from runs where command = ?1 order by id desc limit 8)", params![command]).map_err(|err| e("trim the ledger", err))?;
    let Some((before, tree_before)) = before else { return Ok(Delta { first: true, new: Vec::new(), gone: 0, still: findings.len(), closed_before }) };
    let was = parse(&before);
    let old: Vec<String> = was.iter().map(Finding::key).collect();
    let now: Vec<String> = findings.iter().map(Finding::key).collect();
    let new: Vec<Finding> = findings.iter().filter(|f| !old.contains(&f.key())).map(|f| Finding { file: f.file.clone(), line: f.line, what: f.what.clone() }).collect();
    // A finding that is gone was closed by what changed in the tree between the two runs: remember it.
    let fix = gained(&tree_before, tree);
    if !fix.is_empty() {
        for f in was.iter().filter(|f| !now.contains(&f.key())).take(12) {
            con.execute("insert into closed(at, key, what, fix) values (?1,?2,?3,?4)", params![at, kind_key(&f.what), line(f), fix]).map_err(|err| e("remember a correction", err))?;
        }
    }
    Ok(Delta { first: false, still: findings.len() - new.len(), gone: old.iter().filter(|k| !now.contains(k)).count(), new, closed_before })
}

/// The newest run of every command, most recent first.
pub fn latest(project: &str) -> Res<Vec<Run>> {
    let Some(con) = open(project, false)? else { return Ok(Vec::new()) };
    let mut st = con
        .prepare("select at, kind, command, pass, findings from runs where id in (select max(id) from runs group by command) order by id desc limit 40")
        .map_err(|err| e("read the ledger", err))?;
    let rows = st
        .query_map([], |r| Ok(Run { at: r.get(0)?, kind: r.get(1)?, command: r.get(2)?, pass: r.get::<_, i64>(3)? != 0, findings: parse(&r.get::<_, String>(4)?) }))
        .map_err(|err| e("read the ledger", err))?;
    rows.collect::<Result<Vec<_>, _>>().map_err(|err| e("read the ledger", err))
}

/// One line per finding of a run, for a packet.
pub fn line(f: &Finding) -> String {
    match (f.file.is_empty(), f.line) {
        (true, _) => f.what.clone(),
        (false, 0) => format!("{}  {}", f.file, f.what),
        (false, n) => format!("{}:{n}  {}", f.file, f.what),
    }
}
