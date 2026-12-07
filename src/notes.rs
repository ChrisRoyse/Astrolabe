//! Records written through `record`: outcomes and decisions that later sessions should know.
//! Kept in their own file per project so that re-indexing never loses them, and keyed by
//! qualified name and file, which survive a re-index (node ids do not).

use crate::fail::{io, Fail, Res};
use crate::paths;
use rusqlite::{params, Connection};

/// Kinds that hold working knowledge about the repository rather than an event:
/// `howto` (a command that worked here) and `baseline` (something that fails on an unchanged tree).
pub const STANDING: &[&str] = &["howto", "baseline"];

pub struct Note {
    pub id: i64,
    pub at: i64,
    pub kind: String,
    pub outcome: String,
    pub text: String,
}

fn e(what: &str, err: rusqlite::Error) -> Fail {
    Fail::new("notes_failed", format!("{what}: {err}"), "check the cache root is writable")
}

fn open(project: &str, create: bool) -> Res<Option<Connection>> {
    let dir = paths::root()?.join("side");
    let file = dir.join(format!("{project}.notes.db"));
    if !file.is_file() && !create {
        return Ok(None);
    }
    std::fs::create_dir_all(&dir).map_err(|err| io("cache_unwritable", "create the sidecar folder", err, "check ASTROLABE_HOME"))?;
    let con = Connection::open(&file).map_err(|err| e("open notes", err))?;
    con.execute_batch(
        "create table if not exists notes(id integer primary key autoincrement, at integer not null, kind text not null,
         subject text not null, file text not null, outcome text not null, body text not null);
         create index if not exists notes_subject on notes(subject);
         create index if not exists notes_file on notes(file);",
    )
    .map_err(|err| e("create notes", err))?;
    Ok(Some(con))
}

pub fn add(project: &str, kind: &str, subject: &str, file: &str, outcome: &str, text: &str) -> Res<i64> {
    let con = open(project, true)?.ok_or_else(|| Fail::new("notes_failed", "could not create the notes file", "check the cache root is writable"))?;
    let at = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map(|d| d.as_secs() as i64).unwrap_or(0);
    // Working knowledge is one row per distinct text: saying it again only refreshes its time.
    if STANDING.contains(&kind) {
        let known: Option<i64> = con.query_row("select id from notes where kind = ?1 and body = ?2 limit 1", params![kind, text], |r| r.get(0)).ok();
        if let Some(id) = known {
            con.execute("update notes set at = ?1, outcome = ?2 where id = ?3", params![at, outcome, id]).map_err(|err| e("refresh a note", err))?;
            return Ok(id);
        }
    }
    con.execute("insert into notes(at, kind, subject, file, outcome, body) values (?1,?2,?3,?4,?5,?6)", params![at, kind, subject, file, outcome, text])
        .map_err(|err| e("write a note", err))?;
    Ok(con.last_insert_rowid())
}

/// Notes about an atom (by qualified name), newest first. Project-wide notes have an empty subject.
pub fn about(project: &str, subject: &str, limit: usize) -> Res<Vec<Note>> {
    let Some(con) = open(project, false)? else { return Ok(Vec::new()) };
    let mut st = con
        .prepare("select id, at, kind, outcome, body from notes where subject = ?1 order by id desc limit ?2")
        .map_err(|err| e("read notes", err))?;
    let rows = st
        .query_map(params![subject, limit as i64], |r| Ok(Note { id: r.get(0)?, at: r.get(1)?, kind: r.get(2)?, outcome: r.get(3)?, text: r.get(4)? }))
        .map_err(|err| e("read notes", err))?;
    rows.collect::<Result<Vec<_>, _>>().map_err(|err| e("read notes", err))
}

/// `2026-12-07` from seconds since the epoch (UTC).
pub fn day(epoch: i64) -> String {
    let z = epoch.div_euclid(86_400) + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z.rem_euclid(146_097);
    let yoe = (doe - doe / 1_460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let y = yoe + era * 400 + i64::from(m <= 2);
    format!("{y:04}-{m:02}-{d:02}")
}

pub struct Problem {
    pub id: i64,
    pub at: i64,
    pub kind: String,
    pub subject: String,
    pub file: String,
    pub outcome: String,
    pub text: String,
}

/// Recorded failures that no later record of the same thing marks as passing or fixed,
/// newest first. `file` narrows to one file.
pub fn problems(project: &str, file: Option<&str>, limit: usize) -> Res<Vec<Problem>> {
    let Some(con) = open(project, false)? else { return Ok(Vec::new()) };
    let bad = "(lower(n.outcome) in ('fail','failed','failing','error','broken','slow','regression') or (n.kind in ('bug','perf') and lower(n.outcome) not in ('pass','passed','fixed','ok')))";
    let q = format!(
        "select n.id, n.at, n.kind, n.subject, n.file, n.outcome, n.body from notes n where {bad} and (?1 = '' or n.file = ?1) \
         and not exists (select 1 from notes m where m.kind = n.kind and m.subject = n.subject and m.file = n.file and m.id > n.id \
                         and lower(m.outcome) in ('pass','passed','fixed','ok')) order by n.id desc limit ?2"
    );
    let mut st = con.prepare(&q).map_err(|err| e("read problems", err))?;
    let rows = st
        .query_map(params![file.unwrap_or(""), limit as i64], |r| {
            Ok(Problem { id: r.get(0)?, at: r.get(1)?, kind: r.get(2)?, subject: r.get(3)?, file: r.get(4)?, outcome: r.get(5)?, text: r.get(6)? })
        })
        .map_err(|err| e("read problems", err))?;
    rows.collect::<Result<Vec<_>, _>>().map_err(|err| e("read problems", err))
}

/// The newest notes of one kind for the whole project, most recently confirmed first.
pub fn of_kind(project: &str, kind: &str, limit: usize) -> Res<Vec<Note>> {
    let Some(con) = open(project, false)? else { return Ok(Vec::new()) };
    let mut st = con.prepare("select id, at, kind, outcome, body from notes where kind = ?1 order by at desc, id desc limit ?2").map_err(|err| e("read notes", err))?;
    let rows = st
        .query_map(params![kind, limit as i64], |r| Ok(Note { id: r.get(0)?, at: r.get(1)?, kind: r.get(2)?, outcome: r.get(3)?, text: r.get(4)? }))
        .map_err(|err| e("read notes", err))?;
    rows.collect::<Result<Vec<_>, _>>().map_err(|err| e("read notes", err))
}
