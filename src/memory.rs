//! Experience, kept and found again. Everything a session went through (what the agent wrote,
//! what it ran, what came back, what closed a failure) is stored as it happens, one row per
//! moment, in a full-text table per project and in one table for all projects. Naming a thing
//! again (a symbol, a test, an error) finds the moments it was met before, best match first.
//! Rows are what was said and seen then; they are given back as such, with their date.

use crate::fail::{io, Fail, Res};
use crate::paths;
use rusqlite::{params, Connection};

pub struct Moment {
    pub at: i64,
    pub kind: String,
    pub project: String,
    pub text: String,
}

fn e(what: &str, err: rusqlite::Error) -> Fail {
    Fail::new("memory_failed", format!("{what}: {err}"), "check the cache root is writable")
}

/// `name` is a project, or `all` for the table shared by every project.
fn open(name: &str, create: bool) -> Res<Option<Connection>> {
    let dir = paths::root()?.join("side");
    let file = dir.join(format!("{name}.memory.db"));
    if !file.is_file() && !create {
        return Ok(None);
    }
    std::fs::create_dir_all(&dir).map_err(|err| io("cache_unwritable", "create the sidecar folder", err, "check ASTROLABE_HOME"))?;
    let con = Connection::open(&file).map_err(|err| e("open memory", err))?;
    con.execute_batch("create virtual table if not exists moments using fts5(text, keys, kind unindexed, session unindexed, project unindexed, at unindexed, tokenize = \"unicode61 tokenchars '_'\");")
        .map_err(|err| e("create memory", err))?;
    Ok(Some(con))
}

/// Stores one moment in the project's memory and in the shared one.
pub fn add(project: &str, session: &str, kind: &str, keys: &str, text: &str) -> Res<()> {
    let at = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map(|d| d.as_secs() as i64).unwrap_or(0);
    for name in [project, "all"] {
        let con = open(name, true)?.ok_or_else(|| Fail::new("memory_failed", "could not create the memory file", "check the cache root is writable"))?;
        con.execute("insert into moments(text, keys, kind, session, project, at) values (?1,?2,?3,?4,?5,?6)", params![text, keys, kind, session, project, at]).map_err(|err| e("remember", err))?;
    }
    Ok(())
}

/// Words of a question as a full-text query: each word or dotted name as a phrase, any of them.
fn query(words: &str) -> String {
    let mut terms: Vec<String> = Vec::new();
    for w in words.split(|c: char| c.is_whitespace() || matches!(c, ',' | ';' | '(' | ')' | '`' | '"' | '\'')) {
        let w = w.trim_matches(|c: char| !(c.is_alphanumeric() || c == '_'));
        if w.len() >= 4 && !terms.iter().any(|t| t.contains(w)) && terms.len() < 12 {
            terms.push(format!("\"{}\"", w.replace('"', "")));
        }
    }
    terms.join(" OR ")
}

/// Moments that match the words, best first, leaving out one session (the one asking, which
/// still holds what it just did). The project's own memory is searched first, then all projects.
pub fn recall(project: &str, words: &str, not_session: &str, limit: usize) -> Res<Vec<Moment>> {
    let q = query(words);
    let mut out: Vec<Moment> = Vec::new();
    if q.is_empty() {
        return Ok(out);
    }
    for name in [project, "all"] {
        let Some(con) = open(name, false)? else { continue };
        let mut st = con
            .prepare("select at, kind, project, snippet(moments, 0, '', '', ' ... ', 48) from moments where moments match ?1 and session <> ?2 order by bm25(moments, 1.0, 3.0) limit ?3")
            .map_err(|err| e("recall", err))?;
        let rows = st
            .query_map(params![q, not_session, limit as i64], |r| Ok(Moment { at: r.get::<_, i64>(0).unwrap_or(0), kind: r.get(1)?, project: r.get(2)?, text: r.get(3)? }))
            .map_err(|err| e("recall", err))?;
        for m in rows.filter_map(Result::ok) {
            if !out.iter().any(|o| o.text == m.text) && out.len() < limit {
                out.push(m);
            }
        }
        if out.len() >= limit {
            break;
        }
    }
    Ok(out)
}
