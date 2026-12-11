//! The sidecar: one small SQLite file per project holding only what the base does not.
//! Byte spans for receipts, and aggregates too slow to compute per call.

use crate::base::adapter::Project;
use crate::fail::{io, Fail, Res};
use crate::paths;
use rusqlite::{Connection, OpenFlags};
use std::path::PathBuf;

pub const ENRICH_VERSION: &str = "13";

pub const SCHEMA: &str = "
create table meta(k text primary key, v text not null) without rowid;
create table spans(node_id integer primary key, start_byte integer not null, end_byte integer not null) without rowid;
create table facts(kind text not null, rank integer not null, key text not null, n integer not null,
                   node_id integer, primary key(kind, rank)) without rowid;
";

pub fn path(project: &str) -> Res<PathBuf> {
    let dir = paths::root()?.join("side");
    std::fs::create_dir_all(&dir).map_err(|e| io("cache_unwritable", "create the sidecar folder", e, "check ASTROLABE_HOME"))?;
    Ok(dir.join(format!("{project}.astro.db")))
}

fn side_sql(what: &str, e: rusqlite::Error) -> Fail {
    Fail::new("sidecar_read_failed", format!("{what}: {e}"), "run `astrolabe enrich <project>`")
}

pub struct Side {
    pub con: Connection,
}

pub struct Fact {
    pub key: String,
    pub n: i64,
    pub node_id: Option<i64>,
}

/// Opens the sidecar and refuses one built from another index generation or enrich version.
pub fn open(p: &Project) -> Res<Side> {
    let file = path(&p.name)?;
    let stale = |why: String| Fail::new("sidecar_stale", why, format!("run `astrolabe enrich {}`", p.name));
    if !file.is_file() {
        return Err(stale(format!("project {} has no sidecar", p.name)));
    }
    let con = Connection::open_with_flags(&file, OpenFlags::SQLITE_OPEN_READ_ONLY | OpenFlags::SQLITE_OPEN_NO_MUTEX)
        .map_err(|e| side_sql("open the sidecar", e))?;
    con.pragma_update(None, "cache_size", -1024).map_err(|e| side_sql("set cache_size", e))?;
    con.busy_timeout(std::time::Duration::from_secs(30)).map_err(|e| side_sql("set busy_timeout", e))?;
    let s = Side { con };
    let gen = s.meta("base_generation")?;
    if gen != p.generation {
        return Err(stale(format!("the sidecar was built from index {gen}; the base is now at {}", p.generation)));
    }
    if s.meta("enrich_version")? != ENRICH_VERSION {
        return Err(stale("the sidecar was built by another enrich version".to_string()));
    }
    Ok(s)
}

impl Side {
    pub fn meta(&self, k: &str) -> Res<String> {
        self.con.query_row("select v from meta where k = ?1", [k], |r| r.get(0)).map_err(|e| side_sql("read meta", e))
    }

    /// Byte span of an atom, when the enrich pass could compute one.
    pub fn span(&self, node_id: i64) -> Res<Option<(i64, i64)>> {
        let mut st = self.con.prepare_cached("select start_byte, end_byte from spans where node_id = ?1").map_err(|e| side_sql("read spans", e))?;
        let mut rows = st.query([node_id]).map_err(|e| side_sql("read spans", e))?;
        match rows.next().map_err(|e| side_sql("read spans", e))? {
            Some(r) => Ok(Some((r.get(0).map_err(|e| side_sql("read spans", e))?, r.get(1).map_err(|e| side_sql("read spans", e))?))),
            None => Ok(None),
        }
    }

    pub fn facts(&self, kind: &str, limit: usize) -> Res<Vec<Fact>> {
        let mut st = self
            .con
            .prepare_cached("select key, n, node_id from facts where kind = ?1 order by rank limit ?2")
            .map_err(|e| side_sql("read facts", e))?;
        let rows = st
            .query_map(rusqlite::params![kind, limit as i64], |r| Ok(Fact { key: r.get(0)?, n: r.get(1)?, node_id: r.get(2)? }))
            .map_err(|e| side_sql("read facts", e))?;
        let mut out = Vec::new();
        for r in rows {
            out.push(r.map_err(|e| side_sql("read facts", e))?);
        }
        Ok(out)
    }
}

pub struct CommitRow {
    pub hash: String,
    pub author_time: i64,
    pub class: String,
    pub subject: String,
    /// Hunk contexts git printed for this file in this commit (newest commits only).
    pub ctx: Option<String>,
}

impl Side {
    pub fn count(&self, table: &str) -> i64 {
        self.con.query_row(&format!("select count(*) from {table}"), [], |r| r.get(0)).unwrap_or(0)
    }

    pub fn file_id(&self, path: &str) -> Option<i64> {
        self.con.query_row("select id from hfiles where path = ?1", [path], |r| r.get(0)).ok()
    }

    pub fn file_commits(&self, file_id: i64) -> i64 {
        self.con.query_row("select count(*) from touches where file_id = ?1", [file_id], |r| r.get(0)).unwrap_or(0)
    }

    /// Commits that touched a file, newest first. One index range read on `touches`.
    pub fn commits_for(&self, file_id: i64, limit: usize) -> Res<Vec<CommitRow>> {
        let mut st = self
            .con
            .prepare_cached(
                "select c.hash, c.author_time, c.class, c.subject, h.ctx from touches t join commits c on c.id = t.commit_id \
                 left join hunks h on h.file_id = t.file_id and h.commit_id = t.commit_id where t.file_id = ?1 order by t.commit_id limit ?2",
            )
            .map_err(|e| side_sql("read history", e))?;
        let rows = st
            .query_map(rusqlite::params![file_id, limit as i64], |r| {
                Ok(CommitRow { hash: r.get(0)?, author_time: r.get(1)?, class: r.get(2)?, subject: r.get(3)?, ctx: r.get(4)? })
            })
            .map_err(|e| side_sql("read history", e))?;
        rows.collect::<Result<Vec<_>, _>>().map_err(|e| side_sql("read history", e))
    }

    /// Files that changed in the same commits as this one, with how many commits they shared.
    pub fn partners(&self, file_id: i64, limit: usize) -> Res<Vec<(String, i64)>> {
        let mut st = self
            .con
            .prepare_cached(
                "select f.path, x.n from (select b other, n from cochange where a = ?1 union all select a other, n from cochange where b = ?1) x \
                 join hfiles f on f.id = x.other order by x.n desc, f.path limit ?2",
            )
            .map_err(|e| side_sql("read co-change", e))?;
        let rows = st.query_map(rusqlite::params![file_id, limit as i64], |r| Ok((r.get(0)?, r.get(1)?))).map_err(|e| side_sql("read co-change", e))?;
        rows.collect::<Result<Vec<_>, _>>().map_err(|e| side_sql("read co-change", e))
    }
}
