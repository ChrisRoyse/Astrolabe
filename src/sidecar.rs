//! The sidecar: one small SQLite file per project holding only what the base does not.
//! Byte spans for receipts, and aggregates too slow to compute per call.

use crate::base::adapter::Project;
use crate::fail::{io, Fail, Res};
use crate::paths;
use rusqlite::{Connection, OpenFlags};
use std::path::PathBuf;

pub const ENRICH_VERSION: &str = "5";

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
