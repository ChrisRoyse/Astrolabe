//! Schema adapter for base 0.12.1 (`user_version` 3). Read-only access to one project database.

use crate::fail::{sql, Fail, Res};
use rusqlite::{Connection, OpenFlags};
use sha2::{Digest, Sha256};
use std::path::{Path, PathBuf};

const USER_VERSION: i64 = 3;
/// SHA-256 of the whitespace-normalised DDL, measured at M0 on three databases.
const DDL_SHA256: &str = "74c5a0a52fff6dfe740ef7be9823eead2908ac7bbf7e2fa204e308debfe76311";

pub struct Project {
    pub name: String,
    pub root: PathBuf,
    /// `<db_uid>.<mutation_gen>` from the base's `store_meta`: the index generation.
    pub generation: String,
    pub con: Connection,
}

pub struct FileRow {
    pub sha256: String,
    pub mtime_ns: i64,
    pub size: i64,
}

pub struct Hit {
    pub label: String,
    pub name: String,
    pub file: String,
    pub start: i64,
    pub end: i64,
}

pub fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

fn unsupported(found: String) -> Fail {
    Fail::new(
        "base_schema_unsupported",
        format!("the project database has {found}; this build reads user_version {USER_VERSION} with DDL {}", &DDL_SHA256[..12]),
        format!("re-index with a supported base release ({})", crate::paths::SUPPORTED_BASE.join(", ")),
    )
}

/// Opens a base project database read-only and refuses any schema this adapter does not know.
pub fn open(db: &Path, name: &str) -> Res<Project> {
    let flags = OpenFlags::SQLITE_OPEN_READ_ONLY | OpenFlags::SQLITE_OPEN_NO_MUTEX;
    let con = Connection::open_with_flags(db, flags).map_err(|e| sql("open project database", e))?;
    con.pragma_update(None, "query_only", 1).map_err(|e| sql("set query_only", e))?;
    con.pragma_update(None, "cache_size", -2048).map_err(|e| sql("set cache_size", e))?;
    let uv: i64 = con.query_row("pragma user_version", [], |r| r.get(0)).map_err(|e| sql("read user_version", e))?;
    if uv != USER_VERSION {
        return Err(unsupported(format!("user_version {uv}")));
    }
    let ddl = ddl_hash(&con)?;
    if ddl != DDL_SHA256 {
        return Err(unsupported(format!("DDL {}", &ddl[..12])));
    }
    let root: String = con
        .query_row("select root_path from projects where name = ?1", [name], |r| r.get(0))
        .map_err(|e| sql("read project row", e))?;
    let meta = |k: &str| -> Res<String> {
        con.query_row("select v from store_meta where k = ?1", [k], |r| r.get(0)).map_err(|e| sql("read store_meta", e))
    };
    let generation = format!("{}.{}", meta("db_uid")?, meta("mutation_gen")?);
    Ok(Project { name: name.to_string(), root: PathBuf::from(root), generation, con })
}

fn ddl_hash(con: &Connection) -> Res<String> {
    let mut st = con
        .prepare("select coalesce(sql,'') from sqlite_master order by type, name")
        .map_err(|e| sql("read sqlite_master", e))?;
    let rows = st.query_map([], |r| r.get::<_, String>(0)).map_err(|e| sql("read sqlite_master", e))?;
    let mut all = Vec::new();
    for r in rows {
        all.push(r.map_err(|e| sql("read sqlite_master", e))?);
    }
    let joined = all.join("\n");
    let norm: Vec<&str> = joined.split_whitespace().collect();
    Ok(hex(&Sha256::digest(norm.join(" ").as_bytes())))
}

impl Project {
    /// The base's record of one file, or `None` when the file is not in the index.
    pub fn file(&self, rel: &str) -> Res<Option<FileRow>> {
        let mut st = self
            .con
            .prepare_cached("select sha256, mtime_ns, size from file_hashes where project = ?1 and rel_path = ?2")
            .map_err(|e| sql("read file_hashes", e))?;
        let mut rows = st.query([&self.name, rel]).map_err(|e| sql("read file_hashes", e))?;
        match rows.next().map_err(|e| sql("read file_hashes", e))? {
            Some(r) => Ok(Some(FileRow {
                sha256: r.get(0).map_err(|e| sql("read file_hashes", e))?,
                mtime_ns: r.get(1).map_err(|e| sql("read file_hashes", e))?,
                size: r.get(2).map_err(|e| sql("read file_hashes", e))?,
            })),
            None => Ok(None),
        }
    }

    /// Lexical search over the base's FTS5 table. `expr` is an FTS5 match expression.
    /// Cost: one FTS lookup and `limit` primary-key reads; nothing is held beyond `limit` rows.
    pub fn search(&self, expr: &str, limit: usize) -> Res<Vec<Hit>> {
        let q = "select n.label, n.name, n.file_path, n.start_line, n.end_line \
                 from nodes_fts f join nodes n on n.id = f.rowid \
                 where nodes_fts match ?1 and n.project = ?2 order by f.rank limit ?3";
        let mut st = self.con.prepare_cached(q).map_err(|e| sql("search", e))?;
        let rows = st
            .query_map(rusqlite::params![expr, self.name, limit as i64], |r| {
                Ok(Hit { label: r.get(0)?, name: r.get(1)?, file: r.get(2)?, start: r.get(3)?, end: r.get(4)? })
            })
            .map_err(|e| sql("search", e))?;
        let mut out = Vec::with_capacity(limit);
        for r in rows {
            out.push(r.map_err(|e| sql("search", e))?);
        }
        Ok(out)
    }

    pub fn count(&self, table: &str) -> Res<i64> {
        let q = format!("select count(*) from {table} where project = ?1");
        self.con.query_row(&q, [&self.name], |r| r.get(0)).map_err(|e| sql("count", e))
    }
}
