//! Reads of what enrich mined: the kernel, conventions, recipes and split names.
//! Each is one index range read or a scan of a table of at most a few thousand rows.

use crate::fail::{Fail, Res};
use crate::sidecar::Side;
use rusqlite::params;

/// Most name matches scored for one search (see `Project::search`).
const NAME_SCAN: usize = 2000;
/// File-name matches scored per search; these are the last and weakest leads a packet carries.
const FILE_SCAN: usize = 800;

pub struct Motif {
    pub b: String,
    pub support: i64,
    pub total: i64,
}

pub struct Recipe {
    pub n: i64,
    pub steps: Vec<String>,
    pub files: Vec<String>,
    pub words: Vec<String>,
    pub commit_id: i64,
}

fn e(what: &str, err: rusqlite::Error) -> Fail {
    Fail::new("sidecar_read_failed", format!("{what}: {err}"), "run `astrolabe enrich <project>`")
}

impl Side {
    /// Conventions of one kind whose left side is `a`, strongest first.
    pub fn motifs(&self, kind: &str, a: &str, limit: usize) -> Res<Vec<Motif>> {
        let mut st = self
            .con
            .prepare_cached("select b, support, total from motifs where kind = ?1 and a = ?2 order by support desc, b limit ?3")
            .map_err(|x| e("read conventions", x))?;
        let rows = st.query_map(params![kind, a, limit as i64], |r| Ok(Motif { b: r.get(0)?, support: r.get(1)?, total: r.get(2)? })).map_err(|x| e("read conventions", x))?;
        rows.collect::<Result<Vec<_>, _>>().map_err(|x| e("read conventions", x))
    }

    pub fn recipes(&self) -> Res<Vec<Recipe>> {
        let mut st = self.con.prepare_cached("select n, steps, files, words, commit_id from recipes order by n desc, id").map_err(|x| e("read recipes", x))?;
        let split = |s: String, by: char| s.split(by).filter(|x| !x.is_empty()).map(str::to_string).collect::<Vec<_>>();
        let rows = st
            .query_map([], |r| {
                Ok(Recipe { n: r.get(0)?, steps: split(r.get(1)?, '\n'), files: split(r.get(2)?, '\n'), words: split(r.get(3)?, ' '), commit_id: r.get(4)? })
            })
            .map_err(|x| e("read recipes", x))?;
        rows.collect::<Result<Vec<_>, _>>().map_err(|x| e("read recipes", x))
    }

    pub fn kernel_admitted(&self) -> bool {
        self.meta("kernel_admitted").map(|v| v == "1").unwrap_or(false)
    }

    /// The rank at which a symbol joined the kernel, when it is a member.
    pub fn kernel_rank(&self, node_id: i64) -> Option<i64> {
        self.con.query_row("select rank from kernel where node_id = ?1", [node_id], |r| r.get(0)).ok()
    }

    /// Kernel members with the most recorded neighbours: `(node id, neighbours)`.
    pub fn kernel_top(&self, limit: usize) -> Res<Vec<(i64, i64)>> {
        let mut st = self.con.prepare_cached("select node_id, degree from kernel order by degree desc, node_id limit ?1").map_err(|x| e("read the kernel", x))?;
        let rows = st.query_map([limit as i64], |r| Ok((r.get(0)?, r.get(1)?))).map_err(|x| e("read the kernel", x))?;
        rows.collect::<Result<Vec<_>, _>>().map_err(|x| e("read the kernel", x))
    }

    /// Node ids whose split name matches an FTS5 expression, best first, and whether
    /// matches beyond the scored ones were left unread.
    pub fn name_ids(&self, expr: &str, limit: usize) -> Res<(Vec<i64>, bool)> {
        let mut st = self.con.prepare_cached("select rowid, rank from names where names match ?1 limit ?2").map_err(|x| e("search names", x))?;
        let mut scored: Vec<(f64, i64)> = st
            .query_map(params![expr, NAME_SCAN as i64 + 1], |r| Ok((r.get::<_, f64>(1)?, r.get::<_, i64>(0)?)))
            .map_err(|x| e("search names", x))?
            .filter_map(Result::ok)
            .collect();
        let cut = scored.len() > NAME_SCAN;
        scored.truncate(NAME_SCAN);
        scored.sort_by(|a, b| a.0.partial_cmp(&b.0).unwrap_or(std::cmp::Ordering::Equal).then(a.1.cmp(&b.1)));
        Ok((scored.into_iter().take(limit).map(|x| x.1).collect(), cut))
    }

    /// File node ids whose path and symbol names hold these word parts, best first.
    pub fn file_ids(&self, expr: &str, limit: usize) -> Res<Vec<i64>> {
        let mut st = self.con.prepare_cached("select rowid, rank from filewords where filewords match ?1 limit ?2").map_err(|x| e("search file words", x))?;
        let mut scored: Vec<(f64, i64)> = st
            .query_map(params![expr, FILE_SCAN as i64], |r| Ok((r.get::<_, f64>(1)?, r.get::<_, i64>(0)?)))
            .map_err(|x| e("search file words", x))?
            .filter_map(Result::ok)
            .collect();
        scored.sort_by(|a, b| a.0.partial_cmp(&b.0).unwrap_or(std::cmp::Ordering::Equal).then(a.1.cmp(&b.1)));
        Ok(scored.into_iter().take(limit).map(|x| x.1).collect())
    }

    /// How many names hold a word, from the FTS vocabulary of the split names.
    pub fn name_common(&self, word: &str) -> i64 {
        // The vocabulary table is made once per connection; the lookup is a cached statement.
        let ask = |c: &rusqlite::Connection| c.prepare_cached("select coalesce(max(doc), 0) from temp.astro_name_vocab where term = ?1").and_then(|mut s| s.query_row([word.to_lowercase()], |r| r.get(0)));
        if let Ok(n) = ask(&self.con) {
            return n;
        }
        if self.con.execute_batch("create virtual table if not exists temp.astro_name_vocab using fts5vocab(main, names, row)").is_err() {
            return i64::MAX;
        }
        ask(&self.con).unwrap_or(i64::MAX)
    }

    /// `(short hash, subject)` of a commit in the history that was read.
    pub fn commit(&self, id: i64) -> Option<(String, String)> {
        self.con.query_row("select substr(hash, 1, 8), subject from commits where id = ?1", [id], |r| Ok((r.get(0)?, r.get(1)?))).ok()
    }

    pub fn has_path(&self, path: &str) -> bool {
        self.file_id(path).is_some()
    }
}
