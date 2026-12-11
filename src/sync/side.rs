//! The sidecar after a patch: byte spans for the changed files' symbols, rows of removed symbols
//! dropped, debt markers of the changed files counted again, and the generation it answers for moved
//! to the patched index, in the patch's own pass. The aggregates computed from the whole graph
//! (most-called, entry points, risks, near-duplicates: 4.3 s on kubernetes) are recomputed after it
//! (`refresh_facts`): at once from the command line, in the next quiet moment in a serving process.
//! What comes from git history, the kernel and the conventions stays as the last enrich computed it.

use super::overlay::Read;
use super::patch::Applied;
use super::text;
use crate::base::adapter::Project;
use crate::fail::{Fail, Res};
use rusqlite::{params, Connection};
use std::collections::HashMap;

fn w(what: &str, e: rusqlite::Error) -> Fail {
    Fail::new("sidecar_write_failed", format!("{what}: {e}"), "the next call rebuilds the sidecar")
}

/// Most marker rows kept, as enrich keeps them.
const MARKERS: usize = 200;

/// Updates the sidecar of `p` (the patched index) when it was current for `before`. Returns false
/// when there was no current sidecar to update (the next call builds one).
pub fn update(p: &Project, before: &str, applied: &Applied, read: &[Read], removed_files: &[String]) -> Res<bool> {
    let path = crate::sidecar::path(&p.name)?;
    if !path.is_file() {
        return Ok(false);
    }
    let con = Connection::open(&path).map_err(|e| w("open the sidecar", e))?;
    con.busy_timeout(std::time::Duration::from_secs(60)).map_err(|e| w("set busy_timeout", e))?;
    con.execute_batch("pragma journal_mode = delete; begin immediate").map_err(|e| w("begin", e))?;
    let r = (|| -> Res<bool> {
        let gen: String = con.query_row("select v from meta where k = 'base_generation'", [], |r| r.get(0)).map_err(|e| w("read meta", e))?;
        if gen != before {
            return Ok(false);
        }
        for id in &applied.removed {
            con.execute("delete from spans where node_id = ?1", [id]).map_err(|e| w("drop a span", e))?;
            let _ = con.execute("delete from kernel where node_id = ?1", [id]);
        }
        let texts: HashMap<&str, (usize, Vec<usize>)> = read.iter().map(|r| (r.rel.as_str(), (r.bytes.len(), text::line_offsets(&r.bytes)))).collect();
        {
            let mut put = con.prepare("insert or replace into spans(node_id, start_byte, end_byte) values (?1, ?2, ?3)").map_err(|e| w("write spans", e))?;
            for (id, file, s, e) in &applied.spans {
                let Some((len, offs)) = texts.get(file.as_str()) else { continue };
                let (s, e) = (*s as usize, (*e).max(*s) as usize);
                if s == 0 || s > offs.len() {
                    continue;
                }
                let start = offs[s - 1] as i64;
                let end = if e < offs.len() { offs[e] as i64 } else { *len as i64 };
                put.execute(params![id, start, end]).map_err(|e| w("write spans", e))?;
            }
        }
        markers(&con, read, removed_files)?;
        con.execute("update meta set v = ?1 where k = 'base_generation'", [&p.generation]).map_err(|e| w("write meta", e))?;
        Ok(true)
    })();
    match r {
        Ok(done) => {
            con.execute_batch("commit").map_err(|e| w("commit", e))?;
            Ok(done)
        }
        Err(f) => {
            let _ = con.execute_batch("rollback");
            Err(f)
        }
    }
}

/// Recomputes the sidecar's aggregates from the graph, when the sidecar answers for the index as it
/// is now. Returns false when it does not (the next call rebuilds it whole).
pub fn refresh_facts(p: &Project) -> Res<bool> {
    let path = crate::sidecar::path(&p.name)?;
    if !path.is_file() {
        return Ok(false);
    }
    let con = Connection::open(&path).map_err(|e| w("open the sidecar", e))?;
    con.busy_timeout(std::time::Duration::from_secs(60)).map_err(|e| w("set busy_timeout", e))?;
    con.execute_batch("pragma journal_mode = delete; begin immediate").map_err(|e| w("begin", e))?;
    let r = (|| -> Res<bool> {
        let gen: String = con.query_row("select v from meta where k = 'base_generation'", [], |r| r.get(0)).map_err(|e| w("read meta", e))?;
        if gen != p.generation {
            return Ok(false);
        }
        crate::enrich::refresh_graph_facts(p, &con)?;
        Ok(true)
    })();
    match r {
        Ok(done) => {
            con.execute_batch("commit").map_err(|e| w("commit", e))?;
            Ok(done)
        }
        Err(f) => {
            let _ = con.execute_batch("rollback");
            Err(f)
        }
    }
}

/// The debt-marker counts (TODO, FIXME and the like) with the changed files counted again, ranked
/// as enrich ranks them: most first, then by path, at most `MARKERS`.
fn markers(con: &Connection, read: &[Read], removed: &[String]) -> Res<()> {
    let mut all: HashMap<String, i64> = {
        let mut st = con.prepare("select key, n from facts where kind = 'marker'").map_err(|e| w("read markers", e))?;
        let rows = st.query_map([], |r| Ok((r.get::<_, String>(0)?, r.get::<_, i64>(1)?))).map_err(|e| w("read markers", e))?;
        rows.filter_map(Result::ok).collect()
    };
    for f in removed {
        all.remove(f);
    }
    for r in read {
        let n = crate::risks::markers(&r.bytes);
        if n > 0 {
            all.insert(r.rel.clone(), n);
        } else {
            all.remove(&r.rel);
        }
    }
    let mut v: Vec<(String, i64)> = all.into_iter().collect();
    v.sort_by(|a, b| b.1.cmp(&a.1).then(a.0.cmp(&b.0)));
    con.execute("delete from facts where kind = 'marker'", []).map_err(|e| w("write markers", e))?;
    let mut put = con.prepare("insert into facts(kind, rank, key, n) values ('marker', ?1, ?2, ?3)").map_err(|e| w("write markers", e))?;
    for (rank, (rel, n)) in v.iter().take(MARKERS).enumerate() {
        put.execute(params![rank as i64 + 1, rel, n]).map_err(|e| w("write markers", e))?;
    }
    Ok(())
}
