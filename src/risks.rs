//! Risk pass of enrich: where the problems are likely to be, by counting what is recorded.
//! Each list is a `facts` kind holding at most `KEEP` rows, read by `diagnose`.
//!
//!   complex    functions with the highest cognitive complexity (the base's parser)
//!   long       the longest functions
//!   loopscan   a linear scan inside a loop        (the base's static performance signals)
//!   loopalloc  an allocation inside a loop
//!   recursion  recursion with no guard the parser could see, or recursion inside a loop
//!   untested   the most-called functions that no test reaches
//!   fixprone   files with the most fix and revert commits in the history that was read
//!   dup        pairs of functions the base found near-identical
//!
//! Cost (kubernetes: 97,194 functions and methods): one scan of those nodes with their
//! properties parsed once, three bounded SQL reads. Lists are kept by partial sort.

use crate::base::adapter::Project;
use crate::fail::{Fail, Res};
use rusqlite::{params, Connection};
use serde_json::Value;

const KEEP: usize = 40;

#[derive(Default)]
pub struct Stats {
    pub functions: u64,
    pub lists: u64,
}

fn w(what: &str, e: rusqlite::Error) -> Fail {
    Fail::new("sidecar_write_failed", format!("{what}: {e}"), "check free disk space under the cache root, then re-run enrich")
}

fn r(what: &str, e: rusqlite::Error) -> Fail {
    crate::fail::sql(what, e)
}

struct Top {
    kind: &'static str,
    rows: Vec<(i64, i64, String)>,
}

impl Top {
    fn offer(&mut self, score: i64, id: i64, name: &str) {
        if score <= 0 {
            return;
        }
        self.rows.push((score, id, name.to_string()));
        if self.rows.len() > KEEP * 8 {
            self.rows.sort_by(|a, b| b.0.cmp(&a.0).then(a.1.cmp(&b.1)));
            self.rows.truncate(KEEP);
        }
    }
}

/// What the base's parser recorded about one function, as numbers.
pub struct Signals {
    pub cognitive: i64,
    pub lines: i64,
    pub loop_scan: i64,
    pub loop_alloc: i64,
    pub recursion: i64,
}

pub fn signals(props: &Value) -> Signals {
    let n = |k: &str| props[k].as_i64().unwrap_or(0);
    let b = |k: &str| i64::from(props[k].as_bool().unwrap_or(false));
    Signals {
        cognitive: n("cognitive").max(n("complexity")),
        lines: n("lines"),
        loop_scan: n("linear_scan_in_loop"),
        loop_alloc: n("alloc_in_loop"),
        recursion: 2 * b("unguarded_recursion") + b("recursion_in_loop"),
    }
}

pub fn run(p: &Project, side: &Connection) -> Res<Stats> {
    let mut stats = Stats::default();
    let mut tops = [
        Top { kind: "complex", rows: Vec::new() },
        Top { kind: "long", rows: Vec::new() },
        Top { kind: "loopscan", rows: Vec::new() },
        Top { kind: "loopalloc", rows: Vec::new() },
        Top { kind: "recursion", rows: Vec::new() },
    ];
    {
        let mut st = p
            .con
            .prepare("select id, name, properties from nodes where project = ?1 and label in ('Function','Method') and file_path <> ''")
            .map_err(|e| r("read functions", e))?;
        let mut rows = st.query([&p.name]).map_err(|e| r("read functions", e))?;
        while let Some(row) = rows.next().map_err(|e| r("read functions", e))? {
            let text = row.get_ref(2).map_err(|e| r("function", e))?.as_str().unwrap_or("{}");
            let Ok(props) = serde_json::from_str::<Value>(text) else { continue };
            if props["is_test"].as_bool().unwrap_or(false) {
                continue;
            }
            stats.functions += 1;
            let id: i64 = row.get(0).map_err(|e| r("function", e))?;
            let name = row.get_ref(1).map_err(|e| r("function", e))?.as_str().unwrap_or("");
            let s = signals(&props);
            tops[0].offer(s.cognitive, id, name);
            tops[1].offer(s.lines, id, name);
            tops[2].offer(s.loop_scan, id, name);
            tops[3].offer(s.loop_alloc, id, name);
            tops[4].offer(s.recursion, id, name);
        }
    }
    let mut put = side.prepare("insert into facts(kind, rank, key, n, node_id) values (?1, ?2, ?3, ?4, ?5)").map_err(|e| w("write facts", e))?;
    for top in tops.iter_mut() {
        top.rows.sort_by(|a, b| b.0.cmp(&a.0).then(a.1.cmp(&b.1)));
        for (rank, (score, id, name)) in top.rows.iter().take(KEEP).enumerate() {
            put.execute(params![top.kind, rank as i64 + 1, name, score, id]).map_err(|e| w("write facts", e))?;
        }
        stats.lists += u64::from(!top.rows.is_empty());
    }
    // The most-called functions that no test reaches, over resolver-backed calls.
    let firm = "(json_extract(e.properties,'$.strategy') like 'lsp_%' or json_extract(e.properties,'$.strategy') = 'import_map')";
    let q = format!(
        "select n.name, c.k, n.id from (select e.target_id t, count(*) k from edges e where e.project = ?1 and e.type = 'CALLS' and {firm} \
         group by e.target_id order by k desc limit 3000) c join nodes n on n.id = c.t \
         where n.label in ('Function','Method') and n.file_path <> '' and coalesce(json_extract(n.properties,'$.is_test'),0) = 0 \
         and not exists (select 1 from edges x where x.target_id = n.id and x.type = 'TESTS') order by c.k desc, n.id limit {KEEP}"
    );
    let any_tests: bool = p.con.prepare("select 1 from edges where project = ?1 and type = 'TESTS' limit 1").and_then(|mut s| s.exists([&p.name])).map_err(|e| r("look for test edges", e))?;
    if any_tests {
        let mut st = p.con.prepare(&q).map_err(|e| r("rank untested", e))?;
        let rows: Vec<(String, i64, i64)> = st.query_map([&p.name], |x| Ok((x.get(0)?, x.get(1)?, x.get(2)?))).map_err(|e| r("rank untested", e))?.filter_map(Result::ok).collect();
        for (rank, (name, k, id)) in rows.iter().enumerate() {
            put.execute(params!["untested", rank as i64 + 1, name, k, id]).map_err(|e| w("write facts", e))?;
        }
        stats.lists += u64::from(!rows.is_empty());
    }
    // Near-identical functions, the longer pairs first.
    let q = format!(
        "select s.name || ' ~ ' || t.name, cast(json_extract(s.properties,'$.lines') as integer) l, s.id from edges e join nodes s on s.id = e.source_id \
         join nodes t on t.id = e.target_id where e.project = ?1 and e.type = 'SIMILAR_TO' and json_extract(e.properties,'$.jaccard') >= 0.95 \
         and s.id < t.id and coalesce(json_extract(s.properties,'$.is_test'),0) = 0 and l >= 8 order by l desc, s.id limit {KEEP}"
    );
    {
        let mut st = p.con.prepare(&q).map_err(|e| r("rank duplicates", e))?;
        let rows: Vec<(String, i64, i64)> = st.query_map([&p.name], |x| Ok((x.get(0)?, x.get(1)?, x.get(2)?))).map_err(|e| r("rank duplicates", e))?.filter_map(Result::ok).collect();
        for (rank, (key, lines, id)) in rows.iter().enumerate() {
            put.execute(params!["dup", rank as i64 + 1, key, lines, id]).map_err(|e| w("write facts", e))?;
        }
        stats.lists += u64::from(!rows.is_empty());
    }
    // Files with the most fixes and reverts, among those still in the index.
    let fixes: Vec<(String, i64)> = {
        let mut st = side
            .prepare("select f.path, count(*) from touches t join commits c on c.id = t.commit_id join hfiles f on f.id = t.file_id \
                      where c.class in ('fix','revert') group by t.file_id order by 2 desc, f.path limit 400")
            .map_err(|e| w("rank fixes", e))?;
        let rows = st.query_map([], |x| Ok((x.get(0)?, x.get(1)?))).map_err(|e| w("rank fixes", e))?;
        rows.filter_map(Result::ok).collect()
    };
    let mut rank = 0i64;
    for (path, n) in fixes {
        if rank as usize >= KEEP || n < 2 {
            break;
        }
        if p.file(&path)?.is_some() && !crate::pathkind::is_test(&path) {
            rank += 1;
            put.execute(params!["fixprone", rank, path, n, Option::<i64>::None]).map_err(|e| w("write facts", e))?;
        }
    }
    stats.lists += u64::from(rank > 0);
    Ok(stats)
}

/// How many debt markers a file's bytes hold: TODO, FIXME, HACK, XXX as whole upper-case words.
pub fn markers(bytes: &[u8]) -> i64 {
    let mut n = 0;
    let mut i = 0;
    while i + 3 <= bytes.len() {
        let hit = match bytes[i] {
            b'T' => bytes[i..].starts_with(b"TODO"),
            b'F' => bytes[i..].starts_with(b"FIXME"),
            b'H' => bytes[i..].starts_with(b"HACK"),
            b'X' => bytes[i..].starts_with(b"XXX"),
            _ => false,
        };
        if hit && (i == 0 || !bytes[i - 1].is_ascii_alphanumeric()) {
            n += 1;
            i += 3;
        }
        i += 1;
    }
    n
}
