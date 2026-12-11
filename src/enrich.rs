//! Enrich: one bounded pass over the base graph and the working tree, run when the index changes.
//!
//! Cost on the largest qualification repository (kubernetes: 22,833 files, 330,200 nodes):
//! every indexed file is read once and hashed, its line offsets are held only while its
//! nodes are written, and four aggregate queries run once. Declared peak: 256 MB
//! (one file of at most 16 MiB, its offsets, and SQLite page caches).

use crate::base::adapter::{hex, Project};
use crate::fail::{io, Fail, Res};
use crate::sidecar::{self, ENRICH_VERSION, SCHEMA};
use crate::{lease, paths};
use rusqlite::{params, Connection};
use sha2::{Digest, Sha256};

pub const DECLARED_PEAK_MB: u64 = 512;
const MAX_FILE_BYTES: u64 = 16 * 1024 * 1024;

pub struct Enriched {
    pub files: u64,
    pub files_changed: u64,
    pub files_skipped: u64,
    pub spans: u64,
    pub bytes: u64,
    pub wall_ms: u128,
    pub history: crate::history::Stats,
    pub kernel: crate::kernel::Stats,
    pub motifs: crate::motifs::Stats,
}

fn w(what: &str, e: rusqlite::Error) -> Fail {
    Fail::new("sidecar_write_failed", format!("{what}: {e}"), "check free disk space under the cache root, then re-run enrich")
}

fn r(what: &str, e: rusqlite::Error) -> Fail {
    crate::fail::sql(what, e)
}

fn git_head(root: &std::path::Path) -> String {
    std::process::Command::new("git")
        .arg("-C")
        .arg(root)
        .args(["rev-parse", "HEAD"])
        .output()
        .ok()
        .filter(|o| o.status.success())
        .map(|o| String::from_utf8_lossy(&o.stdout).trim().to_string())
        .unwrap_or_default()
}

/// Byte spans for every node with a line span, file by file.
fn spans(p: &Project, side: &Connection, out: &mut Enriched) -> Res<()> {
    let mut files = p
        .con
        .prepare("select rel_path, sha256 from file_hashes where project = ?1 and rel_path not like '.codebase-memory/%' order by rel_path")
        .map_err(|e| r("list files", e))?;
    let mut nodes = p
        .con
        .prepare("select id, start_line, end_line from nodes where project = ?1 and file_path = ?2 and start_line > 0")
        .map_err(|e| r("list nodes", e))?;
    let mut put = side.prepare("insert or replace into spans(node_id, start_byte, end_byte) values (?1, ?2, ?3)").map_err(|e| w("write spans", e))?;
    let mut skip = side.prepare("insert into facts(kind, rank, key, n) values ('skipped', ?1, ?2, ?3)").map_err(|e| w("write facts", e))?;
    let mut rows = files.query([&p.name]).map_err(|e| r("list files", e))?;
    let mut offsets: Vec<u32> = Vec::new();
    let mut marked: Vec<(i64, String)> = Vec::new();
    while let Some(row) = rows.next().map_err(|e| r("list files", e))? {
        let rel: String = row.get(0).map_err(|e| r("list files", e))?;
        let want: String = row.get(1).map_err(|e| r("list files", e))?;
        out.files += 1;
        let path = p.root.join(&rel);
        let size = std::fs::metadata(&path).map(|m| m.len()).unwrap_or(u64::MAX);
        if size > MAX_FILE_BYTES {
            out.files_skipped += 1;
            skip.execute(params![out.files_skipped as i64, rel, if size == u64::MAX { 1 } else { 2 }]).map_err(|e| w("write facts", e))?;
            continue;
        }
        let Ok(bytes) = std::fs::read(&path) else {
            out.files_skipped += 1;
            skip.execute(params![out.files_skipped as i64, rel, 1]).map_err(|e| w("write facts", e))?;
            continue;
        };
        out.bytes += bytes.len() as u64;
        let marks = crate::risks::markers(&bytes);
        if marks > 0 {
            marked.push((marks, rel.clone()));
        }
        if hex(&Sha256::digest(&bytes)) != want {
            // The working tree moved since the base indexed it; spans would point at the wrong bytes.
            out.files_changed += 1;
            continue;
        }
        offsets.clear();
        offsets.push(0);
        offsets.extend(bytes.iter().enumerate().filter(|(_, b)| **b == b'\n').map(|(i, _)| i as u32 + 1));
        let lines = offsets.len();
        let mut ns = nodes.query(params![p.name, rel]).map_err(|e| r("list nodes", e))?;
        while let Some(n) = ns.next().map_err(|e| r("list nodes", e))? {
            let (id, s, e): (i64, i64, i64) = (n.get(0).map_err(|e| r("node", e))?, n.get(1).map_err(|e| r("node", e))?, n.get(2).map_err(|e| r("node", e))?);
            let (s, e) = (s as usize, e.max(s) as usize);
            if s > lines {
                continue;
            }
            let start = offsets[s - 1] as i64;
            let end = if e < lines { offsets[e] as i64 } else { bytes.len() as i64 };
            put.execute(params![id, start, end]).map_err(|e| w("write spans", e))?;
            out.spans += 1;
        }
    }
    marked.sort_by(|a, b| b.0.cmp(&a.0).then(a.1.cmp(&b.1)));
    let mut mark = side.prepare("insert into facts(kind, rank, key, n) values ('marker', ?1, ?2, ?3)").map_err(|e| w("write facts", e))?;
    for (rank, (n, rel)) in marked.iter().take(200).enumerate() {
        mark.execute(params![rank as i64 + 1, rel, n]).map_err(|e| w("write facts", e))?;
    }
    Ok(())
}

/// Fact kinds computed from the graph alone, recomputed after a patch (`sync::side`).
pub const GRAPH_FACTS: &[&str] = &["fanin", "entry", "hot", "label", "lang", "area", "coverage", "complex", "long", "loopscan", "loopalloc", "recursion", "untested", "dup", "fixprone"];

/// The graph's fact kinds again, for an index a patch changed: they are deleted and recomputed.
pub fn refresh_graph_facts(p: &Project, side: &Connection) -> Res<()> {
    for k in GRAPH_FACTS {
        side.execute("delete from facts where kind = ?1", [k]).map_err(|e| w("clear facts", e))?;
    }
    facts(p, side)?;
    crate::risks::run(p, side)?;
    Ok(())
}

/// Aggregates that cost tens to hundreds of milliseconds on a large graph, computed once.
fn facts(p: &Project, side: &Connection) -> Res<()> {
    let mut put = side.prepare("insert into facts(kind, rank, key, n, node_id) values (?1, ?2, ?3, ?4, ?5)").map_err(|e| w("write facts", e))?;
    let mut run = |kind: &str, q: &str| -> Res<()> {
        let mut st = p.con.prepare(q).map_err(|e| r("aggregate", e))?;
        let mut rows = st.query([&p.name]).map_err(|e| r("aggregate", e))?;
        let mut rank = 0i64;
        while let Some(row) = rows.next().map_err(|e| r("aggregate", e))? {
            rank += 1;
            let key: String = row.get(0).map_err(|e| r("aggregate", e))?;
            let n: i64 = row.get(1).map_err(|e| r("aggregate", e))?;
            let id: Option<i64> = row.get(2).map_err(|e| r("aggregate", e))?;
            put.execute(params![kind, rank, key, n, id]).map_err(|e| w("write facts", e))?;
        }
        Ok(())
    };
    let firm = format!("{} = 1", crate::firm::sql("properties"));
    let fanin = format!(
        "select n.name, c.k, n.id from (select target_id t, count(*) k from edges where project = ?1 and type = 'CALLS' and {firm}          group by target_id order by k desc limit 400) c join nodes n on n.id = c.t          where coalesce(json_extract(n.properties,'$.is_test'),0) = 0 and n.file_path <> ''          and n.label in ('Function','Method','Class','Struct','Interface') order by c.k desc limit 200"
    );
    run("fanin", &fanin)?;
    run("entry", "select file_path, 1, id from nodes where project = ?1 and label in ('Function','Method') \
                  and properties like '%\"is_entry_point\":true%' order by file_path, start_line limit 200")?;
    run("hot", "select file_path, cast(json_extract(properties,'$.change_count') as integer) c, id from nodes \
                where project = ?1 and label = 'File' and c > 1 order by c desc limit 50")?;
    run("label", "select label, count(*), null from nodes where project = ?1 group by label order by 2 desc")?;
    run("lang", "select case when instr(rel_path,'.') = 0 then '(none)' else lower(replace(rel_path, rtrim(rel_path, replace(rel_path,'.','')), '')) end x, \
                 count(*), null from file_hashes where project = ?1 and rel_path not like '.codebase-memory/%' group by x order by 2 desc limit 15")?;
    run("area", "select case when instr(rel_path,'/') = 0 then '.' else substr(rel_path, 1, instr(rel_path,'/') - 1) end d, count(*), null \
                 from file_hashes where project = ?1 and rel_path not like '.codebase-memory/%' group by d order by 2 desc limit 40")?;
    run("coverage", "select kind, count(*), null from index_coverage where project = ?1 group by kind order by 2 desc")?;
    Ok(())
}

/// Text files in the repository the index holds nothing for (no parser for their language, or
/// ignored by the base), by extension: text search reads them, the graph does not. Computed at
/// a full enrich only: a patch changes no file's place in or out of the index.
fn unread(p: &Project, side: &Connection) -> Res<()> {
    let mut put = side.prepare("insert into facts(kind, rank, key, n, node_id) values (?1, ?2, ?3, ?4, ?5)").map_err(|e| w("write facts", e))?;
    let mut st = p.con.prepare("select rel_path from file_hashes where project = ?1").map_err(|e| r("list files", e))?;
    let indexed: Vec<String> = st.query_map([&p.name], |row| row.get(0)).map_err(|e| r("list files", e))?.filter_map(Result::ok).collect();
    let mut by_ext: std::collections::BTreeMap<String, i64> = Default::default();
    for f in crate::tools::scope::unindexed(&p.root, &indexed) {
        if is_binary(&p.root.join(&f)) {
            continue;
        }
        let name = f.rsplit('/').next().unwrap_or(&f);
        let ext = name.rsplit_once('.').filter(|(stem, _)| !stem.is_empty()).map(|(_, e)| e.to_lowercase()).unwrap_or_else(|| "(none)".into());
        *by_ext.entry(ext).or_default() += 1;
    }
    let mut v: Vec<(String, i64)> = by_ext.into_iter().collect();
    v.sort_by(|a, b| b.1.cmp(&a.1).then(a.0.cmp(&b.0)));
    for (rank, (ext, n)) in v.into_iter().enumerate() {
        put.execute(params!["unread", rank as i64 + 1, ext, n, Option::<i64>::None]).map_err(|e| w("write facts", e))?;
    }
    Ok(())
}

/// A file whose first 8 KB hold a NUL byte (an image, an archive) has no text to search.
pub(crate) fn is_binary(path: &std::path::Path) -> bool {
    use std::io::Read;
    let mut buf = [0u8; 8192];
    match std::fs::File::open(path).and_then(|mut f| f.read(&mut buf)) {
        Ok(n) => buf[..n].contains(&0),
        Err(_) => true,
    }
}

/// Builds the sidecar for one project into a temporary file, then swaps it in.
pub fn run(p: &Project) -> Res<Enriched> {
    let _held = lease::admit_index(DECLARED_PEAK_MB, paths::base_index_max_mb().max(DECLARED_PEAK_MB))?;
    let t = std::time::Instant::now();
    let final_path = sidecar::path(&p.name)?;
    let tmp = final_path.with_extension("db.tmp");
    let _ = std::fs::remove_file(&tmp);
    let mut out = Enriched { files: 0, files_changed: 0, files_skipped: 0, spans: 0, bytes: 0, wall_ms: 0, history: Default::default(), kernel: Default::default(), motifs: Default::default() };
    {
        let side = Connection::open(&tmp).map_err(|e| w("create the sidecar", e))?;
        side.execute_batch("pragma journal_mode = off; pragma synchronous = off; pragma cache_size = -8192;").map_err(|e| w("configure the sidecar", e))?;
        side.execute_batch(SCHEMA).map_err(|e| w("create the sidecar schema", e))?;
        side.execute_batch("begin").map_err(|e| w("begin", e))?;
        spans(p, &side, &mut out)?;
        facts(p, &side)?;
        unread(p, &side)?;
        out.history = crate::history::run(&p.root, &side)?;
        out.kernel = crate::kernel::run(p, &side)?;
        out.motifs = crate::motifs::run(p, &side)?;
        crate::risks::run(p, &side)?;
        let commit = git_head(&p.root);
        let stamp = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map(|d| d.as_secs()).unwrap_or(0);
        for (k, v) in [
            ("base_generation", p.generation.clone()),
            ("enrich_version", ENRICH_VERSION.to_string()),
            ("commit", commit),
            ("enriched_at", stamp.to_string()),
            ("files", out.files.to_string()),
            ("files_changed", out.files_changed.to_string()),
            ("files_skipped", out.files_skipped.to_string()),
            ("spans", out.spans.to_string()),
            ("history_commits", out.history.commits.to_string()),
            ("history_until", out.history.until.clone()),
            ("hunk_commits", out.history.hunk_commits.to_string()),
            ("kernel_size", out.kernel.size.to_string()),
            ("kernel_connected", out.kernel.connected.to_string()),
            ("kernel_recall", format!("{:.4}", out.kernel.recall)),
            ("kernel_recall_low", format!("{:.4}", out.kernel.recall_low)),
            ("kernel_queries", out.kernel.queries.to_string()),
            ("kernel_admitted", u8::from(out.kernel.admitted).to_string()),
            ("kernel_reason", out.kernel.reason.clone()),
        ] {
            side.execute("insert into meta(k, v) values (?1, ?2)", params![k, v]).map_err(|e| w("write meta", e))?;
        }
        side.execute_batch("commit").map_err(|e| w("commit", e))?;
    }
    let _ = std::fs::remove_file(&final_path);
    std::fs::rename(&tmp, &final_path).map_err(|e| io("sidecar_write_failed", "move the sidecar into place", e, "close other astrolabe processes and re-run enrich"))?;
    out.wall_ms = t.elapsed().as_millis();
    Ok(out)
}
