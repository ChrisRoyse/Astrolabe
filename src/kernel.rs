//! Kernel pass of enrich: a small set of symbols from which the rest is one step away.
//!
//! The symbol graph is functions, methods and types joined by recorded structure (resolver-
//! backed calls, method ownership, inherits, implements, overrides). A neighbour of a
//! query symbol counts as recovered when it is a kernel member or adjacent to one, so a search
//! that starts at the kernel and takes one step reaches it. Members are chosen greedily
//! until `TRAIN_COVER` of the neighbours of the training symbols are one step away. A fifth
//! of the symbols, by id, are held out as test queries: they add no weight to the choice
//! and an edge between two of them is never read while choosing. Any symbol may be a member,
//! as in use. The kernel is admitted only if the lower 95% bound of recall on the held-out
//! queries, measured over every recorded edge, is at least `GATE`.
//!
//! Cost (kubernetes: 118,588 symbols, about 1.0 M symbol pairs): one scan of `edges`, the
//! pairs held as 8 bytes each while sorted, then 4 bytes a direction. Declared within the
//! enrich peak; a graph above `MAX_PAIRS` is not given a kernel and the reason is recorded.

use crate::base::adapter::Project;
use crate::fail::{Fail, Res};
use rusqlite::{params, Connection};
use std::collections::BinaryHeap;

pub const GATE: f64 = 0.95;
/// Members are added until this share of the training queries' neighbours is one step away.
const TRAIN_COVER: f64 = 0.98;
const MAX_PAIRS: usize = 40_000_000;
const SYMBOLS: &[&str] = &["Function", "Method", "Class", "Struct", "Interface", "Enum", "Type"];
/// Edge types that record structure: resolver-backed calls (filtered below) and what the
/// source states outright. The base's `USAGE`, `WRITES` and `MENTIONS` edges are matched by
/// name alone and its `TESTS` edges follow from its calls, so they are left out.
const STRUCTURE: &[&str] = &["CALLS", "DEFINES_METHOD", "INHERITS", "IMPLEMENTS", "OVERRIDE"];

pub const SCHEMA: &str = "create table kernel(node_id integer primary key, rank integer not null, degree integer not null) without rowid;";

#[derive(Default)]
pub struct Stats {
    pub symbols: u64,
    pub connected: u64,
    pub size: u64,
    pub train_cover: f64,
    pub recall: f64,
    pub recall_low: f64,
    pub queries: u64,
    pub admitted: bool,
    pub reason: String,
}

fn w(what: &str, e: rusqlite::Error) -> Fail {
    Fail::new("sidecar_write_failed", format!("{what}: {e}"), "check free disk space under the cache root, then re-run enrich")
}

fn r(what: &str, e: rusqlite::Error) -> Fail {
    crate::fail::sql(what, e)
}

/// A fifth of the symbols, chosen by id, are test queries.
fn held_out(id: u32) -> bool {
    id.is_multiple_of(5)
}

/// Whether a `CALLS` edge came from a resolver (decision #1168).
fn firm(properties: &str) -> bool {
    properties.contains("\"strategy\":\"lsp_") || properties.contains("\"strategy\":\"import_map\"")
}

struct Graph {
    start: Vec<u32>,
    to: Vec<u32>,
}

impl Graph {
    fn of(&self, n: u32) -> &[u32] {
        &self.to[self.start[n as usize] as usize..self.start[n as usize + 1] as usize]
    }
}

fn load(p: &Project, stats: &mut Stats) -> Res<Option<Graph>> {
    let max_id: i64 = p.con.query_row("select coalesce(max(id), 0) from nodes where project = ?1", [&p.name], |x| x.get(0)).map_err(|e| r("read nodes", e))?;
    let mut symbol = vec![false; max_id as usize + 2];
    {
        let mut st = p.con.prepare("select id, label from nodes where project = ?1").map_err(|e| r("read nodes", e))?;
        let mut rows = st.query([&p.name]).map_err(|e| r("read nodes", e))?;
        while let Some(row) = rows.next().map_err(|e| r("read nodes", e))? {
            let (id, label): (i64, String) = (row.get(0).map_err(|e| r("node", e))?, row.get(1).map_err(|e| r("node", e))?);
            if SYMBOLS.contains(&label.as_str()) {
                symbol[id as usize] = true;
                stats.symbols += 1;
            }
        }
    }
    let mut pairs: Vec<(u32, u32)> = Vec::new();
    {
        let mut st = p.con.prepare("select source_id, target_id, type, properties from edges where project = ?1").map_err(|e| r("read edges", e))?;
        let mut rows = st.query([&p.name]).map_err(|e| r("read edges", e))?;
        while let Some(row) = rows.next().map_err(|e| r("read edges", e))? {
            let (s, d): (i64, i64) = (row.get(0).map_err(|e| r("edge", e))?, row.get(1).map_err(|e| r("edge", e))?);
            if s == d || s > max_id || d > max_id || !symbol[s as usize] || !symbol[d as usize] {
                continue;
            }
            let ty = row.get_ref(2).map_err(|e| r("edge", e))?.as_str().unwrap_or("").to_string();
            if !STRUCTURE.contains(&ty.as_str()) {
                continue;
            }
            if ty == "CALLS" && !firm(row.get_ref(3).map_err(|e| r("edge", e))?.as_str().unwrap_or("")) {
                continue;
            }
            pairs.push((s as u32, d as u32));
            pairs.push((d as u32, s as u32));
            if pairs.len() > MAX_PAIRS {
                stats.reason = format!("the symbol graph has more than {MAX_PAIRS} pair ends; no kernel was built");
                return Ok(None);
            }
        }
    }
    pairs.sort_unstable();
    pairs.dedup();
    let mut start = vec![0u32; max_id as usize + 3];
    for (s, _) in &pairs {
        start[*s as usize + 1] += 1;
    }
    for i in 1..start.len() {
        start[i] += start[i - 1];
    }
    let to: Vec<u32> = pairs.iter().map(|(_, d)| *d).collect();
    Ok(Some(Graph { start, to }))
}

/// Builds the kernel, measures it on held-out symbols and writes it with its measurement.
pub fn run(p: &Project, side: &Connection) -> Res<Stats> {
    side.execute_batch(SCHEMA).map_err(|e| w("create the kernel table", e))?;
    let mut stats = Stats::default();
    let Some(g) = load(p, &mut stats)? else { return Ok(stats) };
    let n = g.start.len() - 1;
    let deg = |i: u32| g.of(i).len();
    // What covering a node is worth to the training queries: one over each query's degree.
    let mut worth = vec![0f64; n];
    let (mut train_queries, mut test_queries) = (0u64, 0u64);
    for q in 0..n as u32 {
        if deg(q) == 0 {
            continue;
        }
        stats.connected += 1;
        if held_out(q) {
            test_queries += 1;
            continue;
        }
        train_queries += 1;
        let share = 1.0 / deg(q) as f64;
        for m in g.of(q) {
            worth[*m as usize] += share;
        }
    }
    if test_queries == 0 || train_queries == 0 {
        stats.reason = "too few connected symbols to measure a kernel".to_string();
        return Ok(stats);
    }
    // An edge between two held-out symbols is never read while choosing members.
    let seen = |k: u32, m: u32| !(held_out(k) && held_out(m));
    let mut chosen_cover = vec![false; n];
    let gain = |k: u32, cover: &[bool]| -> f64 {
        let own = if cover[k as usize] { 0.0 } else { worth[k as usize] };
        own + g.of(k).iter().filter(|m| seen(k, **m) && !cover[**m as usize]).map(|m| worth[*m as usize]).sum::<f64>()
    };
    let scaled = |x: f64| (x * 1e6) as u64;
    let mut heap: BinaryHeap<(u64, std::cmp::Reverse<u32>)> = BinaryHeap::new();
    for k in 0..n as u32 {
        if deg(k) > 0 {
            heap.push((scaled(gain(k, &chosen_cover)), std::cmp::Reverse(k)));
        }
    }
    let mut members: Vec<u32> = Vec::new();
    let mut reached = vec![false; n];
    let mut got = 0f64;
    while let Some((bound, std::cmp::Reverse(k))) = heap.pop() {
        if got >= TRAIN_COVER * train_queries as f64 {
            break;
        }
        let now = scaled(gain(k, &chosen_cover));
        if now == 0 {
            if bound == 0 {
                break;
            }
            continue;
        }
        if heap.peek().is_some_and(|top| now < top.0) {
            heap.push((now, std::cmp::Reverse(k)));
            continue;
        }
        members.push(k);
        reached[k as usize] = true;
        if !chosen_cover[k as usize] {
            chosen_cover[k as usize] = true;
            got += worth[k as usize];
        }
        for m in g.of(k) {
            reached[*m as usize] = true;
            if seen(k, *m) && !chosen_cover[*m as usize] {
                chosen_cover[*m as usize] = true;
                got += worth[*m as usize];
            }
        }
    }
    // The held-out measurement over every recorded edge, query by query, for its interval.
    let (mut sum, mut squares, mut count) = (0f64, 0f64, 0f64);
    for q in (0..n as u32).filter(|q| held_out(*q) && deg(*q) > 0) {
        let hit = g.of(q).iter().filter(|m| reached[**m as usize]).count() as f64 / deg(q) as f64;
        sum += hit;
        squares += hit * hit;
        count += 1.0;
    }
    let mean = sum / count;
    let sd = ((squares / count - mean * mean).max(0.0)).sqrt();
    stats.size = members.len() as u64;
    stats.train_cover = got / train_queries as f64;
    stats.recall = mean;
    stats.recall_low = mean - 1.96 * sd / count.sqrt();
    stats.queries = count as u64;
    stats.admitted = stats.recall_low >= GATE;
    if !stats.admitted {
        stats.reason = format!("held-out recall {:.3} (lower bound {:.3}) is under {GATE}", stats.recall, stats.recall_low);
    }
    let mut put = side.prepare("insert into kernel(rank, node_id, degree) values (?1, ?2, ?3)").map_err(|e| w("write the kernel", e))?;
    for (i, k) in members.iter().enumerate() {
        put.execute(params![i as i64 + 1, *k as i64, deg(*k) as i64]).map_err(|e| w("write the kernel", e))?;
    }
    Ok(stats)
}
