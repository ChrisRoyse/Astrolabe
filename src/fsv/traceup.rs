//! Probe: `trace direction=up` against SQL (#1185).
//!
//! `fsv traceup <project>`: for every edge type the project records, the atom with the most
//! incoming edges of that type and one at the median are traced upwards with no depth, through
//! the tool's own entry (`tools::trace::call`). A walk is done here, in SQL on a separate
//! read-only connection: the direct sources over every edge, the steps beyond over
//! resolver-backed call edges only, as the tool says it walks. The shaped answer must list
//! every direct source and entry point in product code, count the rest per folder exactly, give
//! the right total, and cut nothing. The listing call the answer names (`depth=<n>`) must then
//! list every row the walk found. A `via` the index does not record must be refused.

use super::{check, record};
use crate::atom::rid;
use crate::fail::{sql, Res};
use rusqlite::Connection;
use serde_json::{json, Value};
use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};

/// When an edge is resolver-backed, as `trace` documents it: a call the resolver bound, a test
/// edge standing on such a call, any other edge type as recorded.
fn firm() -> String {
    format!(
        "((case when e.type = 'TESTS' then exists(select 1 from edges k where k.source_id = e.source_id and k.target_id = e.target_id \
         and k.type = 'CALLS' and {} = 1) when e.type <> 'CALLS' then 1 else {} end) = 1)",
        crate::firm::sql("k.properties"),
        crate::firm::sql("e.properties")
    )
}

/// The precise calls of the project, read here on their own connection, when built against the
/// base's current generation: for call edges the tool then keeps a name-matched edge between two
/// covered files only when a precise call joins the two nodes, counts a precise call as
/// resolver-backed, and adds precise calls the base lacks (`src/precise/mod.rs`).
struct Precise {
    con: Connection,
}

impl Precise {
    fn open(db: &Connection, project: &str) -> Option<Precise> {
        let gen: String = db
            .query_row("select (select v from store_meta where k = 'db_uid') || '.' || (select v from store_meta where k = 'mutation_gen')", [], |r| r.get(0))
            .ok()?;
        let path = crate::precise::db_path(project, &gen).ok()?;
        let con = Connection::open_with_flags(path, rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY).ok()?;
        let g: String = con.query_row("select v from meta where k = 'generation'", [], |r| r.get(0)).ok()?;
        (g == gen).then_some(Precise { con })
    }
    fn covers(&self, file: &str) -> bool {
        self.con.query_row("select 1 from covered where file = ?1", [file], |_| Ok(())).is_ok()
    }
    fn callers(&self, id: i64) -> Vec<i64> {
        let Ok(mut st) = self.con.prepare("select source_id from calls where target_id = ?1") else { return Vec::new() };
        st.query_map([id], |r| r.get(0)).map(|r| r.filter_map(Result::ok).collect()).unwrap_or_default()
    }
}

/// What reaches `id` over one edge type, as the tool documents it: every edge at the first step,
/// resolver-backed ones after; for calls with a precise index, its rules applied.
fn up_from(db: &Connection, pc: Option<&Precise>, ty: &str, id: i64, first: bool) -> Res<Vec<i64>> {
    // Going up over calls, `trace` also takes the functions that hand this one over by reference
    // (CALL_REFERENCE, tools::reach::callers since 6c09542); the walk here does the same.
    let mut st = db
        .prepare_cached(&format!(
            "select e.source_id, {} from edges e where e.target_id = ?1 and (e.type = ?2 or (?2 = 'CALLS' and e.type = 'CALL_REFERENCE'))",
            firm()
        ))
        .map_err(|e| sql("traceup", e))?;
    let rows: Vec<(i64, bool)> = st.query_map(rusqlite::params![id, ty], |r| Ok((r.get(0)?, r.get(1)?))).map_err(|e| sql("traceup", e))?.filter_map(Result::ok).collect();
    let file_of = |n: i64| -> String { db.query_row("select file_path from nodes where id = ?1", [n], |r| r.get(0)).unwrap_or_default() };
    let mut out: Vec<(i64, bool)> = Vec::new();
    match pc.filter(|pc| ty == "CALLS" && pc.covers(&file_of(id))) {
        Some(pc) => {
            let sure: HashSet<i64> = pc.callers(id).into_iter().collect();
            for (s, firm) in rows {
                if sure.contains(&s) {
                    out.push((s, true));
                } else if firm || !pc.covers(&file_of(s)) {
                    out.push((s, firm));
                }
            }
            for s in sure {
                if !out.iter().any(|x| x.0 == s) {
                    out.push((s, true));
                }
            }
        }
        None => out = rows,
    }
    let mut seen = HashSet::new();
    Ok(out.into_iter().filter(|(s, firm)| (first || *firm) && seen.insert(*s)).map(|x| x.0).collect())
}

struct Walk {
    depth: HashMap<i64, usize>,
    roots: HashSet<i64>,
}

fn walk_up(db: &Connection, pc: Option<&Precise>, ty: &str, from: i64) -> Res<Walk> {
    let mut w = Walk { depth: HashMap::from([(from, 0)]), roots: HashSet::new() };
    let mut frontier = vec![from];
    let mut d = 0;
    while !frontier.is_empty() {
        d += 1;
        let mut next = Vec::new();
        for id in frontier {
            let up = up_from(db, pc, ty, id, d == 1)?;
            if up.is_empty() {
                w.roots.insert(id);
            }
            for u in up {
                if let std::collections::hash_map::Entry::Vacant(v) = w.depth.entry(u) {
                    v.insert(d);
                    next.push(u);
                }
            }
        }
        frontier = next;
    }
    Ok(w)
}

/// The answer's body: past the status, `as`/`alt` lines and the card of the atom traced.
fn body(pk: &str) -> Vec<&str> {
    pk.lines().skip(1).filter(|l| !(l.starts_with("as  ") || l.starts_with("alt  "))).skip(1).collect()
}

/// The shaped answer against the walk: listed receipts, per-folder counts, the total.
fn shaped(db: &Connection, pk: &str, w: &Walk, about: i64) -> Res<(bool, Value)> {
    let (mut listed, mut between, mut tests) = (BTreeSet::new(), BTreeMap::<String, usize>::new(), BTreeMap::<String, usize>::new());
    for (&id, &d) in w.depth.iter().filter(|(&i, _)| i != about) {
        let file: String = db.query_row("select file_path from nodes where id = ?1", [id], |r| r.get(0)).map_err(|e| sql("traceup", e))?;
        let folder = format!("{}/", crate::pathkind::dir(&file));
        if crate::pathkind::is_test(&file) {
            *tests.entry(folder).or_default() += 1;
        } else if d == 1 || w.roots.contains(&id) {
            listed.insert(rid(id));
        } else {
            *between.entry(folder).or_default() += 1;
        }
    }
    let (mut got, mut got_between, mut got_tests) = (BTreeSet::new(), BTreeMap::new(), BTreeMap::new());
    let mut section = "";
    for l in body(pk) {
        if !l.starts_with(' ') {
            section = if l.starts_with("product code in between:") { "between" } else if l.starts_with("product code:") { "listed" } else if l.starts_with("tests:") { "tests" } else { "" };
            continue;
        }
        match section {
            "listed" => got.extend(l.split_whitespace().filter(|w| w.starts_with("r:")).map(String::from)),
            "between" | "tests" => {
                if let Some((n, d)) = l.trim().split_once("  ") {
                    let m = if section == "tests" { &mut got_tests } else { &mut got_between };
                    m.insert(d.to_string(), n.parse::<usize>().unwrap_or(0));
                }
            }
            _ => {}
        }
    }
    let total = w.depth.len() - 1;
    let first: Option<usize> = body(pk).first().and_then(|l| l.split_whitespace().next()).and_then(|x| x.parse().ok());
    let ok = got == listed && got_between == between && got_tests == tests && (total == 0 || first == Some(total)) && !pk.contains("left out");
    let n = |m: &BTreeMap<String, usize>| m.values().sum::<usize>();
    Ok((ok, json!({"total": [first, total], "listed": [got.len(), listed.len()], "between": [n(&got_between), n(&between)], "tests": [n(&got_tests), n(&tests)]})))
}

fn trace(project: &str, extra: Value) -> Res<String> {
    let mut args = json!({"project": project, "direction": "up"});
    if let (Some(a), Some(e)) = (args.as_object_mut(), extra.as_object()) {
        a.extend(e.clone());
    }
    crate::tools::trace::call(&args)
}

pub fn run(args: &[String]) -> Res<Value> {
    let Some(project) = args.first() else {
        return Err(crate::fail::Fail::new("bad_args", "usage: fsv traceup <project>", "name an indexed project"));
    };
    let db = Connection::open_with_flags(crate::paths::base_store()?.join(format!("{project}.db")), rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY).map_err(|e| sql("open for readback", e))?;
    let types: Vec<String> = {
        let mut st = db.prepare("select distinct type from edges where project = ?1").map_err(|e| sql("traceup", e))?;
        let v = st.query_map([project], |r| r.get(0)).map_err(|e| sql("traceup", e))?.filter_map(Result::ok).collect();
        v
    };
    let pc = Precise::open(&db, project);
    let (mut cases, mut fail) = (Vec::new(), Vec::new());
    let mut slowest = 0f64;
    for ty in &types {
        // The most-reached atom and the median one, by distinct sources of this type.
        let mut st = db
            .prepare("select target_id from edges where project = ?1 and type = ?2 and source_id <> target_id group by target_id order by count(distinct source_id) desc, target_id")
            .map_err(|e| sql("traceup", e))?;
        let targets: Vec<i64> = st.query_map(rusqlite::params![project, ty], |r| r.get(0)).map_err(|e| sql("traceup", e))?.filter_map(Result::ok).collect();
        let picks: BTreeSet<i64> = [targets.first(), targets.get(targets.len() / 2)].into_iter().flatten().copied().collect();
        for id in picks {
            let t = std::time::Instant::now();
            let pk = trace(project, json!({"from": rid(id), "via": ty.to_lowercase()}))?;
            let secs = t.elapsed().as_secs_f64();
            slowest = slowest.max(secs);
            let w = walk_up(&db, pc.as_ref(), ty, id)?;
            let (ok, detail) = if ty.starts_with("TESTS") {
                // The card of the atom can run over several lines (a long signature): its own receipt is not a row.
                let mut got: BTreeSet<String> = body(&pk).iter().flat_map(|l| l.split_whitespace().filter(|x| x.starts_with("r:")).map(String::from).collect::<Vec<_>>()).collect();
                got.remove(&rid(id));
                let want: BTreeSet<String> = w.depth.keys().filter(|&&i| i != id).map(|&i| rid(i)).collect();
                (got == want && !pk.contains("left out"), json!({"listed": [got.len(), want.len()]}))
            } else {
                shaped(&db, &pk, &w, id)?
            };
            // The listing the answer names covers every row the walk found.
            let listing = pk.lines().find_map(|l| l.split_once("list them: trace ").map(|(_, c)| c.to_string()));
            let mut covered = Value::Null;
            let mut list_ok = true;
            if let Some(call) = listing {
                let mut extra = json!({"from": rid(id), "via": ty.to_lowercase()});
                for kv in call.split_whitespace() {
                    match kv.split_once('=') {
                        Some(("depth", d)) => extra["depth"] = json!(d.parse::<u64>().unwrap_or(1)),
                        Some(("guess", g)) => extra["guess"] = json!(g == "true"),
                        _ => {}
                    }
                }
                let tree = trace(project, extra)?;
                let got: BTreeSet<String> = tree.lines().flat_map(|l| l.split_whitespace().filter(|x| x.starts_with("r:")).map(String::from).collect::<Vec<_>>()).collect();
                let missing = w.depth.keys().filter(|&&i| i != id && !got.contains(&rid(i))).count();
                list_ok = missing == 0 && !tree.contains("left out");
                covered = json!({"missing_from_listing": missing, "left_out": tree.contains("left out")});
            }
            let case = json!({"type": ty, "atom": rid(id), "rows": w.depth.len() - 1, "seconds": secs, "detail": detail, "listing": covered});
            if !(ok && list_ok) {
                fail.push(case.clone());
            }
            cases.push(case);
        }
    }
    let refused = trace(project, json!({"from": "r:0", "via": "no_such_edge"})).err().map(|f| f.code.to_string());
    let checks = vec![
        check("every_up_walk_matches_sql", fail.is_empty() && !cases.is_empty(), json!({"cases": cases.len(), "failed": fail}), json!("0 failed")),
        check("unknown_via_refused", refused.as_deref() == Some("bad_args"), json!(refused), json!("bad_args")),
    ];
    Ok(record("traceup", checks, json!({"project": project, "precise_calls_applied": pc.is_some(), "edge_types": types, "slowest_seconds": slowest, "cases": cases})))
}
