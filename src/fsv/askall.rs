//! Probe: every catalog question against SQL (#1185).
//!
//! `fsv askall <project>`: for each of the catalog's questions, an instance is picked through a
//! separate read-only SQLite connection (the most-connected atom for an edge question, a
//! recorded value for a property question), the question is answered by `ask::answer` with that
//! decision written here (the model is not under test), and the answer is compared with a query
//! written here from the schema, not taken from `run.rs`: the same receipts, the same counts, the
//! same values. Answers are uncapped, so lists must be whole. A question whose edge type or
//! property the project never records is reported as having no instance, not as passed.

use super::{check, record, status_of};
use crate::ask::{self, Decision};
use crate::atom::rid;
use crate::fail::{sql, Fail, Res};
use rusqlite::{params_from_iter, Connection};
use serde_json::{json, Value};
use std::collections::{BTreeMap, BTreeSet};

/// The edge filter `ask` applies to call edges in reach and path: resolver-backed ones only.
const FIRM: &str = "(e.type <> 'CALLS' or coalesce(json_extract(e.properties,'$.strategy'),'') like 'lsp_%' or json_extract(e.properties,'$.strategy') = 'import_map')";

fn ids(db: &Connection, q: &str, args: &[Value]) -> Res<Vec<i64>> {
    let mut st = db.prepare(q).map_err(|e| sql("askall", e))?;
    use rusqlite::types::Value as Sql;
    let a: Vec<Sql> = args.iter().map(|v| v.as_i64().map(Sql::Integer).unwrap_or_else(|| Sql::Text(v.as_str().map(String::from).unwrap_or_else(|| v.to_string())))).collect();
    let rows = st.query_map(params_from_iter(a.iter()), |r| r.get::<_, i64>(0)).map_err(|e| sql("askall", e))?;
    Ok(rows.filter_map(Result::ok).collect())
}

fn one(db: &Connection, q: &str, args: &[Value]) -> Res<Option<i64>> {
    Ok(ids(db, q, args)?.first().copied())
}

/// The receipts in an answer's body, the `about` line left out.
fn receipts(pk: &str) -> BTreeSet<String> {
    body(pk).iter().filter(|l| !l.starts_with("  @ ")).flat_map(|l| l.split_whitespace().filter(|w| w.starts_with("r:")).map(String::from).collect::<Vec<_>>()).collect()
}

fn body(pk: &str) -> Vec<&str> {
    pk.lines().skip(1).filter(|l| !(l.starts_with("as  ") || l.starts_with("alt  ") || l.starts_with("about  "))).collect()
}

fn first_number(pk: &str) -> Option<f64> {
    body(pk).first().and_then(|l| l.split_whitespace().next()).and_then(|w| w.parse().ok())
}

/// A shaped answer (`ask/shape.rs`) against SQL's rows: the totals line, every product row's
/// receipt, and each test folder's count. Test or product is read from the path by the same
/// syntax rule the index uses (`pathkind::is_test`).
fn shaped(db: &Connection, pk: &str, want: &[i64], about: i64, walk: Option<&Walk>) -> Res<(bool, Value)> {
    let (mut listed, mut between, mut tests) = (BTreeSet::new(), BTreeMap::<String, usize>::new(), BTreeMap::<String, usize>::new());
    for &id in want.iter().filter(|&&i| i != about) {
        let file: String = db.query_row("select file_path from nodes where id = ?1", [id], |r| r.get(0)).map_err(|e| sql("askall", e))?;
        let folder = format!("{}/", crate::pathkind::dir(&file));
        if crate::pathkind::is_test(&file) {
            *tests.entry(folder).or_default() += 1;
        } else if walk.is_none_or(|w| w.depth.get(&id) == Some(&1) || w.roots.contains(&id)) {
            listed.insert(rid(id));
        } else {
            *between.entry(folder).or_default() += 1;
        }
    }
    // The answer's sections, by their header lines.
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
    let total = want.iter().filter(|&&i| i != about).count();
    let ok = got == listed && got_between == between && got_tests == tests && first_number(pk) == Some(total as f64) && !pk.contains("left out");
    let n = |m: &BTreeMap<String, usize>| m.values().sum::<usize>();
    Ok((ok, json!({"total_line": body(pk).first(), "listed": [got.len(), listed.len()], "between": [n(&got_between), n(&between)], "tests": [n(&got_tests), n(&tests)]})))
}

/// A walk upwards done here from SQL: each node's fewest steps to the atom, and the nodes
/// nothing (of these edge types, resolver-backed for calls) reaches in turn.
struct Walk {
    depth: std::collections::HashMap<i64, usize>,
    roots: std::collections::HashSet<i64>,
}

fn walk_up(db: &Connection, types: &str, firm: &str, from: i64) -> Res<Walk> {
    let mut st = db.prepare(&format!("select e.source_id from edges e where e.target_id = ?1 and e.type in ({types}) {firm}")).map_err(|e| sql("askall", e))?;
    let mut w = Walk { depth: std::collections::HashMap::from([(from, 0)]), roots: Default::default() };
    let mut frontier = vec![from];
    let mut d = 0;
    while !frontier.is_empty() {
        d += 1;
        let mut next = Vec::new();
        for id in frontier {
            let up: Vec<i64> = st.query_map([id], |r| r.get(0)).map_err(|e| sql("askall", e))?.filter_map(Result::ok).collect();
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

fn set(v: &[i64]) -> BTreeSet<String> {
    v.iter().map(|&i| rid(i)).collect()
}

struct Case<'a> {
    e: &'a Value,
    kind: String,
    types: String,
    labels: String,
}

impl Case<'_> {
    fn decide(&self, slots: &[(&str, String)]) -> Decision {
        Decision { id: self.e["id"].as_str().unwrap_or("").into(), kind: self.kind.clone(), slots: slots.iter().map(|(k, v)| (k.to_string(), v.clone())).collect(), second: None, act: None, perf: None }
    }
    /// `and` clause: edges `e` of the question's types touching `?1` from `here`.
    fn touching(&self, out: bool) -> String {
        let both = self.e["fn"]["both"].as_bool().unwrap_or(false);
        let (a, b) = if out { ("source_id", "target_id") } else { ("target_id", "source_id") };
        if both {
            format!("e.type in ({}) and (e.{a} = ?1 or e.{b} = ?1)", self.types)
        } else {
            format!("e.type in ({}) and e.{a} = ?1", self.types)
        }
    }
}

/// One question: the verdict, the instance it was asked of, and what differed.
fn one_case(p: &crate::base::adapter::Project, db: &Connection, c: &Case) -> Res<(Option<bool>, Value)> {
    let f = &c.e["fn"];
    let op = f["op"].as_str().unwrap_or("");
    let key = f["key"].as_str().unwrap_or("");
    let proj = json!(p.name);
    let pick_label = format!("select id from nodes where project = ?1 and label in ({}) order by id limit 1", c.labels);
    let ask = |slots: &[(&str, String)]| ask::answer(p, &c.decide(slots), c.e["ask"].as_str().unwrap_or(""), usize::MAX);
    let edge_pick = |out: bool| {
        let col = if out { "source_id" } else { "target_id" };
        format!("select {col} from edges e where e.project = ?1 and e.type in ({}) group by {col} order by count(*) desc, {col} limit 1", c.types)
    };
    let (ok, got, want): (bool, Value, Value) = match op {
        "label" | "location" | "qualified_name" | "span" | "source" => {
            let Some(id) = one(db, "select id from nodes where project = ?1 and label in ('Function','Method') and end_line > start_line order by id limit 1", &[proj])? else { return Ok((None, json!("no function"))) };
            let (label, file, s, e, qn): (String, String, i64, i64, String) = db
                .query_row("select label, file_path, start_line, end_line, qualified_name from nodes where id = ?1", [id], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?, r.get(4)?)))
                .map_err(|e| sql("askall", e))?;
            let pk = ask(&[("x", rid(id))])?;
            let want = match op {
                "qualified_name" => qn,
                "span" => format!("{} lines  {file}:{s}-{e}", e - s + 1),
                "source" => {
                    let text = std::fs::read_to_string(p.root.join(&file)).unwrap_or_default();
                    let n = text.lines().count().saturating_sub(s as usize - 1).min((e - s + 1) as usize);
                    let ok = body(&pk).len() == n + 1 && body(&pk).get(1).copied() == text.lines().nth(s as usize - 1);
                    return Ok((Some(ok), json!({"id": rid(id), "body_lines": body(&pk).len(), "want_lines": n + 1})));
                }
                _ => format!("{label}  {file}:{s}-{e}"),
            };
            (pk.contains(&want), json!(body(&pk).first()), json!(want))
        }
        "prop" => {
            let q = format!("select id from nodes where project = ?1 and label in ({}) and json_extract(properties, '$.{key}') is not null order by id limit 1", c.labels);
            let Some(id) = one(db, &q, &[proj])? else { return Ok((None, json!(format!("no node records {key}")))) };
            let (ty, raw): (String, String) = db
                .query_row(&format!("select json_type(properties, '$.{key}'), cast(json_extract(properties, '$.{key}') as text) from nodes where id = ?1"), [id], |r| Ok((r.get(0)?, r.get(1)?)))
                .map_err(|e| sql("askall", e))?;
            let want = match ty.as_str() {
                "text" => format!("{key}: {}", raw.split_whitespace().collect::<Vec<_>>().join(" ")),
                "true" | "false" => format!("{key}: {ty}"),
                _ => format!("{key}: {raw}"),
            };
            let pk = ask(&[("x", rid(id))])?;
            (body(&pk).first().is_some_and(|l| *l == want), json!(body(&pk).first()), json!(want))
        }
        "edge_out" | "edge_in" | "count_out" | "count_in" => {
            let out = op.ends_with("out");
            let Some(id) = one(db, &edge_pick(out), std::slice::from_ref(&proj))? else { return Ok((None, json!("no such edge"))) };
            let both = f["both"].as_bool().unwrap_or(false);
            let other = if both { "case when e.source_id = ?1 then e.target_id else e.source_id end".to_string() } else if out { "e.target_id".into() } else { "e.source_id".into() };
            let nb = ids(db, &format!("select distinct {other} from edges e where {}", c.touching(out)), &[json!(id)])?;
            let total = one(db, &format!("select count(*) + (select count(*) from edges e where {} and e.source_id = e.target_id and ?2) from edges e where {}", c.touching(out), c.touching(out)), &[json!(id), json!(both as i64)])?.unwrap_or(0);
            let pk = ask(&[("x", rid(id))])?;
            if op.starts_with("count") {
                (first_number(&pk) == Some(total as f64), json!(body(&pk).first()), json!(total))
            } else if !out && !both && !c.types.contains("'TESTS") {
                let (ok, d) = shaped(db, &pk, &nb, id, None)?;
                (ok, d, json!("shaped: product rows listed, tests counted per folder"))
            } else {
                let mut got = receipts(&pk);
                got.remove(&rid(id));
                let mut want = set(&nb);
                want.remove(&rid(id));
                (got == want && !pk.contains("left out"), json!({"receipts": got.len(), "left_out": pk.contains("left out")}), json!({"receipts": want.len(), "edges": total}))
            }
        }
        "exists" => {
            let Some((a, b)) = db
                .query_row(&format!("select source_id, target_id from edges e where e.project = ?1 and e.type in ({}) and source_id <> target_id order by e.id limit 1", c.types), [&p.name], |r| Ok((r.get::<_, i64>(0)?, r.get::<_, i64>(1)?)))
                .ok()
            else {
                return Ok((None, json!("no such edge")));
            };
            let none = one(db, &format!("select n.id from nodes n where n.project = ?2 and n.id <> ?1 and not exists (select 1 from edges e where e.type in ({}) and ((e.source_id = ?1 and e.target_id = n.id) or (e.source_id = n.id and e.target_id = ?1))) order by n.id limit 1", c.types), &[json!(a), proj])?.unwrap_or(a);
            let yes = ask(&[("x", rid(a)), ("y", rid(b))])?;
            let no = ask(&[("x", rid(a)), ("y", rid(none))])?;
            let ok = body(&yes).first().is_some_and(|l| l.starts_with("yes")) && body(&no).first().is_some_and(|l| l.starts_with("no"));
            (ok, json!([body(&yes).first(), body(&no).first()]), json!(["yes", "no"]))
        }
        "reach" => {
            let down = f["dir"] == "down";
            let (from, to) = if down { ("source_id", "target_id") } else { ("target_id", "source_id") };
            let firm = if c.types.contains("'CALLS'") { format!("and {FIRM}") } else { String::new() };
            let Some(id) = one(db, &edge_pick(down), &[proj])? else { return Ok((None, json!("no such edge"))) };
            let want = ids(db, &format!("with recursive r(id) as (select ?1 union select e.{to} from edges e join r on e.{from} = r.id where e.type in ({}) {firm}) select id from r where id <> ?1", c.types), &[json!(id)])?;
            let pk = ask(&[("x", rid(id))])?;
            if !down && !c.types.contains("'TESTS") && f["both"].as_bool() != Some(true) {
                let w = walk_up(db, &c.types, &firm, id)?;
                let (ok, d) = shaped(db, &pk, &want, id, Some(&w))?;
                return Ok((Some(ok), d));
            }
            let mut got = receipts(&pk);
            got.remove(&rid(id));
            (got == set(&want) && !pk.contains("left out"), json!({"receipts": got.len()}), json!({"reachable": want.len()}))
        }
        "path" => {
            let firm = if c.types.contains("'CALLS'") { format!("and {FIRM}") } else { String::new() };
            let Some(a) = one(db, &edge_pick(true), &[proj])? else { return Ok((None, json!("no such edge"))) };
            let q = format!(
                "with recursive r(id, d) as (select ?1, 0 union select e.target_id, r.d + 1 from edges e join r on e.source_id = r.id where e.type in ({}) {firm} and r.d < 3) \
                 select id from r group by id having min(d) = (select max(d) from (select min(d) d from r group by id)) order by id limit 1",
                c.types
            );
            let Some(b) = one(db, &q, &[json!(a)])? else { return Ok((None, json!("no chain"))) };
            let dist = one(db, &format!("with recursive r(id, d) as (select ?1, 0 union select e.target_id, r.d + 1 from edges e join r on e.source_id = r.id where e.type in ({}) {firm} and r.d < 3) select min(d) from r where id = ?2", c.types), &[json!(a), json!(b)])?.unwrap_or(-1);
            let pk = ask(&[("x", rid(a)), ("y", rid(b))])?;
            let chain: Vec<String> = body(&pk).iter().filter_map(|l| l.split_whitespace().last().map(String::from)).collect();
            let mut linked = chain.first() == Some(&rid(a)) && chain.last() == Some(&rid(b)) && chain.len() as i64 == dist + 1;
            for w in chain.windows(2) {
                let ids_of: Vec<i64> = w.iter().filter_map(|r| crate::atom::find(p, r, None).ok()).filter_map(|f| if let crate::atom::Found::One(x) = f { Some(x.id) } else { None }).collect();
                linked &= ids_of.len() == 2
                    && one(db, &format!("select count(*) from edges e where e.type in ({}) {firm} and e.source_id = ?1 and e.target_id = ?2", c.types), &[json!(ids_of[0]), json!(ids_of[1])])?.unwrap_or(0) > 0;
            }
            (linked, json!(chain), json!({"from": rid(a), "to": rid(b), "steps": dist}))
        }
        _ => return over(p, db, c, op, key, &pick_label),
    };
    Ok((Some(ok), json!({"got": got, "want": want})))
}

/// Questions over every node of some kinds, and over the whole index.
fn over(p: &crate::base::adapter::Project, db: &Connection, c: &Case, op: &str, key: &str, pick_label: &str) -> Res<(Option<bool>, Value)> {
    let proj = json!(p.name);
    let ask = |slots: &[(&str, String)]| ask::answer(p, &c.decide(slots), c.e["ask"].as_str().unwrap_or(""), usize::MAX);
    let base = format!("from nodes n where n.project = ?1 and n.label in ({})", c.labels);
    let (ok, got, want) = match op {
        "list" | "filter" | "none_in" | "name_contains" | "count" => {
            let mut args = vec![proj.clone()];
            let mut slots = Vec::new();
            let w = match op {
                "filter" => format!("and json_extract(n.properties, '$.{key}') = 1"),
                "none_in" => {
                    let tests = if c.types.contains("'TESTS'") { "and coalesce(json_extract(n.properties,'$.is_test'),0) = 0 and substr(n.name,1,4) <> 'test'" } else { "" };
                    format!("and not exists (select 1 from edges e where e.target_id = n.id and e.type in ({})) {tests}", c.types)
                }
                "name_contains" => {
                    let Some(id) = one(db, pick_label, std::slice::from_ref(&proj))? else { return Ok((None, json!("no node of the kind"))) };
                    let name: String = db.query_row("select name from nodes where id = ?1", [id], |r| r.get(0)).map_err(|e| sql("askall", e))?;
                    let part: String = name.chars().take(4).collect();
                    slots.push(("x", part.clone()));
                    args.push(json!(part));
                    "and instr(lower(n.name), lower(?2)) > 0".into()
                }
                _ => String::new(),
            };
            let want = ids(db, &format!("select n.id {base} {w}"), &args)?;
            let pk = ask(&slots)?;
            if op == "count" {
                (first_number(&pk) == Some(want.len() as f64), json!(body(&pk).first()), json!(want.len()))
            } else {
                let got = receipts(&pk);
                (got == set(&want) && !pk.contains("left out"), json!({"receipts": got.len(), "status": status_of(&pk)}), json!({"rows": want.len()}))
            }
        }
        "top" => {
            let v = format!("cast(json_extract(n.properties, '$.{key}') as real)");
            let mut want: Vec<f64> = Vec::new();
            let mut st = db.prepare(&format!("select {v} {base} and {v} is not null order by 1 desc limit 10")).map_err(|e| sql("askall", e))?;
            for r in st.query_map([&p.name], |r| r.get::<_, f64>(0)).map_err(|e| sql("askall", e))?.flatten() {
                want.push(r);
            }
            if want.is_empty() {
                return Ok((None, json!(format!("no node records {key}"))));
            }
            let pk = ask(&[])?;
            let got: Vec<f64> = body(&pk).iter().filter_map(|l| l.split_whitespace().next()?.parse().ok()).collect();
            (got == want, json!(got), json!(want))
        }
        "top_degree" => {
            let incoming = c.e["fn"]["dir"] == "in";
            let both = c.e["fn"]["both"].as_bool().unwrap_or(false);
            let ends = if both { "select source_id id from edges e where e.type in (T) union all select target_id from edges e where e.type in (T)" } else if incoming { "select target_id id from edges e where e.type in (T)" } else { "select source_id id from edges e where e.type in (T)" };
            let q = format!("select g.c from (select id, count(*) c from ({}) group by id) g join nodes n on n.id = g.id where n.project = ?1 and n.label in ({}) order by g.c desc limit 10", ends.replace("(T)", &format!("({})", c.types)), c.labels);
            let want: Vec<f64> = ids(db, &q, &[proj])?.into_iter().map(|c| c as f64).collect();
            if want.is_empty() {
                return Ok((None, json!("no such edge")));
            }
            let pk = ask(&[])?;
            let got: Vec<f64> = body(&pk).iter().filter_map(|l| l.split_whitespace().next()?.parse().ok()).collect();
            (got == want, json!(got), json!(want))
        }
        "languages" | "labels" | "edge_types" => {
            let q = match op {
                "languages" => "select coalesce(json_extract(properties,'$.extension'),'(none)') || '|' || count(*) from nodes where project = ?1 and label = 'File' group by 1 is null, coalesce(json_extract(properties,'$.extension'),'(none)')",
                "labels" => "select label || '|' || count(*) from nodes where project = ?1 group by label",
                _ => "select type || '|' || count(*) from edges where project = ?1 group by type",
            };
            let mut st = db.prepare(q).map_err(|e| sql("askall", e))?;
            let want: BTreeSet<String> = st.query_map([&p.name], |r| r.get::<_, String>(0)).map_err(|e| sql("askall", e))?.flatten().collect();
            let pk = ask(&[])?;
            let got: BTreeSet<String> = body(&pk).iter().filter_map(|l| l.split_once("  ").map(|(n, k)| format!("{k}|{n}"))).collect();
            (got == want, json!(got.len()), json!(want.len()))
        }
        _ => return Ok((Some(false), json!(format!("no check for operation {op}")))),
    };
    Ok((Some(ok), json!({"got": got, "want": want})))
}

pub fn run(args: &[String]) -> Res<Value> {
    let Some(project) = args.first() else {
        return Err(Fail::new("bad_args", "usage: fsv askall <project>", "name an indexed project"));
    };
    let p = crate::base::resolve(Some(project))?;
    let db = Connection::open_with_flags(crate::paths::base_store()?.join(format!("{project}.db")), rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY).map_err(|e| sql("open for readback", e))?;
    let cat = ask::catalog();
    let entries = cat["entries"].as_array().cloned().unwrap_or_default();
    let (mut pass, mut fail, mut none) = (Vec::new(), Vec::new(), Vec::new());
    let mut per_op: BTreeMap<String, [usize; 3]> = BTreeMap::new();
    let t = std::time::Instant::now();
    for e in &entries {
        let f = &e["fn"];
        let mut types = vec![f["type"].as_str().unwrap_or("").to_string()];
        types.extend(f["also"].as_array().into_iter().flatten().filter_map(|v| v.as_str().map(String::from)));
        // The first of the question's kinds that the project holds a node of.
        let kinds: Vec<&str> = e["kinds"].as_array().into_iter().flatten().filter_map(Value::as_str).collect();
        let labels_of = |k: &str| cat["kinds"][k].as_array().into_iter().flatten().filter_map(|v| v.as_str().map(|s| format!("'{s}'"))).collect::<Vec<_>>();
        let held = |k: &&&str| one(&db, &format!("select id from nodes where project = ?1 and label in ({}) limit 1", labels_of(k).join(",")), &[json!(project)]).ok().flatten().is_some();
        let kind = kinds.iter().find(held).or(kinds.first()).copied().unwrap_or("none");
        let labels = labels_of(kind);
        let c = Case { e, kind: kind.to_string(), types: types.iter().map(|t| format!("'{t}'")).collect::<Vec<_>>().join(","), labels: labels.join(",") };
        let id = e["id"].as_str().unwrap_or("").to_string();
        let op = f["op"].as_str().unwrap_or("").to_string();
        let slot = per_op.entry(op).or_default();
        match one_case(&p, &db, &c) {
            Ok((Some(true), _)) => {
                slot[0] += 1;
                pass.push(id);
            }
            Ok((Some(false), d)) => {
                slot[1] += 1;
                fail.push(json!({"id": id, "detail": d}));
            }
            Ok((None, why)) => {
                slot[2] += 1;
                none.push(json!({"id": id, "why": why}));
            }
            Err(f) => {
                slot[1] += 1;
                fail.push(json!({"id": id, "error": f.message}));
            }
        }
    }
    let checks = vec![
        check("every_question_with_an_instance_matches_sql", fail.is_empty() && !pass.is_empty(), json!({"passed": pass.len(), "failed": fail.len(), "first_failures": fail.iter().take(25).collect::<Vec<_>>()}), json!("0 failed")),
        check("questions_checked", pass.len() + fail.len() + none.len() == entries.len(), json!({"entries": entries.len(), "no_instance": none.len()}), json!("every catalog entry visited")),
    ];
    Ok(record("askall", checks, json!({"project": project, "per_operation_pass_fail_none": per_op, "no_instance": none, "seconds": t.elapsed().as_secs_f64()})))
}
