//! `ask` (#1185): a question in any words, matched to one the index's schema can answer.
//!
//! The decision model (`model.rs`) reads the text and says which catalog question it is and which
//! words fill its slots, or that no catalog question matches (`not_in_corpus`). Everything after
//! that is exact: slot words resolve against the graph (several matches: `ambiguous` with
//! receipts; none: `not_in_index`), and the question's function runs read-only on the base graph.
//! The catalog is composed from the base schema by `train/decide/catalog.py` and compiled in.

pub mod bert;
pub mod model;
pub mod run;
pub mod shape;

use crate::atom::{self, Atom, Found};
use crate::base::adapter::Project;
use crate::fail::{sql, Fail, Res};
use crate::gate::Status;
use crate::packet::Packet;
use crate::understand::Reading;
use serde_json::Value;
use std::collections::BTreeMap;

const CATALOG: &str = include_str!("../../train/decide/catalog.json");

pub fn catalog() -> &'static Value {
    static C: std::sync::OnceLock<Value> = std::sync::OnceLock::new();
    C.get_or_init(|| serde_json::from_str(CATALOG).unwrap_or(Value::Null))
}

pub fn entry(id: &str) -> Option<&'static Value> {
    catalog()["entries"].as_array()?.iter().find(|e| e["id"] == id)
}

/// What the decision model read: a catalog question (or `not_in_corpus`), the kind asked about,
/// the slot words exactly as they appear in the text, and the runner-up question.
pub struct Decision {
    pub id: String,
    pub kind: String,
    pub slots: BTreeMap<String, String>,
    pub second: Option<String>,
    /// What kind of sentence it is (ask, conclude, plan, aside, cites, require, other) and whether
    /// it is about speed, memory or cost; only a model with those heads says.
    pub act: Option<String>,
    pub perf: Option<bool>,
}

pub const NOT_IN_CORPUS: &str = "not_in_corpus";

/// `astrolabe decide`: one JSON string per line on stdin, one JSON decision per line out (the
/// question it reads as, kind, slot words, runner-up, act, speed). For the harness, which reads
/// an agent's reasoning a turn at a time; the model is loaded once for all the lines.
pub fn decide_lines() -> Res<String> {
    use std::io::BufRead;
    let mut out = String::new();
    for line in std::io::stdin().lock().lines() {
        let line = line.map_err(|e| Fail::new("bad_args", format!("stdin: {e}"), "pass one JSON string per line"))?;
        if line.trim().is_empty() {
            continue;
        }
        let text: String = serde_json::from_str(&line).map_err(|e| Fail::new("bad_args", format!("not a JSON string: {e}"), "pass one JSON string per line"))?;
        let d = model::decide(&text)?;
        out.push_str(&serde_json::json!({"id": d.id, "kind": d.kind, "slots": d.slots, "second": d.second, "act": d.act, "perf": d.perf}).to_string());
        out.push('\n');
    }
    Ok(out)
}

fn labels_of(kind: &str) -> Vec<String> {
    catalog()["kinds"][kind].as_array().map(|a| a.iter().filter_map(|v| v.as_str().map(String::from)).collect()).unwrap_or_default()
}

enum Slot {
    One(Box<Atom>),
    Many(Vec<Atom>),
    None,
}

/// A slot word as an atom: a receipt, name, qualified name or path, else a file or folder
/// whose path is the word or ends with `/word`.
fn resolve(p: &Project, word: &str) -> Res<Slot> {
    let w = word.trim().trim_matches('`').trim_end_matches("()");
    match atom::find(p, w, None)? {
        Found::One(a) => return Ok(Slot::One(a)),
        Found::Many(v) => return Ok(Slot::Many(v)),
        Found::None => {}
    }
    let rel = w.replace('\\', "/").trim_start_matches("./").trim_end_matches('/').to_string();
    let mut st = p
        .con
        .prepare_cached("select id from nodes where project = ?1 and label in ('File','Folder') and (file_path = ?2 or substr(file_path, -length(?2) - 1) = '/' || ?2) limit 50")
        .map_err(|e| sql("ask", e))?;
    let ids: Vec<i64> = st.query_map(rusqlite::params![p.name, rel], |r| r.get(0)).map_err(|e| sql("ask", e))?.filter_map(Result::ok).collect();
    let mut found = Vec::new();
    for id in ids {
        found.extend(atom::by_id(p, id)?);
    }
    Ok(match found.len() {
        0 => Slot::None,
        1 => Slot::One(Box::new(found.remove(0))),
        _ => Slot::Many(found),
    })
}

/// A scope word as the folder or file it names, or `None` when the index holds neither.
fn scope(p: &Project, word: &str) -> Res<Option<String>> {
    let rel = word.trim().trim_matches('`').replace('\\', "/").trim_start_matches("./").trim_end_matches('/').to_string();
    let n: i64 = p
        .con
        .query_row(
            "select count(*) from nodes where project = ?1 and label in ('File','Folder') and (file_path = ?2 or substr(file_path, 1, length(?2) + 1) = ?2 || '/')",
            rusqlite::params![p.name, rel],
            |r| r.get(0),
        )
        .map_err(|e| sql("ask", e))?;
    Ok((n > 0).then_some(rel))
}

fn plan(d: &Decision) -> String {
    let mut s = d.id.clone();
    if d.kind != "none" && !d.kind.is_empty() {
        s.push_str(&format!(" k={}", d.kind));
    }
    for (k, v) in &d.slots {
        s.push_str(&format!(" {k}={v}"));
    }
    s
}

pub fn call(p: &Project, text: &str, budget: usize) -> Res<String> {
    answer(p, &model::decide(text)?, text, budget)
}

/// The answer to a decided question: slot words resolved, the catalog function run. `fsv askall`
/// calls this with a decision it writes itself, to check every catalog question against SQL.
pub fn answer(p: &Project, d: &Decision, text: &str, budget: usize) -> Res<String> {
    let mut read = Reading::new("query", plan(d));
    if let Some(second) = d.second.as_ref().filter(|s| s.as_str() != d.id) {
        read.alts.push(format!("ask={text:?} read as {second}"));
    }
    if d.id == NOT_IN_CORPUS {
        let body = format!(
            "no question this index can answer matches: {text}\n\
             it records code structure only: what is defined where, what calls, uses, imports, tests, implements, inherits, overrides, writes \
             or raises what; signatures, types, parameters, sizes, complexity; files, folders, routes, settings, packages. \
             Runtime values, timings, intent, history, correctness and outside facts are not in it.\n"
        );
        return Ok(Packet::new(Status::NotInCorpus, 0, &p.generation, body).reading(Some(&read)).render_within(budget));
    }
    let e = entry(&d.id).ok_or_else(|| Fail::new("ask_catalog", format!("the model named `{}`, which is not in the catalog", d.id), "rebuild the model against the current catalog"))?;
    let fnv = &e["fn"];
    let op = fnv["op"].as_str().unwrap_or("");
    let ty = fnv["type"].as_str().unwrap_or("");
    let mut types = vec![ty];
    types.extend(fnv["also"].as_array().into_iter().flatten().filter_map(|v| v.as_str()));
    let rel = run::Rel { types, both: fnv["both"].as_bool().unwrap_or(false) };
    let mut atoms: BTreeMap<&str, Atom> = BTreeMap::new();
    for key in ["x", "y"] {
        let needs = e["slots"].as_array().is_some_and(|s| s.iter().any(|v| v == key)) && !(op == "name_contains" && key == "x");
        if !needs {
            continue;
        }
        let Some(word) = d.slots.get(key) else {
            let body = format!("read as `{}`, but no word in the question names {}\nname it, or pass its receipt\n", e["ask"].as_str().unwrap_or(""), if key == "x" { "the thing asked about" } else { "the second thing" });
            return Ok(Packet::new(Status::NotInIndex, 0, &p.generation, body).reading(Some(&read)).render_within(budget));
        };
        match resolve(p, word)? {
            Slot::One(a) => {
                atoms.insert(key, *a);
            }
            Slot::None => {
                let body = format!("`{word}` is not in the index of project {}; do not invent it\n", p.name);
                return Ok(Packet::new(Status::NotInIndex, 0, &p.generation, body).reading(Some(&read)).render_within(budget));
            }
            Slot::Many(v) => {
                let mut body = format!("`{word}` names {} things; ask again with the receipt of the one you mean in its place\n", v.len());
                for a in &v {
                    body.push_str(&format!("{}\n", run::line(a)));
                }
                return Ok(Packet::new(Status::Ambiguous, v.len(), &p.generation, body).reading(Some(&read)).render_within(budget));
            }
        }
    }
    let within = match d.slots.get("f") {
        Some(f) => match scope(p, f)? {
            Some(s) => s,
            None => {
                let body = format!("no file or folder `{f}` is in the index of project {}\n", p.name);
                return Ok(Packet::new(Status::NotInIndex, 0, &p.generation, body).reading(Some(&read)).render_within(budget));
            }
        },
        None => String::new(),
    };
    let n = d.slots.get("n").and_then(|v| v.trim().parse::<usize>().ok()).unwrap_or(10).max(1);
    let kinds = e["kinds"].as_array().map(|a| a.iter().filter_map(|v| v.as_str()).collect::<Vec<_>>()).unwrap_or_default();
    let kind = if kinds.contains(&d.kind.as_str()) { d.kind.clone() } else { kinds.first().map(|s| s.to_string()).unwrap_or_default() };
    let labels = labels_of(&kind);
    let x = atoms.get("x");
    let ans = match (op, x) {
        ("location" | "label" | "qualified_name" | "span" | "source" | "prop", Some(a)) => run::fact(p, op, fnv["key"].as_str().unwrap_or(""), a)?,
        ("edge_out" | "edge_in", Some(a)) => run::edges(p, a, &rel, op == "edge_out")?,
        ("count_out" | "count_in", Some(a)) => run::degree(p, a, &rel, op == "count_out")?,
        ("exists", Some(a)) => run::exists(p, a, &atoms["y"], &rel)?,
        ("reach", Some(a)) => run::reach(p, a, &rel, fnv["dir"] == "down", d.slots.get("n").and_then(|v| v.trim().parse::<usize>().ok()).map(|n| n.max(1)))?,
        ("path", Some(a)) => run::path(p, a, &atoms["y"], &rel)?,
        ("languages" | "labels" | "edge_types", _) => run::project(p, op, &within)?,
        ("name_contains", _) => run::over_kind(p, &run::Over { op, key: d.slots.get("x").map(String::as_str).unwrap_or(""), rel: &rel, dir: "", labels: &labels, scope: &within, n })?,
        (_, _) => run::over_kind(p, &run::Over { op, key: fnv["key"].as_str().unwrap_or(""), rel: &rel, dir: fnv["dir"].as_str().unwrap_or(""), labels: &labels, scope: &within, n })?,
    };
    let mut body = String::new();
    if let Some(a) = x {
        if !matches!(op, "location" | "label" | "source") {
            body.push_str(&format!("about  {}\n", run::line(a)));
        }
    }
    for l in &ans.lines {
        body.push_str(l);
        body.push('\n');
    }
    if let Some(t) = ans.total.filter(|t| *t as usize > ans.items) {
        body.push_str(&format!("left out {} of {t}\n", t as usize - ans.items));
    }
    if ty == "CALLS" && ans.lines.iter().any(|l| l.starts_with("~>")) {
        body.push_str("~> is a name-matched call edge, not a resolver-backed fact\n");
    }
    // An answer that shows a name-matched edge is a lead, as `trace` says of the same edges.
    let status = if ans.cut { Status::Partial } else if ans.lead { Status::Candidate } else { Status::Exact };
    Ok(Packet::new(status, ans.items, &p.generation, body).reading(Some(&read)).render_within(budget))
}
