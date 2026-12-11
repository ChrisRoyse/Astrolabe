//! The functions behind the catalog: one per kind of question, each a read-only query on the
//! base graph. No list is capped (#1185: answers carry full meaning); only the agent's
//! `budget_tokens` cuts an answer, and the answer then says what it left out.
//!
//! Cost against the largest qualification repository (kubernetes: 340,000 nodes, 1.6 million
//! edges), measured by `astrolabe fsv ask`: an atom's facts and edges are index ranges on
//! `(source_id, type)` / `(target_id, type)`; `top_degree` groups one edge type's index range
//! (at most 591,482 rows for USAGE); `none_in`, `filter`, `top`, `list`, `count` and
//! `name_contains` read the node rows of the asked kinds once (at most 117,084 for Variable),
//! narrowed by a folder when one is given. Reach and path walk the whole graph they can reach,
//! unless the question names a depth.

use crate::atom::{self, rid, Atom};
use crate::base::adapter::Project;
use crate::fail::{sql, Res};
use rusqlite::params;
use serde_json::Value;
use super::shape;
use std::collections::{HashMap, VecDeque};

/// The SQL row limit bound as ?2: none.
const ALL: i64 = i64::MAX;

/// One answer: lines of text, how many items they list, the total that exists, and whether a
/// search stopped at its cap.
pub struct Answer {
    pub lines: Vec<String>,
    pub items: usize,
    pub total: Option<i64>,
    pub cut: bool,
    /// Some lines are name-matched call edges: leads to verify, not recorded facts.
    pub lead: bool,
}

impl Answer {
    fn of(lines: Vec<String>) -> Answer {
        let items = lines.len();
        Answer { lines, items, total: None, cut: false, lead: false }
    }
}

pub fn line(a: &Atom) -> String {
    format!("{}  {}:{}-{}  {}  {}", a.label, a.file, a.start, a.end, a.full(), rid(a.id))
}

fn in_list(labels: &[String]) -> String {
    labels.iter().map(|l| format!("'{}'", l.replace('\'', ""))).collect::<Vec<_>>().join(",")
}

/// The edge types a question reads (its own, plus any name the base records the same fact under)
/// and whether it reads both directions: a symmetric relation is stored once per pair.
pub struct Rel<'a> {
    pub types: Vec<&'a str>,
    pub both: bool,
}

impl Rel<'_> {
    /// The types as an SQL list; they come from the compiled-in catalog, never from the question.
    fn sql(&self) -> String {
        self.types.iter().map(|t| format!("'{}'", t.replace('\'', ""))).collect::<Vec<_>>().join(",")
    }
    fn dirs(&self, out: bool) -> Vec<bool> {
        if self.both {
            vec![true, false]
        } else {
            vec![out]
        }
    }
    fn name(&self) -> String {
        self.types.join("|")
    }
    /// An answer about what reaches an atom (`out` false) is shaped: product rows listed, tests
    /// counted per folder. A question about tests themselves, or a symmetric one, is listed whole.
    fn shaped(&self, out: bool) -> bool {
        // `ASTROLABE_SHAPE=off` lists every row flat: the collection arm of the layer-2 data runs,
        // so what agents go on to use is seen among all rows, not only the ones the shape lists.
        static OFF: std::sync::OnceLock<bool> = std::sync::OnceLock::new();
        let off = *OFF.get_or_init(|| std::env::var("ASTROLABE_SHAPE").is_ok_and(|v| v == "off"));
        !off && !out && !self.both && !self.types.iter().any(|t| t.starts_with("TESTS"))
    }
    /// What the rows are, for the totals line.
    fn noun(&self) -> String {
        match self.types.first().copied().unwrap_or("") {
            "CALLS" => "callers".into(),
            t => format!("{} sources", t.to_lowercase()),
        }
    }
    fn degree(&self, p: &Project, id: i64, out: bool) -> Res<i64> {
        let mut n = 0;
        for d in self.dirs(out) {
            for t in &self.types {
                n += atom::degree(p, id, t, d)?;
            }
        }
        Ok(n)
    }
}

/// `and` clause narrowing node rows `n` to a folder or file, bound as ?3.
const SCOPED: &str = "and (?3 = '' or n.file_path = ?3 or substr(n.file_path, 1, length(?3) + 1) = ?3 || '/')";

fn atoms(p: &Project, q: &str, scope: &str, extra: &[&dyn rusqlite::ToSql]) -> Res<Vec<Atom>> {
    let mut st = p.con.prepare(q).map_err(|e| sql("ask", e))?;
    let mut args: Vec<&dyn rusqlite::ToSql> = vec![&p.name, &ALL, &scope];
    args.extend_from_slice(extra);
    let ids: Vec<i64> = st.query_map(args.as_slice(), |r| r.get(0)).map_err(|e| sql("ask", e))?.filter_map(Result::ok).collect();
    let mut out = Vec::new();
    for id in ids {
        out.extend(atom::by_id(p, id)?);
    }
    Ok(out)
}

fn count(p: &Project, q: &str, scope: &str, extra: &[&dyn rusqlite::ToSql]) -> Res<i64> {
    let mut args: Vec<&dyn rusqlite::ToSql> = vec![&p.name, &ALL, &scope];
    args.extend_from_slice(extra);
    p.con.query_row(q, args.as_slice(), |r| r.get(0)).map_err(|e| sql("ask", e))
}

/// A fact the base records about the atom itself, or in its properties.
pub fn fact(p: &Project, op: &str, key: &str, a: &Atom) -> Res<Answer> {
    Ok(Answer::of(match op {
        "location" | "label" => vec![line(a)],
        "qualified_name" if a.full() != a.qn => vec![format!("{}  {}", a.qn, rid(a.id)), format!("as Type.member: {}", a.full())],
        "qualified_name" => vec![format!("{}  {}", a.qn, rid(a.id))],
        "span" => vec![format!("{} lines  {}:{}-{}  {}", a.end - a.start + 1, a.file, a.start, a.end, rid(a.id))],
        "source" => source(p, a)?,
        _ => match &a.props[key] {
            Value::Null => vec![format!("{key}: not recorded for {}  {}", a.full(), rid(a.id))],
            Value::String(s) => vec![format!("{key}: {}", s.split_whitespace().collect::<Vec<_>>().join(" "))],
            v => vec![format!("{key}: {v}")],
        },
    }))
}

/// The atom's lines as they are on disk now; the packet's freshness line says if they changed.
fn source(p: &Project, a: &Atom) -> Res<Vec<String>> {
    let path = p.root.join(&a.file);
    let text = std::fs::read_to_string(&path).map_err(|e| crate::fail::io("file_unreadable", &path.display().to_string(), e, "re-index the project"))?;
    let mut out = vec![line(a)];
    out.extend(text.lines().skip((a.start - 1).max(0) as usize).take((a.end - a.start + 1).max(1) as usize).map(str::to_string));
    Ok(out)
}

/// Neighbours over one edge type. Name-matched call edges are kept and marked `~>`.
pub fn edges(p: &Project, a: &Atom, r: &Rel, out: bool) -> Res<Answer> {
    let edges = r.degree(p, a.id, out)?;
    let mut nbs: Vec<atom::Nb> = Vec::new();
    let mut have = std::collections::HashSet::new();
    for d in r.dirs(out) {
        for nb in atom::neighbours(p, a.id, &r.types, d, usize::MAX, false)? {
            if have.insert(nb.id) {
                nbs.push(nb);
            }
        }
    }
    let lead = nbs.iter().any(|n| !n.firm);
    if r.shaped(out) {
        let items = nbs.len();
        let rows: Vec<shape::Row> = nbs.into_iter().map(|nb| shape::Row { depth: 1, nb, via: None, root: false }).collect();
        let mut lines = shape::reaching(p, a, &rows, &r.noun(), false);
        if edges as usize != items {
            lines.push(format!("{edges} {} edges join these {items}", r.name()));
        }
        return Ok(Answer { lines, items, total: Some(items as i64), cut: false, lead });
    }
    let arrow = |firm: bool| if firm { "->" } else { "~>" };
    let mut lines = nbs.iter().map(|n| format!("{} {}  {}:{}  {}", arrow(n.firm), n.name, n.file, n.start, rid(n.id))).collect::<Vec<_>>();
    let items = lines.len();
    // Every neighbour is listed; a pair joined by several edges (one per import line, say) is one row.
    if edges as usize != items {
        lines.push(format!("{edges} {} edges join these {items}", r.name()));
    }
    Ok(Answer { lines, items, total: Some(items as i64), cut: false, lead })
}

pub fn exists(p: &Project, a: &Atom, b: &Atom, r: &Rel) -> Res<Answer> {
    let q = format!("select count(*) from edges where type in ({}) and ((source_id = ?1 and target_id = ?2) or (?3 and source_id = ?2 and target_id = ?1))", r.sql());
    let n: i64 = p.con.query_row(&q, params![a.id, b.id, r.both], |row| row.get(0)).map_err(|e| sql("ask", e))?;
    let verdict = if n > 0 { "yes" } else { "no: no such edge is recorded" };
    let arrow = if r.both { "-" } else { "->" };
    Ok(Answer::of(vec![format!("{verdict}  {} -[{}]{arrow} {}  ({} {}, {} {})", a.full(), r.name(), b.full(), rid(a.id), a.file, rid(b.id), b.file)]))
}

pub fn degree(p: &Project, a: &Atom, r: &Rel, out: bool) -> Res<Answer> {
    let n = r.degree(p, a.id, out)?;
    let way = if r.both { "touching" } else if out { "from" } else { "into" };
    Ok(Answer::of(vec![format!("{n}  {} edges {way} {}  {}", r.name(), a.full(), rid(a.id))]))
}

/// Breadth-first over one edge type, to `depth` when the question names one, resolver-backed
/// call edges only.
pub fn reach(p: &Project, a: &Atom, r: &Rel, down: bool, depth: Option<usize>) -> Res<Answer> {
    let mut seen: HashMap<i64, usize> = HashMap::from([(a.id, 0)]);
    let mut queue = VecDeque::from([(a.id, 0usize)]);
    let mut found: Vec<(usize, atom::Nb, i64)> = Vec::new();
    let mut ends = std::collections::HashSet::new();
    while let Some((id, d)) = queue.pop_front() {
        if depth.is_some_and(|m| d >= m) {
            continue;
        }
        let nbs = atom::neighbours(p, id, &r.types, down, usize::MAX, r.types.contains(&"CALLS"))?;
        if nbs.is_empty() {
            ends.insert(id);
        }
        for nb in nbs {
            if seen.contains_key(&nb.id) {
                continue;
            }
            seen.insert(nb.id, d + 1);
            queue.push_back((nb.id, d + 1));
            found.push((d + 1, nb, id));
        }
    }
    let total = found.len() as i64;
    if r.shaped(down) {
        let rows: Vec<shape::Row> = found
            .into_iter()
            .map(|(depth, nb, from)| shape::Row { root: ends.contains(&nb.id), via: (from != a.id).then_some(from), depth, nb })
            .collect();
        let lines = shape::reaching(p, a, &rows, &r.noun(), true);
        return Ok(Answer { lines, items: rows.len(), total: Some(total), cut: false, lead: false });
    }
    let lines: Vec<String> = found.iter().map(|(d, n, _)| format!("{d}  {}  {}:{}  {}", n.name, n.file, n.start, rid(n.id))).collect();
    let items = lines.len();
    Ok(Answer { lines, items, total: Some(total), cut: false, lead: false })
}

/// The shortest chain of one edge type from `a` to `b`, resolver-backed call edges only.
pub fn path(p: &Project, a: &Atom, b: &Atom, r: &Rel) -> Res<Answer> {
    let mut prev: HashMap<i64, i64> = HashMap::from([(a.id, a.id)]);
    let mut queue = VecDeque::from([a.id]);
    while let Some(id) = queue.pop_front() {
        if id == b.id {
            break;
        }
        for nb in atom::neighbours(p, id, &r.types, true, usize::MAX, r.types.contains(&"CALLS"))? {
            prev.entry(nb.id).or_insert_with(|| {
                queue.push_back(nb.id);
                id
            });
        }
    }
    if !prev.contains_key(&b.id) {
        let why = format!("no recorded chain; searched all {} nodes {} reaches", prev.len() - 1, a.full());
        return Ok(Answer { lines: vec![format!("no path: {why}")], items: 0, total: Some(0), cut: false, lead: false });
    }
    let mut chain = vec![b.id];
    while *chain.last().unwrap_or(&a.id) != a.id {
        chain.push(prev[chain.last().unwrap_or(&a.id)]);
    }
    chain.reverse();
    let mut lines = Vec::new();
    for id in chain {
        if let Some(x) = atom::by_id(p, id)? {
            lines.push(line(&x));
        }
    }
    Ok(Answer::of(lines))
}

/// A question over every node of some kinds: the operation, its property or edge type, and the
/// folder or file that narrows it.
pub struct Over<'a> {
    pub op: &'a str,
    pub key: &'a str,
    pub rel: &'a Rel<'a>,
    pub dir: &'a str,
    pub labels: &'a [String],
    pub scope: &'a str,
    pub n: usize,
}

/// Questions over every node of some kinds, narrowed by a folder or file.
pub fn over_kind(p: &Project, o: &Over) -> Res<Answer> {
    let Over { op, key, rel, dir, labels, scope, n } = *o;
    let kinds = in_list(labels);
    let base = format!("from nodes n where n.project = ?1 and n.label in ({kinds}) {SCOPED}");
    let none_test = if rel.types.contains(&"TESTS") { "and coalesce(json_extract(n.properties,'$.is_test'),0) = 0 and substr(n.name,1,4) <> 'test'" } else { "" };
    let (list_q, count_q, value): (String, String, Option<String>) = match op {
        "list" => (format!("select n.id {base} order by n.file_path, n.start_line limit ?2"), format!("select count(*) {base}"), None),
        "count" => (String::new(), format!("select count(*) {base}"), None),
        "filter" => {
            let w = format!("and json_extract(n.properties, '$.{key}') = 1");
            (format!("select n.id {base} {w} order by n.file_path, n.start_line limit ?2"), format!("select count(*) {base} {w}"), None)
        }
        "top" => {
            let v = format!("cast(json_extract(n.properties, '$.{key}') as real)");
            (format!("select n.id {base} and {v} is not null order by {v} desc, n.id limit {n}"), format!("select count(*) {base} and {v} is not null"), Some(key.into()))
        }
        "none_in" => {
            let w = format!("and not exists (select 1 from edges e where e.target_id = n.id and e.type in ({})) {none_test}", rel.sql());
            (format!("select n.id {base} {w} order by n.file_path, n.start_line limit ?2"), format!("select count(*) {base} {w}"), None)
        }
        "name_contains" => {
            let w = "and instr(lower(n.name), lower(?4)) > 0";
            (format!("select n.id {base} {w} order by length(n.name), n.id limit ?2"), format!("select count(*) {base} {w}"), None)
        }
        "top_degree" => return top_degree(p, rel, dir == "in", labels, scope, n),
        _ => return Ok(Answer::of(vec![format!("unknown operation {op}")])),
    };
    let needle = key.to_string();
    let extra: Vec<&dyn rusqlite::ToSql> = if op == "name_contains" { vec![&needle] } else { vec![] };
    let total = count(p, &count_q, scope, &extra)?;
    if list_q.is_empty() {
        return Ok(Answer { lines: vec![format!("{total}")], items: 1, total: Some(total), cut: false, lead: false });
    }
    let found = atoms(p, &list_q, scope, &extra)?;
    let lines = found
        .iter()
        .map(|a| match &value {
            Some(k) => format!("{}  {}", a.props[k.as_str()], line(a)),
            None => line(a),
        })
        .collect::<Vec<_>>();
    let items = lines.len();
    Ok(Answer { lines, items, total: Some(total), cut: false, lead: false })
}

fn top_degree(p: &Project, rel: &Rel, incoming: bool, labels: &[String], scope: &str, n: usize) -> Res<Answer> {
    let here = if rel.both { "n.id in (e.source_id, e.target_id)" } else if incoming { "n.id = e.target_id" } else { "n.id = e.source_id" };
    let q = format!(
        "select n.id, count(*) c from edges e join nodes n on {here} where e.project = ?1 and e.type in ({}) \
         and n.label in ({}) {SCOPED} and ?2 > 0 group by n.id order by c desc, n.id limit {}",
        rel.sql(),
        in_list(labels),
        n
    );
    let mut st = p.con.prepare(&q).map_err(|e| sql("ask", e))?;
    let rows: Vec<(i64, i64)> = st.query_map(params![p.name, ALL, scope], |r| Ok((r.get(0)?, r.get(1)?))).map_err(|e| sql("ask", e))?.filter_map(Result::ok).collect();
    let mut lines = Vec::new();
    for (id, c) in rows {
        if let Some(a) = atom::by_id(p, id)? {
            lines.push(format!("{c}  {}", line(&a)));
        }
    }
    Ok(Answer::of(lines))
}

/// Questions about the whole index.
pub fn project(p: &Project, op: &str, scope: &str) -> Res<Answer> {
    let q = match op {
        "languages" => format!("select coalesce(json_extract(n.properties,'$.extension'),'(none)'), count(*) c from nodes n where n.project = ?1 and n.label = 'File' and ?2 > 0 {SCOPED} group by 1 order by c desc"),
        "labels" => format!("select n.label, count(*) c from nodes n where n.project = ?1 and ?2 > 0 {SCOPED} group by 1 order by c desc"),
        _ => "select type, count(*) c from edges where project = ?1 and ?2 > 0 and ?3 = ?3 group by 1 order by c desc".to_string(),
    };
    let mut st = p.con.prepare(&q).map_err(|e| sql("ask", e))?;
    let lines: Vec<String> = st
        .query_map(params![p.name, ALL, scope], |r| Ok(format!("{}  {}", r.get::<_, i64>(1)?, r.get::<_, String>(0)?)))
        .map_err(|e| sql("ask", e))?
        .filter_map(Result::ok)
        .collect();
    Ok(Answer::of(lines))
}
