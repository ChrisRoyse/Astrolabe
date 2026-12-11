//! Atoms and their exact views, read from the base graph one index range at a time.

use crate::base::adapter::Project;
use crate::fail::{sql, Fail, Res};
use rusqlite::params;
use serde_json::Value;

pub struct Atom {
    pub id: i64,
    pub label: String,
    pub name: String,
    pub qn: String,
    pub file: String,
    pub start: i64,
    pub end: i64,
    pub props: Value,
}

/// A neighbour over one edge type, with how many edges and whether a resolver backed them.
pub struct Nb {
    pub id: i64,
    pub name: String,
    pub file: String,
    pub start: i64,
    pub n: i64,
    pub firm: bool,
    /// The line of the call (or other use) the edge records, in the source atom's file.
    pub at: Option<i64>,
}

pub enum Found {
    One(Box<Atom>),
    Many(Vec<Atom>),
    None,
}

const COLS: &str = "id, label, name, qualified_name, file_path, start_line, end_line, properties";

pub fn rid(id: i64) -> String {
    let mut n = id.max(0) as u64;
    let mut s = Vec::new();
    loop {
        s.push(b"0123456789abcdefghijklmnopqrstuvwxyz"[(n % 36) as usize]);
        n /= 36;
        if n == 0 {
            break;
        }
    }
    s.reverse();
    format!("r:{}", String::from_utf8_lossy(&s))
}

pub fn parse_rid(s: &str) -> Option<i64> {
    i64::from_str_radix(s.strip_prefix("r:")?, 36).ok()
}

fn row(r: &rusqlite::Row) -> rusqlite::Result<Atom> {
    let props: String = r.get(7)?;
    Ok(Atom {
        id: r.get(0)?,
        label: r.get(1)?,
        name: r.get(2)?,
        qn: r.get(3)?,
        file: r.get(4)?,
        start: r.get(5)?,
        end: r.get(6)?,
        props: serde_json::from_str(&props).unwrap_or(Value::Null),
    })
}

impl Atom {
    pub fn is_test(&self) -> bool {
        self.props["is_test"].as_bool().unwrap_or(false)
    }

    /// `Parent.name(signature) -> return`, as far as the base recorded it.
    pub fn signature(&self) -> String {
        let parent = self.props["parent_class"].as_str().and_then(|p| p.rsplit('.').next()).map(|p| format!("{p}.")).unwrap_or_default();
        let sig = self.props["signature"].as_str().unwrap_or("").split_whitespace().collect::<Vec<_>>().join(" ");
        let ret = self.props["return_type"].as_str().filter(|r| !r.is_empty()).map(|r| format!(" -> {r}")).unwrap_or_default();
        format!("{parent}{}{sig}{ret}", self.name)
    }

    /// The name with its owner: `pkg.Type.method`. The base leaves the receiver out of
    /// some qualified names (Go methods), so the recorded parent is preferred.
    pub fn full(&self) -> String {
        match self.props["parent_class"].as_str() {
            Some(parent) => format!("{parent}.{}", self.name),
            None => self.qn.clone(),
        }
    }

    /// `Type.method`, or the bare name when the atom has no owner.
    pub fn short(&self) -> String {
        match self.props["parent_class"].as_str().and_then(|p| p.rsplit('.').next()) {
            Some(parent) => format!("{parent}.{}", self.name),
            None => self.name.clone(),
        }
    }

    pub fn doc_line(&self) -> Option<String> {
        let d = self.props["docstring"].as_str()?;
        let clean: String = d
            .lines()
            .map(|l| l.trim().trim_start_matches(['/', '*', '#', '!', '"', '\'']).trim())
            .find(|l| !l.is_empty())?
            .chars()
            .take(160)
            .collect();
        Some(clean)
    }
}

pub fn by_id(p: &Project, id: i64) -> Res<Option<Atom>> {
    let q = format!("select {COLS} from nodes where id = ?1 and project = ?2");
    let mut st = p.con.prepare_cached(&q).map_err(|e| sql("read atom", e))?;
    let mut rows = st.query_map(params![id, p.name], row).map_err(|e| sql("read atom", e))?;
    rows.next().transpose().map_err(|e| sql("read atom", e))
}

fn by_name(p: &Project, name: &str) -> Res<Vec<Atom>> {
    let q = format!("select {COLS} from nodes where project = ?1 and name = ?2 and label not in ('File','Folder','Module','Project','Branch') limit 200");
    let mut st = p.con.prepare_cached(&q).map_err(|e| sql("find atom", e))?;
    let rows = st.query_map(params![p.name, name], row).map_err(|e| sql("find atom", e))?;
    rows.collect::<Result<Vec<_>, _>>().map_err(|e| sql("find atom", e))
}

/// Names that differ only in case, through the FTS name column (no scan of the node table).
fn by_name_any_case(p: &Project, name: &str) -> Res<Vec<Atom>> {
    if name.is_empty() || !name.chars().all(|c| c.is_alphanumeric() || c == '_') {
        return Ok(Vec::new());
    }
    let mut st = p
        .con
        .prepare_cached("select rowid from nodes_fts where nodes_fts match ?1 limit 400")
        .map_err(|e| sql("find atom", e))?;
    let ids: Vec<i64> = st.query_map([format!("name : \"{name}\"")], |r| r.get(0)).map_err(|e| sql("find atom", e))?.filter_map(Result::ok).collect();
    let mut out = Vec::new();
    for id in ids {
        if let Some(a) = by_id(p, id)? {
            let symbol = !matches!(a.label.as_str(), "File" | "Folder" | "Module" | "Project" | "Branch");
            if symbol && a.name.eq_ignore_ascii_case(name) {
                out.push(a);
            }
        }
    }
    Ok(out)
}

/// Resolves a reference: a receipt (`r:1x9k`), a qualified name or suffix (`Kubelet.syncPod`,
/// `Type::method`), a file path, or a bare name. `file` narrows several matches.
pub fn find(p: &Project, reference: &str, file: Option<&str>) -> Res<Found> {
    Ok(resolve(p, reference, file, false)?.0)
}

/// What resolving a reference chose, when it chose (#1182): the reason, the atoms set aside,
/// and the day of the correction that decided it.
#[derive(Default)]
pub struct Choice {
    pub chose: Option<String>,
    pub set_aside: Vec<Atom>,
    pub pinned: Option<String>,
}

/// `find` for a reference the model typed: says what it chose, and lets a kept correction decide.
pub fn find_read(p: &Project, reference: &str, file: Option<&str>) -> Res<(Found, Choice)> {
    resolve(p, reference, file, true)
}

fn resolve(p: &Project, reference: &str, file: Option<&str>, pins: bool) -> Res<(Found, Choice)> {
    let reference = reference.trim();
    let mut choice = Choice::default();
    if let Some(id) = parse_rid(reference) {
        return Ok((by_id(p, id)?.map(|a| Found::One(Box::new(a))).unwrap_or(Found::None), choice));
    }
    if reference.contains('/') || reference.contains('\\') {
        let rel = reference.replace('\\', "/");
        let q = format!("select {COLS} from nodes where project = ?1 and file_path = ?2 and label = 'File' limit 1");
        let mut st = p.con.prepare_cached(&q).map_err(|e| sql("find file", e))?;
        let mut rows = st.query_map(params![p.name, rel], row).map_err(|e| sql("find file", e))?;
        if let Some(a) = rows.next().transpose().map_err(|e| sql("find file", e))? {
            return Ok((Found::One(Box::new(a)), choice));
        }
    }
    let dotted = reference.replace("::", ".").replace('#', ".");
    let last = dotted.rsplit('.').next().unwrap_or(&dotted).trim_end_matches("()");
    let mut hits = by_name(p, last)?;
    let mut why: Vec<String> = Vec::new();
    if hits.is_empty() {
        hits = by_name_any_case(p, last)?;
        if !hits.is_empty() {
            why.push("case differs".into());
        }
    }
    if dotted.contains('.') {
        let suffix = format!(".{}", dotted.trim_end_matches("()")).to_lowercase();
        hits.retain(|a| a.qn.to_lowercase().ends_with(&suffix) || a.full().to_lowercase().ends_with(&suffix));
    }
    if let Some(f) = file {
        let f = f.replace('\\', "/");
        if hits.iter().any(|a| a.file.contains(&f)) {
            hits.retain(|a| a.file.contains(&f));
        }
    }
    if hits.len() > 1 && hits.iter().any(|a| !a.is_test()) {
        let (keep, tests): (Vec<Atom>, Vec<Atom>) = hits.into_iter().partition(|a| !a.is_test());
        hits = keep;
        if hits.len() == 1 {
            why.push(format!("{} test atom{} set aside", tests.len(), if tests.len() == 1 { "" } else { "s" }));
        }
        choice.set_aside = tests;
    }
    // A correction kept for this reference decides what it means: one of the atoms it names
    // (tests included), or the atom the correction named, which may carry another name. A
    // reference that names exactly one atom as written is never overridden.
    if pins && (hits.len() != 1 || !why.is_empty()) {
        if let Some((qn, day)) = crate::understand::pin(&p.name, &format!("atom:{}", crate::understand::norm(reference)))? {
            let is = |a: &Atom| a.full() == qn || a.qn == qn;
            let chosen = if let Some(i) = hits.iter().position(is) {
                Some(hits.remove(i))
            } else if let Some(i) = choice.set_aside.iter().position(is) {
                Some(choice.set_aside.remove(i))
            } else {
                let name = qn.rsplit('.').next().unwrap_or(&qn);
                by_name(p, name)?.into_iter().find(|a| is(a))
            };
            if let Some(c) = chosen {
                choice.set_aside.splice(0..0, hits);
                choice.pinned = Some(day);
                return Ok((Found::One(Box::new(c)), choice));
            }
        }
    }
    if !why.is_empty() && hits.len() == 1 {
        choice.chose = Some(why.join(", "));
    }
    Ok((
        match hits.len() {
            0 => Found::None,
            1 => Found::One(Box::new(hits.remove(0))),
            _ => Found::Many(hits),
        },
        choice,
    ))
}

impl Choice {
    /// The `as` reading of a resolved reference, or `None` when nothing was chosen.
    pub fn reading(&self, tool: &'static str, a: &Atom, arg: &str) -> Option<crate::understand::Reading> {
        if self.chose.is_none() && self.pinned.is_none() {
            return None;
        }
        let mut r = crate::understand::Reading::new(tool, format!("{} {}", a.full(), rid(a.id)));
        r.chose = self.chose.clone();
        r.pinned = self.pinned.clone();
        r.alts = self.set_aside.iter().take(2).map(|x| format!("{arg}={}  ({}:{})", rid(x.id), x.file, x.start)).collect();
        Some(r)
    }
}

/// Neighbours of an atom over the given edge types. `out` follows edges from the atom.
/// Cost: at most `cap` edge rows per type from one index range on `(source_id, type)` or
/// `(target_id, type)`; never the whole edge list of a hub. `firm_only` drops name-matched
/// call edges before the cap applies. Order is the index order; duplicates are merged.
pub fn neighbours(p: &Project, id: i64, types: &[&str], out: bool, cap: usize, firm_only: bool) -> Res<Vec<Nb>> {
    let (here, there) = if out { ("source_id", "target_id") } else { ("target_id", "source_id") };
    // A TESTS edge stands on the test's call to the atom, and is as sure as that call.
    let firm = "case when e.type = 'TESTS' then exists(select 1 from edges k where k.source_id = e.source_id and k.target_id = e.target_id \
                and k.type = 'CALLS' and (coalesce(json_extract(k.properties,'$.strategy'),'') like 'lsp_%' or json_extract(k.properties,'$.strategy') = 'import_map')) \
                when e.type <> 'CALLS' then 1 \
                when coalesce(json_extract(e.properties,'$.strategy'),'') like 'lsp_%' then 1 \
                when json_extract(e.properties,'$.strategy') = 'import_map' then 1 else 0 end";
    let q = format!(
        "select n.id, n.name, n.file_path, n.start_line, {firm}, json_extract(e.properties,'$.line') from edges e join nodes n on n.id = e.{there} \
         where e.{here} = ?1 and e.type = ?2 {} limit ?3",
        if firm_only { format!("and ({firm}) = 1") } else { String::new() }
    );
    let mut st = p.con.prepare_cached(&q).map_err(|e| sql("read neighbours", e))?;
    let mut all: Vec<Nb> = Vec::new();
    let mut at: std::collections::HashMap<i64, usize> = std::collections::HashMap::new();
    for t in types {
        let mut rows = st.query(params![id, t, cap as i64]).map_err(|e| sql("read neighbours", e))?;
        while let Some(r) = rows.next().map_err(|e| sql("read neighbours", e))? {
            let nid: i64 = r.get(0).map_err(|e| sql("read neighbours", e))?;
            let is_firm = r.get::<_, i64>(4).map_err(|e| sql("read neighbours", e))? == 1;
            if let Some(seen) = at.get(&nid).map(|&i| &mut all[i]) {
                seen.n += 1;
                seen.firm |= is_firm;
                continue;
            }
            at.insert(nid, all.len());
            all.push(Nb {
                id: nid,
                name: r.get(1).map_err(|e| sql("read neighbours", e))?,
                file: r.get(2).map_err(|e| sql("read neighbours", e))?,
                start: r.get(3).map_err(|e| sql("read neighbours", e))?,
                n: 1,
                firm: is_firm,
                at: r.get::<_, Option<i64>>(5).ok().flatten(),
            });
        }
    }
    Ok(all)
}

/// How many edges of one type touch the atom. Index-only.
pub fn degree(p: &Project, id: i64, edge: &str, out: bool) -> Res<i64> {
    let here = if out { "source_id" } else { "target_id" };
    let q = format!("select count(*) from edges where {here} = ?1 and type = ?2");
    let mut st = p.con.prepare_cached(&q).map_err(|e| sql("count neighbours", e))?;
    st.query_row(params![id, edge], |r| r.get(0)).map_err(|e| sql("count neighbours", e))
}

pub fn not_found(reference: &str) -> Fail {
    Fail::new("bad_args", format!("`{reference}` is empty or not a usable reference"), "pass a name, a qualified name, a file path or a receipt like r:1x9k")
}
