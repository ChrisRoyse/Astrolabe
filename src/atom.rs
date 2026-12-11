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
    /// The base marks it a test (a Zig `test` block, a Rust `#[test]`), whatever its file.
    pub test: bool,
    /// Reached over a call reference only: it hands the callee over (`this.&m`), no call seen.
    pub refers: bool,
}

impl Nb {
    /// Test code: marked a test, or in a test file.
    pub fn in_tests(&self) -> bool {
        self.test || crate::pathkind::is_test(&self.file)
    }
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

/// The innermost symbol in `file` whose span holds `line` (not the file or module itself).
fn at_line(p: &Project, file: &str, line: i64) -> Res<Option<Atom>> {
    let q = format!(
        "select {COLS} from nodes where project = ?1 and (file_path = ?2 or substr(file_path, -length(?2) - 1) = '/' || ?2) \
         and start_line <= ?3 and end_line >= ?3 and label not in ('File', 'Module', 'Folder', 'Package') \
         order by end_line - start_line, start_line desc limit 1"
    );
    let mut st = p.con.prepare_cached(&q).map_err(|e| sql("find atom at line", e))?;
    let mut rows = st.query_map(params![p.name, file, line], row).map_err(|e| sql("find atom at line", e))?;
    rows.next().transpose().map_err(|e| sql("find atom at line", e))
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
    let choice = Choice::default();
    if let Some(id) = parse_rid(reference) {
        return Ok((by_id(p, id)?.map(|a| Found::One(Box::new(a))).unwrap_or(Found::None), choice));
    }
    // A declaration keyword in front (`sub Mojo::Util::url_unescape`, `func Render`) names nothing.
    for kw in ["sub ", "func ", "def ", "fn ", "function ", "fun ", "method "] {
        if let Some(rest) = reference.strip_prefix(kw) {
            return resolve(p, rest, file, pins);
        }
    }
    // `render/json.go:AsciiJSON.Render`: the form agents write for a symbol in a file. The left
    // side is a path when it holds a `/` or an extension; `a::b` (Rust, C++) is not split.
    // `file.fs:271` (or `gin.go:250-255`) is the innermost symbol whose span holds the (first)
    // line; `bytesconv.go::BytesToString` is split at the `::` that follows the path, and
    // `src/utils/get-selected-text.ts#getSelectedText` at the `#` (#1185: read whole, it was
    // "not in index" and impact said nothing depends on it).
    if file.is_none() {
        let path_like = |left: &str| left.contains(['/', '\\']) || left.rsplit_once('.').is_some_and(|(_, ext)| !ext.is_empty() && ext.len() <= 5);
        let split = match reference.split_once("::") {
            Some((left, right)) if path_like(left) => Some((left, right)),
            _ => reference.rsplit_once(':').or_else(|| reference.rsplit_once('#')),
        };
        if let Some((left, right)) = split {
            if path_like(left) && !left.ends_with(':') && !right.is_empty() && !right.starts_with(':') {
                let first = right.split_once('-').filter(|(_, b)| b.bytes().all(|c| c.is_ascii_digit()) && !b.is_empty()).map_or(right, |(a, _)| a);
                if let Ok(line) = first.parse::<i64>() {
                    return Ok((at_line(p, &left.replace('\\', "/"), line)?.map(|a| Found::One(Box::new(a))).unwrap_or(Found::None), choice));
                }
                return resolve(p, right, Some(left), pins);
            }
        }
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
    // Go's `internal/bytesconv.BytesToString`: a package directory, then the name in it.
    if file.is_none() {
        if let Some((dir, tail)) = reference.replace('\\', "/").rsplit_once('/') {
            if let Some((pkg, name)) = tail.split_once('.') {
                if !pkg.is_empty() && !name.is_empty() {
                    // Strict: the file filter alone only narrows when something matches it.
                    let within = format!("{dir}/{pkg}/");
                    let (found, why) = resolve(p, name, Some(&within), pins)?;
                    let inside = |a: &Atom| a.file.contains(&within);
                    let found = match found {
                        Found::One(a) if inside(&a) => Found::One(a),
                        Found::Many(list) if list.iter().all(inside) => Found::Many(list),
                        _ => Found::None,
                    };
                    return Ok((found, why));
                }
            }
        }
    }
    // Go's `binding.BindBody`: no type `binding` holds it, but a folder `binding` holds a
    // `BindBody`. Tried only after `Type.member` found nothing, and strict to that folder.
    if file.is_none() && !reference.contains(['/', '\\', ':', ' ']) {
        if let Some((pkg, name)) = reference.split_once('.') {
            if !pkg.is_empty() && !name.is_empty() && !name.contains('.') {
                let (found, why) = resolve_plain(p, reference, None, pins)?;
                if !matches!(found, Found::None) {
                    return Ok((found, why));
                }
                let folder = format!("{pkg}/");
                let inside = |a: &Atom| a.file.starts_with(&folder) || a.file.contains(&format!("/{folder}"));
                let (found, why) = resolve(p, name, Some(&folder), pins)?;
                let found = match found {
                    Found::One(a) if inside(&a) => Found::One(a),
                    Found::Many(list) if !list.is_empty() && list.iter().all(inside) => Found::Many(list),
                    _ => Found::None,
                };
                return Ok((found, why));
            }
        }
    }
    resolve_plain(p, reference, file, pins)
}

/// The ordinary lookup, once the forms above are read: a bare file name, then the name itself.
fn resolve_plain(p: &Project, reference: &str, file: Option<&str>, pins: bool) -> Res<(Found, Choice)> {
    let mut choice = Choice::default();
    // A bare file name (`context.go`) is the file when the index holds one by that name; read as
    // `Type.member` it would name a member `go` of `context`.
    if reference.contains('.') && !reference.contains(['/', '\\', '(', ' ']) {
        let q = format!("select {COLS} from nodes where project = ?1 and label = 'File' and (file_path = ?2 or substr(file_path, -length(?2) - 1) = '/' || ?2)");
        let mut st = p.con.prepare_cached(&q).map_err(|e| sql("find file", e))?;
        let mut files: Vec<Atom> = st.query_map(params![p.name, reference], row).map_err(|e| sql("find file", e))?.filter_map(Result::ok).collect();
        match files.len() {
            0 => {}
            1 => return Ok((Found::One(Box::new(files.remove(0))), choice)),
            _ => return Ok((Found::Many(files), choice)),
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
    // Call edges, where a precise index was built: it confirms, drops and adds (`precise`).
    let mut all = if let (Some(pc), ["CALLS"]) = (&p.precise, types) {
        let mut all = base_neighbours(p, id, types, out, cap, false)?;
        precise_calls(p, pc, id, out, &mut all)?;
        if firm_only {
            all.retain(|n| n.firm);
        }
        all
    } else {
        base_neighbours(p, id, types, out, cap, firm_only)?
    };
    if types == ["CALLS"] && all.iter().any(|n| !n.firm && n.at.is_some()) {
        unshadow(p, id, out, &mut all)?;
    }
    Ok(all)
}

/// Drops name-matched call edges whose caller binds the callee's name itself (`shadow`).
fn unshadow(p: &Project, id: i64, out: bool, all: &mut Vec<Nb>) -> Res<()> {
    let Some(me) = by_id(p, id)? else { return Ok(()) };
    let mut files = crate::shadow::Files::new(&p.root);
    all.retain(|n| {
        let Some(at) = n.at.filter(|_| !n.firm) else { return true };
        let (file, start, caller, callee) = if out { (&me.file, me.start, &me.name, &n.name) } else { (&n.file, n.start, &n.name, &me.name) };
        !files.shadowed(file, start, at, caller, callee)
    });
    Ok(())
}

/// Applies the precise calls to one node's call edges, where both files are covered: a call it
/// records is resolver-backed; a name-matched edge it does not record is dropped; a call the base
/// missed is added, with its line.
fn precise_calls(p: &Project, pc: &crate::precise::Precise, id: i64, out: bool, all: &mut Vec<Nb>) -> Res<()> {
    let Some(me) = by_id(p, id)? else { return Ok(()) };
    if !pc.covers(&me.file) {
        return Ok(());
    }
    let sure: std::collections::HashMap<i64, i64> = pc.calls(id, out)?.into_iter().collect();
    all.retain_mut(|n| {
        if sure.contains_key(&n.id) {
            n.firm = true;
            if n.at.is_none() {
                n.at = sure.get(&n.id).copied();
            }
            true
        } else if !pc.covers(&n.file) {
            true
        } else if n.firm {
            // The base called it resolver-backed and the precise index, covering both files, has
            // no such call: 0.12.1 marked a Go call through a parameter named `handle` as
            // `lsp_strategy_cross_file` to the method `RouterGroup.handle` (gin). Kept as a lead,
            // not a fact: some indexers miss real calls, so it is not dropped.
            n.firm = false;
            true
        } else {
            false
        }
    });
    for (other, line) in sure {
        if all.iter().any(|n| n.id == other) {
            continue;
        }
        if let Some(a) = by_id(p, other)? {
            all.push(Nb { id: a.id, name: a.name.clone(), file: a.file.clone(), start: a.start, n: 1, firm: true, at: Some(line), test: a.is_test(), refers: false });
        }
    }
    Ok(())
}

fn base_neighbours(p: &Project, id: i64, types: &[&str], out: bool, cap: usize, firm_only: bool) -> Res<Vec<Nb>> {
    let (here, there) = if out { ("source_id", "target_id") } else { ("target_id", "source_id") };
    // A TESTS edge stands on the test's call to the atom, and is as sure as that call. A call
    // reference a language server bound has no strategy; a Groovy `this.&m` names its name guess.
    let firm = format!(
        "case when e.type = 'TESTS' then exists(select 1 from edges k where k.source_id = e.source_id and k.target_id = e.target_id \
         and k.type = 'CALLS' and {} = 1) when e.type = 'CALL_REFERENCE' and json_extract(e.properties,'$.strategy') is not null then {} \
         when e.type <> 'CALLS' then 1 else {} end",
        crate::firm::sql("k.properties"),
        crate::firm::sql("e.properties"),
        crate::firm::sql("e.properties")
    );
    let q = format!(
        "select n.id, n.name, n.file_path, n.start_line, {firm}, json_extract(e.properties,'$.line'), coalesce(json_extract(n.properties,'$.is_test'),0) from edges e join nodes n on n.id = e.{there} \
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
                test: r.get::<_, i64>(6).map_err(|e| sql("read neighbours", e))? != 0,
                refers: false,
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
