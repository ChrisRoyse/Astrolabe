//! `trace direction=up` with no `to` and no `depth` (#1185): everything that reaches an atom,
//! walked to its end and shaped by `shape.rs`, so the answer serves a change (every product
//! caller), a usage question (call lines), an execution path (entry points and their chains) and
//! a count, without listing what no job reads. Nothing is cut: every row is listed or counted in
//! a folder, and the call that lists it is named.
//!
//! The direct neighbours include name-matched call edges, marked `~>`; the walk beyond them
//! follows resolver-backed edges only, unless `guess` is set. Cost: one index range read per
//! node reached per edge type.

use super::shape;
use crate::atom::{self, Atom, Nb};
use crate::base::adapter::Project;
use crate::fail::Res;
use std::collections::{BTreeMap, BTreeSet, HashSet, VecDeque};

/// What the rows are, for the totals line.
fn noun(types: &[&str]) -> String {
    match types.first().copied().unwrap_or("") {
        "CALLS" => "callers".into(),
        t => format!("{} sources", t.to_lowercase()),
    }
}

/// The answer lines, how many rows they cover, and whether any row is a name-matched edge.
/// A walk over test edges is listed whole: every row is a test, so there is nothing to shape.
pub fn up(p: &Project, a: &Atom, types: &[&str], guess: bool) -> Res<(Vec<String>, usize, bool)> {
    let mut seen: HashSet<i64> = HashSet::from([a.id]);
    let mut queue = VecDeque::from([(a.id, 0usize)]);
    let mut found: Vec<(usize, Nb, i64)> = Vec::new();
    let mut ends = HashSet::new();
    while let Some((id, d)) = queue.pop_front() {
        let nbs = atom::neighbours(p, id, types, false, usize::MAX, d > 0 && !guess)?;
        if nbs.is_empty() {
            ends.insert(id);
        }
        for nb in nbs {
            if seen.insert(nb.id) {
                queue.push_back((nb.id, d + 1));
                found.push((d + 1, nb, id));
            }
        }
    }
    let lead = found.iter().any(|(_, nb, _)| !nb.firm);
    let items = found.len();
    if types.iter().any(|t| t.starts_with("TESTS")) {
        let arrow = |firm: bool| if firm { "<-" } else { "<~" };
        let lines = found.iter().map(|(d, n, _)| format!("{d} {} {}  {}:{}  {}", arrow(n.firm), n.name, n.file, n.start, atom::rid(n.id))).collect();
        return Ok((lines, items, lead));
    }
    let rows: Vec<shape::Row> = found.into_iter().map(|(depth, nb, from)| shape::Row { root: ends.contains(&nb.id), via: (from != a.id).then_some(from), depth, nb }).collect();
    Ok((shape::reaching(p, a, &rows, &noun(types), true), items, lead))
}

/// For `impact`, when no test calls, tests or covers the change or its direct callers (#1185 p4r2:
/// silent there, agents spent 15 to 30 calls proving it): walk on up from those callers to the
/// end, over every recorded call and test edge, name-matched ones too (in most languages the only
/// ones), and say which test files the walk reaches, or that it reaches none and where every
/// chain ends. `callers`: id, name and file of each direct product caller.
pub fn tests_further(p: &Project, callers: &[(i64, String, String)]) -> Res<String> {
    if callers.is_empty() {
        return Ok("  none found: no test in the index calls, tests or covers the change, and no caller of it is recorded\n".into());
    }
    let mut seen: HashSet<i64> = callers.iter().map(|c| c.0).collect();
    let mut queue: VecDeque<(i64, usize, String, String)> = callers.iter().map(|c| (c.0, 1, c.1.clone(), c.2.clone())).collect();
    // Test file: how many tests in it, and the fewest steps from the change.
    let mut tests: BTreeMap<String, (usize, usize)> = BTreeMap::new();
    let mut entries: BTreeMap<String, Vec<String>> = BTreeMap::new();
    // The names on the walk, as a string would write them (a Zig `@"textDocument/hover"` handler).
    let mut names: BTreeSet<String> = BTreeSet::new();
    let mut deepest = 1;
    while let Some((id, d, name, file)) = queue.pop_front() {
        deepest = deepest.max(d);
        let nbs = atom::neighbours(p, id, &["CALLS", "TESTS"], false, usize::MAX, false)?;
        let bare = name.trim_start_matches('@').trim_matches('"').to_string();
        if bare.len() > 3 && name != file {
            names.insert(bare);
        }
        if nbs.is_empty() {
            entries.entry(file.clone()).or_default().push(if name == file { "(its top-level code)".into() } else { name });
        }
        for nb in nbs {
            if !seen.insert(nb.id) {
                continue;
            }
            if nb.in_tests() {
                let t = tests.entry(nb.file.clone()).or_insert((0, d + 1));
                t.0 += 1;
                continue;
            }
            queue.push_back((nb.id, d + 1, nb.name, nb.file));
        }
    }
    let n = callers.len();
    let walked = seen.len();
    let mut out = String::new();
    if tests.is_empty() {
        out.push_str(&format!(
            "  none found: no test in the index calls, tests or covers the change, its {} above, or anything above them: the walk over every recorded call (name-matched ones too) took {}, up to {} from the change; its chains end at these entry points (no recorded caller of their own):\n",
            many(n, "caller"),
            many(walked, "caller"),
            many(deepest, "step")
        ));
        for (f, names) in entries {
            out.push_str(&format!("    {f}  {}\n", names.join(" ")));
        }
        return Ok(out);
    }
    out.push_str(&format!(
        "  none calls, tests or covers the change or its {} above; further up, the walk over every recorded call (name-matched ones too, so these are leads) reaches tests in {}; a file that writes a name on the walk as a string calls it by that name (a dispatch the index does not link), and comes first; each with its chain: trace direction=up guess=true from the change\n",
        many(n, "caller"),
        many(tests.len(), "file")
    ));
    // A file that writes a walked name in quotes, first: the rest reach it only through a shared
    // dispatcher, as every LSP test does through `sendRequestSync`.
    let mut rows: Vec<(Option<String>, String, usize, usize)> = tests
        .into_iter()
        .map(|(f, (k, d))| {
            let text = std::fs::read_to_string(p.root.join(&f)).unwrap_or_default();
            let named = names.iter().find(|n| text.contains(&format!("\"{n}\""))).cloned();
            (named, f, k, d)
        })
        .collect();
    rows.sort_by_key(|r| r.0.is_none());
    for (named, f, k, d) in rows {
        let how = named.map(|n| format!(" · writes \"{n}\"")).unwrap_or_default();
        out.push_str(&format!("    {f}  {}, the nearest {} from the change{how}\n", many(k, "test"), many(d, "step")));
    }
    Ok(out)
}

/// `1 caller`, `3 callers`.
fn many(n: usize, what: &str) -> String {
    format!("{n} {what}{}", if n == 1 { "" } else { "s" })
}
