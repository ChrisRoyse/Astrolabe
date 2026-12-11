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
use std::collections::{HashSet, VecDeque};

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
