//! The shape of a long answer (#1185): what reaches an atom, said so every job behind the
//! question is served without listing what no job reads.
//!
//! "What calls X" is asked to judge a change (every product caller), to see how X is used (a few
//! call lines), to see how execution gets to X (the entry points and their chains), and to count.
//! So an answer about what reaches X gives: the totals (product and test, resolver-backed and
//! name-matched, files); every product row, grouped by file so a path is written once; the tests
//! as a count per folder, each with the `locate` call that lists that folder's call sites; up to
//! three call lines from different folders as examples; and, for a walk upwards, the entry
//! points (no recorded caller of their own) marked with the chain from each down to X. Nothing is cut: every row is either listed or
//! counted in a folder whose listing is one call away.

use crate::atom::{rid, Atom, Nb};
use crate::base::adapter::Project;
use crate::pathkind::{dir, is_test};
use std::collections::{BTreeMap, HashMap};

/// One row of a walk: its depth (1 for a direct neighbour) and the neighbour.
pub struct Row {
    pub depth: usize,
    pub nb: Nb,
    /// The row it was reached through, nearer X; `None` for a direct neighbour.
    pub via: Option<i64>,
    /// Nothing reaches it in turn (an entry point), when the walk went that far.
    pub root: bool,
}

fn row_line(r: &Row, walk: bool, by_id: &HashMap<i64, &Row>, about: &str) -> String {
    let arrow = if r.nb.firm { "->" } else { "~>" };
    let lead = if walk { format!("{}", r.depth) } else { arrow.to_string() };
    let mut s = format!("    {lead} {} :{}  {}", r.nb.name, r.nb.start, rid(r.nb.id));
    if walk && r.root {
        // An entry point: the chain from it down to the atom asked about.
        let mut chain = vec![r.nb.name.clone()];
        let mut at = r.via;
        while let Some(next) = at.and_then(|id| by_id.get(&id)) {
            chain.push(next.nb.name.clone());
            at = next.via;
        }
        chain.push(about.to_string());
        s.push_str(&format!("  entry: {}", chain.join(" > ")));
    }
    s
}

/// The line a call sits on, as it is on disk now.
fn code_line(p: &Project, file: &str, at: i64) -> Option<String> {
    let text = std::fs::read_to_string(p.root.join(file)).ok()?;
    let l = text.lines().nth((at - 1).max(0) as usize)?.trim();
    (!l.is_empty()).then(|| l.split_whitespace().collect::<Vec<_>>().join(" "))
}

/// The answer lines for what reaches `about` (`walk`: transitive, rows carry depths).
pub fn reaching(p: &Project, about: &Atom, rows: &[Row], noun: &str, walk: bool) -> Vec<String> {
    let files: std::collections::BTreeSet<&str> = rows.iter().map(|r| r.nb.file.as_str()).collect();
    let (tests, product): (Vec<&Row>, Vec<&Row>) = rows.iter().partition(|r| is_test(&r.nb.file));
    let firm = rows.iter().filter(|r| r.nb.firm).count();
    let mut out = vec![format!(
        "{} {noun} in {} files: {} in product code, {} in tests · {firm} resolver-backed, {} name-matched (~>)",
        rows.len(),
        files.len(),
        product.len(),
        tests.len(),
        rows.len() - firm
    )];
    if walk {
        let mut by: BTreeMap<usize, usize> = BTreeMap::new();
        for r in rows {
            *by.entry(r.depth).or_default() += 1;
        }
        out.push(format!("by steps from it: {}", by.iter().map(|(d, n)| format!("{d}: {n}")).collect::<Vec<_>>().join(" · ")));
    }
    let by_id: HashMap<i64, &Row> = rows.iter().map(|r| (r.nb.id, r)).collect();
    if walk {
        let roots = product.iter().filter(|r| r.root).count();
        let test_roots = tests.iter().filter(|r| r.root).count();
        out.push(format!(
            "entry points (no recorded caller of their own): {roots} in product code, marked `entry` with the chain down to {}; {test_roots} tests",
            about.name
        ));
    }
    // In a walk, the product rows between the direct callers and the entry points are counted per
    // folder: each already stands, by name, in an entry point's chain, and `trace` lists them.
    let (listed, between): (Vec<&Row>, Vec<&Row>) = product.iter().partition(|r| !walk || r.depth == 1 || r.root);
    if !listed.is_empty() {
        let what = if walk { "product code: the direct callers and the entry points, by file; the number is steps from it" } else { "product code: every one, by file" };
        out.push(what.to_string());
        let mut by_file: BTreeMap<&str, Vec<&Row>> = BTreeMap::new();
        for r in &listed {
            by_file.entry(r.nb.file.as_str()).or_default().push(r);
        }
        for (f, rs) in by_file {
            out.push(format!("  {f}"));
            out.extend(rs.iter().map(|r| row_line(r, walk, &by_id, &about.name)));
        }
    }
    if !between.is_empty() {
        let mut by_dir: BTreeMap<String, usize> = BTreeMap::new();
        for r in &between {
            *by_dir.entry(dir(&r.nb.file).to_string()).or_default() += 1;
        }
        out.push(format!("product code in between: how many per folder · list them: trace from={} direction=up", rid(about.id)));
        out.extend(by_dir.iter().map(|(d, n)| format!("  {n}  {d}/")));
    }
    if !tests.is_empty() {
        let mut by_dir: BTreeMap<String, usize> = BTreeMap::new();
        for r in &tests {
            *by_dir.entry(dir(&r.nb.file).to_string()).or_default() += 1;
        }
        let how = if walk { format!("trace from={} direction=up", rid(about.id)) } else { format!("locate text={} in=<folder>", about.name) };
        out.push(format!("tests: how many per folder · list them: {how}"));
        out.extend(by_dir.iter().map(|(d, n)| format!("  {n}  {d}/")));
    }
    // A call line from each folder, product code first: how X is used.
    let mut seen_dir: std::collections::HashSet<&str> = std::collections::HashSet::new();
    let mut examples = Vec::new();
    for r in product.iter().chain(tests.iter()).filter(|r| r.depth == 1) {
        if examples.len() == 3 || !seen_dir.insert(dir(&r.nb.file)) {
            continue;
        }
        if let Some(l) = r.nb.at.and_then(|at| code_line(p, &r.nb.file, at).map(|c| format!("  @ {}:{}  {c}", r.nb.file, at))) {
            examples.push(l);
        }
    }
    if !examples.is_empty() {
        out.push("examples: the call line".to_string());
        out.extend(examples);
    }
    out
}
