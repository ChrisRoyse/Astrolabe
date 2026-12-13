//! `trace direction=up` with no `to` and no `depth` (#1185): everything that reaches an atom,
//! walked to its end and shaped by `shape.rs`, so the answer serves a change (every product
//! caller), a usage question (call lines), an execution path (entry points and their chains) and
//! a count, without listing what no job reads. Nothing is cut: every row is listed or counted in
//! a folder, and the call that lists it is named.
//!
//! The direct neighbours include name-matched call edges, marked `~>`; the walk beyond them
//! follows resolver-backed edges, and the resolver-backed callers of a method each one overrides
//! (leads, `~>`), unless `guess` is set. Cost: one index range read per
//! node reached per edge type.

use super::shape;
use crate::atom::{self, Atom, Nb};
use crate::base::adapter::Project;
use crate::fail::Res;
use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet, VecDeque};

/// What reaches `id` over `types`, and, going up over calls from a method that overrides
/// another, what a resolver says calls that one (#1185 p3r7 nextflow chain: `handler.submit()` on a `TaskHandler`
/// runs `AzBatchTaskHandler.submit`, whose own recorded callers were none). Those come as leads
/// (`~>`): the receiver may be another subclass. Name-matched calls of the base method are not
/// followed: a guessed `executor.submit({...})` is no dispatch to every override. `firm_only` keeps resolver-backed edges, and
/// those leads at every step (#1185 p3r18 nextflow chain: the walk stopped at each `handler.submit()`).
pub fn callers(p: &Project, id: i64, types: &[&str], firm_only: bool) -> Res<Vec<Nb>> {
    let mut all = atom::neighbours(p, id, types, false, usize::MAX, firm_only)?;
    if types.contains(&"CALLS") {
        // A function handed over by reference (`this.&m`, `Type::m`) runs from where it is handed.
        for mut nb in atom::neighbours(p, id, &["CALL_REFERENCE"], false, usize::MAX, firm_only)? {
            match all.iter_mut().find(|x| x.id == nb.id) {
                Some(x) => x.firm |= nb.firm,
                None => {
                    nb.refers = true;
                    all.push(nb)
                }
            }
        }
    }
    if !types.contains(&"CALLS") {
        return Ok(all);
    }
    for base in atom::neighbours(p, id, &["OVERRIDE"], true, usize::MAX, false)? {
        for mut nb in atom::neighbours(p, base.id, &["CALLS"], false, usize::MAX, true)? {
            if nb.id != id && !all.iter().any(|x| x.id == nb.id) {
                nb.firm = false;
                all.push(nb);
            }
        }
    }
    Ok(all)
}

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
    // Where the walk past the direct callers stopped only for want of a resolver-backed caller:
    // how many name-matched ones there are. Not an entry point (#1185 p3r12: `start` was shown
    // as `entry` and "none linked to it" with `Executor.init` calling it by name).
    let mut stops: HashMap<i64, usize> = HashMap::new();
    // Product code that only tests call: where the product chain ends in the index (#1185 p6
    // pytest: `exec_module`, run by Python's import system, was neither `entry` nor `stops`, the
    // answer said "0 entry points in product code", and the agent took 8 calls to climb past it).
    let mut product: HashSet<i64> = HashSet::new();
    let mut only_tests: HashSet<i64> = HashSet::new();
    while let Some((id, d)) = queue.pop_front() {
        let nbs = callers(p, id, types, d > 0 && !guess)?;
        if product.contains(&id) && !nbs.is_empty() && nbs.iter().all(Nb::in_tests) {
            only_tests.insert(id);
        }
        if nbs.is_empty() {
            let leads = if d > 0 && !guess { callers(p, id, types, false)?.len() } else { 0 };
            if leads == 0 {
                ends.insert(id);
            } else {
                stops.insert(id, leads);
            }
        }
        for nb in nbs {
            if seen.insert(nb.id) {
                queue.push_back((nb.id, d + 1));
                if !nb.in_tests() {
                    product.insert(nb.id);
                }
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
    let tested = found.iter().any(|(_, nb, _)| nb.in_tests());
    let rows: Vec<shape::Row> = found.into_iter().map(|(depth, nb, from)| shape::Row { root: ends.contains(&nb.id) || only_tests.contains(&nb.id), only_tests: only_tests.contains(&nb.id), leads: stops.get(&nb.id).copied().unwrap_or(0), via: (from != a.id).then_some(from), depth, nb }).collect();
    let mut lines = shape::reaching(p, a, &rows, &noun(types), true);
    // #1185 p3r14/p4r9: with "0 tests" and nothing more, agents spent 10 to 20 calls hunting
    // tests by hand. Say how far the "none" holds, and what settles the rest.
    if !tested && types.contains(&"CALLS") {
        lines.push(if guess {
            format!("tests: none on the walk over every recorded call, name-matched too, to its end; {}", outside(p).trim().trim_start_matches("and "))
        } else {
            format!("tests: none on this walk (past the direct callers, resolver-backed edges and overrides only); impact atoms={} walks every recorded call and says where tests sit", atom::rid(a.id))
        });
    }
    Ok((lines, items, lead))
}

/// For `impact` (#1185 p4r2: agents spent 15 to 30 calls on tests the answer did not settle): walk
/// up from the direct product callers to the end, over every recorded call and test edge,
/// name-matched ones too (in most languages the only ones). `near`: the test lines already found one
/// step up. Then only the test files that call it by name further up are added: a file that
/// writes a walked name as a string (a zls LSP test sending "textDocument/foldingRange"), a
/// dispatch the index does not link. Otherwise the answer says which test files the walk reaches,
/// or that it reaches none, where every chain ends, and whether any test-like text file lies
/// outside the index. `callers`: id, name and file of each direct product caller.
/// `covered`: a test file covers a changed file, though no test reaches the change itself; the
/// walk is then said in full, as when nothing was found (#1185 smoke1: a coverage line hid the
/// tests two steps up, and the agent spent 30 calls finding them).
pub fn tests_further(p: &Project, callers: &[(i64, String, String)], near: &[String], covered: bool) -> Res<String> {
    let mut seen: HashSet<i64> = callers.iter().map(|c| c.0).collect();
    let mut queue: VecDeque<(i64, usize, String, String)> = callers.iter().map(|c| (c.0, 1, c.1.clone(), c.2.clone())).collect();
    // Test file: the tests in it on the walk, and the fewest steps from the change.
    let mut tests: BTreeMap<String, (Vec<String>, usize)> = BTreeMap::new();
    let mut entries: BTreeMap<String, Vec<String>> = BTreeMap::new();
    // The names on the walk, as a string would write them (a Zig `@"textDocument/hover"` handler).
    let mut names: BTreeSet<String> = BTreeSet::new();
    let mut deepest = 1;
    while let Some((id, d, name, file)) = queue.pop_front() {
        deepest = deepest.max(d);
        let nbs = self::callers(p, id, &["CALLS", "TESTS"], false)?;
        let bare = name.trim_start_matches('@').trim_matches('"').to_string();
        // Only a name no identifier can spell is called by its string: `"worker"` in a test is a
        // word, `"textDocument/foldingRange"` is the handler.
        if name != file && bare.chars().any(|c| !(c.is_alphanumeric() || c == '_')) {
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
                let t = tests.entry(nb.file.clone()).or_insert((Vec::new(), d + 1));
                t.0.push(if nb.name == nb.file { "(top-level code)".to_string() } else { nb.name.clone() });
                continue;
            }
            queue.push_back((nb.id, d + 1, nb.name, nb.file));
        }
    }
    // A file that writes a walked name in quotes calls it by that name; the rest reach it only
    // through a shared dispatcher, as every LSP test does through `sendRequestSync`.
    let mut rows: Vec<(Option<String>, String, Vec<String>, usize)> = tests
        .into_iter()
        .map(|(f, (k, d))| {
            let text = std::fs::read_to_string(p.root.join(&f)).unwrap_or_default();
            let named = names.iter().find(|n| text.contains(&format!("\"{n}\""))).cloned();
            (named, f, k, d)
        })
        .collect();
    rows.sort_by_key(|r| r.0.is_none());
    // Each test named: they are what a change of signature makes the agent edit or run.
    let row = |(named, f, k, d): &(Option<String>, String, Vec<String>, usize)| {
        let how = named.as_ref().map(|n| format!(" · writes \"{n}\"")).unwrap_or_default();
        format!("    {f}  {}, the nearest {} from the change{how}: {}\n", many(k.len(), "test"), many(*d, "step"), k.join(" "))
    };
    let mut out = String::new();
    if !near.is_empty() {
        // A file already listed one step up is not said again (a Zig `test "indexToPosition"`).
        let named: Vec<&(Option<String>, String, Vec<String>, usize)> = rows.iter().filter(|r| r.0.is_some() && !near.iter().any(|l| l.contains(&format!(" {}:", r.1)))).collect();
        let listed = |f: &str| near.iter().any(|l| l.contains(&format!(" {f}:")) || l.trim_start().starts_with(&format!("{f}  ")));
        let more: Vec<&(Option<String>, String, Vec<String>, usize)> = rows.iter().filter(|r| r.0.is_none() && !listed(&r.1)).collect();
        if !named.is_empty() {
            out.push_str(&format!("  further up, called by name: {} write a name on the walk from its callers as a string, a dispatch the index does not link\n", many(named.len(), "test file")));
            out.extend(named.into_iter().map(row));
        }
        // The rest of the walk, said once (#1185 smoke1: with direct tests listed, agents spent 20
        // to 30 calls looking for the tests further up): they reach the change only through the
        // callers above, so a change of its signature edits those callers, not these tests.
        if let Some(nearest) = more.iter().map(|r| r.3).min() {
            out.push_str(&format!(
                "  further up, {} reach it only through the callers above (the nearest {} from the change; the walk takes name-matched calls too): a change of its signature edits the callers, not them; they run it · list them: trace direction=up guess=true from the change\n",
                many(more.len(), "more test file"),
                many(nearest, "step")
            ));
        }
        return Ok(out);
    }
    let n = callers.len();
    let verbs = if covered { "calls or tests" } else { "calls, tests or covers" };
    if n == 0 {
        out.push_str("  none found: no test in the index calls, tests or covers the change, and no caller of it is recorded\n");
    } else if rows.is_empty() {
        out.push_str(&format!(
            "  none found: no test in the index {verbs} the change, its {} above, or anything above them: the walk over every recorded call (name-matched ones too) took {}, up to {} from the change; its chains end at these entry points (no recorded caller of their own):\n",
            many(n, "caller"),
            many(seen.len(), "caller"),
            many(deepest, "step")
        ));
        for (f, names) in entries {
            out.push_str(&format!("    {f}  {}\n", names.join(" ")));
        }
    } else {
        out.push_str(&format!(
            "  none {verbs} the change or its {} above; further up, the walk over every recorded call (name-matched ones too, so these are leads) reaches tests in {}; a file that writes a name on the walk as a string calls it by that name (a dispatch the index does not link), and comes first; each with its chain: trace direction=up guess=true from the change\n",
            many(n, "caller"),
            many(rows.len(), "file")
        ));
        // The nearest band named test by test; farther ones (shared plumbing a dozen steps up:
        // caddy's ParseSegmentAsSubroute reached 128 test files, 30k characters) by folder, with
        // the call that names them (#1185 p5r20).
        let nearest = rows.iter().map(|r| r.3).min().unwrap_or(0);
        let (close, far): (Vec<&(Option<String>, String, Vec<String>, usize)>, Vec<_>) = rows.iter().partition(|r| r.0.is_some() || r.3 <= nearest + 1);
        out.extend(close.into_iter().map(row));
        if !far.is_empty() {
            let mut by: BTreeMap<&str, (usize, usize, usize, usize)> = BTreeMap::new();
            for r in &far {
                let dir = r.1.rsplit_once('/').map_or("", |(d, _)| d);
                let e = by.entry(dir).or_insert((0, 0, usize::MAX, 0));
                e.0 += 1;
                e.1 += r.2.len();
                e.2 = e.2.min(r.3);
                e.3 = e.3.max(r.3);
            }
            out.push_str(&format!("  farther up, {} more, by folder (files, tests, steps from the change) · name them: trace direction=up guess=true from the change\n", many(far.len(), "test file")));
            for (dir, (files, tests, lo, hi)) in by {
                let dir = if dir.is_empty() { "(root)" } else { dir };
                let steps = if lo == hi { lo.to_string() } else { format!("{lo}-{hi}") };
                out.push_str(&format!("    {dir}/  {}, {}, {steps}\n", many(files, "file"), many(tests, "test")));
            }
        }
        return Ok(out);
    }
    out.push_str(&outside(p));
    Ok(out)
}

/// Whether a test could hide outside the index: the text files git knows that the index holds
/// nothing for and that sit where tests sit, named; none is said too.
fn outside(p: &Project) -> String {
    let indexed: Vec<String> = p
        .con
        .prepare_cached("select rel_path from file_hashes where project = ?1")
        .and_then(|mut st| st.query_map([&p.name], |r| r.get::<_, String>(0)).map(|rows| rows.filter_map(Result::ok).collect()))
        .unwrap_or_default();
    let hidden: Vec<String> = crate::tools::scope::unindexed(&p.root, &indexed)
        .into_iter()
        .filter(|f| crate::pathkind::is_test(f) && !crate::enrich::is_binary(&p.root.join(f)))
        .collect();
    if hidden.is_empty() {
        return "  and no text file outside the index sits where tests sit\n".into();
    }
    // By folder (through its first test folder) and kind: nextflow's 306 `tests/checks/x.nf/.checks`
    // paths named one by one cost 2,800 tokens and said no more than the counts.
    let mut by: BTreeMap<String, Vec<&str>> = BTreeMap::new();
    for f in &hidden {
        let parts: Vec<&str> = f.split('/').collect();
        let cut = parts.iter().position(|c| matches!(c.to_lowercase().as_str(), "test" | "tests" | "testing" | "__tests__" | "spec" | "e2e" | "testdata")).unwrap_or(parts.len().saturating_sub(2));
        let key = if cut + 1 >= parts.len() { String::new() } else { format!("{}/", parts[..=cut].join("/")) };
        by.entry(key).or_default().push(f);
    }
    let groups: Vec<String> = by
        .into_iter()
        .flat_map(|(dir, files)| {
            if dir.is_empty() || files.len() == 1 {
                return files.into_iter().map(str::to_string).collect::<Vec<_>>();
            }
            let mut kinds: BTreeMap<String, usize> = BTreeMap::new();
            for f in &files {
                let name = f.rsplit('/').next().unwrap_or(f);
                let kind = match name.rfind('.') {
                    Some(i) if i > 0 => name[i..].to_string(),
                    _ => name.to_string(),
                };
                *kinds.entry(kind).or_default() += 1;
            }
            let mut kinds: Vec<(String, usize)> = kinds.into_iter().collect();
            kinds.sort_by(|a, b| b.1.cmp(&a.1).then(a.0.cmp(&b.0)));
            vec![format!("{dir} {} ({})", files.len(), kinds.iter().map(|(k, n)| format!("{k} {n}")).collect::<Vec<_>>().join(", "))]
        })
        .collect();
    format!("  outside the index, where tests sit ({}; `locate` searches their text): {}\n", many(hidden.len(), "text file"), groups.join(" · "))
}

/// `1 caller`, `3 callers`.
fn many(n: usize, what: &str) -> String {
    format!("{n} {what}{}", if n == 1 { "" } else { "s" })
}
