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
use crate::pathkind::dir;
use std::collections::{BTreeMap, HashMap};

/// One row of a walk: its depth (1 for a direct neighbour) and the neighbour.
pub struct Row {
    pub depth: usize,
    pub nb: Nb,
    /// The row it was reached through, nearer X; `None` for a direct neighbour.
    pub via: Option<i64>,
    /// Nothing reaches it in turn (an entry point), when the walk went that far.
    pub root: bool,
    /// A root in product code that tests call: the product chain's top in the index.
    pub only_tests: bool,
    /// The walk stopped here with only name-matched callers above: how many.
    pub leads: usize,
}

fn row_line(r: &Row, walk: bool, by_id: &HashMap<i64, &Row>, about: &str, unlinked: &HashMap<String, (usize, usize)>) -> String {
    let arrow = if r.nb.firm { "->" } else { "~>" };
    let lead = if walk { format!("{}", r.depth) } else { arrow.to_string() };
    let mut s = format!("    {lead} {} :{}  {}", r.nb.name, r.nb.start, rid(r.nb.id));
    if walk && (r.root || r.leads > 0) {
        // An entry point, or where the walk stopped: the chain from it down to the atom asked about.
        let mut chain = vec![r.nb.name.clone()];
        let mut at = r.via;
        while let Some(next) = at.and_then(|id| by_id.get(&id)) {
            chain.push(next.nb.name.clone());
            at = next.via;
        }
        chain.push(about.to_string());
        if r.leads > 0 {
            let n = r.leads;
            s.push_str(&format!("  stops: {}  · {n} name-matched caller{} above: trace from={} direction=up", chain.join(" > "), if n == 1 { "" } else { "s" }, rid(r.nb.id)));
            return s;
        }
        s.push_str(&format!("  entry: {}", chain.join(" > ")));
        if r.only_tests && !program_main(r) {
            s.push_str("  · only tests call it in the index: public API, or run from outside the index (a framework, a protocol it implements)");
        }
        // A program's own `main` is where execution starts; axum's 62 `#[tokio::main]` lines are
        // attributes, not callers (the lead named `main` 92 times in the 76 p6 chain sessions on t78).
        if let Some((lines, files)) = unlinked.get(&r.nb.name).filter(|_| !program_main(r)) {
            s.push_str(&format!("  · yet `.{}` is written on {lines} lines in {files} files, none linked to it in the index: locate text={}", r.nb.name, r.nb.name));
        }
    }
    s
}

fn program_main(r: &Row) -> bool {
    r.nb.name == "main" && r.nb.file.rsplit_once('.').is_some_and(|(_, e)| PROGRAM_MAIN.contains(&e))
}

/// Languages whose program starts at a `main` that no code of the program calls.
const PROGRAM_MAIN: &[&str] = &["rs", "go", "c", "cc", "cpp", "cxx", "java", "kt", "cs", "swift", "zig", "scala"];

/// For product entry points: the lines that call a member of the same name (`.name`, `::name`,
/// `->name`); none of them is linked to the entry point. An "entry point" is only the absence of a
/// recorded caller; calls through a functor, an interface or a dynamic receiver are not
/// recorded, and an agent told "entry" without this goes looking for them (#1185 r9: ocaml-lsp's
/// `request` is written as `.request` on 143 lines in 60 files). Cost: one read of each indexed file
/// holding one of the names, only when a walk reaches product entry points.
fn unlinked(p: &Project, roots: &[&Row]) -> HashMap<String, (usize, usize)> {
    unlinked_names(p, &roots.iter().map(|r| r.nb.name.as_str()).collect())
}

/// The note for one atom with no recorded caller: the lines that name a member `.name` (none of
/// them linked to it), or `None` when no line does. A recorded absence is not an absence of
/// callers: the base links no C# extension-method call (`builder.AddChaosBehavior(...)`, 11 call
/// sites in polly, 0 edges), no call through a functor or an interface.
pub fn unlinked_note(p: &Project, name: &str) -> Option<String> {
    let found = unlinked_names(p, &[name].into_iter().collect());
    let (lines, files) = found.get(name)?;
    Some(format!("yet `.{name}` is written on {lines} lines in {files} files, none linked to it in the index: locate text={name}"))
}

pub fn unlinked_names(p: &Project, names: &std::collections::BTreeSet<&str>) -> HashMap<String, (usize, usize)> {
    let names: std::collections::BTreeSet<&str> = names.iter().copied().filter(|n| n.len() > 2).collect();
    let mut out: HashMap<String, (usize, usize)> = HashMap::new();
    if names.is_empty() {
        return out;
    }
    let files: Vec<String> = p
        .con
        .prepare_cached("select file_path from nodes where project = ?1 and label = 'File'")
        .and_then(|mut st| st.query_map([&p.name], |r| r.get::<_, String>(0)).map(|rows| rows.filter_map(Result::ok).collect()))
        .unwrap_or_default();
    for f in files {
        let Ok(body) = std::fs::read_to_string(p.root.join(&f)) else { continue };
        for name in names.iter().filter(|n| body.contains(**n)) {
            let n = body.lines().filter(|l| member_call(l, name)).count();
            if n > 0 {
                let e = out.entry(name.to_string()).or_default();
                e.0 += n;
                e.1 += 1;
            }
        }
    }
    out
}

/// True when the line names a member `name`: `.name`, `::name` or `->name`, followed by a
/// character that cannot continue a name.
fn member_call(line: &str, name: &str) -> bool {
    let word = |c: char| c.is_alphanumeric() || c == '_' || c == '\'';
    line.match_indices(name).any(|(i, _)| {
        let before = &line[..i];
        let after = line[i + name.len()..].chars().next();
        (before.ends_with('.') || before.ends_with("::") || before.ends_with("->")) && !after.is_some_and(word)
    })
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
    let (tests, product): (Vec<&Row>, Vec<&Row>) = rows.iter().partition(|r| r.nb.in_tests());
    let firm = rows.iter().filter(|r| r.nb.firm).count();
    // A walk counts every step; the direct callers are said apart, since a count of call
    // sites asks for them and the walk's total mixes them with the steps further up.
    let direct = if walk {
        let d: Vec<&Row> = rows.iter().filter(|r| r.depth == 1).collect();
        let dt = d.iter().filter(|r| r.nb.in_tests()).count();
        format!(" · of them direct: {} ({} in product code, {dt} in tests)", d.len(), d.len() - dt)
    } else {
        String::new()
    };
    let mut out = vec![format!(
        "{} {noun} in {} files: {} in product code, {} in tests{direct} · {firm} resolver-backed, {} name-matched (~>)",
        rows.len(),
        files.len(),
        product.len(),
        tests.len(),
        rows.len() - firm
    )];
    if rows.is_empty() {
        out.extend(unlinked_note(p, &about.name));
    }
    // Containers whose readers this answer has listed.
    let mut told: Vec<String> = Vec::new();
    // Decorated by a registrar: run where the registrar keeps it, whatever calls it directly.
    if walk {
        if let Some(note) = super::registry::decorated(p, &about.file, about.start, &about.name, &mut told).ok().flatten() {
            out.push(note.trim_start().to_string());
        }
    }
    if walk {
        let mut by: BTreeMap<usize, usize> = BTreeMap::new();
        for r in rows {
            *by.entry(r.depth).or_default() += 1;
        }
        out.push(format!("by steps from it: {}", by.iter().map(|(d, n)| format!("{d}: {n}")).collect::<Vec<_>>().join(" · ")));
    }
    let by_id: HashMap<i64, &Row> = rows.iter().map(|r| (r.nb.id, r)).collect();
    // Every row, as a tree to the walk's last step: `trace` with a depth lists rather than shapes.
    let soft = if rows.iter().any(|r| !r.nb.firm) { " guess=true" } else { "" };
    let list = format!("trace from={} direction=up depth={}{soft}", rid(about.id), rows.iter().map(|r| r.depth).max().unwrap_or(1));
    if walk {
        let roots = product.iter().filter(|r| r.root).count();
        let tested = product.iter().filter(|r| r.only_tests).count();
        let tested = if tested > 0 { format!(" ({tested} of them called only by tests)") } else { String::new() };
        let test_roots = tests.iter().filter(|r| r.root).count();
        let stopped = product.iter().filter(|r| r.leads > 0).count();
        let stops = if stopped > 0 { format!(" · the walk stopped at {stopped} more in product code whose callers are all name-matched, marked `stops`") } else { String::new() };
        out.push(format!(
            "entry points (no recorded caller of their own): {roots} in product code{tested}, marked `entry` with the chain down to {}; {test_roots} tests{stops}",
            about.name
        ));
        // #1185 p4r11 exposed chain: "0 in product code, 7 in tests", then 28 calls reading
        // the code down from it. Say what that means for a question about entry points.
        if !rows.is_empty() && product.is_empty() && !about.is_test() {
            out.push(format!("no product code in the index calls {}, even by name: it is an entry point itself (public API, or called from outside the index); here only tests reach it", about.name));
        }
    }
    // In a walk, the product rows between the direct callers and the entry points are counted per
    // folder: each already stands, by name, in an entry point's chain, and `trace` lists them.
    let (listed, between): (Vec<&Row>, Vec<&Row>) = product.iter().partition(|r| !walk || r.depth == 1 || r.root || r.leads > 0);
    if !listed.is_empty() {
        let what = if walk { "product code: the direct callers, the entry points and the stops, by file; the number is steps from it" } else { "product code: every one, by file" };
        out.push(what.to_string());
        let mut by_file: BTreeMap<&str, Vec<&Row>> = BTreeMap::new();
        for r in &listed {
            by_file.entry(r.nb.file.as_str()).or_default().push(r);
        }
        let roots: Vec<&Row> = if walk { listed.iter().filter(|r| r.root).copied().collect() } else { Vec::new() };
        let unlinked = unlinked(p, &roots);
        for (f, rs) in by_file {
            out.push(format!("  {f}"));
            for r in rs {
                out.push(row_line(r, walk, &by_id, &about.name, &unlinked));
                // An entry point that hands the next one over instead of calling it: where that is run.
                if walk && r.root && r.nb.refers {
                    let next = r.via.and_then(|id| by_id.get(&id)).map(|n| n.nb.name.as_str()).unwrap_or(&about.name);
                    if let Some(note) = super::registry::note(p, r.nb.id, &r.nb.file, r.nb.at, next, &mut told).ok().flatten() {
                        out.push(note);
                    }
                } else if walk && r.root {
                    // An entry point a decorator registers (`@register.tag("for")`).
                    if let Some(note) = super::registry::decorated(p, &r.nb.file, r.nb.start, &r.nb.name, &mut told).ok().flatten() {
                        out.push(note);
                    } else if let Some(note) = super::registry::field_note(p, &r.nb.file, r.nb.start, &r.nb.name, &mut told).ok().flatten() {
                        // Or handed over as a field's value (`transformHoist: stringifyStatic`).
                        out.push(note);
                    } else if let Some(note) = r.only_tests.then(|| super::registry::made_note(p, r.nb.id, &r.nb.file, r.nb.start, &mut told).ok().flatten()).flatten() {
                        // Or a method run through an object of its class, made in product code.
                        out.push(note);
                    }
                }
            }
        }
    }
    if !between.is_empty() {
        let mut by_dir: BTreeMap<String, usize> = BTreeMap::new();
        for r in &between {
            *by_dir.entry(dir(&r.nb.file).to_string()).or_default() += 1;
        }
        out.push(format!("product code in between: how many per folder · list them: {list}"));
        out.extend(by_dir.iter().map(|(d, n)| format!("  {n}  {d}/")));
    }
    if !tests.is_empty() {
        let mut by_dir: BTreeMap<String, usize> = BTreeMap::new();
        for r in &tests {
            *by_dir.entry(dir(&r.nb.file).to_string()).or_default() += 1;
        }
        let how = if walk { list.clone() } else { format!("locate text={} in=<folder>", about.name) };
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
