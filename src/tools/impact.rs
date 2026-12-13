//! `impact`: what else a change touches. From a diff, files or atoms it lists the callers
//! outside the change, the files that usually change with it and are absent from it, and
//! the tests to run with the reason for each. Recorded facts and counted history only.

use super::{budget_of, Ctx};
use crate::atom::{self, rid, Atom, Found};
use crate::base::adapter::Project;
use crate::fail::{sql, Fail, Res};
use crate::gate::Status;
use crate::packet::{bytes_for, Packet, OVERHEAD};
use rusqlite::params;
use serde_json::Value;

/// `(file, old-side line ranges)` from a unified diff.
pub fn parse_diff(diff: &str) -> Vec<(String, Vec<(i64, i64)>)> {
    let mut out: Vec<(String, Vec<(i64, i64)>)> = Vec::new();
    for line in diff.lines() {
        if let Some(path) = line.strip_prefix("--- a/").or_else(|| line.strip_prefix("--- ")) {
            if path != "/dev/null" {
                out.push((path.trim().to_string(), Vec::new()));
            }
        } else if let Some(rest) = line.strip_prefix("@@ -") {
            let old = rest.split_whitespace().next().unwrap_or("");
            let mut p = old.split(',');
            let start: i64 = p.next().and_then(|v| v.parse().ok()).unwrap_or(0);
            let len: i64 = p.next().and_then(|v| v.parse().ok()).unwrap_or(1);
            if let Some(last) = out.last_mut() {
                last.1.push((start, start + len.max(1) - 1));
            }
        }
    }
    out
}

/// The innermost function, method or type that holds each changed range.
pub fn atoms_in(p: &Project, file: &str, ranges: &[(i64, i64)]) -> Res<Vec<Atom>> {
    let mut st = p
        .con
        .prepare_cached(
            "select id from nodes where project = ?1 and file_path = ?2 and start_line <= ?4 and end_line >= ?3 \
             and label in ('Function','Method','Class','Struct','Interface','Enum','Type') order by (end_line - start_line) limit 1",
        )
        .map_err(|e| sql("find changed atoms", e))?;
    let mut out: Vec<Atom> = Vec::new();
    for (s, e) in ranges {
        let id: Option<i64> = st.query_map(params![p.name, file, s, e], |r| r.get(0)).map_err(|e| sql("find changed atoms", e))?.filter_map(Result::ok).next();
        if let Some(a) = id.map(|id| atom::by_id(p, id)).transpose()?.flatten() {
            if !out.iter().any(|x| x.id == a.id) {
                out.push(a);
            }
        }
    }
    Ok(out)
}

/// The functions and methods defined in a file.
fn defined_in(p: &Project, file: &str) -> Res<Vec<Atom>> {
    let mut st = p
        .con
        .prepare_cached("select id from nodes where project = ?1 and file_path = ?2 and label in ('Function','Method') order by start_line")
        .map_err(|e| sql("find a file's atoms", e))?;
    let ids: Vec<i64> = st.query_map(params![p.name, file], |r| r.get(0)).map_err(|e| sql("find a file's atoms", e))?.filter_map(Result::ok).collect();
    let mut out = Vec::new();
    for id in ids {
        if let Some(a) = atom::by_id(p, id)? {
            out.push(a);
        }
    }
    Ok(out)
}

pub fn strings(v: &Value) -> Vec<String> {
    match v {
        Value::Array(a) => a.iter().filter_map(|x| x.as_str().map(str::to_string)).collect(),
        Value::String(s) => vec![s.clone()],
        _ => Vec::new(),
    }
}

/// How many functions and methods in the index carry this name.
fn same_name(p: &Project, name: &str) -> Res<i64> {
    p.con
        .prepare_cached("select count(*) from nodes where project = ?1 and name = ?2 and label in ('Function','Method')")
        .and_then(|mut st| st.query_row(params![p.name, name], |r| r.get(0)))
        .map_err(|e| sql("count same name", e))
}

/// Whether a changed method runs for every receiver of its class: the classes below its owner
/// (INHERITS / IMPLEMENTS, every depth) that define a method of its name, each a line, or one line
/// saying none does and how many there are (#1185 imp66: slim r1 made 27 calls after a complete
/// `impact`, hunting subclasses that might override getDescription; none did). Read from the
/// definitions, so it holds where OVERRIDE edges are missing too; a class the index does not hold
/// (another package) is not seen, and the line says what was looked at.
fn overrides(p: &Project, a: &Atom) -> Res<Vec<String>> {
    if a.label != "Method" {
        return Ok(Vec::new());
    }
    let Some(owner) = atom::neighbours(p, a.id, &["DEFINES_METHOD"], false, usize::MAX, false)?.into_iter().next() else {
        return Ok(Vec::new());
    };
    let mut seen: std::collections::HashSet<i64> = std::collections::HashSet::from([owner.id]);
    let mut queue = vec![owner.id];
    let (mut below, mut lines) = (0usize, Vec::new());
    while let Some(c) = queue.pop() {
        for sub in atom::neighbours(p, c, &["INHERITS", "IMPLEMENTS"], false, usize::MAX, false)? {
            if !seen.insert(sub.id) {
                continue;
            }
            below += 1;
            queue.push(sub.id);
            for m in atom::neighbours(p, sub.id, &["DEFINES_METHOD"], true, usize::MAX, false)? {
                if m.name == a.name {
                    lines.push(format!("  {}.{}  {}:{}  {}  overrides {}.{}\n", sub.name, m.name, m.file, m.start, rid(m.id), owner.name, a.name));
                }
            }
        }
    }
    // An override recorded only as an edge (a TS object literal typed by the interface).
    for m in atom::neighbours(p, a.id, &["OVERRIDE"], false, usize::MAX, false)? {
        if !lines.iter().any(|l| l.contains(&format!("{}  ", rid(m.id)))) {
            lines.push(format!("  {}  {}:{}  {}  overrides {}.{}\n", m.name, m.file, m.start, rid(m.id), owner.name, a.name));
        }
    }
    if lines.is_empty() {
        lines.push(match below {
            0 => format!("  {}: no class in the index extends {}, so nothing overrides it\n", a.name, owner.name),
            n => format!("  {}: {n} classes extend {}, at every depth; none defines {}, so this one runs for all of them\n", a.name, owner.name, a.name),
        });
    }
    Ok(lines)
}

pub fn call(args: &Value) -> Res<String> {
    let budget = budget_of(args)?;
    let cap = bytes_for(budget).saturating_sub(OVERHEAD);
    let ctx = Ctx::open(args)?;
    let p = &ctx.p;
    let mut changed: Vec<Atom> = Vec::new();
    let mut files: Vec<String> = Vec::new();
    let mut unknown: Vec<String> = Vec::new();
    let add_file = |f: &str, files: &mut Vec<String>| {
        let f = f.replace('\\', "/");
        if !files.contains(&f) {
            files.push(f);
        }
    };
    if let Some(diff) = args["diff"].as_str() {
        for (file, ranges) in parse_diff(diff) {
            add_file(&file, &mut files);
            for a in atoms_in(p, &file, &ranges)? {
                if !changed.iter().any(|x| x.id == a.id) {
                    changed.push(a);
                }
            }
        }
    }
    // A file named whole: every function and method in it is in the change, so their callers
    // outside it are what depends on it (#1185 r10: `files` alone read no caller and answered
    // "nothing depends" for a file whose method has 12 call sites).
    let mut whole: Vec<Atom> = Vec::new();
    for f in strings(&args["files"]) {
        add_file(&f, &mut files);
        for a in defined_in(p, &f.replace('\\', "/"))? {
            if !changed.iter().chain(whole.iter()).any(|x| x.id == a.id) {
                whole.push(a);
            }
        }
    }
    for r in strings(&args["atoms"]) {
        match atom::find(p, &r, None)? {
            Found::One(a) => {
                add_file(&a.file.clone(), &mut files);
                if !changed.iter().any(|x| x.id == a.id) {
                    changed.push(*a);
                }
            }
            Found::Many(l) => unknown.push(format!("{r} (names {} atoms)", l.len())),
            Found::None => unknown.push(format!("{r} (not in index)")),
        }
    }
    if changed.is_empty() && files.is_empty() && unknown.is_empty() {
        return Err(Fail::new("bad_args", "nothing to assess", "pass `diff` (unified diff text), `files` or `atoms`"));
    }
    let indexed: Vec<&String> = files.iter().filter(|f| p.file(f).ok().flatten().is_some()).collect();
    for f in files.iter().filter(|f| !indexed.contains(f)) {
        unknown.push(format!("{f} (file not in index)"));
    }
    // Nothing of the change found: what depends on it was not looked up, so it is not "nothing".
    let found_any = !changed.is_empty() || !whole.is_empty() || !indexed.is_empty();
    let mut body = String::new();
    let mut items = 0usize;
    let section = |title: &str, lines: Vec<String>, body: &mut String, items: &mut usize, share: usize| {
        if lines.is_empty() {
            return;
        }
        let limit = body.len() + share;
        body.push_str(title);
        body.push('\n');
        let mut shown = 0;
        for l in &lines {
            if body.len() + l.len() > limit {
                break;
            }
            body.push_str(l);
            shown += 1;
        }
        if shown < lines.len() {
            body.push_str(&format!("  left out {}\n", lines.len() - shown));
        }
        *items += shown;
    };

    // With its signature as recorded: 19 of 26 impact sessions re-opened the changed definition
    // after `impact` (#1185 readafter, m1/p5r20/p5r21), most to read what it takes now.
    let changed_lines: Vec<String> = changed.iter().map(|a| format!("  {}  {}:{}  {}\n", a.signature(), a.file, a.start, rid(a.id))).collect();
    section("changed", changed_lines, &mut body, &mut items, cap / 5);
    let mut override_lines: Vec<String> = Vec::new();
    for a in &changed {
        override_lines.extend(overrides(p, a)?);
    }
    section("overrides of a changed method (run instead of it for their class)", override_lines, &mut body, &mut items, cap / 6);

    // Every caller outside the change (#1185: no cap), each with the line that makes the call, read
    // from the file now, so the places to edit are seen without opening them. Name-matched edges
    // are kept and marked `~>`: in most languages they are the only ones recorded. Callers in test
    // files go under tests.
    let mut texts: std::collections::HashMap<String, Vec<String>> = std::collections::HashMap::new();
    let mut code_at = |file: &str, line: Option<i64>| -> String {
        let Some(l) = line else { return String::new() };
        let lines = texts.entry(file.to_string()).or_insert_with(|| std::fs::read(p.root.join(file)).map(|b| String::from_utf8_lossy(&b).lines().map(str::to_string).collect()).unwrap_or_default());
        let refs: Vec<&str> = lines.iter().map(String::as_str).collect();
        super::sites::statement_text(&refs, l).map(|t| format!("  {l}: {t}")).unwrap_or_default()
    };
    let mut callers: Vec<String> = Vec::new();
    let mut test_callers: Vec<String> = Vec::new();
    let mut soft = false;
    let inside = |id: i64| changed.iter().chain(whole.iter()).any(|x| x.id == id);
    // Product callers, for the tests that reach the change through them.
    let mut through: Vec<(i64, String, String)> = Vec::new();
    // Every line that writes a changed name, read from disk now (#1185 m1): a caller's call lines
    // are all shown, not only the one its edge records; a line no caller holds is said as a lead;
    // comments, docs and imports that name it are given by number.
    let targets: Vec<&Atom> = changed.iter().chain(whole.iter()).collect();
    let all_files = if targets.is_empty() { Vec::new() } else { super::sites::files(p)? };
    let names: Vec<&str> = targets.iter().map(|a| a.name.as_str()).collect();
    let sites = super::sites::of(p, &all_files, &names);
    // The change itself: lines inside a changed atom are its own.
    let own: Vec<(String, i64, i64)> = targets.iter().map(|a| (a.file.clone(), a.start, a.end.max(a.start))).collect();
    let mut claimed: Vec<Vec<bool>> = sites.iter().map(|s| s.iter().map(|x| own.iter().any(|o| o.0 == x.file && o.1 <= x.line && x.line <= o.2)).collect()).collect();
    // Where other definitions share the name, a line is this one's only when it writes the owner
    // with it (`Command::new`, `Command.new`); the others are given by number further down
    // (#1185: clap's `Command.new` doubled to 90k tokens, lines of 48 `new`s).
    let mut defs: Vec<i64> = Vec::new();
    for a in &targets {
        defs.push(same_name(p, &a.name)?);
    }
    let owners: Vec<Option<&str>> = targets.iter().map(|a| if a.label == "Method" { a.qn.rsplit('.').nth(1).filter(|o| !o.is_empty()) } else { None }).collect();
    let ours = |k: usize, s: &super::sites::Site| {
        let n = &targets[k].name;
        defs[k] <= 1 || owners[k].is_some_and(|o| s.text.contains(&format!("{o}::{n}")) || s.text.contains(&format!("{o}.{n}")))
    };
    for (k, a) in targets.iter().enumerate() {
        let nbs = super::reach::callers(p, a.id, &["CALLS"], false)?;
        // Each code line goes to the smallest caller span around it.
        let mut spans: Vec<(usize, (String, i64, i64))> = Vec::new();
        for (j, nb) in nbs.iter().enumerate() {
            if !inside(nb.id) {
                if let Some(s) = super::sites::span(p, nb.id)? {
                    spans.push((j, s));
                }
            }
        }
        let mut held: Vec<Vec<usize>> = nbs.iter().map(|_| Vec::new()).collect();
        for (i, s) in sites[k].iter().enumerate() {
            if claimed[k][i] || !s.is_code() || !ours(k, s) {
                continue;
            }
            if let Some((j, _)) = spans.iter().filter(|(_, sp)| sp.0 == s.file && sp.1 <= s.line && s.line <= sp.2).min_by_key(|(_, sp)| sp.2.saturating_sub(sp.1)) {
                held[*j].push(i);
                claimed[k][i] = true;
            }
        }
        for (j, nb) in nbs.iter().enumerate() {
            if inside(nb.id) {
                continue;
            }
            soft |= !nb.firm;
            let verb = if nb.refers { "passes by reference" } else { "calls" };
            let at = code_at(&nb.file, nb.at);
            let mut l = format!("  {} {}  {}:{}  {}  {verb} {}{at}\n", if nb.firm { "->" } else { "~>" }, nb.name, nb.file, nb.start, rid(nb.id), a.name);
            // Its other lines that write the name, beyond the one the edge records.
            let more: Vec<&super::sites::Site> = held[j].iter().map(|&i| &sites[k][i]).filter(|s| Some(s.line) != nb.at || at.is_empty()).collect();
            if !more.is_empty() {
                l.push_str(&super::sites::grouped(more.into_iter(), "      "));
            }
            // A helper in test code runs the change for the tests that call it: they are named, by
            // name alone when they sit in the helper's file
            // (#1185: axum's `echo_app` calls `on_upgrade`; `integration_test` and `http2`, which
            // call it, were only counted as "1 more test file").
            if nb.in_tests() {
                let mut by: std::collections::BTreeMap<String, Vec<String>> = std::collections::BTreeMap::new();
                for t in super::reach::callers(p, nb.id, &["CALLS"], false)?.iter().filter(|t| t.in_tests() && !inside(t.id) && t.id != nb.id) {
                    by.entry(t.file.clone()).or_default().push(format!("{} :{} {}", t.name, t.start, rid(t.id)));
                }
                if !by.is_empty() {
                    let n: usize = by.values().map(Vec::len).sum();
                    l.push_str(&format!("      run by {n} {} {}: {}\n", if n == 1 { "test that calls" } else { "tests that call" }, nb.name, by.iter().map(|(f, ts)| if *f == nb.file { ts.join(", ") } else { format!("{f}: {}", ts.join(", ")) }).collect::<Vec<_>>().join(" · ")));
                }
            }
            if !nb.in_tests() && !through.iter().any(|t| t.0 == nb.id) {
                through.push((nb.id, nb.name.clone(), nb.file.clone()));
            }
            let list = if nb.in_tests() { &mut test_callers } else { &mut callers };
            if !list.contains(&l) {
                list.push(l);
            }
        }
    }
    callers.sort();
    section("callers outside the change", callers, &mut body, &mut items, cap / 4);
    // Code that writes a changed name where no recorded caller sits: calls the index did not link,
    // or uses of another atom of the same name. Leads, each to check.
    let mut unlinked: Vec<String> = Vec::new();
    let mut named: Vec<String> = Vec::new();
    for (k, a) in targets.iter().enumerate() {
        let free: Vec<&super::sites::Site> = sites[k].iter().zip(&claimed[k]).filter(|(s, c)| !**c && s.is_code()).map(|(s, _)| s).collect();
        if !free.is_empty() {
            let (shown, other): (Vec<&super::sites::Site>, Vec<&super::sites::Site>) = free.iter().partition(|s| ours(k, s));
            let (defs, owner) = (defs[k], owners[k]);
            let files_of = |v: &[&super::sites::Site]| v.iter().map(|s| &s.file).collect::<std::collections::BTreeSet<_>>().len();
            if !shown.is_empty() {
                unlinked.push(format!("  {}: {} lines in {} files\n", a.name, shown.len(), files_of(&shown)));
                let mut by: std::collections::BTreeMap<&str, Vec<&super::sites::Site>> = std::collections::BTreeMap::new();
                for s in shown {
                    by.entry(s.file.as_str()).or_default().push(s);
                }
                for (f, ss) in by {
                    let tag = if crate::pathkind::is_test(f) { "  (tests)" } else { "" };
                    unlinked.push(format!("    {f}{tag}\n{}", super::sites::grouped(ss.into_iter(), "      ")));
                }
            }
            if !other.is_empty() {
                let whose = owner.map(|o| format!(", none naming {o}")).unwrap_or_default();
                unlinked.push(format!(
                    "  {}: {} more lines in {} files{whose}; `{}` names {defs} definitions in the index, so most are likely another's:\n{}",
                    a.name,
                    other.len(),
                    files_of(&other),
                    a.name,
                    super::sites::numbers(other.into_iter(), "    ")
                ));
            }
        }
        let prose: Vec<&super::sites::Site> = sites[k].iter().zip(&claimed[k]).filter(|(s, c)| !**c && matches!(s.kind, "comment" | "doc")).map(|(s, _)| s).collect();
        let imports: Vec<&super::sites::Site> = sites[k].iter().zip(&claimed[k]).filter(|(s, c)| !**c && s.kind == "import").map(|(s, _)| s).collect();
        if !prose.is_empty() {
            named.push(format!("  {} in comments, docs and files the index does not parse (examples there may call it):\n{}", a.name, super::sites::numbers(prose.into_iter(), "    ")));
        }
        if !imports.is_empty() {
            named.push(format!("  {} imported or re-exported:\n{}", a.name, super::sites::numbers(imports.into_iter(), "    ")));
        }
        let defined: Vec<&super::sites::Site> = sites[k].iter().zip(&claimed[k]).filter(|(s, c)| !**c && s.kind == "definition").map(|(s, _)| s).collect();
        if !defined.is_empty() {
            named.push(format!("  {} defined there too (another definition of the name):\n{}", a.name, super::sites::numbers(defined.into_iter(), "    ")));
        }
        let leading: Vec<&super::sites::Site> = sites[k].iter().zip(&claimed[k]).filter(|(s, c)| !**c && s.kind == "qualifier").map(|(s, _)| s).collect();
        if !leading.is_empty() {
            named.push(format!("  {} leading a path (`{}.x`, `{}::x`: a module, namespace or object of that name):\n{}", a.name, a.name, a.name, super::sites::numbers(leading.into_iter(), "    ")));
        }
    }
    let leads = !unlinked.is_empty();
    section("written in code where no recorded caller sits (calls the index did not link: leads, check each)", unlinked, &mut body, &mut items, cap / 4);
    section("named elsewhere, by line", named, &mut body, &mut items, cap / 6);
    // Said so that a complete answer reads as complete (#1185 trust: in 8 of 8 p5r21 impact
    // sessions the agent searched the name again after `impact`).
    if !targets.is_empty() {
        let outside: Vec<String> = targets
            .iter()
            .enumerate()
            .map(|(k, a)| {
                let n = sites[k].iter().filter(|x| !own.iter().any(|o| o.0 == x.file && o.1 <= x.line && x.line <= o.2)).count();
                format!("{n} lines write `{}`", a.name)
            })
            .collect();
        body.push_str(&format!("read now: all {} files on disk; outside the change {}, every one placed above\n", all_files.len(), outside.join(", ")));
    }

    // Files that usually change with these and are not in the change.
    let mut partners: Vec<(i64, i64, String, String)> = Vec::new();
    let mut history = false;
    if let Some(side) = ctx.side.as_ref() {
        history = side.count("commits") > 0;
        for f in &files {
            let Some(fid) = side.file_id(f) else { continue };
            let total = side.file_commits(fid);
            for (path, n) in side.partners(fid, 200)? {
                if files.contains(&path) || n * 5 < total {
                    continue;
                }
                if let Some(seen) = partners.iter_mut().find(|x| x.2 == path) {
                    if n * seen.1 > seen.0 * total {
                        *seen = (n, total, path, f.clone());
                    }
                } else {
                    partners.push((n, total, path, f.clone()));
                }
            }
        }
    }
    partners.sort_by(|x, y| (y.0 * x.1).cmp(&(x.0 * y.1)).then(y.0.cmp(&x.0)));
    let partner_lines: Vec<String> = partners.iter().map(|(n, total, path, with)| format!("  {path}  in {n} of {total} commits to {with}\n")).collect();
    section("usually changes with it, absent here", partner_lines, &mut body, &mut items, cap / 4);

    // Functions run by a string key (a directive, a command, a route name): the inputs that write
    // the key reach the change through them, though no call edge records it.
    let mut reg_names: Vec<&str> = names.clone();
    for (_, n, _) in &through {
        if !reg_names.contains(&n.as_str()) {
            reg_names.push(n);
        }
    }
    let reg_sites = if all_files.is_empty() { Vec::new() } else { super::sites::of(p, &all_files, &reg_names) };
    let mut regs = super::keyed::registrations(&reg_names, &reg_sites);
    // A name several functions share is this one's only where its own file registers it (caddy
    // has 30 `parseCaddyfile`s, each registered by its module).
    let homes: Vec<(&str, &str)> = targets.iter().map(|a| (a.name.as_str(), a.file.as_str())).chain(through.iter().map(|t| (t.1.as_str(), t.2.as_str()))).collect();
    let mut shared: std::collections::HashMap<&str, bool> = std::collections::HashMap::new();
    for n in &reg_names {
        shared.insert(n, same_name(p, n)? > 1);
    }
    regs.retain(|r| !shared.get(r.name.as_str()).copied().unwrap_or(false) || homes.iter().any(|(n, f)| *n == r.name && *f == r.file));
    section("registered under a string: tests and inputs that write the key may run it through that name (a dispatch the index does not link; leads)", super::keyed::lines(p, &all_files, &regs), &mut body, &mut items, cap / 3);

    // Tests: those that reach a changed atom, then those that cover a changed file.
    let mut tests: Vec<String> = test_callers;
    for a in changed.iter().chain(whole.iter()) {
        for nb in atom::neighbours(p, a.id, &["TESTS"], false, usize::MAX, false)? {
            let l = format!("  {}  {}:{}  {}  tests {}\n", nb.name, nb.file, nb.start, rid(nb.id), a.name);
            // The receipt with its closing gap: `r:1x` is not listed by a line holding `r:1x5`.
            if !tests.iter().any(|t: &String| t.contains(&format!("{}  ", rid(nb.id)))) {
                tests.push(l);
            }
        }
    }
    // Tests of a caller run the changed code too: one step up, over the callers listed above. Up to
    // two in a file are named; more are counted, with the call that lists them.
    for (id, name, _) in &through {
        let mut by_file: std::collections::BTreeMap<String, Vec<String>> = std::collections::BTreeMap::new();
        for nb in atom::neighbours(p, *id, &["TESTS"], false, usize::MAX, false)? {
            if !tests.iter().any(|t: &String| t.contains(&format!("{}  ", rid(nb.id)))) {
                by_file.entry(nb.file.clone()).or_default().push(format!("  {}  {}:{}  {}  tests {name}, a caller\n", nb.name, nb.file, nb.start, rid(nb.id)));
            }
        }
        for (file, lines) in by_file {
            if lines.len() <= 2 {
                tests.extend(lines);
            } else {
                let list = format!(r#"trace {{"from":"{}","via":"tests","direction":"up","depth":1}}"#, rid(*id));
                tests.push(format!("  {file}  {} tests of {name}, a caller · list them: {list}\n", lines.len()));
            }
        }
    }
    // Tests that reach the change or a caller of it, not a file that covers its file.
    let reaching = tests.len();
    let mut file_node = p.con.prepare_cached("select id from nodes where project = ?1 and file_path = ?2 and label = 'File' limit 1").map_err(|e| sql("find file node", e))?;
    for f in &files {
        let id: Option<i64> = file_node.query_map(params![p.name, f], |r| r.get(0)).map_err(|e| sql("find file node", e))?.filter_map(Result::ok).next();
        let Some(id) = id else { continue };
        for nb in atom::neighbours(p, id, &["TESTS_FILE"], false, usize::MAX, false)? {
            let l = format!("  {}  covers {f}\n", nb.file);
            if !tests.contains(&l) {
                tests.push(l);
            }
        }
    }
    // Where the base links tests to symbols and not to files, find the test files that reach
    // the atoms of a changed file. Bounded: the atoms of one file, one index read each.
    if changed.is_empty() {
        let mut reach = p
            .con
            .prepare_cached(
                "select t.file_path, count(distinct n.id) from nodes n join edges e on e.target_id = n.id and e.type = 'TESTS' \
                 join nodes t on t.id = e.source_id where n.project = ?1 and n.file_path = ?2 and t.file_path <> ?2 \
                 group by t.file_path order by 2 desc",
            )
            .map_err(|e| sql("find reaching tests", e))?;
        for f in &files {
            let rows: Vec<(String, i64)> = reach.query_map(params![p.name, f], |r| Ok((r.get(0)?, r.get(1)?))).map_err(|e| sql("find reaching tests", e))?.filter_map(Result::ok).collect();
            for (test_file, n) in rows {
                if !tests.iter().any(|t| t.trim_start().starts_with(&format!("{test_file}  "))) {
                    tests.push(format!("  {test_file}  reaches {n} atoms of {f}\n"));
                }
            }
        }
    }
    // No test found is an answer too (#1185 p4r2: silent here, agents spent 15 to 30 calls proving
    // it): what was looked at, and whether the recorded calls go further up than the callers above.
    if tests.is_empty() && found_any {
        body.push_str("tests to run\n");
        body.push_str(&super::reach::tests_further(p, &through, &[], false)?);
    }
    let near = tests.clone();
    section("tests to run", tests, &mut body, &mut items, cap / 3);
    if !near.is_empty() {
        // Only files covering a changed file: the walk up is said in full.
        let near: &[String] = if reaching == 0 { &[] } else { &near };
        body.push_str(&super::reach::tests_further(p, &through, near, reaching == 0)?);
    }

    if soft {
        body.push_str("~> is a name-matched call edge, a lead to check, not a resolver-backed fact\n");
    }
    if !history {
        body.push_str("no git history was read, so co-change is unknown\n");
    }
    for u in &unknown {
        body.push_str(&format!("skipped  {u}\n"));
    }
    if items == 0 && found_any {
        body.push_str("nothing in the index depends on this change\n");
    } else if items == 0 {
        body.push_str("none of the change was found, so what depends on it is unknown: name it as `locate` finds it\n");
    }
    let status = if items == 0 && !unknown.is_empty() {
        Status::NotInIndex
    } else if !history && items == 0 {
        Status::Underpowered
    } else if leads {
        Status::Candidate
    } else {
        Status::Exact
    };
    Ok(Packet::new(status, items, &p.generation, body).emit(args, budget))
}
