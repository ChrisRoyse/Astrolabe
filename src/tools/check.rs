//! `check`: what a change leaves out or departs from, against what this repository usually
//! does. Missing companion changes, departures from mined conventions, and changed code
//! that no test reaches. Every line is a count read from the sidecar or the base graph.

use super::impact::{atoms_in, parse_diff, strings};
use super::{budget_of, Ctx};
use crate::atom::{self, rid, Atom};
use crate::base::adapter::Project;
use crate::fail::{sql, Fail, Res};
use crate::gate::Status;
use crate::motifs::alone_at;
use crate::packet::{bytes_for, Packet, OVERHEAD};
use crate::pathkind::{area, base, dir, is_test, role, stem_ext, test_names};
use crate::sidecar::Side;
use rusqlite::params;
use serde_json::Value;

const MAX_FILES: usize = 40;

/// Companion files and recipe roles that the change does not touch.
fn companions(p: &Project, side: &Side, files: &[String], out: &mut Vec<String>) -> Res<usize> {
    let mut checked = 0;
    let mut named: Vec<String> = Vec::new();
    let mut say = |target: String, line: String, out: &mut Vec<String>| {
        if !files.contains(&target) && !named.contains(&target) {
            named.push(target);
            out.push(line);
        }
    };
    for f in files {
        for m in side.motifs("companion", f, 6)? {
            checked += 1;
            if p.file(&m.b)?.is_some() {
                say(m.b.clone(), format!("  {}  changed with {f} in {} of its {} commits\n", m.b, m.support, m.total), out);
            }
        }
        for m in side.motifs("folder-companion", base(f), 6)? {
            checked += 1;
            let d = dir(f);
            let target = if d.is_empty() { m.b.clone() } else { format!("{d}/{}", m.b) };
            if p.file(&target)?.is_some() {
                say(target.clone(), format!("  {target}  a {} changes with a {} in its folder: {} of {} times\n", m.b, base(f), m.support, m.total), out);
            }
        }
    }
    // A recipe that the change follows in all but one of its steps.
    let alone = alone_at(side.count("commits"));
    let roles: Vec<String> = files.iter().map(|f| role(f, side.file_id(f).map(|id| side.file_commits(id)).unwrap_or(0), alone)).collect();
    for r in side.recipes()? {
        checked += 1;
        let missing: Vec<usize> = (0..r.steps.len()).filter(|i| !roles.contains(&r.steps[*i])).collect();
        if missing.len() != 1 || r.steps.len() < 2 {
            continue;
        }
        let i = missing[0];
        let example = r.files.get(i).cloned().unwrap_or_default();
        let seen = side.commit(r.commit_id).map(|(h, s)| format!(", as in {h} {}", s.chars().take(60).collect::<String>())).unwrap_or_default();
        say(r.steps[i].clone(), format!("  {}  {} commits changed it together with the rest of this change (e.g. {example}{seen})\n", r.steps[i], r.n), out);
    }
    Ok(checked)
}

/// Departures from structural conventions: a source file with no test file where its
/// neighbours have one, a class that does not inherit what its folder's classes do.
fn conventions(p: &Project, side: &Side, files: &[String], out: &mut Vec<String>) -> Res<usize> {
    let mut checked = 0;
    let mut has_name = p.con.prepare_cached("select 1 from file_hashes where project = ?1 and (rel_path = ?2 or rel_path like '%/' || ?2) limit 1").map_err(|e| sql("find a test file", e))?;
    let mut classes = p.con.prepare_cached("select id, name from nodes where project = ?1 and file_path = ?2 and label = 'Class' limit 40").map_err(|e| sql("list classes", e))?;
    for f in files {
        let (_, ext) = stem_ext(base(f));
        if !is_test(f) && !ext.is_empty() {
            for m in side.motifs("sibling-test", &format!("{}|{ext}", area(f)), 1)? {
                checked += 1;
                let mut found = false;
                for name in test_names(base(f)) {
                    if has_name.exists(params![p.name, name]).map_err(|e| sql("find a test file", e))? {
                        found = true;
                        break;
                    }
                }
                if !found {
                    out.push(format!("  {f}  has no test file; {} of {} .{ext} files under {} have one named {}\n", m.support, m.total, area(f), m.b));
                }
            }
        }
        let folder = if dir(f).is_empty() { String::new() } else { format!("{}/", dir(f)) };
        let rules = side.motifs("extends", &folder, 3)?;
        if rules.is_empty() {
            continue;
        }
        let found: Vec<(i64, String)> = classes.query_map(params![p.name, f], |r| Ok((r.get(0)?, r.get(1)?))).map_err(|e| sql("list classes", e))?.filter_map(Result::ok).collect();
        for (id, name) in found {
            let parents = atom::neighbours(p, id, &["INHERITS"], true, 10, false)?;
            for m in &rules {
                checked += 1;
                if name != m.b && !parents.iter().any(|n| n.name == m.b) {
                    out.push(format!("  {name}  {f}  {}  does not inherit {}; {} of {} classes in {folder} do\n", rid(id), m.b, m.support, m.total));
                }
            }
        }
    }
    Ok(checked)
}

/// Changed code that no test reaches, by the base's recorded test edges.
fn untested(p: &Project, files: &[String], changed: &[Atom], out: &mut Vec<String>) -> Res<bool> {
    let any: bool = p.con.prepare_cached("select 1 from edges where project = ?1 and type = 'TESTS' limit 1").and_then(|mut s| s.exists([&p.name])).map_err(|e| sql("look for test edges", e))?;
    if !any {
        return Ok(false);
    }
    for a in changed.iter().filter(|a| !a.is_test() && matches!(a.label.as_str(), "Function" | "Method")) {
        if atom::degree(p, a.id, "TESTS", false)? == 0 {
            out.push(format!("  {}  {}:{}  {}\n", a.short(), a.file, a.start, rid(a.id)));
        }
    }
    if changed.is_empty() {
        let mut st = p
            .con
            .prepare_cached(
                "select n.name, not exists (select 1 from edges e where e.target_id = n.id and e.type = 'TESTS') from nodes n \
                 where n.project = ?1 and n.file_path = ?2 and n.label in ('Function','Method') order by n.start_line limit 400",
            )
            .map_err(|e| sql("list functions", e))?;
        for f in files.iter().filter(|f| !is_test(f)) {
            let rows: Vec<(String, bool)> = st.query_map(params![p.name, f], |r| Ok((r.get(0)?, r.get(1)?))).map_err(|e| sql("list functions", e))?.filter_map(Result::ok).collect();
            let bare: Vec<&str> = rows.iter().filter(|r| r.1).map(|r| r.0.as_str()).collect();
            if !bare.is_empty() {
                let more = if bare.len() > 6 { format!(" +{}", bare.len() - 6) } else { String::new() };
                out.push(format!("  {f}  {} of {} functions: {}{more}\n", bare.len(), rows.len(), bare.iter().take(6).cloned().collect::<Vec<_>>().join(" ")));
            }
        }
    }
    Ok(true)
}

pub fn call(args: &Value) -> Res<String> {
    let budget = budget_of(args)?;
    let cap = bytes_for(budget).saturating_sub(OVERHEAD);
    let ctx = Ctx::open(args)?;
    let p = &ctx.p;
    let side = ctx.side.as_ref().ok_or_else(|| Fail::new("sidecar_stale", format!("project {} has no current sidecar", p.name), format!("run `astrolabe enrich {}`", p.name)))?;
    let mut files: Vec<String> = Vec::new();
    let mut changed: Vec<Atom> = Vec::new();
    let add = |f: &str, files: &mut Vec<String>| {
        let f = f.replace('\\', "/");
        if !files.contains(&f) {
            files.push(f);
        }
    };
    if let Some(diff) = args["diff"].as_str() {
        for (file, ranges) in parse_diff(diff) {
            add(&file, &mut files);
            for a in atoms_in(p, &file, &ranges)? {
                if !changed.iter().any(|x| x.id == a.id) {
                    changed.push(a);
                }
            }
        }
    }
    for f in strings(&args["files"]) {
        add(&f, &mut files);
    }
    if files.is_empty() {
        return Err(Fail::new("bad_args", "nothing to check", "pass `diff` (unified diff text) or `files`"));
    }
    files.truncate(MAX_FILES);
    let unknown: Vec<&String> = files.iter().filter(|f| p.file(f).ok().flatten().is_none() && !side.has_path(f)).collect();
    let (mut miss, mut dev, mut bare) = (Vec::new(), Vec::new(), Vec::new());
    let mut checked = companions(p, side, &files, &mut miss)?;
    checked += conventions(p, side, &files, &mut dev)?;
    let reach_known = untested(p, &files, &changed, &mut bare)?;

    let mut body = String::new();
    let mut items = 0usize;
    for (title, lines, share) in [("usually changes too, absent here", &miss, cap * 2 / 5), ("departs from a convention", &dev, cap / 4), ("no test reaches", &bare, cap / 4)] {
        if lines.is_empty() {
            continue;
        }
        let limit = body.len() + share;
        body.push_str(title);
        body.push('\n');
        let mut shown = 0;
        for l in lines {
            if body.len() + l.len() > limit {
                break;
            }
            body.push_str(l);
            shown += 1;
        }
        if shown < lines.len() {
            body.push_str(&format!("  left out {}\n", lines.len() - shown));
        }
        items += shown;
    }
    let history = side.count("commits");
    body.push_str(&format!("checked {checked} conventions that apply to {} files{}\n", files.len(), if items == 0 { "; nothing departs" } else { "" }));
    if history == 0 {
        body.push_str("no git history was read, so companion changes are unknown\n");
    }
    if !reach_known {
        body.push_str("the index records no test edges for this project, so test reach is unknown\n");
    }
    for u in &unknown {
        body.push_str(&format!("skipped  {u} (not in the index or its history)\n"));
    }
    let status = if unknown.len() == files.len() { Status::NotInIndex } else if history == 0 && !reach_known { Status::Underpowered } else { Status::Exact };
    Ok(Packet::new(status, items, &p.generation, body).emit(args, budget))
}
