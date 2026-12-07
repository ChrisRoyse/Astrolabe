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

const MAX_CHANGED: usize = 40;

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

pub fn strings(v: &Value) -> Vec<String> {
    match v {
        Value::Array(a) => a.iter().filter_map(|x| x.as_str().map(str::to_string)).collect(),
        Value::String(s) => vec![s.clone()],
        _ => Vec::new(),
    }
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
    for f in strings(&args["files"]) {
        add_file(&f, &mut files);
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
    changed.truncate(MAX_CHANGED);
    let indexed: Vec<&String> = files.iter().filter(|f| p.file(f).ok().flatten().is_some()).collect();
    for f in files.iter().filter(|f| !indexed.contains(f)) {
        unknown.push(format!("{f} (file not in index)"));
    }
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

    let changed_lines: Vec<String> = changed.iter().map(|a| format!("  {}  {}:{}  {}\n", a.short(), a.file, a.start, rid(a.id))).collect();
    section("changed", changed_lines, &mut body, &mut items, cap / 5);

    // Tests that reach a changed atom are listed under tests, not again as callers.
    let mut test_ids: Vec<i64> = Vec::new();
    for a in &changed {
        test_ids.extend(atom::neighbours(p, a.id, &["TESTS"], false, 60, false)?.iter().map(|n| n.id));
    }
    // Callers outside the change, over resolver-backed call edges.
    let mut callers: Vec<String> = Vec::new();
    for a in &changed {
        for nb in atom::neighbours(p, a.id, &["CALLS"], false, 30, true)? {
            if changed.iter().any(|x| x.id == nb.id) || test_ids.contains(&nb.id) {
                continue;
            }
            let l = format!("  {}  {}:{}  {}  calls {}\n", nb.name, nb.file, nb.start, rid(nb.id), a.name);
            if !callers.contains(&l) {
                callers.push(l);
            }
        }
    }
    section("callers outside the change", callers, &mut body, &mut items, cap / 4);

    // Files that usually change with these and are not in the change.
    let mut partners: Vec<(i64, i64, String, String)> = Vec::new();
    let mut history = false;
    if let Some(side) = ctx.side.as_ref() {
        history = side.count("commits") > 0;
        for f in &files {
            let Some(fid) = side.file_id(f) else { continue };
            let total = side.file_commits(fid);
            for (path, n) in side.partners(fid, 12)? {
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

    // Tests: those that reach a changed atom, then those that cover a changed file.
    let mut tests: Vec<String> = Vec::new();
    for a in &changed {
        for nb in atom::neighbours(p, a.id, &["TESTS"], false, 20, false)? {
            let l = format!("  {}  {}:{}  {}  tests {}\n", nb.name, nb.file, nb.start, rid(nb.id), a.name);
            if !tests.iter().any(|t: &String| t.contains(&rid(nb.id))) {
                tests.push(l);
            }
        }
    }
    let mut file_node = p.con.prepare_cached("select id from nodes where project = ?1 and file_path = ?2 and label = 'File' limit 1").map_err(|e| sql("find file node", e))?;
    for f in &files {
        let id: Option<i64> = file_node.query_map(params![p.name, f], |r| r.get(0)).map_err(|e| sql("find file node", e))?.filter_map(Result::ok).next();
        let Some(id) = id else { continue };
        for nb in atom::neighbours(p, id, &["TESTS_FILE"], false, 20, false)? {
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
                 group by t.file_path order by 2 desc limit 8",
            )
            .map_err(|e| sql("find reaching tests", e))?;
        for f in files.iter().take(20) {
            let rows: Vec<(String, i64)> = reach.query_map(params![p.name, f], |r| Ok((r.get(0)?, r.get(1)?))).map_err(|e| sql("find reaching tests", e))?.filter_map(Result::ok).collect();
            for (test_file, n) in rows {
                if !tests.iter().any(|t| t.trim_start().starts_with(&format!("{test_file}  "))) {
                    tests.push(format!("  {test_file}  reaches {n} atoms of {f}\n"));
                }
            }
        }
    }
    section("tests to run", tests, &mut body, &mut items, cap / 3);

    if !history {
        body.push_str("no git history was read, so co-change is unknown\n");
    }
    for u in &unknown {
        body.push_str(&format!("skipped  {u}\n"));
    }
    if items == 0 {
        body.push_str("nothing in the index depends on this change\n");
    }
    let status = if items == 0 && !unknown.is_empty() { Status::NotInIndex } else if !history && items == 0 { Status::Underpowered } else { Status::Exact };
    Ok(Packet::new(status, items, &p.generation, body).emit(args, budget))
}
