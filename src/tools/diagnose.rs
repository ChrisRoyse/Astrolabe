//! `diagnose`: where the problems are. Recorded failures that nothing later marked fixed,
//! files that keep needing fixes, heavily called code no test reaches, the parser's
//! performance signals (scans and allocations inside loops, unguarded recursion), the most
//! complex and longest functions, debt markers and near-identical functions.
//! Repository-wide, for an area, or for named files. Every line is a recorded count.

use super::impact::strings;
use super::{budget_of, Ctx};
use crate::atom::{self, rid};
use crate::base::adapter::Project;
use crate::fail::{sql, Fail, Res};
use crate::gate::Status;
use crate::notes;
use crate::packet::{bytes_for, Packet, OVERHEAD};
use crate::pathkind::is_test;
use crate::risks::signals;
use crate::sidecar::Side;
use rusqlite::params;
use serde_json::Value;

const SHOWN: usize = 6;

struct Out {
    body: String,
    items: usize,
}

impl Out {
    fn section(&mut self, title: &str, lines: Vec<String>) {
        if lines.is_empty() {
            return;
        }
        self.body.push_str(title);
        self.body.push('\n');
        for l in &lines {
            self.body.push_str(l);
        }
        self.items += lines.len();
    }
}

fn problems(p: &Project, file: Option<&str>, limit: usize) -> Res<Vec<String>> {
    Ok(notes::problems(&p.name, file, limit)?
        .iter()
        .map(|n| {
            let about = if n.subject.is_empty() { n.file.clone() } else { n.subject.rsplit(['.', ':']).next().unwrap_or("").to_string() };
            format!("  {} {} {}  {about}  {}  n:{}\n", notes::day(n.at), n.kind, n.outcome, n.text.chars().take(160).collect::<String>(), n.id)
        })
        .collect())
}

/// The first `SHOWN` rows of a ranked list, and how many more there are and how to see them:
/// nothing is dropped without being counted (#1185 rule 1).
fn more(mut rows: Vec<String>, area: Option<&str>) -> Vec<String> {
    if rows.len() > SHOWN {
        let n = rows.len() - SHOWN;
        rows.truncate(SHOWN);
        let how = match area {
            Some(a) => format!("diagnose files=[<a file in {a}>]"),
            None => "diagnose area=<folder>".to_string(),
        };
        rows.push(format!("  and {n} more, ranked lower; per folder: {how}\n"));
    }
    rows
}

/// Rows of one risk list as `name  file:line  receipt  <what>`, kept to an area when given.
fn listed(p: &Project, side: &Side, kind: &str, area: Option<&str>, what: impl Fn(i64) -> String) -> Res<Vec<String>> {
    let mut out = Vec::new();
    for f in side.facts(kind, usize::MAX)? {
        let Some(a) = f.node_id.map(|id| atom::by_id(p, id)).transpose()?.flatten() else { continue };
        if area.is_some_and(|pre| !a.file.starts_with(pre)) {
            continue;
        }
        let name = if kind == "dup" { f.key.clone() } else { a.short() };
        out.push(format!("  {name}  {}:{}  {}  {}\n", a.file, a.start, rid(a.id), what(f.n)));
    }
    Ok(more(out, area))
}

/// The newest result of each check run here, and the checks CI runs that were not run here.
fn checks(p: &Project) -> Res<(Vec<String>, Vec<String>)> {
    let runs = crate::ledger::latest(&p.name)?;
    let ran: Vec<String> = runs
        .iter()
        .map(|r| format!("  {} {}  {}  `{}`{}\n", r.kind, if r.pass { "pass" } else { "FAIL" }, notes::day(r.at), r.command, if r.pass { String::new() } else { format!("  {} findings", r.findings.len()) }))
        .collect();
    let ci = crate::checks::ci_commands(&p.root)
        .iter()
        .map(|(file, cmd, kind)| format!("  {kind}  `{cmd}`  ({file}){}\n", if runs.iter().any(|r| r.command.contains(cmd.as_str()) || cmd.contains(r.command.as_str())) { "" } else { "  not run here yet" }))
        .collect();
    Ok((ran, ci))
}

fn repository(p: &Project, side: &Side, area: Option<&str>, o: &mut Out) -> Res<()> {
    o.section("recorded problems, not yet marked fixed", problems(p, None, usize::MAX)?);
    let (ran, ci) = checks(p)?;
    o.section("checks run here, newest result of each", ran);
    o.section("checks the CI files run", ci);
    let window = side.count("commits");
    let mut fix = Vec::new();
    for f in side.facts("fixprone", usize::MAX)? {
        if area.is_some_and(|pre| !f.key.starts_with(pre)) {
            continue;
        }
        let total = side.file_id(&f.key).map(|id| side.file_commits(id)).unwrap_or(0);
        fix.push(format!("  {}  {} of its {total} commits were fixes or reverts\n", f.key, f.n));
    }
    let fix = more(fix, area);
    o.section(&format!("files that keep needing fixes (newest {window} commits)"), fix);
    o.section("most-called code that no test reaches", listed(p, side, "untested", area, |n| format!("called from {n} places"))?);
    o.section("a scan inside a loop (parser signal)", listed(p, side, "loopscan", area, |n| format!("{n} in loops"))?);
    o.section("an allocation inside a loop (parser signal)", listed(p, side, "loopalloc", area, |n| format!("{n} in loops"))?);
    o.section("recursion with no guard the parser saw, or inside a loop", listed(p, side, "recursion", area, |_| String::new())?);
    o.section("most complex", listed(p, side, "complex", area, |n| format!("cognitive complexity {n}"))?);
    o.section("longest", listed(p, side, "long", area, |n| format!("{n} lines"))?);
    o.section("near-identical functions", listed(p, side, "dup", area, |n| format!("{n} lines each"))?);
    let marks: Vec<String> = side.facts("marker", 200)?.iter().filter(|f| area.is_none_or(|pre| f.key.starts_with(pre))).map(|f| format!("  {}({})", f.key, f.n)).collect();
    if !marks.is_empty() {
        o.body.push_str(&format!("debt markers (TODO FIXME HACK XXX){}\n", marks.concat()));
        o.items += marks.len();
    }
    Ok(())
}

fn one_file(p: &Project, side: &Side, file: &str, o: &mut Out) -> Res<()> {
    let mut lines: Vec<String> = Vec::new();
    for l in problems(p, Some(file), usize::MAX)? {
        lines.push(format!("  recorded{}", &l[1..]));
    }
    for r in crate::ledger::latest(&p.name)?.iter().filter(|r| !r.pass) {
        for f in r.findings.iter().filter(|f| f.file == file) {
            lines.push(format!("  recorded {} check FAIL {}  {}  (`{}`)\n", r.kind, notes::day(r.at), crate::ledger::line(f), r.command));
        }
    }
    // What a security review would look at first in this file, read from its text as it is now.
    if !is_test(file) {
        if let Ok(text) = std::fs::read_to_string(p.root.join(file)) {
            let hits = crate::danger::scan(file, &text);
            for h in &hits {
                lines.push(format!("  security signal  {file}:{}  {}  (a text match: a place to look, not a finding)\n", h.line, h.what));
            }
        }
    }
    if let Some(fid) = side.file_id(file) {
        let total = side.file_commits(fid);
        let commits = side.commits_for(fid, usize::MAX)?;
        let fixes: Vec<&crate::sidecar::CommitRow> = commits.iter().filter(|c| c.class == "fix" || c.class == "revert").collect();
        if !fixes.is_empty() {
            let latest: Vec<String> = fixes.iter().map(|c| format!("{} {}", &c.hash[..c.hash.len().min(8)], c.subject.chars().take(70).collect::<String>())).collect();
            lines.push(format!("  fixes  {} of its {total} commits were fixes or reverts; latest: {}\n", fixes.len(), latest.join(" | ")));
        }
    }
    let mut st = p
        .con
        .prepare_cached(
            "select id, not exists (select 1 from edges e where e.target_id = nodes.id and e.type = 'TESTS') from nodes \
             where project = ?1 and file_path = ?2 and label in ('Function','Method') order by start_line",
        )
        .map_err(|e| sql("list functions", e))?;
    let rows: Vec<(i64, bool)> = st.query_map(params![p.name, file], |r| Ok((r.get(0)?, r.get(1)?))).map_err(|e| sql("list functions", e))?.filter_map(Result::ok).collect();
    let mut bare: Vec<String> = Vec::new();
    let mut perf: Vec<String> = Vec::new();
    let mut heavy: Vec<(i64, String)> = Vec::new();
    for (id, untested) in &rows {
        let Some(a) = atom::by_id(p, *id)? else { continue };
        if a.is_test() {
            continue;
        }
        if *untested {
            bare.push(a.name.clone());
        }
        let s = signals(&a.props);
        let mut said: Vec<String> = Vec::new();
        if s.loop_scan > 0 {
            said.push(format!("scan inside a loop x{}", s.loop_scan));
        }
        if s.loop_alloc > 0 {
            said.push(format!("allocation inside a loop x{}", s.loop_alloc));
        }
        if s.recursion > 0 {
            said.push("recursion with no visible guard or inside a loop".to_string());
        }
        if !said.is_empty() {
            perf.push(format!("  perf  {}  {}:{}  {}  {}\n", a.short(), a.file, a.start, rid(a.id), said.join("; ")));
        }
        if s.cognitive >= 15 || s.lines >= 80 {
            heavy.push((s.cognitive, format!("  heavy  {}  {}:{}  {}  cognitive complexity {}, {} lines\n", a.short(), a.file, a.start, rid(a.id), s.cognitive, s.lines)));
        }
    }
    let tests_known: bool = p.con.prepare_cached("select 1 from edges where project = ?1 and type = 'TESTS' limit 1").and_then(|mut s| s.exists([&p.name])).map_err(|e| sql("look for test edges", e))?;
    if tests_known && !bare.is_empty() && !is_test(file) {
        lines.push(format!("  no test reaches  {} of {} functions: {}\n", bare.len(), rows.len(), bare.join(" ")));
    }
    lines.extend(perf);
    heavy.sort_by_key(|b| std::cmp::Reverse(b.0));
    lines.extend(heavy.into_iter().map(|x| x.1));
    if let Some(m) = side.facts("marker", 200)?.iter().find(|f| f.key == file) {
        lines.push(format!("  debt markers  {}\n", m.n));
    }
    for m in side.motifs("companion", file, usize::MAX)? {
        lines.push(format!("  changes with  {}  in {} of {} commits\n", m.b, m.support, m.total));
    }
    if lines.is_empty() {
        lines.push("  nothing recorded against it\n".to_string());
        o.body.push_str(&format!("{file}\n{}", lines.concat()));
        return Ok(());
    }
    o.section(file, lines);
    Ok(())
}

pub fn call(args: &Value) -> Res<String> {
    let budget = budget_of(args)?;
    let cap = bytes_for(budget).saturating_sub(OVERHEAD);
    let ctx = Ctx::open(args)?;
    let p = &ctx.p;
    let side = ctx.side.as_ref().ok_or_else(|| Fail::new("busy", "this index has no summary tables yet, and another index job holds the lease, so they cannot be built now", "retry the same call when that job finishes (seconds to minutes)"))?;
    let files: Vec<String> = strings(&args["files"]).iter().map(|f| f.replace('\\', "/")).collect();
    let mut o = Out { body: String::new(), items: 0 };
    let mut unknown = 0;
    if files.is_empty() {
        let area = args["area"].as_str().map(|a| format!("{}/", a.replace('\\', "/").trim_matches('/'))).filter(|a| a.len() > 1);
        repository(p, side, area.as_deref(), &mut o)?;
        if o.items == 0 {
            o.body.push_str("nothing recorded points at a problem here\n");
        }
    } else {
        for f in &files {
            if p.file(f)?.is_none() {
                o.body.push_str(&format!("{f}\n  not in the index\n"));
                unknown += 1;
                continue;
            }
            one_file(p, side, f, &mut o)?;
        }
    }
    if o.body.len() > cap {
        let mut kept = String::new();
        for l in o.body.lines() {
            if kept.len() + l.len() + 1 > cap.saturating_sub(40) {
                break;
            }
            kept.push_str(l);
            kept.push('\n');
        }
        kept.push_str("cut for the budget; pass `files` or `area` to narrow\n");
        o.body = kept;
    }
    let status = if !files.is_empty() && unknown == files.len() { Status::NotInIndex } else { Status::Exact };
    let mut pk = Packet::new(status, o.items, &p.generation, o.body);
    pk.next = vec!["explain atom=<receipt>".to_string(), "record kind=test|bug|perf outcome=fail|fixed".to_string()];
    Ok(pk.emit(args, budget))
}
