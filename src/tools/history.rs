//! `history`: the commits that shaped an atom. Commits whose hunks sat in the atom come
//! first, fixes and reverts ahead of the rest; then the other commits to its file.

use super::explain::{ambiguous, missing};
use super::{budget_of, Ctx};
use crate::atom::{self, Found};
use crate::card;
use crate::fail::{Fail, Res};
use crate::gate::Status;
use crate::notes;
use crate::packet::{bytes_for, Packet, OVERHEAD};
use serde_json::Value;

/// Most commits read for one file.
const READ: usize = 400;

pub fn word_in(text: &str, name: &str) -> bool {
    text.split(|c: char| !(c.is_alphanumeric() || c == '_')).any(|w| w == name)
}

/// `recall`: the moments of earlier sessions that match the words, newest knowledge of each.
fn recall(args: &Value, words: &str) -> Res<String> {
    let budget = budget_of(args)?;
    let cap = bytes_for(budget).saturating_sub(OVERHEAD);
    let ctx = Ctx::open(args)?;
    let found = crate::memory::recall(&ctx.p.name, words, args["session"].as_str().unwrap_or(""), 4)?;
    if found.is_empty() {
        return Ok(Packet::new(Status::NotInIndex, 0, &ctx.p.generation, format!("nothing remembered about `{}`\n", words.chars().take(80).collect::<String>())).emit(args, budget));
    }
    let mut body = String::new();
    let mut shown = 0;
    for m in &found {
        let from = if m.project == ctx.p.name { String::new() } else { format!(" in {}", m.project) };
        let l = format!("met before  {} {}{from}  {}\n", crate::notes::day(m.at), m.kind, m.text.split_whitespace().collect::<Vec<_>>().join(" "));
        if body.len() + l.len() > cap {
            break;
        }
        body.push_str(&l);
        shown += 1;
    }
    Ok(Packet::new(Status::Exact, shown, &ctx.p.generation, body).emit(args, budget))
}

/// `task`: earlier attempts at this task, or one like it, whole: what was changed, how the
/// session's own checks ended, and any verdict that came from outside afterwards.
fn attempts(args: &Value, task: &str) -> Res<String> {
    let budget = budget_of(args)?;
    let cap = bytes_for(budget).saturating_sub(OVERHEAD);
    let ctx = Ctx::open(args)?;
    let found = crate::memory::episodes(&ctx.p.name, task, args["session"].as_str().unwrap_or(""), 6)?;
    if found.is_empty() {
        return Ok(Packet::new(Status::NotInIndex, 0, &ctx.p.generation, "no earlier attempt at this task is remembered\n".to_string()).emit(args, budget));
    }
    let mut body = String::new();
    let mut shown = 0;
    // Every statement a verdict has shown failing, across all the attempts: the cases a change must now hold for.
    let mut cases: Vec<String> = Vec::new();
    for m in &found {
        for v in &m.verdicts {
            let parts: Vec<&str> = v.split(" | ").map(str::trim).collect();
            for (k, part) in parts.iter().enumerate() {
                // "> stmt", also when a label stands before it ("the failure as printed: > stmt").
                let part = part.find(": > ").map(|at| &part[at + 2..]).unwrap_or(part);
                let Some(stmt) = part.strip_prefix("> ").map(str::trim) else { continue };
                let got = parts.get(k + 1).and_then(|n| n.strip_prefix("E ")).map(|e| format!("   (then: {})", e.trim())).unwrap_or_default();
                let line: String = format!("{stmt}{got}").chars().take(260).collect();
                if !cases.iter().any(|c| c.starts_with(stmt)) && cases.len() < 8 {
                    cases.push(line);
                }
            }
        }
    }
    if !cases.is_empty() {
        body.push_str(&format!("cases verdicts have named so far ({}); a change must hold for every one of them\n", cases.len()));
        for c in &cases {
            body.push_str(&format!("  case  {c}\n"));
        }
    }
    for (i, m) in found.iter().enumerate() {
        let from = if m.project == ctx.p.name { String::new() } else { format!(" in {}", m.project) };
        let what = if m.alike >= 90 { "this task" } else { "a task like this" };
        let mut l = format!("attempt  {}{from}  {what} ({}% of its words)\n", crate::notes::day(m.at), m.alike);
        for v in &m.verdicts {
            l.push_str(&format!("  verdict from outside the session  {}\n", v.split_whitespace().collect::<Vec<_>>().join(" ")));
        }
        if m.verdicts.is_empty() {
            l.push_str("  no verdict from outside the session is recorded for it\n");
        }
        // The newest attempt is given whole; older ones by their verdict and first lines.
        let room = cap.saturating_sub(body.len() + l.len());
        let keep = if i == 0 { room } else { room.min(700) };
        for line in m.text.lines() {
            // An older attempt is given by what it changed; its task and its own words are the newest one's.
            if i > 0 && (line.starts_with("task: ") || line.starts_with("its own checks") || line.starts_with("what it said last") || line.starts_with("state: ")) {
                continue;
            }
            if l.len() + line.len() + 30 > keep {
                l.push_str("  (cut for the budget)\n");
                break;
            }
            l.push_str("  ");
            l.push_str(line);
            l.push('\n');
        }
        if body.len() + l.len() > cap && shown > 0 {
            break;
        }
        body.push_str(&l);
        shown += 1;
    }
    Ok(Packet::new(Status::Exact, shown, &ctx.p.generation, body).emit(args, budget))
}

pub fn call(args: &Value) -> Res<String> {
    if let Some(task) = args["task"].as_str().filter(|w| !w.trim().is_empty()) {
        return attempts(args, task);
    }
    if let Some(words) = args["recall"].as_str().filter(|w| !w.trim().is_empty()) {
        return recall(args, words);
    }
    let reference = args["atom"].as_str().filter(|s| !s.trim().is_empty()).ok_or_else(|| atom::not_found(""))?;
    let budget = budget_of(args)?;
    let cap = bytes_for(budget).saturating_sub(OVERHEAD);
    let ctx = Ctx::open(args)?;
    let side = ctx.side.as_ref().ok_or_else(|| Fail::new("busy", "this index has no summary tables yet, and another index job holds the lease, so they cannot be built now", "retry the same call when that job finishes (seconds to minutes)"))?;
    let (found, choice) = atom::find_read(&ctx.p, reference, args["file"].as_str())?;
    let a = match found {
        Found::None => return Ok(missing(&ctx, reference).emit(args, budget)),
        Found::Many(list) => return Ok(ambiguous(&ctx, reference, &list, cap).emit(args, budget)),
        Found::One(a) => a,
    };
    let read = choice.reading("history", &a, "atom");
    let cap = cap.saturating_sub(read.as_ref().map(crate::understand::Reading::bytes).unwrap_or(0));
    let mut body = card::brief(&a, 1);
    let window: i64 = side.meta("history_commits")?.parse().unwrap_or(0);
    if window == 0 {
        body.push_str("this repository has no git history to read\n");
        return Ok(Packet::new(Status::Underpowered, 0, &ctx.p.generation, body).reading(read.as_ref()).emit(args, budget));
    }
    let Some(fid) = side.file_id(&a.file) else {
        body.push_str(&format!("no commit among the newest {window} touched {}\n", a.file));
        return Ok(Packet::new(Status::Exact, 0, &ctx.p.generation, body).reading(read.as_ref()).emit(args, budget));
    };
    let total = side.file_commits(fid);
    let mut rows = side.commits_for(fid, READ)?;
    let is_file = a.label == "File";
    let in_atom = |ctx: &Option<String>| !is_file && ctx.as_deref().map(|c| word_in(c, &a.name)).unwrap_or(false);
    let touched = rows.iter().filter(|r| in_atom(&r.ctx)).count();
    let urgent = |class: &str| !matches!(class, "fix" | "revert");
    // Stable sort: hunks inside the atom first, then fixes and reverts, newest first within each.
    rows.sort_by_key(|r| (!in_atom(&r.ctx), urgent(&r.class)));
    let hunk_window = side.meta("hunk_commits")?;
    body.push_str(&format!(
        "{} commits touched {} among the newest {window}{}\n",
        total,
        a.file,
        if is_file { String::new() } else { format!("; {touched} changed hunks inside {} (hunks read for the newest {hunk_window} only)", a.name) }
    ));
    let mut shown = 0;
    for r in &rows {
        let l = format!("{:8} {}  {}  {}{}\n", r.class, notes::day(r.author_time), &r.hash[..r.hash.len().min(8)], r.subject, if in_atom(&r.ctx) { "  [in it]" } else { "" });
        if body.len() + l.len() > cap.saturating_sub(200) {
            break;
        }
        body.push_str(&l);
        shown += 1;
    }
    if shown < rows.len() {
        body.push_str(&format!("left out {} for the budget\n", total as usize - shown));
    }
    let partners = side.partners(fid, 6)?;
    if !partners.is_empty() {
        body.push_str("changes-with");
        for (path, n) in &partners {
            body.push_str(&format!("  {path}({n} of {total})"));
        }
        body.push('\n');
    }
    for n in notes::about(&ctx.p.name, &a.full(), 5)? {
        body.push_str(&format!("note  {} {} {}  {}  n:{}\n", notes::day(n.at), n.kind, n.outcome, n.text, n.id));
    }
    Ok(Packet::new(Status::Exact, shown, &ctx.p.generation, body).reading(read.as_ref()).emit(args, budget))
}
