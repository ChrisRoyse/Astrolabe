//! `record`: store an outcome or a decision so later sessions know it. With `command` and
//! `output` it takes the run of a check as it happened: what the check is and what it reported
//! are read from them, the run goes into the ledger, and the answer says what is new since
//! the run of the same command before it.

use super::Ctx;
use crate::atom::{self, Found};
use crate::fail::{Fail, Res};
use crate::gate::Status;
use crate::notes;
use crate::packet::Packet;
use serde_json::Value;

const KINDS: &[&str] = &["test", "build", "review", "bug", "perf", "decision", "note", "howto", "baseline", "thought"];

/// A check as it was run: classify it, read its findings, store it, report the difference.
fn check(args: &Value, command: &str) -> Res<String> {
    let ctx = Ctx::open(args)?;
    let output = args["output"].as_str().unwrap_or("");
    let Some(kind) = crate::checks::kind_of(command) else {
        return Ok(Packet::new(Status::Exact, 0, &ctx.p.generation, "not a check this index knows; nothing recorded\n".to_string()).emit(args, usize::MAX));
    };
    let found = crate::checks::findings(output, &ctx.p.root);
    let pass = match args["exit"].as_i64() {
        Some(code) => code == 0,
        None => found.is_empty() && !args["failed"].as_bool().unwrap_or(false),
    };
    let found = if pass { Vec::new() } else { found };
    let cmd = crate::checks::normal(command, &ctx.p.root);
    // The working tree as it stands, so that a later passing run can say what closed a finding.
    let tree = std::process::Command::new("git").arg("-C").arg(&ctx.p.root).args(["diff", "HEAD", "--unified=0", "--no-color"]).output().ok()
        .map(|o| String::from_utf8_lossy(&o.stdout).chars().take(60_000).collect::<String>()).unwrap_or_default();
    let d = crate::ledger::add(&ctx.p.name, kind, &cmd, pass, &found, &tree)?;
    let mut body = format!("check {kind} {}  {} finding{}  `{cmd}`\n", if pass { "pass" } else { "fail" }, found.len(), if found.len() == 1 { "" } else { "s" });
    if d.first {
        body.push_str("first run of this command recorded here\n");
    } else {
        body.push_str(&format!("since the run of it before: {} new, {} gone, {} still there\n", d.new.len(), d.gone, d.still));
        for f in d.new.iter().take(6) {
            body.push_str(&format!("  new  {}\n", crate::ledger::line(f)));
        }
    }
    for (what, day, fix) in d.closed_before.iter().take(2) {
        body.push_str(&format!("  closed here before ({day})  {what}\n    by the change  {fix}\n"));
    }
    Ok(Packet::new(Status::Exact, found.len().max(1), &ctx.p.generation, body).emit(args, usize::MAX))
}

/// A moment of a session, kept whole: `experience` is what happened, `keys` the things it was about.
fn experience(args: &Value, text: &str) -> Res<String> {
    let ctx = Ctx::open(args)?;
    let text: String = text.chars().take(4000).collect();
    if args["kind"].as_str() == Some("ask") {
        let n = crate::track::ask(&ctx.p.name, args["session"].as_str().unwrap_or(""), &text)?;
        return Ok(Packet::new(Status::Exact, n, &ctx.p.generation, "kept in the track record\n".to_string()).emit(args, usize::MAX));
    }
    if args["kind"].as_str() == Some("verdict") {
        let tied = crate::memory::verdict(&ctx.p.name, &text)?;
        return Ok(Packet::new(if tied { Status::Exact } else { Status::NotInIndex }, usize::from(tied), &ctx.p.generation, if tied { "verdict kept with the newest attempt\n" } else { "no attempt is remembered here to tie a verdict to\n" }.to_string()).emit(args, usize::MAX));
    }
    let session = args["session"].as_str().unwrap_or("");
    crate::memory::add(&ctx.p.name, session, args["kind"].as_str().unwrap_or("turn"), args["keys"].as_str().unwrap_or(""), &text)?;
    // The account of an attempt: forecast how a judge it did not write will find it, and say what the record holds.
    let record = if args["kind"].as_str() == Some("episode") { crate::track::note(&ctx.p.name, session, &text)? } else { String::new() };
    Ok(Packet::new(Status::Exact, 1, &ctx.p.generation, format!("remembered\n{record}{}", if record.is_empty() { "" } else { "\n" })).emit(args, usize::MAX))
}

pub fn call(args: &Value) -> Res<String> {
    if let Some(text) = args["experience"].as_str().filter(|t| !t.trim().is_empty()) {
        return experience(args, text);
    }
    if let Some(command) = args["command"].as_str().filter(|c| !c.trim().is_empty()) {
        return check(args, command);
    }
    let text = args["text"].as_str().map(str::trim).filter(|t| !t.is_empty()).ok_or_else(|| Fail::new("bad_args", "`text` is required", "say what happened in one or two sentences"))?;
    if text.len() > 600 {
        return Err(Fail::new("bad_args", format!("`text` is {} bytes; the limit is 600", text.len()), "shorten it"));
    }
    let kind = args["kind"].as_str().unwrap_or("note");
    if !KINDS.contains(&kind) {
        return Err(Fail::new("bad_args", format!("`kind` cannot be `{kind}`"), format!("use one of: {}", KINDS.join(", "))));
    }
    let outcome = args["outcome"].as_str().unwrap_or("");
    let ctx = Ctx::open(args)?;
    let (subject, file, about) = match args["atom"].as_str().filter(|s| !s.trim().is_empty()) {
        None => (String::new(), String::new(), "the project".to_string()),
        Some(r) => match atom::find(&ctx.p, r, None)? {
            Found::One(a) => (a.full(), a.file.clone(), a.short()),
            Found::Many(l) => return Err(Fail::new("ambiguous_atom", format!("`{r}` names {} atoms", l.len()), "pass a receipt or a qualified name")),
            Found::None => return Err(Fail::new("atom_unknown", format!("`{r}` is not in the index"), "use `locate` to find it, or omit `atom` for a project note")),
        },
    };
    let id = notes::add(&ctx.p.name, kind, &subject, &file, outcome, text)?;
    let body = format!("recorded n:{id}  {kind} {outcome}  about {about}\n");
    Ok(Packet::new(Status::Exact, 1, &ctx.p.generation, body).emit(args, usize::MAX))
}
