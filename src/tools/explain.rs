//! `explain`: one atom's card. Exact views only; the ledger replaces a card already sent.
//! `Type.method` where the type does not define the method is answered with the nearest
//! type above it that does, and the chain of inheritance that leads there.

use super::{budget_or_all, detail_of, Ctx};
use crate::atom::{self, rid, Found};
use crate::card;
use crate::fail::{Fail, Res};
use crate::gate::{self, FileState, Status};
use crate::packet::{bytes_for, tokens, Packet, OVERHEAD};
use crate::session::Session;
use serde_json::Value;

pub fn ambiguous(ctx: &Ctx, reference: &str, list: &[atom::Atom], cap: usize) -> Packet {
    let mut body = format!("`{reference}` names {} atoms; pass a receipt, a qualified name or `file`\n", list.len());
    let mut shown = 0;
    for a in list {
        let l = card::brief(a, 1);
        if body.len() + l.len() > cap {
            break;
        }
        body.push_str(&l);
        shown += 1;
    }
    if shown < list.len() {
        body.push_str(&format!("left out {}\n", list.len() - shown));
    }
    Packet::new(Status::Ambiguous, shown, &ctx.p.generation, body)
}

pub fn missing(ctx: &Ctx, reference: &str) -> Packet {
    let body = format!("no atom named `{reference}` in project {}; try `locate`\n", ctx.p.name);
    Packet::new(Status::NotInIndex, 0, &ctx.p.generation, body)
}

/// What `Type.method` resolves to when `Type` itself does not define `method`.
enum Above {
    /// The method on the nearest type above, and the sentence that says so.
    Defined(Box<atom::Atom>, String),
    /// The type is known and nothing above it in the index defines the method.
    Nowhere(String),
    /// The reference is not a type and a member, or the type is unknown or ambiguous.
    NotAsked,
}

/// Walks `INHERITS` and `IMPLEMENTS` upward, nearest level first, looking for a type that
/// defines `method`. Levels are by distance, which is the language's own order for single
/// inheritance and close to it otherwise; the chain is printed so the reader can check.
fn above(ctx: &Ctx, reference: &str) -> Res<Above> {
    let Some((owner, method)) = reference.trim().rsplit_once('.') else { return Ok(Above::NotAsked) };
    if owner.is_empty() || method.is_empty() {
        return Ok(Above::NotAsked);
    }
    // Only a type owns a method: an owner name shared with a doc section or a function is the type.
    let is_type = |a: &atom::Atom| matches!(a.label.as_str(), "Class" | "Struct" | "Interface" | "Trait" | "Type" | "Enum");
    let class = match atom::find(&ctx.p, owner, None)? {
        Found::One(a) if is_type(&a) => a,
        Found::Many(list) => {
            let mut types: Vec<atom::Atom> = list.into_iter().filter(|a| is_type(a)).collect();
            if types.len() != 1 {
                return Ok(Above::NotAsked);
            }
            Box::new(types.remove(0))
        }
        _ => return Ok(Above::NotAsked),
    };
    let mut st = ctx
        .p
        .con
        .prepare_cached("select n.id from edges e join nodes n on n.id = e.target_id where e.source_id = ?1 and e.type = 'DEFINES_METHOD' and n.name = ?2 limit 1")
        .map_err(|e| crate::fail::sql("look for a method", e))?;
    let mut level: Vec<(i64, String)> = vec![(class.id, class.name.clone())];
    let mut seen = vec![class.id];
    let mut looked: Vec<String> = Vec::new();
    // Every level up, until no type is above: `seen` keeps a cycle from repeating.
    loop {
        let mut next: Vec<(i64, String)> = Vec::new();
        for (id, path) in &level {
            for parent in atom::neighbours(&ctx.p, *id, &["INHERITS", "IMPLEMENTS"], true, usize::MAX, false)? {
                if seen.contains(&parent.id) {
                    continue;
                }
                seen.push(parent.id);
                looked.push(parent.name.clone());
                let path = format!("{path} -> {}", parent.name);
                let hit: Option<i64> = st.query_map(rusqlite::params![parent.id, method], |r| r.get(0)).map_err(|e| crate::fail::sql("look for a method", e))?.filter_map(Result::ok).next();
                if let Some(m) = hit.map(|id| atom::by_id(&ctx.p, id)).transpose()?.flatten() {
                    return Ok(Above::Defined(Box::new(m), format!("`{}` has no method `{method}` of its own in the index; the nearest type above it that defines one is {} ({path})\n", class.name, parent.name)));
                }
                next.push((parent.id, path));
            }
        }
        if next.is_empty() {
            break;
        }
        level = next;
    }
    let through = if looked.is_empty() { "the index records no type above it".to_string() } else { format!("looked in {}", looked.join(", ")) };
    Ok(Above::Nowhere(format!("the index records no method `{method}` on `{}` or on a type above it ({through}); it may be an attribute, or set at run time\n", class.name)))
}

pub fn call(args: &Value, sess: &mut Session) -> Res<String> {
    let reference = args["atom"].as_str().filter(|s| !s.trim().is_empty()).ok_or_else(|| atom::not_found(""))?;
    let budget = budget_or_all(args)?;
    let want = detail_of(args, 2);
    let ctx = Ctx::open(args)?;
    let cap = bytes_for(budget).saturating_sub(OVERHEAD);
    let mut lead = String::new();
    let (found, choice) = atom::find_read(&ctx.p, reference, args["file"].as_str())?;
    let mut above_type = false;
    let mut a = match found {
        // A symbol added since the full index is in the overlay of changed files, if one was built.
        Found::None if crate::live::find_new(&ctx.p, reference)?.is_some() => {
            lead = "not in the full index yet: added since it was built; from the overlay of changed files (no callers or tests are known for it yet)\n".to_string();
            Box::new(crate::live::find_new(&ctx.p, reference)?.ok_or_else(|| atom::not_found(reference))?)
        }
        Found::None => match above(&ctx, reference)? {
            Above::Defined(m, said) => {
                lead = said;
                above_type = true;
                m
            }
            Above::Nowhere(said) => return Ok(Packet::new(Status::NotInIndex, 0, &ctx.p.generation, said).emit(args, budget)),
            Above::NotAsked => return Ok(missing(&ctx, reference).emit(args, budget)),
        },
        Found::Many(list) => return Ok(ambiguous(&ctx, reference, &list, cap).emit(args, budget)),
        Found::One(a) => a,
    };
    let mut read = choice.reading("explain", &a, "atom");
    if above_type {
        let mut r = crate::understand::Reading::new("explain", format!("{} {}", a.full(), rid(a.id)));
        r.chose = Some("defined on a type above the one named".into());
        read = Some(r);
    }
    let cap = cap.saturating_sub(lead.len() + read.as_ref().map(crate::understand::Reading::bytes).unwrap_or(0));
    let mut state = if a.file.is_empty() || a.id < 0 { FileState::Clean } else { gate::file_state(&ctx.p, &a.file)? };
    // The file changed since the full index: take the symbol's place and signature from the overlay.
    if state == FileState::Stale && crate::live::freshen(&ctx.p, &mut a)? {
        state = FileState::Clean;
        lead.push_str("this file changed since the full index; place and signature are from the overlay of changed files, edges are as of the full index\n");
    }
    let mut level = want;
    let mut text = card::card(&ctx.p, ctx.side.as_ref(), &a, level.min(2), 0)?;
    while text.len() > cap && level > 0 {
        level -= 1;
        text = card::card(&ctx.p, ctx.side.as_ref(), &a, level.min(2), 0)?;
    }
    if text.len() > cap {
        return Err(Fail::new("over_budget", format!("budget_tokens {budget} cannot hold even the name line"), "raise budget_tokens"));
    }
    if level >= 1 && matches!(a.label.as_str(), "Function" | "Method") && !a.file.is_empty() {
        if let Some(seen) = crate::observed::about(&ctx.p.name, &ctx.p.root, &a.file, &a.qn, a.start)? {
            for l in crate::observed::lines(&seen, if level >= 2 { 6 } else { 3 }) {
                if text.len() + l.len() < cap {
                    text.push_str(&l);
                    text.push('\n');
                }
            }
        }
    }
    if level >= 2 {
        for n in crate::notes::about(&ctx.p.name, &a.full(), 3)? {
            let l = format!("   note  {} {} {}  {}  n:{}\n", crate::notes::day(n.at), n.kind, n.outcome, n.text, n.id);
            if text.len() + l.len() <= cap {
                text.push_str(&l);
            }
        }
    }
    if level >= 3 {
        text = card::card(&ctx.p, ctx.side.as_ref(), &a, 3, cap - text.len())?;
    }
    let mut pk = Packet::new(if state == FileState::Stale { Status::Stale } else { Status::Exact }, 1, &ctx.p.generation, String::new()).reading(read.as_ref());
    if state == FileState::Stale {
        pk.stale_files.push(a.file.clone());
    }
    let resend = args["resend"].as_bool().unwrap_or(false);
    match sess.held(a.id) {
        Some(had) if had >= level && !resend && text.len() > 240 => {
            pk.body = format!("{}  {}  already sent at detail {had}; pass resend to repeat\n", rid(a.id), a.short());
            pk.saved = tokens(text.len()).saturating_sub(tokens(pk.body.len()));
            sess.tokens_saved += pk.saved;
        }
        _ => {
            pk.body = text;
            sess.mark(a.id, level);
        }
    }
    if level < want {
        pk.body.push_str(&format!("detail lowered to {level} for the budget\n"));
    }
    if !lead.is_empty() {
        pk.body = format!("{lead}{}", pk.body);
    }
    let r = rid(a.id);
    // What a change to it touches is one call (#1185 smoke1: impact agents reached `impact` at
    // call 12 of 14 and 28 of 30, after hunting callers and tests by hand).
    pk.next = vec![format!("trace from={r}"), format!("impact atoms=[{r}]"), format!("open r={r}")];
    Ok(pk.emit(args, budget))
}
