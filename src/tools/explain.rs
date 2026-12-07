//! `explain`: one atom's card. Exact views only; the ledger replaces a card already sent.

use super::{budget_of, detail_of, Ctx};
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

pub fn call(args: &Value, sess: &mut Session) -> Res<String> {
    let reference = args["atom"].as_str().filter(|s| !s.trim().is_empty()).ok_or_else(|| atom::not_found(""))?;
    let budget = budget_of(args)?;
    let want = detail_of(args, 2);
    let ctx = Ctx::open(args)?;
    let cap = bytes_for(budget).saturating_sub(OVERHEAD);
    let a = match atom::find(&ctx.p, reference, args["file"].as_str())? {
        Found::None => return Ok(missing(&ctx, reference).emit(args, budget)),
        Found::Many(list) => return Ok(ambiguous(&ctx, reference, &list, cap).emit(args, budget)),
        Found::One(a) => a,
    };
    let state = if a.file.is_empty() { FileState::Clean } else { gate::file_state(&ctx.p, &a.file)? };
    let mut level = want;
    let mut text = card::card(&ctx.p, ctx.side.as_ref(), &a, level.min(2), 0)?;
    while text.len() > cap && level > 0 {
        level -= 1;
        text = card::card(&ctx.p, ctx.side.as_ref(), &a, level.min(2), 0)?;
    }
    if text.len() > cap {
        return Err(Fail::new("over_budget", format!("budget_tokens {budget} cannot hold even the name line"), "raise budget_tokens"));
    }
    if level >= 2 {
        for n in crate::notes::about(&ctx.p.name, &a.full(), 3)? {
            let l = format!("   note  {} {} {}  {}  n:{}
", crate::notes::day(n.at), n.kind, n.outcome, n.text, n.id);
            if text.len() + l.len() <= cap {
                text.push_str(&l);
            }
        }
    }
    if level >= 3 {
        text = card::card(&ctx.p, ctx.side.as_ref(), &a, 3, cap - text.len())?;
    }
    let mut pk = Packet::new(if state == FileState::Stale { Status::Stale } else { Status::Exact }, 1, &ctx.p.generation, String::new());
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
    let r = rid(a.id);
    pk.next = vec![format!("trace from={r}"), format!("open r={r}")];
    Ok(pk.emit(args, budget))
}
