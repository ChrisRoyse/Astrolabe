//! `trace`: how control or structure gets from one atom outward, or to another atom.
//! Breadth-first over index range reads, bounded by depth and by atoms visited.

use super::explain::{ambiguous, missing};
use super::{budget_of, Ctx};
use crate::atom::{self, rid, Atom, Found};
use crate::card;
use crate::fail::{Fail, Res};
use crate::gate::Status;
use crate::packet::{bytes_for, Packet, OVERHEAD};
use serde_json::Value;
use std::collections::{HashMap, VecDeque};

/// Most atoms one trace may expand. Each expansion is one index range read per edge type.
const VISIT_CAP: usize = 20_000;
/// Most edge rows read per atom and edge type.
const FAN: usize = 60;

fn edge_types(via: &str) -> Res<&'static [&'static str]> {
    Ok(match via {
        "calls" => &["CALLS"],
        "imports" => &["IMPORTS"],
        "types" => &["IMPLEMENTS", "INHERITS", "OVERRIDE", "USAGE"],
        "deploy" => &["HTTP_CALLS", "GRPC_CALLS", "HANDLES", "DEPLOYS", "CONFIGURES", "SPAWNS", "LISTENS_ON", "EMITS"],
        other => return Err(Fail::new("bad_args", format!("`via` cannot be `{other}`"), "use calls, imports, types or deploy")),
    })
}

struct Step {
    parent: i64,
    name: String,
    file: String,
    line: i64,
    firm: bool,
    depth: u32,
}

fn one(ctx: &Ctx, reference: &str, args: &Value, cap: usize, budget: usize) -> Res<Result<Box<Atom>, String>> {
    Ok(match atom::find(&ctx.p, reference, None)? {
        Found::One(a) => Ok(a),
        Found::None => Err(missing(ctx, reference).emit(args, budget)),
        Found::Many(list) => Err(ambiguous(ctx, reference, &list, cap).emit(args, budget)),
    })
}

pub fn call(args: &Value) -> Res<String> {
    let from = args["from"].as_str().filter(|s| !s.trim().is_empty()).ok_or_else(|| atom::not_found(""))?;
    let budget = budget_of(args)?;
    let cap = bytes_for(budget).saturating_sub(OVERHEAD);
    let down = match args["direction"].as_str().unwrap_or("down") {
        "down" => true,
        "up" => false,
        other => return Err(Fail::new("bad_args", format!("`direction` cannot be `{other}`"), "use down (what it reaches) or up (what reaches it)")),
    };
    let via = args["via"].as_str().unwrap_or("calls");
    let types = edge_types(via)?;
    let guess = args["guess"].as_bool().unwrap_or(false);
    let to = args["to"].as_str().filter(|s| !s.trim().is_empty());
    let depth = args["depth"].as_u64().unwrap_or(if to.is_some() { 6 } else { 2 }).clamp(1, 8) as u32;
    let ctx = Ctx::open(args)?;
    let start = match one(&ctx, from, args, cap, budget)? {
        Ok(a) => a,
        Err(packet) => return Ok(packet),
    };
    let goal = match to {
        Some(t) => match one(&ctx, t, args, cap, budget)? {
            Ok(a) => Some(a),
            Err(packet) => return Ok(packet),
        },
        None => None,
    };

    // A tree is printed to a budget, so it is not expanded far past what can be shown.
    let visit_cap = if goal.is_some() { VISIT_CAP } else { (cap / 30).max(120) };
    let mut seen: HashMap<i64, Step> = HashMap::new();
    let mut order: Vec<i64> = Vec::new();
    let mut queue: VecDeque<(i64, u32)> = VecDeque::new();
    queue.push_back((start.id, 0));
    let (mut capped, mut found) = (false, false);
    'bfs: while let Some((id, d)) = queue.pop_front() {
        if d >= depth {
            continue;
        }
        for nb in atom::neighbours(&ctx.p, id, types, down, FAN, !guess)? {
            if nb.id == start.id || seen.contains_key(&nb.id) {
                continue;
            }
            if seen.len() >= visit_cap {
                capped = true;
                break 'bfs;
            }
            seen.insert(nb.id, Step { parent: id, name: nb.name, file: nb.file, line: nb.start, firm: nb.firm, depth: d + 1 });
            order.push(nb.id);
            if goal.as_ref().map(|g| g.id == nb.id).unwrap_or(false) {
                found = true;
                break 'bfs;
            }
            queue.push_back((nb.id, d + 1));
        }
    }

    let arrow = |firm: bool| match (down, firm) {
        (true, true) => "->",
        (true, false) => "~>",
        (false, true) => "<-",
        (false, false) => "<~",
    };
    let hop = |id: i64, s: &Step, indent: usize| format!("{}{} {}  {}:{}  {}\n", "  ".repeat(indent), arrow(s.firm), s.name, s.file, s.line, rid(id));
    let scope = format!("{via} edges, depth {depth}{}", if guess { ", name-matched edges included (~)" } else { ", resolver-backed edges only" });
    let mut body = card::head(&start, 1);
    let mut any_soft = false;

    if let Some(g) = &goal {
        if !found {
            let (status, why) = if capped {
                (Status::Partial, format!("search stopped after {visit_cap} atoms without reaching {}; narrow with `via` or a smaller `depth`", g.short()))
            } else {
                (Status::NotInIndex, format!("no path {} {} to {} over {scope}", if down { "from" } else { "into" }, start.short(), g.short()))
            };
            body.push_str(&why);
            body.push('\n');
            let mut pk = Packet::new(status, 0, &ctx.p.generation, body);
            if !guess && via == "calls" {
                pk.next = vec![format!("trace from={} to={} guess=true", rid(start.id), rid(g.id))];
            }
            return Ok(pk.emit(args, budget));
        }
        let mut chain = vec![g.id];
        while let Some(s) = seen.get(chain.last().unwrap_or(&start.id)) {
            if s.parent == start.id {
                break;
            }
            chain.push(s.parent);
        }
        chain.reverse();
        for (i, id) in chain.iter().enumerate() {
            let s = &seen[id];
            any_soft |= !s.firm;
            body.push_str(&hop(*id, s, i + 1));
        }
        body.push_str(&format!("shortest path, {} hops · {scope}\n", chain.len()));
        let status = if any_soft { Status::Candidate } else { Status::Exact };
        return Ok(Packet::new(status, chain.len(), &ctx.p.generation, body).emit(args, budget));
    }

    // Tree mode: children grouped under their parent, depth-first print of the breadth-first tree.
    let mut kids: HashMap<i64, Vec<i64>> = HashMap::new();
    for id in &order {
        kids.entry(seen[id].parent).or_default().push(*id);
    }
    let mut stack: Vec<i64> = kids.get(&start.id).cloned().unwrap_or_default();
    stack.reverse();
    let (mut shown, total) = (0usize, order.len());
    while let Some(id) = stack.pop() {
        let s = &seen[&id];
        let l = hop(id, s, s.depth as usize);
        if body.len() + l.len() > cap {
            break;
        }
        any_soft |= !s.firm;
        body.push_str(&l);
        shown += 1;
        if let Some(k) = kids.get(&id) {
            stack.extend(k.iter().rev());
        }
    }
    if total == 0 {
        body.push_str(&format!("nothing {} over {scope}\n", if down { "reached" } else { "reaches it" }));
    } else if shown < total {
        body.push_str(&format!("left out {} of {total} for the budget · {scope}\n", total - shown));
    } else {
        body.push_str(&format!("{scope}\n"));
    }
    if capped {
        body.push_str(&format!("stopped expanding at {visit_cap} atoms; lower `depth` or start nearer\n"));
    }
    let status = if any_soft { Status::Candidate } else { Status::Exact };
    Ok(Packet::new(status, shown, &ctx.p.generation, body).emit(args, budget))
}
