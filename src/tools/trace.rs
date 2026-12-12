//! `trace`: how control or structure gets from one atom outward, or to another atom.
//! Breadth-first over index range reads, bounded by depth and by atoms visited. Upwards with
//! neither `to` nor `depth`, the whole walk is shaped instead (`reach.rs`).

use super::explain::{ambiguous, missing};
use super::{budget_or_all, Ctx};
use crate::atom::{self, rid, Atom, Found};
use crate::card;
use crate::fail::{Fail, Res};
use crate::gate::Status;
use crate::packet::{bytes_for, Packet, OVERHEAD};
use serde_json::Value;
use std::collections::{HashMap, VecDeque};

/// Most atoms one trace may expand, a bound on the work, said in the answer when reached. Each
/// expansion is one index range read per edge type; every edge of an expanded atom is read.
const VISIT_CAP: usize = 20_000;

/// The edge types `via` names: one of the four groups, or any edge type the index records
/// (`tests`, `usage`, `writes`, ...), in any case.
fn edge_types(p: &crate::base::adapter::Project, via: &str) -> Res<Vec<String>> {
    let group: &[&str] = match via {
        "calls" => &["CALLS"],
        "imports" => &["IMPORTS"],
        "types" => &["IMPLEMENTS", "INHERITS", "OVERRIDE"],
        "deploy" => &["HTTP_CALLS", "GRPC_CALLS", "HANDLES", "DEPLOYS", "CONFIGURES", "SPAWNS", "LISTENS_ON", "EMITS"],
        _ => &[],
    };
    if !group.is_empty() {
        return Ok(group.iter().map(|t| t.to_string()).collect());
    }
    let mut st = p.con.prepare_cached("select distinct type from edges where project = ?1").map_err(|e| crate::fail::sql("trace", e))?;
    let known: Vec<String> = st.query_map([&p.name], |r| r.get(0)).map_err(|e| crate::fail::sql("trace", e))?.filter_map(Result::ok).collect();
    match known.iter().find(|t| t.eq_ignore_ascii_case(via)) {
        Some(t) => Ok(vec![t.clone()]),
        None => Err(Fail::new(
            "bad_args",
            format!("`via` cannot be `{via}`"),
            format!("use calls, imports, types, deploy, or an edge type this index records: {}", known.iter().map(|t| t.to_lowercase()).collect::<Vec<_>>().join(", ")),
        )),
    }
}

struct Step {
    parent: i64,
    name: String,
    file: String,
    line: i64,
    firm: bool,
    depth: u32,
    /// Where the call is: the file and line of the call site (in the caller), when recorded.
    site: Option<(String, i64)>,
    /// Test code (marked a test, or in a test file).
    test: bool,
}

fn one(ctx: &Ctx, reference: &str, args: &Value, cap: usize, budget: usize) -> Res<Result<(Box<Atom>, atom::Choice), String>> {
    let (found, choice) = atom::find_read(&ctx.p, reference, None)?;
    Ok(match found {
        Found::One(a) => Ok((a, choice)),
        Found::None => Err(missing(ctx, reference).emit(args, budget)),
        Found::Many(list) => Err(ambiguous(ctx, reference, &list, cap).emit(args, budget)),
    })
}

/// The reading of the two ends, when resolving either one chose (#1182).
fn reading(start: &Atom, from: &atom::Choice, goal: Option<&(Box<Atom>, atom::Choice)>) -> Option<crate::understand::Reading> {
    let to = goal.and_then(|(g, c)| c.reading("trace", g, "to").map(|r| (g, r)));
    let mut r = match from.reading("trace", start, "from") {
        Some(r) => r,
        None if to.is_some() => crate::understand::Reading::new("trace", String::new()),
        None => return None,
    };
    r.plan = format!("from={} {}", start.full(), rid(start.id));
    r.chose = r.chose.map(|c| format!("from: {c}"));
    if let Some((g, t)) = to {
        r.plan.push_str(&format!(" to={} {}", g.full(), rid(g.id)));
        r.chose = [r.chose.take(), t.chose.map(|c| format!("to: {c}"))].into_iter().flatten().reduce(|a, b| format!("{a}, {b}"));
        r.pinned = r.pinned.or(t.pinned);
        r.alts.extend(t.alts);
    } else if let Some((g, _)) = goal {
        r.plan.push_str(&format!(" to={} {}", g.full(), rid(g.id)));
    }
    Some(r)
}

pub fn call(args: &Value) -> Res<String> {
    let from = args["from"].as_str().filter(|s| !s.trim().is_empty()).ok_or_else(|| atom::not_found(""))?;
    let budget = budget_or_all(args)?;
    let cap = bytes_for(budget).saturating_sub(OVERHEAD);
    let down = match args["direction"].as_str().unwrap_or("down") {
        "down" => true,
        "up" => false,
        other => return Err(Fail::new("bad_args", format!("`direction` cannot be `{other}`"), "use down (what it reaches) or up (what reaches it)")),
    };
    let via = args["via"].as_str().unwrap_or("calls");
    let guess = args["guess"].as_bool().unwrap_or(false);
    let to = args["to"].as_str().filter(|s| !s.trim().is_empty());
    let depth = args["depth"].as_u64().unwrap_or(if to.is_some() { 6 } else { 2 }).max(1) as u32;
    let ctx = Ctx::open(args)?;
    let owned = edge_types(&ctx.p, via)?;
    let types: Vec<&str> = owned.iter().map(String::as_str).collect();
    let types = types.as_slice();
    let (start, from_choice) = match one(&ctx, from, args, cap, budget)? {
        Ok(a) => a,
        Err(packet) => return Ok(packet),
    };
    let goal_read = match to {
        Some(t) => match one(&ctx, t, args, cap, budget)? {
            Ok(a) => Some(a),
            Err(packet) => return Ok(packet),
        },
        None => None,
    };
    let read = reading(&start, &from_choice, goal_read.as_ref());
    let cap = cap.saturating_sub(read.as_ref().map(crate::understand::Reading::bytes).unwrap_or(0));
    let goal = goal_read.map(|(g, _)| g);

    if !down && goal.is_none() && args["depth"].as_u64().is_none() {
        let (lines, items, lead) = super::reach::up(&ctx.p, &start, types, guess)?;
        let mut body = card::head(&start, 1);
        for l in lines {
            body.push_str(&l);
            body.push('\n');
        }
        let walk = if guess { "every step may be name-matched (~)" } else { "past the direct ones, resolver-backed edges, and the callers of a method one overrides (~)" };
        let refs = if types.contains(&"CALLS") { " and call references (`this.&m`, `Type::m`)" } else { "" };
        body.push_str(&format!("{via} edges{refs}, every step up; {walk}\n"));
        let status = if lead { Status::Candidate } else { Status::Exact };
        return Ok(Packet::new(status, items, &ctx.p.generation, body).reading(read.as_ref()).emit(args, budget));
    }

    // A tree printed to a budget the agent set is not expanded far past what can be shown.
    let visit_cap = if goal.is_some() { VISIT_CAP } else { (cap / 30).clamp(120, VISIT_CAP) };
    let mut seen: HashMap<i64, Step> = HashMap::new();
    let mut order: Vec<i64> = Vec::new();
    let mut queue: VecDeque<(i64, u32)> = VecDeque::new();
    queue.push_back((start.id, 0));
    let (mut capped, mut found) = (false, false);
    'bfs: while let Some((id, d)) = queue.pop_front() {
        if d >= depth {
            continue;
        }
        // Going up, as the walk without `depth` (reach.rs): the direct callers name-matched too,
        // call references and the callers of an overridden method included (#1185 p3r12: with
        // `depth` set, `submitPendingTasks` answered "nothing reaches it"; without, 8 callers).
        let nbs = if down { atom::neighbours(&ctx.p, id, types, down, usize::MAX, !guess)? } else { super::reach::callers(&ctx.p, id, types, d > 0 && !guess)? };
        for nb in nbs {
            if nb.id == start.id || seen.contains_key(&nb.id) {
                continue;
            }
            if seen.len() >= visit_cap {
                capped = true;
                break 'bfs;
            }
            // The call site is in the caller: the neighbour going up, the atom expanded going down.
            let caller_file = if !down { nb.file.clone() } else if id == start.id { start.file.clone() } else { seen.get(&id).map(|s| s.file.clone()).unwrap_or_default() };
            let site = nb.at.map(|l| (caller_file, l));
            let test = nb.in_tests();
            seen.insert(nb.id, Step { parent: id, name: nb.name, file: nb.file, line: nb.start, firm: nb.firm, depth: d + 1, site, test });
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
    // Each hop with the line that makes the call, read from the file now: the order of calls
    // inside a function, and what is passed, are then seen without opening it.
    let mut texts: HashMap<String, Vec<String>> = HashMap::new();
    let mut site_of = |s: &Step| -> String {
        let Some((f, l)) = &s.site else { return String::new() };
        let lines = texts.entry(f.clone()).or_insert_with(|| std::fs::read(ctx.p.root.join(f)).map(|b| String::from_utf8_lossy(&b).lines().map(str::to_string).collect()).unwrap_or_default());
        match lines.get((*l - 1).max(0) as usize) {
            Some(t) => format!("  · {} {l}: {}", if down { "called at" } else { "calls at" }, t.trim().chars().take(100).collect::<String>()),
            None => String::new(),
        }
    };
    let mut hop = |id: i64, s: &Step, indent: usize| format!("{}{} {}  {}:{}  {}{}\n", "  ".repeat(indent), arrow(s.firm), s.name, s.file, s.line, rid(id), site_of(s));
    let scope = format!(
        "{via} edges, depth {depth}{}",
        match (guess, down) {
            (true, _) => ", name-matched edges included (~)",
            (false, true) => ", resolver-backed edges only",
            (false, false) => ", the direct callers name-matched too (<~), past them resolver-backed edges, and the callers of a method one overrides (<~)",
        }
    );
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
            let mut pk = Packet::new(status, 0, &ctx.p.generation, body).reading(read.as_ref());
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
        return Ok(Packet::new(status, chain.len(), &ctx.p.generation, body).reading(read.as_ref()).emit(args, budget));
    }

    // Tree mode: children grouped under their parent, depth-first print of the breadth-first tree.
    let mut kids: HashMap<i64, Vec<i64>> = HashMap::new();
    for id in &order {
        kids.entry(seen[id].parent).or_default().push(*id);
    }
    // Siblings in the order their calls stand in the code, where the lines are recorded.
    for k in kids.values_mut() {
        k.sort_by_key(|id| seen[id].site.as_ref().map(|s| s.1).unwrap_or(i64::MAX));
    }
    // Test callers that reach nothing further are named on one line per file and arrow, after
    // the code that calls it: each keeps its name, line and id; the call text is left out
    // (#1185 p5r7: 150 of the 195 lines of ripgrep's `quit_byte` trace were such tests).
    let push = |stack: &mut Vec<Vec<i64>>, k: &[i64]| {
        let leaf = |id: &i64| seen[id].test && !kids.contains_key(id);
        let mut groups: Vec<Vec<i64>> = Vec::new();
        for id in k.iter().filter(|id| leaf(id)) {
            let s = &seen[id];
            match groups.iter_mut().find(|g| seen[&g[0]].file == s.file && seen[&g[0]].firm == s.firm) {
                Some(g) => g.push(*id),
                None => groups.push(vec![*id]),
            }
        }
        let (many, few): (Vec<_>, Vec<_>) = groups.into_iter().partition(|g| g.len() > 2);
        stack.extend(many.into_iter().rev());
        let lone: Vec<i64> = few.into_iter().flatten().collect();
        stack.extend(k.iter().filter(|id| !leaf(id) || lone.contains(id)).rev().map(|id| vec![*id]));
    };
    let mut stack: Vec<Vec<i64>> = Vec::new();
    push(&mut stack, kids.get(&start.id).map(Vec::as_slice).unwrap_or(&[]));
    let (mut shown, total) = (0usize, order.len());
    while let Some(entry) = stack.pop() {
        if entry.len() > 1 {
            let s = &seen[&entry[0]];
            let names: Vec<String> = entry.iter().map(|id| format!("{} :{} {}", seen[id].name, seen[id].line, rid(*id))).collect();
            let l = format!("{}{} {} tests in {}: {}\n", "  ".repeat(s.depth as usize), arrow(s.firm), entry.len(), s.file, names.join(" · "));
            if body.len() + l.len() > cap {
                break;
            }
            any_soft |= !s.firm;
            body.push_str(&l);
            shown += entry.len();
            continue;
        }
        let id = entry[0];
        let s = &seen[&id];
        let l = hop(id, s, s.depth as usize);
        if body.len() + l.len() > cap {
            break;
        }
        any_soft |= !s.firm;
        body.push_str(&l);
        shown += 1;
        if let Some(k) = kids.get(&id) {
            push(&mut stack, k);
        }
    }
    let mut unlinked = false;
    if total == 0 {
        body.push_str(&format!("nothing {} over {scope}\n", if down { "reached" } else { "reaches it" }));
        if let Some(note) = (!down).then(|| super::shape::unlinked_note(&ctx.p, &start.name)).flatten() {
            body.push_str(&note);
            body.push('\n');
            unlinked = true;
        }
    } else if shown < total {
        body.push_str(&format!("left out {} of {total} for the budget · {scope}\n", total - shown));
    } else {
        body.push_str(&format!("{scope}\n"));
    }
    if capped {
        body.push_str(&format!("stopped expanding at {visit_cap} atoms; lower `depth` or start nearer\n"));
    }
    let status = if any_soft || unlinked { Status::Candidate } else { Status::Exact };
    Ok(Packet::new(status, shown, &ctx.p.generation, body).reading(read.as_ref()).emit(args, budget))
}
