//! `query`: lexical search read straight from the base's FTS5 table, or a graph query
//! passed through to the base's own query language as a one-shot child.

use crate::base;
use crate::base::child;
use crate::fail::{Fail, Res};
use crate::gate::{self, FileState, Status};
use crate::packet::{bytes_for, tokens, Packet};
use serde_json::Value;

/// Turns free text into an FTS5 expression of quoted terms. Returns `None` when no term survives.
fn fts_expr(text: &str, joiner: &str) -> Option<String> {
    let terms: Vec<String> = text
        .split(|c: char| !(c.is_alphanumeric() || c == '_'))
        .filter(|t| !t.is_empty())
        .take(12)
        .map(|t| format!("\"{t}\""))
        .collect();
    if terms.is_empty() {
        None
    } else {
        Some(terms.join(joiner))
    }
}

fn text_search(args: &Value, text: &str, budget: usize) -> Res<String> {
    let limit = args["limit"].as_u64().unwrap_or(20).clamp(1, 100) as usize;
    let p = base::resolve(args["project"].as_str())?;
    let all = fts_expr(text, " ").ok_or_else(|| Fail::new("bad_args", "`text` holds no searchable term", "pass words or identifiers"))?;
    let mut matched = "all terms";
    let (mut hits, mut cut) = p.search(&all, limit)?;
    if hits.is_empty() {
        if let Some(any) = fts_expr(text, " OR ") {
            (hits, cut) = p.search(&any, limit)?;
            matched = "any term";
        }
    }
    // The reading (#1182): the text is searched as written unless terms were cut or no row held every term.
    let terms: Vec<&str> = text.split(|c: char| !(c.is_alphanumeric() || c == '_')).filter(|t| !t.is_empty()).collect();
    let read = (matched == "any term" || terms.len() > 12).then(|| {
        let kept: Vec<&str> = terms.iter().take(12).copied().collect();
        let mut r = crate::understand::Reading::new("query", format!("{}={}", if matched == "any term" { "any" } else { "all" }, kept.join(" ")));
        if matched == "any term" {
            r.chose = Some("no row holds every term".into());
        }
        r.unused = terms.iter().skip(12).map(|t| (t.to_string(), "past the word limit")).collect();
        r
    });
    if hits.is_empty() {
        let body = format!("no atom matches `{text}` in project {}\n", p.name);
        return Ok(Packet::new(Status::NotInIndex, 0, &p.generation, body).reading(read.as_ref()).render());
    }
    let cap = bytes_for(budget).saturating_sub(160);
    let mut body = format!("match {matched} · lexical rank, uncalibrated\n");
    if cut {
        body.push_str(&format!("ranked among the first {} matches only; add a word to narrow it\n", crate::base::adapter::SEARCH_SCAN));
    }
    let mut stale: Vec<String> = Vec::new();
    let (mut shown, mut seen_file) = (0usize, String::new());
    for h in &hits {
        let line = format!("{}  {}:{}-{}  {}\n", h.label, h.file, h.start, h.end, h.name);
        if body.len() + line.len() > cap {
            break;
        }
        body.push_str(&line);
        shown += 1;
        if h.file != seen_file && !h.file.is_empty() && !stale.contains(&h.file) {
            if gate::file_state(&p, &h.file)? == FileState::Stale {
                stale.push(h.file.clone());
            }
            seen_file = h.file.clone();
        }
    }
    if shown < hits.len() {
        body.push_str(&format!("left out {} for the budget\n", hits.len() - shown));
    }
    let status = if !stale.is_empty() { Status::Stale } else if cut { Status::Partial } else { Status::Candidate };
    let mut pk = Packet::new(status, shown, &p.generation, body).reading(read.as_ref());
    pk.stale_files = stale;
    Ok(pk.render())
}

fn graph(args: &Value, cypher: &str, budget: usize) -> Res<String> {
    let rows = args["limit"].as_u64().unwrap_or(50).clamp(1, 500);
    let p = base::resolve(args["project"].as_str())?;
    let (name, gen) = (p.name.clone(), p.generation.clone());
    drop(p); // no handle on the database while the base child runs
    let out = child::graph_query(&name, cypher, rows, budget.saturating_sub(60) as u64)?;
    let cap = bytes_for(budget).saturating_sub(160);
    let mut body = String::from("base graph query · rows are the base's output, without receipts\n");
    let mut items = 0usize;
    let mut dropped = 0usize;
    for line in out.lines() {
        // The base's bookkeeping trailer says nothing the header does not.
        let noise = ["returned:", "total_relation:", "has_more: false", "truncated: false"];
        if noise.iter().any(|n| line.starts_with(n)) {
            continue;
        }
        if body.len() + line.len() + 1 > cap {
            dropped += 1;
            continue;
        }
        if line.starts_with("  ") {
            items += 1;
        }
        body.push_str(line);
        body.push('\n');
    }
    if dropped > 0 {
        body.push_str(&format!("left out {dropped} lines for the budget\n"));
    }
    Ok(Packet::new(Status::Candidate, items, &gen, body).render())
}

pub fn call(args: &Value) -> Res<String> {
    let budget = args["budget_tokens"].as_u64().unwrap_or(1500) as usize;
    if tokens(200) > budget {
        return Err(Fail::new("over_budget", format!("budget_tokens {budget} is too small for any answer"), "pass at least 100"));
    }
    match (args["ask"].as_str(), args["text"].as_str(), args["cypher"].as_str()) {
        (Some(q), None, None) => {
            if q.trim().is_empty() {
                return Err(Fail::new("bad_args", "`ask` is empty", "ask a question about the code in words"));
            }
            let p = base::resolve(args["project"].as_str())?;
            // An `ask` answer is cut only by a budget the agent passes (#1185: no default cap).
            crate::ask::call(&p, q, args["budget_tokens"].as_u64().map_or(usize::MAX, |b| b as usize))
        }
        (None, Some(t), None) => text_search(args, t, budget),
        (None, None, Some(c)) => graph(args, c, budget),
        _ => Err(Fail::new("bad_args", "pass exactly one of `ask`, `text` or `cypher`", "ask for a question in words, text for a lexical search, cypher for a graph query")),
    }
}
