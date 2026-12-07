//! `locate`: where is the code for this name, description, error message or stack trace.
//! Tiers run cheapest and most certain first: stack frames, exact names, joined names,
//! words in names, words anywhere, and last any uncommon word. No tier scans a posting
//! list longer than `COMMON` rows.

use super::{budget_of, Ctx};
use crate::atom::{self, Atom};
use crate::base::adapter::Project;
use crate::card;
use crate::fail::{sql, Res};
use crate::gate::{self, FileState, Status};
use crate::packet::{bytes_for, Packet, OVERHEAD};
use rusqlite::params;
use serde_json::Value;

/// A term matching more rows than this is too common to rank on its own.
const COMMON: i64 = 3000;
/// A text of more words than this is read as a description, not as a name.
const NAME_WORDS: usize = 4;
/// Most FTS matches scored by one tier.
const SCAN: usize = 2000;

pub struct Hit {
    pub atom: Atom,
    pub why: String,
    pub sure: bool,
}

fn words(text: &str) -> Vec<String> {
    let mut out: Vec<String> = Vec::new();
    for w in text.split(|c: char| !(c.is_alphanumeric() || c == '_')) {
        if w.len() >= 2 && !out.iter().any(|x| x == w) {
            out.push(w.to_string());
        }
    }
    out.truncate(12);
    out
}

/// `path/file.ext:123` and `File "path", line 123` frames in a stack trace.
fn frames(text: &str) -> Vec<(String, i64)> {
    let mut out = Vec::new();
    for tok in text.split(|c: char| c.is_whitespace() || matches!(c, '(' | ')' | '"' | '\'' | ',')) {
        let mut parts = tok.split(':');
        let (Some(file), Some(line)) = (parts.next(), parts.next()) else { continue };
        if file.contains('.') && file.len() > 2 {
            if let Ok(n) = line.parse::<i64>() {
                out.push((file.replace('\\', "/").trim_start_matches("./").to_string(), n));
            }
        }
    }
    let mut rest = text;
    while let Some(i) = rest.find("File \"") {
        rest = &rest[i + 6..];
        let Some(q) = rest.find('"') else { break };
        let file = rest[..q].replace('\\', "/");
        if let Some(l) = rest[q..].find("line ") {
            let digits: String = rest[q + l + 5..].chars().take_while(|c| c.is_ascii_digit()).collect();
            if let Ok(n) = digits.parse::<i64>() {
                out.push((file, n));
            }
        }
    }
    out.truncate(12);
    out
}

fn frame_hits(p: &Project, text: &str, hits: &mut Vec<Hit>) -> Res<()> {
    let mut file_q = p.con.prepare_cached("select rel_path from file_hashes where project = ?1 and (rel_path = ?2 or ?2 like '%/' || rel_path or rel_path like '%/' || ?2) limit 2").map_err(|e| sql("find frame file", e))?;
    let mut node_q = p
        .con
        .prepare_cached("select id from nodes where project = ?1 and file_path = ?2 and start_line <= ?3 and end_line >= ?3 and label in ('Function','Method') order by start_line desc limit 1")
        .map_err(|e| sql("find frame atom", e))?;
    for (file, line) in frames(text) {
        let found: Vec<String> = file_q.query_map(params![p.name, file], |r| r.get(0)).map_err(|e| sql("find frame file", e))?.filter_map(Result::ok).collect();
        if found.len() != 1 {
            continue;
        }
        let id: Option<i64> = node_q.query_map(params![p.name, found[0], line], |r| r.get(0)).map_err(|e| sql("find frame atom", e))?.filter_map(Result::ok).next();
        if let Some(a) = id.map(|id| atom::by_id(p, id)).transpose()?.flatten() {
            push(hits, a, format!("frame {}:{line}", found[0]), true);
        }
    }
    Ok(())
}

fn push(hits: &mut Vec<Hit>, atom: Atom, why: String, sure: bool) {
    if !hits.iter().any(|h| h.atom.id == atom.id) {
        hits.push(Hit { atom, why, sure });
    }
}

fn name_hits(p: &Project, name: &str, why: &str, sure: bool, hits: &mut Vec<Hit>) -> Res<()> {
    let found = match atom::find(p, name, None)? {
        atom::Found::One(a) => vec![*a],
        atom::Found::Many(l) => l,
        atom::Found::None => vec![],
    };
    for a in found.into_iter().take(15) {
        push(hits, a, why.to_string(), sure);
    }
    Ok(())
}

/// How many rows hold `term`, from the FTS vocabulary (the per-row form: a third of the cost of the per-column one).
pub fn commonness(p: &Project, term: &str) -> i64 {
    // The count for a word does not change until the project is indexed again, and the
    // vocabulary lookup costs about half a millisecond on a large index, so it is remembered
    // for the life of the process, keyed by the index generation.
    static SEEN: std::sync::OnceLock<std::sync::Mutex<std::collections::HashMap<String, i64>>> = std::sync::OnceLock::new();
    let key = format!("{}|{}|{}", p.name, p.generation, term.to_lowercase());
    let seen = SEEN.get_or_init(Default::default);
    if let Some(n) = seen.lock().ok().and_then(|m| m.get(&key).copied()) {
        return n;
    }
    let ask = || p.con.prepare_cached("select coalesce(max(doc), 0) from temp.astro_vocab where term = ?1").and_then(|mut s| s.query_row([term.to_lowercase()], |r| r.get(0)));
    let n = match ask() {
        Ok(n) => n,
        Err(_) => {
            if p.con.execute_batch("create virtual table if not exists temp.astro_vocab using fts5vocab(main, nodes_fts, row)").is_err() {
                return i64::MAX;
            }
            ask().unwrap_or(i64::MAX)
        }
    };
    if let Ok(mut m) = seen.lock() {
        if m.len() > 8192 {
            m.clear();
        }
        m.insert(key, n);
    }
    n
}

pub fn fts_hits(p: &Project, expr: &str, why: &str, limit: usize, hits: &mut Vec<Hit>) -> Res<()> {
    // FTS5 scores every match before it can order them, so only the first `SCAN` are scored.
    let mut st = p.con.prepare_cached("select f.rowid, f.rank from nodes_fts f where nodes_fts match ?1 limit ?2").map_err(|e| sql("search", e))?;
    let mut scored: Vec<(f64, i64)> = st.query_map(params![expr, SCAN as i64], |r| Ok((r.get::<_, f64>(1)?, r.get::<_, i64>(0)?))).map_err(|e| sql("search", e))?.filter_map(Result::ok).collect();
    scored.sort_by(|a, b| a.0.partial_cmp(&b.0).unwrap_or(std::cmp::Ordering::Equal).then(a.1.cmp(&b.1)));
    let mut taken = 0;
    for (_, id) in scored {
        if taken >= limit {
            break;
        }
        if let Some(a) = atom::by_id(p, id)? {
            if !matches!(a.label.as_str(), "Folder" | "Project" | "Branch") {
                push(hits, a, why.to_string(), false);
                taken += 1;
            }
        }
    }
    Ok(())
}

/// The ranked hits for a text, and the words that were too common to rank alone. With `weak`
/// off only the certain tiers run (frames, exact and joined names), for a caller that does
/// its own word search.
pub fn search(ctx: &Ctx, text: &str, limit: usize, weak: bool) -> Res<(Vec<Hit>, Vec<String>)> {
    let p = &ctx.p;
    let mut hits: Vec<Hit> = Vec::new();
    let ws = words(text);

    frame_hits(p, text, &mut hits)?;
    let single = !text.contains(char::is_whitespace);
    if single {
        name_hits(p, text, "name", true, &mut hits)?;
    }
    // Several words may be one identifier written apart: try them joined, whole then pairwise.
    let lower: Vec<String> = ws.iter().map(|w| w.to_lowercase()).collect();
    if lower.len() > 1 && lower.len() <= NAME_WORDS {
        name_hits(p, &lower.concat(), "joined name", true, &mut hits)?;
        name_hits(p, &lower.join("_"), "joined name", true, &mut hits)?;
        // A sentence is a description, not a name written apart: no pairwise joins past four words.
        if lower.len() > 2 {
            for pair in lower.windows(2) {
                name_hits(p, &pair.concat(), "joined pair", false, &mut hits)?;
                name_hits(p, &pair.join("_"), "joined pair", false, &mut hits)?;
            }
        }
    }
    let mut too_common: Vec<String> = Vec::new();
    // A frame or an exact name already answers; weaker tiers would only add noise. A joined
    // pair of words is only a lead, so the tiers below still run after it.
    if weak && !hits.iter().any(|h| h.sure) && !ws.is_empty() {
        let rare: Vec<&String> = ws.iter().filter(|w| commonness(p, w) <= COMMON).collect();
        let quoted: Vec<String> = ws.iter().map(|w| format!("\"{w}\"")).collect();
        // Words inside names: `volume manager` finds `VolumeManager` and `volume_manager.go`.
        if let Some(side) = ctx.side.as_ref() {
            let parts: Vec<String> = crate::pathkind::words(text).into_iter().take(8).map(|w| format!("\"{w}\"")).collect();
            if parts.len() > 1 || !rare.is_empty() {
                for id in side.name_ids(&parts.join(" AND "), limit)?.0 {
                    if let Some(a) = atom::by_id(p, id)? {
                        push(&mut hits, a, "name words".to_string(), false);
                    }
                }
            }
        }
        // An AND of several terms ranks only the intersection; a single term must be uncommon.
        if ws.len() > 1 || !rare.is_empty() {
            fts_hits(p, &format!("{{name qualified_name}} : ({})", quoted.join(" AND ")), "words in name", limit, &mut hits)?;
            if hits.len() < limit {
                fts_hits(p, &quoted.join(" AND "), "all words", limit, &mut hits)?;
            }
        }
        for w in ws.iter().filter(|w| w.len() >= 3 && !single && ws.len() <= NAME_WORDS) {
            if hits.len() >= limit {
                break;
            }
            name_hits(p, w, "one word is its name", false, &mut hits)?;
        }
        if hits.len() < limit && !rare.is_empty() && ws.len() > 1 {
            let any: Vec<String> = rare.iter().map(|w| format!("\"{w}\"")).collect();
            fts_hits(p, &any.join(" OR "), "some words", limit, &mut hits)?;
        }
        too_common = ws.iter().filter(|w| !rare.contains(w)).cloned().collect();
    }

    // Sure tiers first, then code before tests, keeping tier order within each group.
    hits.sort_by_key(|h| (!h.sure, h.atom.is_test()));
    hits.truncate(limit);
    Ok((hits, too_common))
}

pub fn call(args: &Value) -> Res<String> {
    let text = args["text"].as_str().map(str::trim).filter(|s| !s.is_empty()).ok_or_else(|| atom::not_found(""))?;
    let budget = budget_of(args)?;
    let limit = args["limit"].as_u64().unwrap_or(10).clamp(1, 50) as usize;
    let ctx = Ctx::open(args)?;
    let p = &ctx.p;
    let (hits, too_common) = search(&ctx, text, limit, true)?;
    if hits.is_empty() {
        let mut body = format!("nothing in project {} matches `{}`\n", p.name, text.chars().take(80).collect::<String>());
        if !too_common.is_empty() {
            body.push_str(&format!("too common to rank alone: {}; add a rarer word\n", too_common.join(" ")));
        }
        return Ok(Packet::new(Status::NotInIndex, 0, &p.generation, body).emit(args, budget));
    }
    let cap = bytes_for(budget).saturating_sub(OVERHEAD);
    let mut body = String::new();
    let mut stale: Vec<String> = Vec::new();
    let mut shown = 0;
    for level in [1u8, 0u8] {
        body.clear();
        shown = 0;
        for h in &hits {
            let head = card::brief(&h.atom, level);
            let l = format!("{}  [{}]\n", head.trim_end(), h.why);
            if body.len() + l.len() > cap {
                break;
            }
            body.push_str(&l);
            shown += 1;
        }
        if shown == hits.len() {
            break;
        }
    }
    for h in hits.iter().take(shown) {
        if !h.atom.file.is_empty() && !stale.contains(&h.atom.file) && gate::file_state(p, &h.atom.file)? == FileState::Stale {
            stale.push(h.atom.file.clone());
        }
    }
    if shown < hits.len() {
        body.push_str(&format!("left out {} for the budget\n", hits.len() - shown));
    }
    let all_sure = hits.iter().take(shown).all(|h| h.sure);
    let status = if !stale.is_empty() { Status::Stale } else if all_sure { Status::Exact } else { Status::Candidate };
    let mut pk = Packet::new(status, shown, &p.generation, body);
    pk.stale_files = stale;
    if let Some(h) = hits.first() {
        pk.next = vec![format!("explain atom={}", atom::rid(h.atom.id))];
    }
    Ok(pk.emit(args, budget))
}
