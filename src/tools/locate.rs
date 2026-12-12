//! `locate`: where is the code for this name, description, error message or stack trace.
//! Tiers run cheapest and most certain first: stack frames, exact names, joined names,
//! words in names, words anywhere, and last any uncommon word. No tier scans a posting
//! list longer than `COMMON` rows.

use super::{budget_of, Ctx};
use crate::atom::{self, Atom};
use crate::base::adapter::Project;
use crate::card;
use crate::fail::{sql, Fail, Res};
use crate::gate::{self, FileState, Status};
use crate::packet::{bytes_for, Packet, OVERHEAD};
use crate::understand::Reading;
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
    /// The part of the reading that produced this hit: `frame=`, `name=`, `lead=`, `words=` or `any=` (#1182).
    pub part: String,
}

/// Most words of a text that are searched; the rest are reported as past the word limit.
pub const MAX_WORDS: usize = 12;

fn words(text: &str) -> Vec<String> {
    let mut out: Vec<String> = Vec::new();
    for w in text.split(|c: char| !(c.is_alphanumeric() || c == '_')) {
        if w.len() >= 2 && !out.iter().any(|x| x == w) {
            out.push(w.to_string());
        }
    }
    out.truncate(MAX_WORDS);
    out
}

/// `path/file.ext:123` (also `:123:9`, and with a drive letter, `C:/x/file.ext:123`) and
/// `File "path", line 123` frames in a stack trace.
fn frames(text: &str) -> Vec<(String, i64)> {
    let mut out = Vec::new();
    for tok in text.split(|c: char| c.is_whitespace() || matches!(c, '(' | ')' | '"' | '\'' | ',')) {
        // A Windows drive (`C:/` or `C:\`) is part of the path, not the line separator.
        let b = tok.as_bytes();
        let (drive, body) = if b.len() > 3 && b[0].is_ascii_alphabetic() && b[1] == b':' && matches!(b[2], b'/' | b'\\') { tok.split_at(2) } else { ("", tok) };
        let mut parts = body.split(':');
        let (Some(file), Some(line)) = (parts.next(), parts.next()) else { continue };
        if file.contains('.') && file.len() > 2 {
            if let Ok(n) = line.parse::<i64>() {
                out.push((format!("{drive}{file}").replace('\\', "/").trim_start_matches("./").to_string(), n));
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
            push(hits, a, format!("frame {}:{line}", found[0]), true, format!("frame={}:{line}", found[0]));
        }
    }
    Ok(())
}

fn push(hits: &mut Vec<Hit>, atom: Atom, why: String, sure: bool, part: String) {
    if !hits.iter().any(|h| h.atom.id == atom.id) {
        hits.push(Hit { atom, why, sure, part });
    }
}

fn name_hits(p: &Project, name: &str, why: &str, sure: bool, hits: &mut Vec<Hit>) -> Res<()> {
    let found = match atom::find(p, name, None)? {
        atom::Found::One(a) => vec![*a],
        atom::Found::Many(l) => l,
        atom::Found::None => vec![],
    };
    let part = format!("{}={name}", if sure { "name" } else { "lead" });
    for a in found.into_iter().take(15) {
        push(hits, a, why.to_string(), sure, part.clone());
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

pub fn fts_hits(p: &Project, expr: &str, why: &str, part: &str, limit: usize, hits: &mut Vec<Hit>) -> Res<()> {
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
                push(hits, a, why.to_string(), false, part.to_string());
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
        let rare: Vec<String> = ws.iter().filter(|w| commonness(p, w) <= COMMON).cloned().collect();
        let all_words = ws.len() > 1 || !rare.is_empty();
        word_tiers(ctx, text, &ws, all_words, limit, &mut hits)?;
        for w in ws.iter().filter(|w| w.len() >= 3 && !single && ws.len() <= NAME_WORDS) {
            if hits.len() >= limit {
                break;
            }
            name_hits(p, w, "one word is its name", false, &mut hits)?;
        }
        if hits.len() < limit && !rare.is_empty() && ws.len() > 1 {
            any_tier(p, &rare, limit, &mut hits)?;
        }
        too_common = ws.iter().filter(|w| !rare.contains(w)).cloned().collect();
    }
    Ok((order(hits, limit), too_common))
}

/// Sure tiers first, then code before tests, keeping tier order within each group.
fn order(mut hits: Vec<Hit>, limit: usize) -> Vec<Hit> {
    hits.sort_by_key(|h| (!h.sure, h.atom.is_test()));
    hits.truncate(limit);
    hits
}

/// The tiers that need every word: words inside names, then all words anywhere.
fn word_tiers(ctx: &Ctx, text: &str, ws: &[String], all_words: bool, limit: usize, hits: &mut Vec<Hit>) -> Res<()> {
    let p = &ctx.p;
    let part = format!("words={}", ws.join(" "));
    let quoted: Vec<String> = ws.iter().map(|w| format!("\"{w}\"")).collect();
    // Words inside names: `volume manager` finds `VolumeManager` and `volume_manager.go`.
    if let Some(side) = ctx.side.as_ref() {
        let parts: Vec<String> = crate::pathkind::words(text).into_iter().take(8).map(|w| format!("\"{w}\"")).collect();
        if parts.len() > 1 || all_words {
            for id in side.name_ids(&parts.join(" AND "), limit)?.0 {
                if let Some(a) = atom::by_id(p, id)? {
                    push(hits, a, "name words".to_string(), false, part.clone());
                }
            }
        }
    }
    // An AND of several terms ranks only the intersection; a single term must be uncommon.
    if all_words {
        fts_hits(p, &format!("{{name qualified_name}} : ({})", quoted.join(" AND ")), "words in name", &part, limit, hits)?;
        if hits.len() < limit {
            fts_hits(p, &quoted.join(" AND "), "all words", &part, limit, hits)?;
        }
    }
    Ok(())
}

fn any_tier(p: &Project, words: &[String], limit: usize, hits: &mut Vec<Hit>) -> Res<()> {
    let any: Vec<String> = words.iter().map(|w| format!("\"{w}\"")).collect();
    fts_hits(p, &any.join(" OR "), "some words", &format!("any={}", words.join(" ")), limit, hits)
}

/// Runs a reading given as `mean` (copied from an `as` or `alt` line): its parts in the order
/// written, each with the tier it names and nothing else.
pub fn run_plan(ctx: &Ctx, mean: &str, limit: usize) -> Res<Vec<Hit>> {
    let p = &ctx.p;
    let mut hits = Vec::new();
    for part in mean.split(" + ").map(str::trim) {
        let bad = || Fail::new("bad_args", format!("`mean` part `{part}` is not a reading"), "copy a reading from an `as` or `alt` line: frame=<file>:<line>, name=<name>, lead=<name>, words=<w w>, any=<w w>, joined by ` + `");
        let (k, v) = part.split_once('=').ok_or_else(bad)?;
        let v = v.trim();
        if v.is_empty() {
            return Err(bad());
        }
        match k {
            "frame" => {
                for f in v.split(',') {
                    frame_hits(p, f.trim(), &mut hits)?;
                }
            }
            "name" | "lead" => name_hits(p, v, if k == "name" { "name" } else { "lead" }, k == "name", &mut hits)?,
            "words" => {
                let ws: Vec<String> = v.split_whitespace().map(str::to_string).collect();
                word_tiers(ctx, v, &ws, true, limit, &mut hits)?;
            }
            "any" => any_tier(p, &v.split_whitespace().map(str::to_string).collect::<Vec<_>>(), limit, &mut hits)?,
            _ => return Err(bad()),
        }
    }
    Ok(order(hits, limit))
}

/// The reading of a `locate` text, rendered from the hits that were shown: their parts in tier
/// order. A single name found as written needs no line. A name built by joining several words
/// competes with reading them as words, which is offered as an `alt`.
fn reading(ctx: &Ctx, text: &str, shown: &[Hit], forced: bool) -> Res<Option<Reading>> {
    let mut parts: Vec<&str> = Vec::new();
    for h in shown {
        if !parts.contains(&h.part.as_str()) {
            parts.push(&h.part);
        }
    }
    let plan = parts.join(" + ");
    if !forced && parts.len() == 1 && plan == format!("name={}", text.trim()) {
        return Ok(None);
    }
    let mut r = Reading::new("locate", plan);
    let looked: Vec<String> = parts.iter().filter_map(|x| x.split_once('=')).filter(|(k, _)| matches!(*k, "name" | "lead" | "frame")).map(|(_, v)| v.to_string()).collect();
    let atoms: Vec<&Atom> = shown.iter().map(|h| &h.atom).collect();
    r.unused = crate::understand::unused(&ctx.p, text, &looked, &atoms, MAX_WORDS)?;
    let ws = words(text);
    if !forced && ws.len() > 1 && parts.iter().all(|x| x.starts_with("name=")) && looked.iter().any(|l| !ws.iter().any(|w| w.eq_ignore_ascii_case(l))) {
        r.alts.push(format!("mean=\"words={}\"", ws.join(" ")));
    }
    // Fell back to answers holding some of the words: a choice, said as `query` says it.
    if !forced && parts.iter().all(|x| x.starts_with("any=")) {
        r.chose = Some("no answer holds every word".into());
    }
    Ok(Some(r))
}

/// Whether `mean` is a reading (parts copied from an `as` or `alt` line), not the agent's own words.
fn is_reading(mean: &str) -> bool {
    mean.trim().trim_matches('"').split(" + ").map(str::trim).all(|part| part.split_once('=').is_some_and(|(k, v)| matches!(k.trim(), "frame" | "name" | "lead" | "words" | "any") && !v.trim().is_empty()))
}

pub fn call(args: &Value) -> Res<String> {
    // `mean` in the agent's own words is not a reading: the text is searched as written, and the
    // answer says so, rather than costing the agent a turn on an error.
    if let Some(m) = args["mean"].as_str().filter(|m| !m.trim().is_empty() && !is_reading(m)) {
        let mut plain = args.clone();
        if let Some(o) = plain.as_object_mut() {
            o.remove("mean");
        }
        let out = call(&plain)?;
        let note = format!("mean  `{}` is not a reading (frame=, name=, lead=, words=, any= from an `as` or `alt` line); the text was searched as written\n", m.trim());
        return Ok(crate::packet::insert_line(&out, &note));
    }
    let text = args["text"].as_str().map(str::trim).filter(|s| !s.is_empty()).ok_or_else(|| atom::not_found(""))?;
    let budget = budget_of(args)?;
    let limit = args["limit"].as_u64().unwrap_or(10).clamp(1, 50) as usize;
    let ctx = Ctx::open(args)?;
    let p = &ctx.p;
    // A reading given as `mean` runs as written; otherwise a correction kept for this text decides it.
    let mean = match args["mean"].as_str() {
        Some(m) if m.trim().is_empty() => return Err(Fail::new("bad_args", "`mean` is empty", "copy a reading from an `as` or `alt` line, or leave `mean` out")),
        Some(m) => Some((m.trim().trim_matches('"').to_string(), None)),
        None => crate::understand::pin(&p.name, &format!("locate:{}", crate::understand::norm(text)))?.map(|(m, day)| (m, Some(day))),
    };
    // What an agent would grep (names, `a|b`, a string, a definition pattern): every occurrence
    // as the files hold it now, with the code around it, in one answer. Text found nowhere is
    // ranked against the index below.
    // `in` naming no file or folder (`src/cli.rs` for src/bin/cargo/cli.rs, #1185 p5r10): said
    // so with the files of that name, not answered as "no occurrence in it" plus the whole tree.
    if let Some(sc) = super::scope::Scope::parse(args["in"].as_str(), &p.root) {
        if let Some(bad) = sc.missing(&p.root).first() {
            let leaf = bad.rsplit('/').next().unwrap_or(bad);
            let mut st = p.con.prepare_cached("select file_path from nodes where project = ?1 and label = 'File' and (file_path = ?2 or file_path like '%/' || ?2 or file_path like '%/' || ?2 || '/%') order by length(file_path), file_path").map_err(|e| crate::fail::sql("scope", e))?;
            let like: Vec<String> = st.query_map(rusqlite::params![&p.name, leaf], |r| r.get::<_, String>(0)).map_err(|e| crate::fail::sql("scope", e))?.filter_map(Result::ok).collect();
            let near = if like.is_empty() { "no indexed file or folder has that name".to_string() } else { format!("named so: {}", like.join(" ")) };
            return Err(Fail::new("bad_args", format!("`in` names `{bad}`, which is no file or folder of this project; {near}"), "pass a path from the repository root, or a glob such as `**/cli.rs`"));
        }
    }
    if mean.is_none() {
        if let Some(out) = super::find::answer(p, text, args, budget)? {
            return Ok(out);
        }
    }
    let (hits, too_common) = match &mean {
        Some((m, _)) => (run_plan(&ctx, m, limit)?, Vec::new()),
        None => search(&ctx, text, limit, true)?,
    };
    if hits.is_empty() {
        let mut body = format!("nothing in project {} matches `{}`\n", p.name, text.chars().take(80).collect::<String>());
        if !too_common.is_empty() {
            body.push_str(&format!("too common to rank alone: {}; add a rarer word\n", too_common.join(" ")));
        }
        let read = mean.as_ref().map(|(m, day)| {
            let mut r = Reading::new("locate", m.clone());
            r.pinned = day.clone();
            r
        });
        return Ok(Packet::new(Status::NotInIndex, 0, &p.generation, body).reading(read.as_ref()).emit(args, budget));
    }
    let mut read = reading(&ctx, text, &hits, mean.is_some())?;
    if let (Some(r), Some((_, Some(day)))) = (read.as_mut(), &mean) {
        r.pinned = Some(day.clone());
    }
    let cap = bytes_for(budget).saturating_sub(OVERHEAD + read.as_ref().map(Reading::bytes).unwrap_or(0));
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
    // A name found as written gets no `as` line, so what its lookup left out is said here: atoms
    // past the limit (the first by index order are shown, not a choice) and test atoms set aside
    // because code has the same name.
    let as_name = format!("name={text}");
    if mean.is_none() && hits.iter().all(|h| h.part == as_name) {
        let (total, tests): (i64, i64) = p
            .con
            .prepare_cached(
                "select count(*), coalesce(sum(coalesce(json_extract(properties,'$.is_test'),0) = 1), 0) from nodes \
                 where project = ?1 and name = ?2 and label not in ('File','Folder','Module','Project','Branch')",
            )
            .and_then(|mut st| st.query_row(params![p.name, text], |r| Ok((r.get(0)?, r.get(1)?))))
            .map_err(|e| sql("count atoms by name", e))?;
        let set_aside = if tests > 0 && total > tests && total > 1 { tests } else { 0 };
        let by_limit = (total - set_aside - hits.len() as i64).max(0);
        let mut why: Vec<String> = Vec::new();
        if by_limit > 0 {
            why.push(format!("{by_limit} past the first {} found", hits.len()));
        }
        if set_aside > 0 {
            why.push(format!("{set_aside} test atom{} set aside", if set_aside == 1 { "" } else { "s" }));
        }
        if !why.is_empty() {
            body.push_str(&format!("left out {} more named `{text}`: {}; a qualified name such as `Type.{text}` narrows it\n", by_limit + set_aside, why.join(", ")));
        }
    }
    // Judged over what is shown; with nothing shown, over what was found (an empty set is not
    // proof that every hit was sure).
    let all_sure = hits.iter().take(if shown == 0 { hits.len() } else { shown }).all(|h| h.sure);
    let status = if !stale.is_empty() { Status::Stale } else if all_sure { Status::Exact } else { Status::Candidate };
    // The reading is of what is shown: hits left out for the budget did not answer. With none
    // shown it stays the reading of what was found, so no word is called unused for want of room.
    if shown > 0 && shown < hits.len() {
        let pinned = read.as_ref().and_then(|r| r.pinned.clone());
        read = reading(&ctx, text, &hits[..shown], mean.is_some())?;
        if let Some(r) = read.as_mut() {
            r.pinned = pinned;
        }
    }
    let mut pk = Packet::new(status, shown, &p.generation, body).reading(read.as_ref());
    pk.stale_files = stale;
    if let Some(h) = hits.first() {
        pk.next = vec![format!("explain atom={}", atom::rid(h.atom.id))];
    }
    Ok(pk.emit(args, budget))
}
