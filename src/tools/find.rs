//! `locate` for what an agent would otherwise grep, then read around: every occurrence of the
//! names or strings it gives, as the files hold them now, in one answer.
//!
//! The text is read the way an agent writes a grep pattern: names (`a|b|c`), a literal string or
//! log message, a definition pattern (`func (s *store) restore`, `def save`), or regular
//! expression syntax, of which only the identifiers are kept. No regular expression engine runs:
//! each term is a case-sensitive substring, as grep matches it.
//!
//! Every indexed file is read from disk now (so edits since indexing are seen) and each line
//! holding a term is placed in the function, method or class around it, from the index, with
//! what kind of occurrence it is: the definition, a call, a member access or write, a comment, or
//! another use. The answer is grouped by file and enclosing symbol, paths written once. What is
//! shown is what the job needs, not what a size allows: a definition the agent searched for whole
//! (a type as its outline), a block outside any symbol whole, every other hit as its whole
//! statement under its symbol's signature. Tokens are saved only by how it is written: identical
//! lines once with all their numbers, signatures for names, lines a class already showed not
//! repeated, files that repeat another file named once, blank lines left out. Only a
//! `budget_tokens` the agent sets cuts it, and the answer then says what was left out and where.
//! Measured cost of reading every file: curl 2,575 files 0.09 s, django 5,534 files 0.8 s,
//! kubernetes 23,234 files 5.4 s (cold, Python); a call that replaces several grep and read
//! round-trips is still the cheaper path.

use crate::atom::rid;
use crate::base::adapter::Project;
use crate::fail::{sql, Res};
use crate::gate::{self, FileState, Status};
use crate::packet::{bytes_for, Packet, OVERHEAD};
use crate::pathkind::is_test;
use super::extent::{block, body_end, enclosing_def, merged};
use super::grepterms::{defined_name, ident, terms};
use rusqlite::params;
use std::collections::BTreeMap;

/// Files larger than this are not read (generated or vendored data, not code to follow).
const MAX_FILE: u64 = 4 << 20;

pub(super) struct Sym {
    pub(super) id: i64,
    pub(super) name: String,
    pub(super) label: String,
    pub(super) start: i64,
    pub(super) end: i64,
}

pub(super) struct Hit {
    pub(super) line: i64,
    pub(super) term: usize,
    pub(super) kind: &'static str,
}

/// A file with hits: its path, its text now, and (line, term, byte column) of each hit.
pub(super) type Found = (String, String, Vec<(i64, usize, usize)>);

pub(super) fn kind_of(line: &str, at: usize, term: &str, sym: Option<&Sym>, n: i64) -> &'static str {
    let t = line.trim_start();
    if ["#include", "#import"].iter().any(|p| t.starts_with(p)) {
        return "import";
    }
    // A preprocessor line is code: `#define NAME` defines NAME, any other directive uses it.
    if let Some(d) = t.strip_prefix('#') {
        let mut w = d.trim_start().split(|c: char| !ident(c)).filter(|w| !w.is_empty());
        match w.next() {
            Some("define") if w.next() == Some(term) => return "definition",
            Some("define" | "undef" | "if" | "ifdef" | "ifndef" | "elif" | "else" | "endif" | "pragma" | "error") => return "use",
            _ => {}
        }
    }
    if ["//", "#", "/*", "* ", "--", "<!--", ";"].iter().any(|p| t.starts_with(p)) || t == "*" {
        return "comment";
    }
    // An import names the term and nothing an agent follows it for: ranked with comments.
    let lead = t.split(|c: char| !ident(c)).next().unwrap_or("");
    if ["use", "import", "from", "require", "using", "package"].contains(&lead) && !t.contains(" fn ") {
        return "import";
    }
    if let Some(s) = sym {
        if (s.name == term.trim_end_matches('(') || term.ends_with(&format!(".{}", s.name))) && n >= s.start && n <= s.start + 2 {
            return "definition";
        }
    }
    // A line that opens with a definition keyword defines the term when the term is the name it
    // defines (`class B extends A` defines B, not A), whether or not the index recorded it.
    if defined_name(t).is_some_and(|name| name == term.trim_end_matches('(') || term.ends_with(&format!(".{name}")) || term.ends_with(&format!("::{name}"))) {
        return "definition";
    }
    let before = line[..at].trim_end();
    let after = if term.ends_with('(') && !line[..at].ends_with(ident) { "(" } else { line[at + term.len()..].trim_start() };
    if before.ends_with('.') || before.ends_with("->") || before.ends_with("::") {
        let assign = after.starts_with('=') && !after.starts_with("==");
        return if assign { "write" } else if after.starts_with('(') { "call" } else { "member" };
    }
    if after.starts_with('(') {
        return "call";
    }
    "use"
}

pub(super) fn strength(kind: &str) -> u8 {
    match kind {
        "definition" => 5,
        "call" => 4,
        "write" => 3,
        "member" => 2,
        "use" => 1,
        _ => 0,
    }
}

pub(super) struct Group {
    pub(super) file: String,
    pub(super) sym: Option<Sym>,
    pub(super) hits: Vec<Hit>,
    /// 0 the symbol and its hit line numbers, 1 the hit lines, 2 with lines around them, 3 the whole body.
    level: u8,
}

/// `done`: lines of the file already written by an earlier group (a class shown whole holds its
/// methods), left out here.
///
/// Levels: 0 the symbol and its hit line numbers (only under a budget the agent set); 1 each hit
/// as its whole statement (a call written over several lines in full), under the symbol's
/// signature; 2 a type's outline (members, constants, method signatures) with its hits; 3 the
/// whole definition or block; 4 (`locate detail=2`) each hit with `AROUND` lines either side, inside
/// its symbol. Blank lines inside are left out: the numbers show them.
/// Lines either side of a hit at `locate detail=2`: the median an agent read past a shown line
/// in the benchmark sessions (#1185 W2.1, `eval/bench/reads.py`).
const AROUND: i64 = 15;

pub(super) fn render(g: &Group, lines: &[&str], level: u8, done: Option<&mut std::collections::BTreeSet<i64>>) -> String {
    let mut out = String::new();
    match &g.sym {
        Some(s) => {
            let mut kinds: Vec<&str> = g.hits.iter().map(|h| h.kind).collect();
            kinds.sort_by_key(|k| std::cmp::Reverse(strength(k)));
            kinds.dedup();
            let receipt = if s.id > 0 { format!("  {}", rid(s.id)) } else { String::new() };
            // With lines shown, the symbol's first line (its signature) is among them and names it.
            let name = if level == 0 { format!(" {}", s.name) } else { String::new() };
            out.push_str(&format!("  {}{name}  {}-{}{receipt}  {}", s.label, s.start, s.end, kinds.join(",")));
        }
        None => out.push_str("  (outside any symbol)"),
    }
    if level == 0 {
        let ns: Vec<String> = g.hits.iter().map(|h| h.line.to_string()).collect();
        out.push_str(&format!(": lines {}\n", ns.join(" ")));
        return out;
    }
    out.push('\n');
    let mut show: BTreeMap<i64, bool> = BTreeMap::new();
    let end = g.sym.as_ref().map(|s| s.end).unwrap_or(i64::MAX);
    match (level, &g.sym) {
        (3, Some(s)) => {
            for n in s.start..=s.end {
                show.insert(n, false);
            }
        }
        (2, Some(s)) => {
            for n in super::extent::outline(lines, s.start, s.end) {
                show.insert(n, false);
            }
        }
        (4, _) => {
            let (lo, hi) = g.sym.as_ref().map(|s| (s.start, s.end)).unwrap_or((1, lines.len() as i64));
            for h in &g.hits {
                for n in (h.line - AROUND).max(lo)..=(h.line + AROUND).min(hi) {
                    show.insert(n, false);
                }
            }
        }
        _ => {}
    }
    if let Some(s) = &g.sym {
        // The line that names the symbol: its first line, unless that is only an attribute or
        // annotation (`__attribute__ ((noinline))`, `@Override`) and the name comes after.
        let named = (s.start..=end.min(s.start + 5)).find(|n| lines.get((*n - 1).max(0) as usize).is_some_and(|l| l.contains(s.name.as_str())));
        show.entry(named.unwrap_or(s.start)).or_insert(false);
    }
    for h in &g.hits {
        for n in h.line..=super::extent::statement(lines, h.line, end) {
            show.insert(n, n == h.line);
        }
    }
    if let Some(d) = done {
        show.retain(|n, _| d.insert(*n));
    }
    // Statements alone (level 1) that read the same are written once, after all their numbers.
    let mut rows: Vec<(String, String)> = Vec::new();
    for (&n, _) in show.iter() {
        let Some(text) = lines.get((n - 1) as usize) else { continue };
        if text.trim().is_empty() {
            continue;
        }
        let t = text.trim_end();
        // A minified line (a bundle on one line) carries no reading past its start; its length is said.
        let t = if t.len() > 2000 { format!("{} … ({} characters on this line)", t.chars().take(300).collect::<String>(), t.len()) } else { t.to_string() };
        let t = if level == 1 { t.trim_start().to_string() } else { t };
        match rows.iter_mut().find(|r| level == 1 && r.1 == t) {
            Some(r) => r.0.push_str(&format!(",{n}")),
            None => rows.push((n.to_string(), t)),
        }
    }
    for (ns, t) in rows {
        out.push_str(&format!("    {ns} {t}\n"));
    }
    out
}

/// The files that hold a term, read from disk now, with each hit when `lines` is set.
fn holding<'a>(p: &Project, files: impl Iterator<Item = &'a String>, terms: &[super::grepterms::Term], lines: bool) -> Vec<Found> {
    let mut found = Vec::new();
    for f in files {
        let path = p.root.join(f);
        if std::fs::metadata(&path).map(|m| m.len() > MAX_FILE).unwrap_or(true) {
            continue;
        }
        let Ok(bytes) = std::fs::read(&path) else { continue };
        if bytes.iter().take(8000).any(|b| *b == 0) {
            continue;
        }
        let body = String::from_utf8_lossy(&bytes);
        if !terms.iter().any(|t| body.contains(t.text.as_str())) {
            continue;
        }
        // Without lines wanted, a file still counts only where a line holds a term as the search reads it.
        if !lines && !body.lines().any(|l| terms.iter().any(|t| t.find_in(l).is_some())) {
            continue;
        }
        let mut hits = Vec::new();
        for (i, line) in body.lines().enumerate().filter(|_| lines) {
            for (k, t) in terms.iter().enumerate() {
                if let Some(at) = t.find_in(line) {
                    hits.push((i as i64 + 1, k, at));
                }
            }
        }
        if !lines || !hits.is_empty() {
            found.push((f.clone(), body.into_owned(), hits));
        }
    }
    found
}

/// The occurrence answer, or None when no term is found in any file (the caller then ranks atoms).
pub fn answer(p: &Project, text: &str, args: &serde_json::Value, _default_budget: usize) -> Res<Option<String>> {
    // No budget unless the agent set one: the answer carries what the job needs.
    let budget = args["budget_tokens"].as_u64().map_or(usize::MAX, |b| b as usize);
    let mut terms = terms(text);
    super::grepterms::named_words(p, text, &mut terms, false);
    if terms.is_empty() {
        return Ok(None);
    }
    let mut files: Vec<String> = {
        let mut st = p.con.prepare_cached("select file_path from nodes where project = ?1 and label = 'File' order by file_path").map_err(|e| sql("list files", e))?;
        let rows = st.query_map([&p.name], |r| r.get::<_, String>(0)).map_err(|e| sql("list files", e))?;
        rows.filter_map(Result::ok).collect()
    };
    // Files git knows that the base did not index (a language it does not parse, such as Perl's
    // `.t` tests): searched too, as grep would, so "every occurrence" holds (#1185: a benchmark
    // agent missed every test caller of a Perl function because only indexed files were searched).
    let unindexed = super::scope::unindexed(&p.root, &files);
    let extra = unindexed.len();
    files.extend(unindexed);
    let scope = super::scope::Scope::parse(args["in"].as_str(), &p.root);
    let tests_only = args["job"].as_str() == Some("tests");
    let inside = |f: &&String| scope.as_ref().is_none_or(|s| s.holds(f)) && (!tests_only || is_test(f));
    let mut found = holding(p, files.iter().filter(inside), &terms, true);
    if found.is_empty() {
        // The text as written is nowhere: its words that the index holds as names are searched.
        let before = terms.len();
        super::grepterms::named_words(p, text, &mut terms, true);
        if terms.len() > before {
            found = holding(p, files.iter().filter(inside), &terms, true);
        }
    }
    if found.is_empty() {
        let Some(sc) = &scope else { return Ok(None) };
        // None inside the scope: said so, with the files outside it that hold the text.
        let outside = holding(p, files.iter().filter(|f| !sc.holds(f)), &terms, false);
        // Every file outside, each folder named once with its file names.
        let mut by_dir: BTreeMap<&str, Vec<&str>> = BTreeMap::new();
        for f in &outside {
            let (d, n) = f.0.rsplit_once('/').unwrap_or(("", f.0.as_str()));
            by_dir.entry(d).or_default().push(n);
        }
        let list: Vec<String> = by_dir.iter().map(|(d, ns)| if d.is_empty() { ns.join(" ") } else { format!("{d}/ {}", ns.join(" ")) }).collect();
        let body = format!(
            "no occurrence in `{}`{}\n",
            args["in"].as_str().unwrap_or_default(),
            if list.is_empty() { " nor anywhere else in the repository".to_string() } else { format!("; outside it, in {} files:\n  {}", outside.len(), list.join("\n  ")) }
        );
        return Ok(Some(Packet::new(Status::Exact, 0, &p.generation, body).emit(args, budget)));
    }
    let (longer, moved) = super::longer::split(&mut found, &terms);
    // Each file's hits, placed in the smallest symbol around them.
    let mut groups: Vec<Group> = Vec::new();
    let mut count = vec![0usize; terms.len()];
    let mut defs = vec![0usize; terms.len()];
    let mut stale: Vec<String> = Vec::new();
    let mut texts: BTreeMap<String, String> = BTreeMap::new();
    for (file, body, hits) in found {
        let syms: Vec<Sym> = {
            let mut st = p
                .con
                .prepare_cached("select id, name, label, start_line, end_line from nodes where project = ?1 and file_path = ?2 and label not in ('File','Folder','Module','Project','Branch','Section') and start_line > 0")
                .map_err(|e| sql("symbols of a file", e))?;
            let rows = st.query_map(params![p.name, file], |r| Ok(Sym { id: r.get(0)?, name: r.get(1)?, label: r.get(2)?, start: r.get(3)?, end: r.get(4)? })).map_err(|e| sql("symbols of a file", e))?;
            rows.filter_map(Result::ok).collect()
        };
        if gate::file_state(p, &file)? == FileState::Stale {
            stale.push(file.clone());
        }
        let lines: Vec<&str> = body.lines().collect();
        let mut by_sym: BTreeMap<Option<i64>, Group> = BTreeMap::new();
        for (n, k, at) in hits {
            let around = syms.iter().filter(|s| s.start <= n && n <= s.end.max(s.start)).min_by_key(|s| (s.end - s.start, -s.start));
            let kind = super::longer::kind_best(&file, lines[(n - 1) as usize], at, &terms[k].text, around, n);
            let line = lines[(n - 1) as usize];
            let holds = |w: &String| line.split(|c: char| !ident(c)).any(|x| x == w);
            if terms[k].define && (kind != "definition" || !terms[k].with.iter().all(holds)) {
                count[k] += 1;
                continue;
            }
            count[k] += 1;
            defs[k] += 1;
            // A definition the index did not record gets its own group, its extent read from the text.
            let unrecorded = kind == "definition" && around.is_none_or(|s| s.start != n && !terms[k].text.ends_with(s.name.as_str()));
            // Outside any symbol (a language the base does not parse, a config file, top-level
            // code): the block around the hit, read from the text.
            // A definition around it that the index did not record (code inside a macro, say)
            // comes first; else the block around it.
            let outside = !unrecorded && around.is_none();
            let def = if outside { enclosing_def(&lines, n) } else { None };
            let (bs, be) = match (&def, outside) {
                (Some(d), _) => (d.0, d.1),
                (None, true) => block(&lines, n),
                _ => (n, n),
            };
            let key = if unrecorded { Some(-n) } else if outside { Some(-bs - 10_000_000) } else { around.map(|s| s.id) };
            let sym = if unrecorded {
                Some(Sym { id: 0, name: terms[k].text.clone(), label: "definition (not in the index)".into(), start: n, end: body_end(&lines, n) })
            } else if let Some((_, _, name)) = def.clone() {
                Some(Sym { id: 0, name, label: "definition (not in the index)".into(), start: bs, end: be })
            } else if outside {
                Some(Sym { id: 0, name: String::new(), label: "block".into(), start: bs, end: be })
            } else {
                around.map(|s| Sym { id: s.id, name: s.name.clone(), label: s.label.clone(), start: s.start, end: s.end })
            };
            let g = by_sym.entry(key).or_insert_with(|| Group { file: file.clone(), sym, hits: Vec::new(), level: 0 });
            // A line several terms hit keeps its strongest kind.
            match g.hits.iter_mut().find(|h| h.line == n) {
                Some(h) if strength(kind) > strength(h.kind) => h.kind = kind,
                Some(_) => {}
                None => g.hits.push(Hit { line: n, term: k, kind }),
            }
        }
        groups.extend(merged(by_sym.into_values().filter(|g| !g.hits.is_empty()).collect()));
        texts.insert(file, body);
    }
    // Rank: definitions, then code before comments, then where more of the agent's terms meet, a
    // rare term counting for more than a common one (weight 1 / ln(e + its hits)), then code
    // before tests, then hits.
    let weight: Vec<f64> = count.iter().map(|&n| 1.0 / (std::f64::consts::E + n as f64).ln()).collect();
    let rank = |g: &Group| {
        let mut ts: Vec<usize> = g.hits.iter().map(|h| h.term).collect();
        ts.sort_unstable();
        ts.dedup();
        let score: f64 = ts.iter().map(|&k| weight[k]).sum();
        (g.hits.iter().all(|h| h.kind != "definition"), g.hits.iter().all(|h| h.kind == "comment" || h.kind == "import"), u64::MAX - (score * 1e6) as u64, is_test(&g.file), usize::MAX - g.hits.len())
    };
    let mut order: Vec<usize> = (0..groups.len()).collect();
    order.sort_by_key(|&i| rank(&groups[i]));
    // Shown grouped by file, files in the order of their best group.
    let mut file_rank: BTreeMap<String, usize> = BTreeMap::new();
    for (r, &i) in order.iter().enumerate() {
        file_rank.entry(groups[i].file.clone()).or_insert(r);
    }
    let mut place: Vec<usize> = (0..groups.len()).collect();
    place.sort_by_key(|&i| (file_rank[&groups[i].file], groups[i].sym.as_ref().map(|s| s.start).unwrap_or(0)));
    let split: BTreeMap<&String, Vec<&str>> = texts.iter().map(|(f, t)| (f, t.lines().collect())).collect();
    // What each group shows is the need model's choice (src/tools/need.rs), from the search and
    // the group; the hand rule is kept only as the baseline it is measured against. Without the
    // model every group shows its statements (no model is installed: it failed its sealed test).
    let hand: Vec<u8> = groups.iter().map(|g| super::findgroups::hand_level(g, &split[&g.file])).collect();
    let (choice, _no_model) = match super::need::model() {
        Ok(m) => (super::need::decide_all(&m, &groups, &order, &split, text, args["in"].as_str().unwrap_or(""), terms.len()), None),
        Err(e) => (vec![Some(1); groups.len()], Some(e.message)),
    };
    // The level the agent asked for, when it asked: 0 hit lines, 1 statements, 2 lines around each
    // hit, 3 whole definitions (#1185 W2.2). Without it, the model's choice or statements.
    let asked = args["detail"].as_u64().map(|d| match d { 0 => 0u8, 1 => 1, 2 => 4, _ => 3 });
    for (g, c) in groups.iter_mut().zip(&choice) {
        g.level = asked.unwrap_or(c.unwrap_or(0));
    }
    // Only a budget the agent set cuts the answer: the lowest-ranked groups are lowered to their
    // hit line numbers, then left out, and the answer says where.
    let judged: Vec<bool> = choice.iter().map(Option::is_none).collect();
    let mut shown: Vec<bool> = choice.iter().map(Option::is_some).collect();
    if let Some(b) = args["budget_tokens"].as_u64() {
        let cap = bytes_for(b as usize).saturating_sub(OVERHEAD + 200);
        let size = |g: &Group, l: u8| render(g, &split[&g.file], l, None).len() + g.file.len() + 1;
        let mut used: usize = groups.iter().zip(&shown).filter(|(_, s)| **s).map(|(g, _)| size(g, g.level)).sum();
        for &i in order.iter().rev().filter(|&&i| shown[i]) {
            if used <= cap {
                break;
            }
            let was = size(&groups[i], groups[i].level);
            groups[i].level = 0;
            used = used - was + size(&groups[i], 0);
        }
        for &i in order.iter().rev().filter(|&&i| !judged[i]) {
            if used <= cap {
                break;
            }
            used -= size(&groups[i], 0);
            shown[i] = false;
        }
    }
    // A definition pattern that matched no definition: the same name written in another case
    // (`syncPod` for `SyncPod`) is searched instead, and the answer says so.
    if args["case_of"].is_null() {
        let missing: Vec<&str> = terms.iter().zip(&defs).filter(|(t, d)| t.define && **d == 0).map(|(t, _)| t.text.as_str()).collect();
        let mut text2 = text.to_string();
        let mut said = Vec::new();
        for name in missing {
            let spellings = super::grepterms::case_variants(p, files.iter().filter(|f| scope.as_ref().is_none_or(|s| s.holds(f))), name);
            if !spellings.is_empty() {
                text2 = super::grepterms::replace_unquoted(&text2, name, &format!("({})", spellings.join("|")));
                said.push(format!("no definition of `{name}`; searched as {}, which differ{} only in case", spellings.iter().map(|w| format!("`{w}`")).collect::<Vec<_>>().join(", "), if spellings.len() == 1 { "s" } else { "" }));
            }
        }
        if !said.is_empty() {
            let mut a2 = args.clone();
            a2["case_of"] = serde_json::Value::Bool(true);
            if let Some(out) = answer(p, &text2, &a2, budget)? {
                if args["groups"].as_bool() == Some(true) {
                    return Ok(Some(out));
                }
                let (head, rest) = out.split_once('\n').unwrap_or((&out, ""));
                return Ok(Some(format!("{head}\n{}\n{rest}", said.join("; "))));
            }
        }
    }
    if args["groups"].as_bool() == Some(true) {
        let names: Vec<String> = terms.iter().map(|t| t.shown()).collect();
        return Ok(Some(super::findgroups::dump(&groups, &hand, &choice, &order, &texts, &names, &count)));
    }
    let mut body = String::new();
    let counts: Vec<String> = terms.iter().zip(&count).map(|(t, n)| format!("`{}` {n}{}", t.shown(), if t.define { " (definitions shown)" } else { "" })).collect();
    let nfiles = groups.iter().map(|g| &g.file).collect::<std::collections::BTreeSet<_>>().len();
    // Said so that a complete answer reads as complete: no second search with a variant is needed.
    let searched = files.iter().filter(inside).count();
    let also = if extra > 0 { format!(", {extra} of them not in the index") } else { String::new() };
    body.push_str(&format!("{} · in {nfiles} files{} · every occurrence in the {searched} files searched{also}, as on disk now\n", counts.join(" · "), super::tally::kinds(&groups)));
    body.push_str(&super::longer::line(&longer, moved));
    // Files are written in rank order; a file whose lines read exactly as an earlier file's
    // (generated copies) is named once with the file it repeats.
    let mut items = 0;
    let mut by_file: Vec<(String, String)> = Vec::new();
    let mut written: BTreeMap<String, std::collections::BTreeSet<i64>> = BTreeMap::new();
    for &i in place.iter().filter(|&&i| shown[i]) {
        let g = &groups[i];
        if by_file.last().is_none_or(|(f, _)| *f != g.file) {
            by_file.push((g.file.clone(), String::new()));
        }
        let d = written.entry(g.file.clone()).or_default();
        let text = render(g, &split[&g.file], g.level, Some(d));
        if let Some(last) = by_file.last_mut() {
            last.1.push_str(&text);
        }
        items += g.hits.len();
    }
    // Compared without receipts, which differ per file; the repeat names the file it repeats.
    let unreceipted = |t: &str| t.split(' ').filter(|w| !w.starts_with("r:")).collect::<Vec<_>>().join(" ");
    let mut first_of: BTreeMap<String, &str> = BTreeMap::new();
    for (f, text) in &by_file {
        let key = unreceipted(text);
        match first_of.get(&key) {
            Some(orig) => body.push_str(&format!("{f}  same lines as {orig}\n")),
            None => {
                first_of.insert(key, f);
                body.push_str(f);
                body.push('\n');
                body.push_str(text);
            }
        }
    }
    // Groups not shown are named, each file with its hits, by folder: those the model judged not
    // needed for this search, and those a budget the agent set left out.
    let cut: Vec<bool> = shown.iter().zip(&judged).map(|(s, j)| !s && !j).collect();
    for (lead, out) in [("not shown, judged not needed for this search", &judged), ("left out for budget_tokens", &cut)] {
        let room = bytes_for(budget).saturating_sub(OVERHEAD + body.len() + 120);
        body.push_str(&super::findgroups::left_out(&groups, out, lead, room));
    }
    let status = if stale.is_empty() { Status::Exact } else { Status::Stale };
    let mut pk = Packet::new(status, items, &p.generation, body);
    pk.stale_files = stale;
    Ok(Some(pk.emit(args, budget)))
}
