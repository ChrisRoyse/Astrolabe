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
//! another use. The answer is grouped by file and enclosing symbol, paths written once: each
//! hit line under its symbol's first line (the signature). Bodies are not shown by default: on
//! the recorded agent sessions they added no cited location and held 18% of what agents read
//! next (#1185). What does not fit the budget is counted by file.
//! Measured cost of reading every file: curl 2,575 files 0.09 s, django 5,534 files 0.8 s,
//! kubernetes 23,234 files 5.4 s (cold, Python); a call that replaces several grep and read
//! round-trips is still the cheaper path.

use crate::atom::rid;
use crate::base::adapter::Project;
use crate::fail::{sql, Res};
use crate::gate::{self, FileState, Status};
use crate::packet::{bytes_for, Packet, OVERHEAD};
use crate::pathkind::is_test;
use super::extent::{block, body_end};
use super::grepterms::{ident, terms, DEFINES};
use rusqlite::params;
use std::collections::BTreeMap;

/// Files larger than this are not read (generated or vendored data, not code to follow).
const MAX_FILE: u64 = 4 << 20;
/// A body longer than this is shown around its hits, not whole.
const SMALL_BODY: i64 = 40;
pub const MAX_BODY: i64 = 90;
/// Hit line numbers listed for a group shown without its lines.
const LIST: usize = 12;
/// Tokens an answer far under the budget may grow to with the code around its best hits.
const FILL: usize = 800;
/// How many of the best groups that are not definitions get the code around their hits.
const BEST: usize = 3;

struct Sym {
    id: i64,
    name: String,
    label: String,
    start: i64,
    end: i64,
}

struct Hit {
    line: i64,
    term: usize,
    kind: &'static str,
}

/// A file with hits: its path, its text now, and (line, term, byte column) of each hit.
type Found = (String, String, Vec<(i64, usize, usize)>);

fn kind_of(line: &str, at: usize, term: &str, sym: Option<&Sym>, n: i64) -> &'static str {
    let t = line.trim_start();
    if ["//", "#", "/*", "* ", "--", "<!--", ";"].iter().any(|p| t.starts_with(p)) || t == "*" {
        return "comment";
    }
    if let Some(s) = sym {
        if (s.name == term || term.ends_with(&format!(".{}", s.name))) && n >= s.start && n <= s.start + 2 {
            return "definition";
        }
    }
    // A line that opens with a definition keyword (after modifiers) and names the term defines it,
    // whether or not the index recorded the symbol.
    let mut words = t.split(|c: char| !ident(c)).filter(|w| !w.is_empty());
    let mut first = words.next().unwrap_or("");
    while ["pub", "async", "export", "static", "public", "private", "protected", "default", "abstract", "final", "override", "inline", "extern", "unsafe"].contains(&first) {
        first = words.next().unwrap_or("");
    }
    if DEFINES.contains(&first) && line[at + term.len()..].chars().next().is_none_or(|c| !ident(c)) && line[..at].chars().last().is_none_or(|c| !ident(c)) {
        return "definition";
    }
    let after = line[at + term.len()..].trim_start();
    let before = line[..at].trim_end();
    if before.ends_with('.') || before.ends_with("->") || before.ends_with("::") {
        let assign = after.starts_with('=') && !after.starts_with("==");
        return if assign { "write" } else if after.starts_with('(') { "call" } else { "member" };
    }
    if after.starts_with('(') {
        return "call";
    }
    "use"
}

fn strength(kind: &str) -> u8 {
    match kind {
        "definition" => 5,
        "call" => 4,
        "write" => 3,
        "member" => 2,
        "use" => 1,
        _ => 0,
    }
}

struct Group {
    file: String,
    sym: Option<Sym>,
    hits: Vec<Hit>,
    /// 0 the symbol and its hit line numbers, 1 the hit lines, 2 with lines around them, 3 the whole body.
    level: u8,
}

fn render(g: &Group, lines: &[&str], level: u8) -> String {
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
        let ns: Vec<String> = g.hits.iter().take(LIST).map(|h| h.line.to_string()).collect();
        let more = if g.hits.len() > LIST { format!(" (+{} more)", g.hits.len() - LIST) } else { String::new() };
        out.push_str(&format!(": lines {}{more}\n", ns.join(" ")));
        return out;
    }
    out.push('\n');
    let mut show: BTreeMap<i64, bool> = BTreeMap::new();
    match (level, &g.sym) {
        (3, Some(s)) => {
            let end = s.end.min(s.start + MAX_BODY - 1);
            for n in s.start..=end {
                show.insert(n, false);
            }
        }
        (2, _) => {
            // A definition too long to show whole: its first lines, as far as a reader needs to see what it does first.
            if let Some(s) = g.sym.as_ref().filter(|_| g.hits.iter().any(|h| h.kind == "definition")) {
                for n in s.start..=s.end.min(s.start + 19) {
                    show.insert(n, false);
                }
            }
            for h in &g.hits {
                for n in (h.line - 2).max(1)..=h.line + 2 {
                    show.insert(n, false);
                }
            }
        }
        _ => {}
    }
    if let Some(s) = &g.sym {
        show.entry(s.start).or_insert(false);
    }
    for h in &g.hits {
        show.insert(h.line, true);
    }
    // Line numbers show the gaps, so none are marked. Hit lines alone (level 1) that read the same
    // are written once, after all their numbers.
    let mut rows: Vec<(String, String)> = Vec::new();
    for (&n, _) in show.iter() {
        let Some(text) = lines.get((n - 1) as usize) else { continue };
        let t: String = text.trim_end().chars().take(200).collect();
        let t = if level == 1 { t.trim_start().to_string() } else { t };
        match rows.iter_mut().find(|r| level == 1 && r.1 == t) {
            Some(r) => r.0.push_str(&format!(",{n}")),
            None => rows.push((n.to_string(), t)),
        }
    }
    for (ns, t) in rows {
        out.push_str(&format!("    {ns} {t}\n"));
    }
    if let (3, Some(s)) = (level, &g.sym) {
        if s.end > s.start + MAX_BODY - 1 {
            out.push_str(&format!("    ... {} more lines to {}\n", s.end - s.start - MAX_BODY + 1, s.end));
        }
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

/// A block read from the text (a doc comment above a definition, say) that overlaps another
/// group of the same file joins it: the indexed symbol's group when there is one, else the wider.
fn merged(mut gs: Vec<Group>) -> Vec<Group> {
    let range = |g: &Group| g.sym.as_ref().map(|s| (s.start, s.end));
    let mut i = 0;
    while i < gs.len() {
        let Some((a0, a1)) = range(&gs[i]) else {
            i += 1;
            continue;
        };
        let other = (0..gs.len()).find(|&j| {
            j != i && gs[i].sym.as_ref().is_some_and(|s| s.id == 0) && range(&gs[j]).is_some_and(|(b0, b1)| a0 <= b1 && b0 <= a1 && (gs[j].sym.as_ref().is_some_and(|s| s.id != 0) || b1 - b0 >= a1 - a0))
        });
        match other {
            Some(j) => {
                let g = gs.remove(i);
                let j = if j > i { j - 1 } else { j };
                let into = &mut gs[j];
                if let (Some(s), Some(t)) = (into.sym.as_mut(), g.sym.as_ref()) {
                    if s.id == 0 {
                        s.start = s.start.min(t.start);
                        s.end = s.end.max(t.end);
                    }
                }
                for h in g.hits {
                    match into.hits.iter_mut().find(|x| x.line == h.line) {
                        Some(x) if strength(h.kind) > strength(x.kind) => x.kind = h.kind,
                        Some(_) => {}
                        None => into.hits.push(h),
                    }
                }
                into.hits.sort_by_key(|h| h.line);
                i = 0;
            }
            None => i += 1,
        }
    }
    gs
}

/// The occurrence answer, or None when no term is found in any file (the caller then ranks atoms).
pub fn answer(p: &Project, text: &str, args: &serde_json::Value, budget: usize) -> Res<Option<String>> {
    let terms = terms(text);
    if terms.is_empty() {
        return Ok(None);
    }
    let files: Vec<String> = {
        let mut st = p.con.prepare_cached("select file_path from nodes where project = ?1 and label = 'File' order by file_path").map_err(|e| sql("list files", e))?;
        let rows = st.query_map([&p.name], |r| r.get::<_, String>(0)).map_err(|e| sql("list files", e))?;
        rows.filter_map(Result::ok).collect()
    };
    let scope = super::scope::Scope::parse(args["in"].as_str(), &p.root);
    let tests_only = args["job"].as_str() == Some("tests");
    let found = holding(p, files.iter().filter(|f| scope.as_ref().is_none_or(|s| s.holds(f)) && (!tests_only || is_test(f))), &terms, true);
    if found.is_empty() {
        let Some(sc) = &scope else { return Ok(None) };
        // None inside the scope: said so, with the files outside it that hold the text.
        let outside = holding(p, files.iter().filter(|f| !sc.holds(f)), &terms, false);
        let list: Vec<String> = outside.iter().take(20).map(|f| f.0.clone()).collect();
        let body = format!(
            "no occurrence in `{}`{}\n",
            args["in"].as_str().unwrap_or_default(),
            if list.is_empty() { " nor anywhere else in the repository".to_string() } else { format!("; outside it, in {} files: {}{}", outside.len(), list.join(", "), if outside.len() > 20 { ", ..." } else { "" }) }
        );
        return Ok(Some(Packet::new(Status::Exact, 0, &p.generation, body).emit(args, budget)));
    }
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
            let kind = kind_of(lines[(n - 1) as usize], at, &terms[k].text, around, n);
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
            let outside = !unrecorded && around.is_none();
            let (bs, be) = if outside { block(&lines, n) } else { (n, n) };
            let key = if unrecorded { Some(-n) } else if outside { Some(-bs - 10_000_000) } else { around.map(|s| s.id) };
            let sym = if unrecorded {
                Some(Sym { id: 0, name: terms[k].text.clone(), label: "definition (not in the index)".into(), start: n, end: body_end(&lines, n) })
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
        (g.hits.iter().all(|h| h.kind != "definition"), g.hits.iter().all(|h| h.kind == "comment"), u64::MAX - (score * 1e6) as u64, is_test(&g.file), usize::MAX - g.hits.len())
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
    let cap = bytes_for(budget).saturating_sub(OVERHEAD + 200);
    // Each group's size at each level, rendered once; the budget is then filled from these.
    let split: BTreeMap<&String, Vec<&str>> = texts.iter().map(|(f, t)| (f, t.lines().collect())).collect();
    let sizes: Vec<[usize; 4]> = groups.iter().map(|g| [0u8, 1, 2, 3].map(|l| render(g, &split[&g.file], l).len())).collect();
    // Every group's line numbers first, best groups first; what does not fit even so is counted.
    // A file's path is paid for once, with its first group shown.
    let mut used = 0usize;
    let mut paid: std::collections::BTreeSet<&String> = std::collections::BTreeSet::new();
    let mut shown: Vec<bool> = vec![false; groups.len()];
    for &i in &order {
        let path = if paid.contains(&groups[i].file) { 0 } else { groups[i].file.len() + 1 };
        if used + path + sizes[i][0] <= cap {
            used += path + sizes[i][0];
            paid.insert(&groups[i].file);
            shown[i] = true;
        }
    }
    // Then, best groups first: every hit line; then the bodies an agent reads next, which are the
    // definitions of what it searched for and the best few groups (whole when small, else the lines
    // around their hits). Other groups keep their hit lines: more would cost tokens no one reads.
    //
    // The job the text asks for (#1185 inventory) sets how far each group is shown: `where` the
    // hit lines only; `define` the definitions whole and the rest as line numbers; `callers` the
    // lines around each call; `field` the hit lines; `string` and the default as above.
    let job = args["job"].as_str().unwrap_or("");
    let is_def = |g: &Group| g.sym.is_some() && g.hits.iter().any(|h| h.kind == "definition");
    let mut upgrades: Vec<(usize, u8)> = order.iter().filter(|&&i| shown[i] && (job != "define" || is_def(&groups[i]))).map(|&i| (i, 1)).collect();
    let mut others = 0;
    for &i in order.iter().filter(|&&i| shown[i]) {
        let g = &groups[i];
        let def = is_def(g);
        let small = g.sym.as_ref().is_some_and(|s| s.end - s.start < SMALL_BODY);
        others += usize::from(!def);
        let wanted: &[u8] = match job {
            "where" | "field" => &[],
            "define" if def => &[3, 2],
            "define" => &[],
            "callers" if g.hits.iter().any(|h| h.kind == "call") => &[2],
            "callers" => &[],
            "string" if others <= BEST && !def => if small { &[3, 2] } else { &[2] },
            "string" => &[],
            "bodies" if def || others <= BEST => if def || small { &[3, 2] } else { &[2] },
            // Default: the hit lines and each symbol's signature. Measured on the recorded agent
            // sessions (#1185): the same cited locations as with bodies, in 30-55% fewer tokens;
            // the bodies held 18% of the lines agents went on to read.
            _ => &[],
        };
        upgrades.extend(wanted.iter().map(|&l| (i, l)));
    }
    for (i, level) in upgrades {
        let was = groups[i].level as usize;
        let more = sizes[i][level as usize].saturating_sub(sizes[i][was]);
        if level as usize > was && used + more <= cap {
            used += more;
            groups[i].level = level;
        }
    }
    // An answer far under the budget grows, best groups first, to the size of an agent's mean
    // search episode (713-866 tokens measured, #1185): the code around the hits it would
    // otherwise open next. Larger answers are left as they are.
    if job.is_empty() {
        let fill = bytes_for(FILL).min(cap);
        for &i in order.iter().filter(|&&i| shown[i]) {
            let small = groups[i].sym.as_ref().is_some_and(|s| s.end - s.start < SMALL_BODY);
            for level in if small { [3u8, 2] } else { [2, 2] } {
                let was = groups[i].level as usize;
                let more = sizes[i][level as usize].saturating_sub(sizes[i][was]);
                if level as usize > was && used + more <= fill {
                    used += more;
                    groups[i].level = level;
                }
            }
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
                text2 = text2.replace(name, &format!("({})", spellings.join("|")));
                said.push(format!("no definition of `{name}`; searched as {}, which differ{} only in case", spellings.iter().map(|w| format!("`{w}`")).collect::<Vec<_>>().join(", "), if spellings.len() == 1 { "s" } else { "" }));
            }
        }
        if !said.is_empty() {
            let mut a2 = args.clone();
            a2["case_of"] = serde_json::Value::Bool(true);
            if let Some(out) = answer(p, &text2, &a2, budget)? {
                let (head, rest) = out.split_once('\n').unwrap_or((&out, ""));
                return Ok(Some(format!("{head}\n{}\n{rest}", said.join("; "))));
            }
        }
    }
    let mut body = String::new();
    let counts: Vec<String> = terms.iter().zip(&count).map(|(t, n)| format!("`{}` {n}{}", t.shown(), if t.define { " (definitions shown)" } else { "" })).collect();
    let nfiles = groups.iter().map(|g| &g.file).collect::<std::collections::BTreeSet<_>>().len();
    body.push_str(&format!("{} · in {nfiles} files\n", counts.join(" · ")));
    let mut last = String::new();
    let mut items = 0;
    for &i in place.iter().filter(|&&i| shown[i]) {
        let g = &groups[i];
        if g.file != last {
            body.push_str(&g.file);
            body.push('\n');
            last = g.file.clone();
        }
        body.push_str(&render(g, &split[&g.file], g.level));
        items += g.hits.len();
    }
    if shown.iter().any(|s| !s) {
        let mut rest: BTreeMap<&str, usize> = BTreeMap::new();
        for g in groups.iter().enumerate().filter(|(i, _)| !shown[*i]).map(|(_, g)| g) {
            *rest.entry(g.file.as_str()).or_insert(0) += g.hits.len();
        }
        // As many of the files as the budget still holds, those with most lines first.
        let mut by_n: Vec<(&str, usize)> = rest.iter().map(|(f, n)| (*f, *n)).collect();
        by_n.sort_by_key(|(f, n)| (std::cmp::Reverse(*n), *f));
        let mut room = bytes_for(budget).saturating_sub(OVERHEAD + body.len() + 80);
        let mut list: Vec<String> = Vec::new();
        for (f, n) in &by_n {
            let item = format!("{f} ({n})");
            if item.len() + 2 > room {
                break;
            }
            room -= item.len() + 2;
            list.push(item);
        }
        let more = if list.len() < by_n.len() { format!(", and {} more files", by_n.len() - list.len()) } else { String::new() };
        body.push_str(&format!("left out for the budget: {} lines in {} files: {}{more}\n", rest.values().sum::<usize>(), rest.len(), list.join(", ")));
    }
    let status = if stale.is_empty() { Status::Exact } else { Status::Stale };
    let mut pk = Packet::new(status, items, &p.generation, body);
    pk.stale_files = stale;
    Ok(Some(pk.emit(args, budget)))
}
