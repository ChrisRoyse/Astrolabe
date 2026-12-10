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
//! another use. The answer is grouped by file and enclosing symbol, paths written once. The
//! budget is spent in this order: every hit line; whole bodies of definitions; whole bodies of
//! small enclosing functions; a few lines around the other hits. What does not fit is counted.
//! Measured cost of reading every file: curl 2,575 files 0.09 s, django 5,534 files 0.8 s,
//! kubernetes 23,234 files 5.4 s (cold, Python); a call that replaces several grep and read
//! round-trips is still the cheaper path.

use crate::atom::rid;
use crate::base::adapter::Project;
use crate::fail::{sql, Res};
use crate::gate::{self, FileState, Status};
use crate::packet::{bytes_for, Packet, OVERHEAD};
use crate::pathkind::is_test;
use rusqlite::params;
use std::collections::BTreeMap;

const KEYWORDS: &[&str] = &[
    "func", "def", "fn", "class", "struct", "impl", "pub", "async", "static", "const", "let", "var", "function", "interface", "type", "enum", "trait",
    "return", "self", "this", "mut", "void", "new", "private", "public", "protected", "export", "unsafe", "extern",
];
const DEFINES: &[&str] = &["func", "def", "fn", "class", "struct", "interface", "type", "trait", "impl", "function", "enum", "async"];
/// Files larger than this are not read (generated or vendored data, not code to follow).
const MAX_FILE: u64 = 4 << 20;
/// A body longer than this is shown around its hits, not whole.
const SMALL_BODY: i64 = 40;
const MAX_BODY: i64 = 90;

#[derive(Clone, PartialEq)]
pub struct Term {
    pub text: String,
    /// Only where it is defined is wanted (a definition pattern); other hits are still counted.
    pub define: bool,
    /// Other names the pattern put on the definition line (a receiver or owner type, as in
    /// `func (s *store) restore`): a definition counts only when its line holds each as a word.
    pub with: Vec<String>,
}

fn ident(c: char) -> bool {
    c.is_alphanumeric() || c == '_'
}

/// Alternatives of a pattern: top-level `|`, with `x(a|b)y` expanded to `xay`, `xby`.
fn alternatives(cs: &[(char, bool)]) -> Vec<Vec<(char, bool)>> {
    // The first unescaped group that holds an unescaped `|` at its own depth is expanded.
    let mut depth = 0;
    let mut open = None;
    for (i, &(c, esc)) in cs.iter().enumerate() {
        if esc {
            continue;
        }
        match c {
            '(' => {
                if depth == 0 {
                    open = Some(i);
                }
                depth += 1;
            }
            ')' if depth > 0 => {
                depth -= 1;
                if depth == 0 {
                    if let Some(a) = open {
                        let inner = &cs[a + 1..i];
                        let parts = split_top(inner);
                        if parts.len() > 1 {
                            let mut out = Vec::new();
                            for p in parts {
                                let mut v = cs[..a].to_vec();
                                v.extend(p);
                                v.extend_from_slice(&cs[i + 1..]);
                                out.extend(alternatives(&v));
                            }
                            out.truncate(64);
                            return out;
                        }
                    }
                }
            }
            _ => {}
        }
    }
    let parts = split_top(cs);
    if parts.len() > 1 {
        return parts.into_iter().flat_map(|p| alternatives(&p)).take(64).collect();
    }
    vec![cs.to_vec()]
}

fn split_top(cs: &[(char, bool)]) -> Vec<Vec<(char, bool)>> {
    let (mut out, mut cur, mut depth) = (Vec::new(), Vec::new(), 0);
    for &(c, esc) in cs {
        if !esc && c == '(' {
            depth += 1;
        } else if !esc && c == ')' && depth > 0 {
            depth -= 1;
        } else if !esc && c == '|' && depth == 0 {
            out.push(std::mem::take(&mut cur));
            continue;
        }
        cur.push((c, esc));
    }
    out.push(cur);
    out
}

/// The terms of a text written as a grep pattern; empty when it holds none.
pub fn terms(text: &str) -> Vec<Term> {
    // Characters with whether a backslash escaped them; `\s`, `\w`, `\d`, `\b` stand for a class (a gap).
    let mut cs: Vec<(char, bool)> = Vec::new();
    let mut it = text.chars().peekable();
    let mut regex = false;
    while let Some(c) = it.next() {
        if c == '\\' {
            match it.next() {
                Some(n) if n.is_ascii_alphanumeric() => {
                    regex = true;
                    cs.push((' ', false));
                }
                Some(n) => cs.push((n, true)),
                None => {}
            }
        } else {
            cs.push((c, false));
        }
    }
    let mut out: Vec<Term> = Vec::new();
    for alt in alternatives(&cs) {
        let meta = regex || alt.iter().any(|(c, esc)| !esc && ".*+?[]^${}".contains(*c));
        let literal: String = alt.iter().filter(|(c, esc)| *esc || !"()".contains(*c)).map(|(c, _)| *c).collect();
        let literal = literal.trim().to_string();
        let words: Vec<String> = literal.split(|c: char| !ident(c)).filter(|w| w.chars().count() >= 3 && !KEYWORDS.contains(w)).map(String::from).collect();
        let first = literal.split(|c: char| !ident(c)).find(|w| !w.is_empty()).unwrap_or("");
        let t = if DEFINES.contains(&first) {
            words.last().map(|w| Term { text: w.clone(), define: true, with: words[..words.len() - 1].to_vec() })
        } else if !meta && literal.chars().count() >= 2 {
            Some(Term { text: literal, define: false, with: vec![] })
        } else {
            for w in words {
                let t = Term { text: w, define: false, with: vec![] };
                if !out.contains(&t) {
                    out.push(t);
                }
            }
            None
        };
        if let Some(t) = t.filter(|t| !out.contains(t)) {
            out.push(t);
        }
    }
    out.truncate(24);
    out
}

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

/// The last line of a definition the index did not record, from the text: braces counted from
/// the definition line (a `{` on it or within the next two lines), or, for a line ending in `:`,
/// the lines indented deeper than it.
fn body_end(lines: &[&str], start: i64) -> i64 {
    let at = (start - 1) as usize;
    let Some(first) = lines.get(at) else { return start };
    let indent = |l: &str| l.len() - l.trim_start().len();
    if first.trim_end().ends_with(':') {
        let base = indent(first);
        let mut end = start;
        for (i, l) in lines.iter().enumerate().skip(at + 1).take(MAX_BODY as usize) {
            if l.trim().is_empty() {
                continue;
            }
            if indent(l) <= base {
                break;
            }
            end = i as i64 + 1;
        }
        return end;
    }
    let mut depth = 0i64;
    let mut opened = false;
    for (i, l) in lines.iter().enumerate().skip(at).take(MAX_BODY as usize * 4) {
        for c in l.chars() {
            match c {
                '{' => {
                    depth += 1;
                    opened = true;
                }
                '}' => depth -= 1,
                _ => {}
            }
        }
        if opened && depth <= 0 {
            return i as i64 + 1;
        }
        if !opened && i > at + 2 {
            return start;
        }
    }
    start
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
            out.push_str(&format!("  {} {}  {}-{}{receipt}  {}", s.label, s.name, s.start, s.end, kinds.join(",")));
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
    for h in &g.hits {
        show.insert(h.line, true);
    }
    let mut last = 0;
    for (&n, _) in show.iter() {
        let Some(text) = lines.get((n - 1) as usize) else { continue };
        if last != 0 && n > last + 1 {
            out.push_str("    ...\n");
        }
        let t: String = text.trim_end().chars().take(200).collect();
        out.push_str(&format!("    {n} {}\n", if level == 1 { t.trim_start() } else { t.as_str() }));
        last = n;
    }
    if let (3, Some(s)) = (level, &g.sym) {
        if s.end > s.start + MAX_BODY - 1 {
            out.push_str(&format!("    ... {} more lines to {}\n", s.end - s.start - MAX_BODY + 1, s.end));
        }
    }
    out
}

/// The occurrence answer, or None when no term is found in any file (the caller then ranks atoms).
pub fn answer(p: &Project, text: &str, args: &serde_json::Value, budget: usize) -> Res<Option<String>> {
    let terms = terms(text);
    if terms.is_empty() {
        return Ok(None);
    }
    let t0 = std::time::Instant::now();
    let files: Vec<String> = {
        let mut st = p.con.prepare_cached("select file_path from nodes where project = ?1 and label = 'File' order by file_path").map_err(|e| sql("list files", e))?;
        let rows = st.query_map([&p.name], |r| r.get::<_, String>(0)).map_err(|e| sql("list files", e))?;
        rows.filter_map(Result::ok).collect()
    };
    let mut read = 0usize;
    let mut found: Vec<Found> = Vec::new();
    for f in &files {
        let path = p.root.join(f);
        if std::fs::metadata(&path).map(|m| m.len() > MAX_FILE).unwrap_or(true) {
            continue;
        }
        let Ok(bytes) = std::fs::read(&path) else { continue };
        read += 1;
        if bytes.iter().take(8000).any(|b| *b == 0) {
            continue;
        }
        let body = String::from_utf8_lossy(&bytes);
        if !terms.iter().any(|t| body.contains(t.text.as_str())) {
            continue;
        }
        let mut hits = Vec::new();
        for (i, line) in body.lines().enumerate() {
            for (k, t) in terms.iter().enumerate() {
                if let Some(at) = line.find(t.text.as_str()) {
                    hits.push((i as i64 + 1, k, at));
                }
            }
        }
        if !hits.is_empty() {
            found.push((f.clone(), body.into_owned(), hits));
        }
    }
    if found.is_empty() {
        return Ok(None);
    }
    let ms = t0.elapsed().as_millis();
    // Each file's hits, placed in the smallest symbol around them.
    let mut groups: Vec<Group> = Vec::new();
    let mut count = vec![0usize; terms.len()];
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
            // A definition the index did not record gets its own group, its extent read from the text.
            let unrecorded = kind == "definition" && around.is_none_or(|s| s.start != n && !terms[k].text.ends_with(s.name.as_str()));
            let key = if unrecorded { Some(-n) } else { around.map(|s| s.id) };
            let sym = if unrecorded {
                Some(Sym { id: 0, name: terms[k].text.clone(), label: "definition (not in the index)".into(), start: n, end: body_end(&lines, n) })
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
        groups.extend(by_sym.into_values().filter(|g| !g.hits.is_empty()));
        texts.insert(file, body);
    }
    // Rank: definitions, then where more of the agent's terms meet, then code before tests, then hits.
    let rank = |g: &Group| {
        let mut ts: Vec<usize> = g.hits.iter().map(|h| h.term).collect();
        ts.sort_unstable();
        ts.dedup();
        (g.hits.iter().all(|h| h.kind != "definition"), usize::MAX - ts.len(), is_test(&g.file), usize::MAX - g.hits.len())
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
    let mut used: usize = file_rank.keys().map(|f| f.len() + 1).sum();
    let mut shown: Vec<bool> = vec![false; groups.len()];
    for &i in &order {
        if used + sizes[i][0] <= cap {
            used += sizes[i][0];
            shown[i] = true;
        }
    }
    // Then, best groups first: the hit lines; then definitions and small bodies whole; then lines around the rest.
    let mut upgrades: Vec<(usize, u8)> = order.iter().filter(|&&i| shown[i]).map(|&i| (i, 1)).collect();
    for &i in order.iter().filter(|&&i| shown[i]) {
        let g = &groups[i];
        let def = g.sym.is_some() && g.hits.iter().any(|h| h.kind == "definition");
        let small = g.sym.as_ref().is_some_and(|s| s.end - s.start < SMALL_BODY);
        upgrades.push((i, if def || small { 3 } else { 2 }));
    }
    upgrades.extend(order.iter().filter(|&&i| shown[i]).map(|&i| (i, 2)));
    for (i, level) in upgrades {
        let was = groups[i].level as usize;
        let more = sizes[i][level as usize].saturating_sub(sizes[i][was]);
        if level as usize > was && used + more <= cap {
            used += more;
            groups[i].level = level;
        }
    }
    let mut body = String::new();
    let counts: Vec<String> = terms.iter().zip(&count).map(|(t, n)| format!("`{}` {n}{}", t.text, if t.define { " (definitions shown)" } else { "" })).collect();
    let nfiles = groups.iter().map(|g| &g.file).collect::<std::collections::BTreeSet<_>>().len();
    body.push_str(&format!("{} · in {nfiles} files · {read} files read now in {ms} ms\n", counts.join(" · ")));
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
        let list: Vec<String> = rest.iter().take(20).map(|(f, n)| format!("{f} ({n})")).collect();
        body.push_str(&format!("left out for the budget: {} lines in {} files: {}{}\n", rest.values().sum::<usize>(), rest.len(), list.join(", "), if rest.len() > 20 { ", ..." } else { "" }));
    }
    let status = if stale.is_empty() { Status::Exact } else { Status::Stale };
    let mut pk = Packet::new(status, items, &p.generation, body);
    pk.stale_files = stale;
    Ok(Some(pk.emit(args, budget)))
}
