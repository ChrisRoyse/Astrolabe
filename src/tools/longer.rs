//! A `locate` term that is a name and also part of longer names (#1185). In nextflow, `createTask`
//! is the whole name on 7 of the 177 lines that hold the text; the other 170 are inside 11
//! longer names (`createTaskConfig`, `createTaskHandler`, ...). Shown line by line under their
//! bodies, those made a first page of 24,500 tokens with `detail: 2` and a count of 177 for a name
//! written 7 times. When the term is a whole name somewhere, a line that holds it only inside
//! longer names is listed under those names instead: each with its line and file counts and the
//! call that shows its lines. Nothing is dropped; every such line is counted under a name. A term
//! that is never a whole name (a prefix the agent typed) keeps every line, as grep shows them.

use super::find::{kind_of, strength, Found, Sym};
use super::grepterms::{ident, Term};
use std::collections::{BTreeMap, BTreeSet};

/// A longer name: the lines it was found on, and their files.
pub(super) type Longer = BTreeMap<String, (usize, BTreeSet<String>)>;

fn word(b: u8) -> bool {
    b.is_ascii_alphanumeric() || b == b'_'
}

/// The identifiers on `line` that hold `term` inside them, or None when `term` stands whole on
/// the line at least once. ASCII bounds only, so every slice is on a character boundary.
fn inside<'a>(line: &'a str, term: &str) -> Option<Vec<&'a str>> {
    let b = line.as_bytes();
    let mut names = Vec::new();
    for (at, _) in line.match_indices(term) {
        let (mut s, mut e) = (at, at + term.len());
        while s > 0 && word(b[s - 1]) {
            s -= 1;
        }
        while e < b.len() && word(b[e]) {
            e += 1;
        }
        if s == at && e == at + term.len() {
            return None;
        }
        names.push(&line[s..e]);
    }
    Some(names)
}

/// The kind of a line, read at the term's strongest place on it from `at` on (black
/// `tokenize.tokenize(text)`: the module name is a use, the second `tokenize` the call), whole
/// where the term is a name.
/// A bare decorator (`@register.simple_tag`) applies its function: a call, as grade.py's
/// tree-sitter `decorator` node counts it, in the languages that have one (django: 18 such lines).
pub(super) fn kind_best(file: &str, line: &str, at: usize, term: &str, sym: Option<&Sym>, n: i64) -> &'static str {
    let b = line.as_bytes();
    let named = !term.is_empty() && term.bytes().all(word);
    let whole = |i: usize| !named || ((i == 0 || !word(b[i - 1])) && b.get(i + term.len()).is_none_or(|&c| !word(c)));
    let w = whole(at);
    let first = kind_of(line, at, term, sym, n);
    let best = line.match_indices(term).map(|(i, _)| i).filter(|&i| i > at && (!w || whole(i))).map(|i| kind_of(line, i, term, sym, n)).fold(first, |k, x| if strength(x) > strength(k) { x } else { k });
    let ext = file.rsplit_once('.').map_or(String::new(), |(_, e)| e.to_ascii_lowercase());
    let decorator = line.trim_start().strip_prefix('@').filter(|_| DECORATED.contains(&ext.as_str())).map(|d| &d[..d.find(|c: char| !(ident(c) || c == '.')).unwrap_or(d.len())]);
    match decorator {
        Some(name) if strength(best) < strength("call") && (name == term || name.rsplit('.').next() == Some(term)) => "call",
        _ => best,
    }
}

const DECORATED: &[&str] = &["py", "pyi", "ts", "tsx", "mts", "cts", "js", "jsx", "mjs", "cjs"];

/// Where `term` first stands whole on `line` (flask `get_load_dotenv(load_dotenv)`: the call is
/// `get_load_dotenv`'s, and `load_dotenv` is an argument there).
fn whole_at(line: &str, term: &str) -> Option<usize> {
    let b = line.as_bytes();
    line.match_indices(term).map(|(at, _)| at).find(|&at| (at == 0 || !word(b[at - 1])) && b.get(at + term.len()).is_none_or(|&c| !word(c)))
}

/// Moves out of `found` each hit of a name-shaped term on a line that holds it only inside longer
/// names, when that term stands whole somewhere; returns the longer names and the lines moved.
pub(super) fn split(found: &mut Vec<Found>, terms: &[Term]) -> (Longer, usize) {
    let named: Vec<bool> = terms.iter().map(|t| !t.define && t.with.is_empty() && t.after.is_empty() && !t.text.is_empty() && t.text.bytes().all(word)).collect();
    // Per hit of a named term: None when the term stands whole on its line, else the longer names.
    let inner: Vec<Vec<Option<BTreeSet<String>>>> = found
        .iter()
        .map(|(_, body, hits)| {
            let lines: Vec<&str> = body.lines().collect();
            hits.iter()
                .map(|&(n, k, _)| match lines.get((n - 1) as usize) {
                    Some(l) if named[k] => inside(l, &terms[k].text).map(|v| v.into_iter().map(str::to_string).collect()),
                    _ => None,
                })
                .collect()
        })
        .collect();
    let mut whole = vec![false; terms.len()];
    for ((_, _, hits), inn) in found.iter().zip(&inner) {
        for (&(_, k, _), i) in hits.iter().zip(inn) {
            whole[k] |= named[k] && i.is_none();
        }
    }
    let mut longer = Longer::new();
    let mut moved = 0;
    for ((file, body, hits), inn) in found.iter_mut().zip(inner) {
        let lines: Vec<&str> = body.lines().collect();
        let mut keep = Vec::with_capacity(hits.len());
        for (h, i) in hits.drain(..).zip(inn) {
            match i {
                // A longer name that is itself searched shows the line under its own name.
                Some(names) if whole[h.1] && names.iter().all(|n| terms.iter().any(|t| t.text == *n)) => {}
                Some(names) if whole[h.1] => {
                    moved += 1;
                    for name in names.into_iter().filter(|n| !terms.iter().any(|t| t.text == *n)) {
                        let e = longer.entry(name).or_default();
                        e.0 += 1;
                        e.1.insert(file.clone());
                    }
                }
                // A line's kind is read where the term stands whole, not inside a longer name before it.
                None if named[h.1] => keep.push((h.0, h.1, lines.get((h.0 - 1) as usize).and_then(|l| whole_at(l, &terms[h.1].text)).unwrap_or(h.2))),
                _ => keep.push(h),
            }
        }
        *hits = keep;
    }
    found.retain(|(_, _, hits)| !hits.is_empty());
    (longer, moved)
}

/// The answer's line for the longer names, most lines first, with the call that shows their lines.
pub(super) fn line(longer: &Longer, lines_moved: usize) -> String {
    if longer.is_empty() {
        return String::new();
    }
    let mut by: Vec<(&String, &(usize, BTreeSet<String>))> = longer.iter().collect();
    by.sort_by_key(|(name, (n, _))| (usize::MAX - n, name.as_str()));
    let list: Vec<String> = by.iter().map(|(name, (n, fs))| format!("{name} {n} in {}", fs.len())).collect();
    let call = serde_json::json!({ "text": by.iter().map(|(n, _)| n.as_str()).collect::<Vec<_>>().join("|") });
    let (l, n) = (if lines_moved == 1 { "line holds" } else { "lines hold" }, if by.len() == 1 { "name" } else { "names" });
    format!("also {lines_moved} {l} it only inside {} longer {n} (lines in files): {} · their lines: locate {call}\n", by.len(), list.join(", "))
}
