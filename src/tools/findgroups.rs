//! The groups of a `locate` answer as data (#1185), for measuring what each group should show:
//! asked for with the internal argument `"groups": true` (not in the schema). Each group carries
//! what the decision model reads (the search, the symbol's signature, kinds, hit lines, sizes) and
//! the text each level would write, so a set of decisions can be scored offline against what
//! agents went on to read, and labelled.

use super::find::{render, Group};
use crate::pathkind::is_test;
use std::collections::BTreeMap;

pub(super) fn dump(groups: &[Group], hand: &[u8], model: &[Option<u8>], order: &[usize], texts: &BTreeMap<String, String>, terms: &[String], counts: &[usize]) -> String {
    let split: BTreeMap<&String, Vec<&str>> = texts.iter().map(|(f, t)| (f, t.lines().collect())).collect();
    let mut rank = vec![0usize; groups.len()];
    for (r, &i) in order.iter().enumerate() {
        rank[i] = r;
    }
    let rows: Vec<serde_json::Value> = groups
        .iter()
        .enumerate()
        .map(|(i, g)| {
            let lines = &split[&g.file];
            let text = |n: i64| lines.get((n - 1).max(0) as usize).copied().unwrap_or("").trim_end().to_string();
            let (label, name, start, end, id) = g.sym.as_ref().map_or((String::new(), String::new(), 0, 0, 0), |s| (s.label.clone(), s.name.clone(), s.start, s.end, s.id));
            serde_json::json!({
                "file": g.file, "test": is_test(&g.file), "label": label, "name": name, "start": start, "end": end, "indexed": id > 0,
                "signature": if start > 0 { text(start) } else { String::new() },
                "hits": g.hits.iter().map(|h| serde_json::json!([h.line, h.kind, h.term, text(h.line)])).collect::<Vec<_>>(),
                "rank": rank[i], "hand": hand[i], "model": model[i].map_or(-1, i64::from),
                "levels": (0u8..=3).map(|l| render(g, lines, l, None)).collect::<Vec<_>>(),
            })
        })
        .collect();
    serde_json::json!({"terms": terms, "counts": counts, "groups": rows}).to_string()
}

/// One line naming the groups `out` marks: each folder with its files and their hits, or, where
/// that does not fit the room an agent's budget leaves, the folder's totals.
pub(super) fn left_out(groups: &[Group], out: &[bool], lead: &str, mut room: usize) -> String {
    let mut rest: BTreeMap<&str, usize> = BTreeMap::new();
    for (g, _) in groups.iter().zip(out).filter(|(_, o)| **o) {
        *rest.entry(g.file.as_str()).or_insert(0) += g.hits.len();
    }
    if rest.is_empty() {
        return String::new();
    }
    let mut dirs: BTreeMap<&str, Vec<(&str, usize)>> = BTreeMap::new();
    for (f, n) in &rest {
        let (d, name) = f.rsplit_once('/').unwrap_or((".", f));
        dirs.entry(d).or_default().push((name, *n));
    }
    let mut by_n: Vec<(&str, Vec<(&str, usize)>)> = dirs.into_iter().collect();
    by_n.sort_by_key(|(d, fs)| (std::cmp::Reverse(fs.iter().map(|x| x.1).sum::<usize>()), *d));
    let mut list: Vec<String> = Vec::new();
    let mut left = 0;
    for (d, fs) in &by_n {
        let full = format!("{d}/ {}", fs.iter().map(|(f, n)| format!("{f} ({n})")).collect::<Vec<_>>().join(", "));
        let total = format!("{d}/ ({} in {})", fs.iter().map(|x| x.1).sum::<usize>(), fs.len());
        let item = if full.len() + 2 <= room { full } else { total };
        if item.len() + 2 > room {
            left += 1;
            continue;
        }
        room -= item.len() + 2;
        list.push(item);
    }
    let more = match (list.len(), left) {
        (_, 0) => String::new(),
        (0, k) => format!("in {k} folders"),
        (_, k) => format!("; and {k} more folders"),
    };
    format!("{lead}: {} lines in {} files: {}{more}\n", rest.values().sum::<usize>(), rest.len(), list.join("; "))
}

/// The hand rule, kept as the baseline the need model is measured against: a searched definition
/// whole (a type as its outline), a block outside any symbol whole, else each hit's statement.
pub(super) fn hand_level(g: &Group, lines: &[&str]) -> u8 {
    match &g.sym {
        Some(s) if g.hits.iter().any(|h| h.kind == "definition") => {
            let first = lines.get((s.start - 1).max(0) as usize).copied().unwrap_or("");
            let words: Vec<&str> = first.split(|c: char| !super::grepterms::ident(c)).filter(|w| !w.is_empty()).collect();
            let is_type = ["Class", "Enum", "Interface", "Struct", "Trait", "Type", "Impl", "Union", "Record"].contains(&s.label.as_str())
                || words.iter().any(|w| ["class", "enum", "struct", "interface", "trait", "impl", "union", "record", "object"].contains(w));
            if is_type { 2 } else { 3 }
        }
        Some(s) if s.id == 0 && s.label == "block" => 3,
        _ => 1,
    }
}
