//! The groups of a `locate` answer as data (#1185), for measuring what each group should show:
//! asked for with the internal argument `"groups": true` (not in the schema). Each group carries
//! what the decision model reads (the search, the symbol's signature, kinds, hit lines, sizes) and
//! the text each level would write, so a set of decisions can be scored offline against what
//! agents went on to read, and labelled.

use super::find::{render, Group};
use crate::pathkind::is_test;
use std::collections::BTreeMap;

pub(super) fn dump(groups: &[Group], levels: &[u8], order: &[usize], texts: &BTreeMap<String, String>, terms: &[String], counts: &[usize]) -> String {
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
                "rank": rank[i], "hand": levels[i],
                "levels": (0u8..=3).map(|l| render(g, lines, l, None)).collect::<Vec<_>>(),
            })
        })
        .collect();
    serde_json::json!({"terms": terms, "counts": counts, "groups": rows}).to_string()
}
