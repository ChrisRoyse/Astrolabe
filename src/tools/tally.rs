//! The count line of a `locate` answer by kind and by product or test code, so the totals an agent
//! is asked for are read off the answer (#1185 trust: in 7 of 8 p5r21 count sessions the agent ran
//! the same search again, narrowed to tests or at another detail, to split a total the answer gave
//! as one number).

use super::find::Group;
use crate::pathkind::is_test;
use std::collections::BTreeSet;

/// ` · calls 9 in product code (5 files), 5 in tests (2 files) · also 1 definition, 4 comments`.
pub(super) fn kinds(groups: &[Group]) -> String {
    // Product code, tests, and docs (prose, markup, data: a call written there is an example).
    let mut calls = [(0usize, BTreeSet::new()), (0usize, BTreeSet::new()), (0usize, BTreeSet::new())];
    let mut other: Vec<(&str, usize)> = Vec::new();
    for g in groups {
        let doc = g.file.rsplit_once('.').is_some_and(|(_, e)| super::sites::PROSE.contains(&e.to_ascii_lowercase().as_str()));
        let t = if doc { 2 } else { usize::from(is_test(&g.file)) };
        for h in &g.hits {
            if h.kind == "call" {
                calls[t].0 += 1;
                calls[t].1.insert(g.file.as_str());
            } else {
                match other.iter_mut().find(|o| o.0 == h.kind) {
                    Some(o) => o.1 += 1,
                    None => other.push((h.kind, 1)),
                }
            }
        }
    }
    let files = |n: usize| if n == 1 { "1 file".to_string() } else { format!("{n} files") };
    let mut out = format!(" · calls {} in product code ({}), {} in tests ({})", calls[0].0, files(calls[0].1.len()), calls[1].0, files(calls[1].1.len()));
    if calls[2].0 > 0 {
        out.push_str(&format!(", {} in docs ({})", calls[2].0, files(calls[2].1.len())));
    }
    if !other.is_empty() {
        other.sort_by_key(|o| std::cmp::Reverse(o.1));
        let named: Vec<String> = other.iter().map(|(k, n)| format!("{n} {}", plural(k, *n))).collect();
        out.push_str(&format!(" · also {}", named.join(", ")));
    }
    out
}

fn plural(kind: &str, n: usize) -> String {
    let word = match kind {
        "use" => "other use",
        "member" => "member access",
        k => k,
    };
    if n == 1 {
        word.to_string()
    } else if word.ends_with('s') {
        format!("{word}es")
    } else {
        format!("{word}s")
    }
}
