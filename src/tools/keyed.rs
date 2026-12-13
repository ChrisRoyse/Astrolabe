//! Functions registered under a string, for `impact`: `RegisterDirective("handle_path",
//! parseCaddyfileHandlePath)` makes every input that writes `handle_path` run that function, a
//! dispatch no call edge records (#1185 trust1: in caddy's impact session the agent spent 30 of 43
//! calls finding the `.caddyfiletest` fixtures that write the directive names of the callers).
//!
//! A registration is a code line that passes the function bare, as an argument or a map value,
//! with one string literal on the line that could be a key. The files that write the key are the
//! tests and inputs that reach the function through it: test files, and files the base does not
//! parse that are not prose (fixtures, scripts, configuration in the project's own format).

use super::sites::{Site, PROSE};
use crate::base::adapter::Project;

/// The key a line gives `name` under: `"key", name` or `"key": name`, the string just before the
/// name passed bare (after `(`, `,` or `:`, before `)`, `,` or `}`), as a registration call or a
/// map entry writes it; not called, not leading a path, not one of several names assigned.
fn key_for(text: &str, name: &str) -> Option<String> {
    text.match_indices(name).find_map(|(i, _)| {
        let after = text[i + name.len()..].trim_start().chars().next();
        if !matches!(after, Some(')' | ',' | '}')) {
            return None;
        }
        let before = text[..i].trim_end();
        let before = before.strip_suffix(',').or_else(|| before.strip_suffix(':'))?.trim_end();
        let q = before.chars().next_back().filter(|c| matches!(c, '"' | '\'' | '`'))?;
        let inner = &before[..before.len() - 1];
        let key = &inner[inner.rfind(q)? + 1..];
        let ok = key.chars().next().is_some_and(|c| c.is_alphabetic() || c == '_') && key.chars().all(|c| c.is_alphanumeric() || matches!(c, '_' | '-' | '.' | '/' | ':'));
        ok.then(|| key.to_string())
    })
}

/// Whether every place the key stands on the line is a field name of data (`"handle": [` in the
/// JSON a fixture expects), not the key written to invoke the function (caddy's adapted JSON writes
/// `"handle"` in 178 fixtures, most of which use no `handle` directive).
fn field_only(text: &str, key: &str) -> bool {
    let quoted = |i: usize| {
        let (before, after) = (&text[..i], &text[i + key.len()..]);
        ['"', '\''].iter().any(|q| before.ends_with(*q) && after.starts_with(*q) && after[1..].trim_start().starts_with(':'))
    };
    let at: Vec<usize> = text.match_indices(key).map(|(i, _)| i).collect();
    !at.is_empty() && at.into_iter().all(quoted)
}

pub struct Registration {
    pub key: String,
    pub name: String,
    pub file: String,
    pub line: i64,
    pub text: String,
}

/// The registrations among `sites` of the functions `names` (each name's code lines).
pub fn registrations(names: &[&str], sites: &[Vec<Site>]) -> Vec<Registration> {
    let mut out: Vec<Registration> = Vec::new();
    for (name, ss) in names.iter().zip(sites) {
        for s in ss.iter().filter(|s| s.kind == "use") {
            if let Some(key) = key_for(&s.text, name) {
                out.push(Registration { key, name: name.to_string(), file: s.file.clone(), line: s.line, text: s.text.clone() });
            }
        }
    }
    out
}

/// The files that may write a key: test files and files the base did not parse, prose left out
/// (a page or a data dump in `testdata/` names words, it does not invoke them).
pub fn inputs(files: &[(String, bool)]) -> Vec<(String, bool)> {
    files
        .iter()
        .filter(|(f, parsed)| (crate::pathkind::is_test(f) || !parsed) && !f.rsplit_once('.').is_some_and(|(_, ext)| PROSE.contains(&ext.to_ascii_lowercase().as_str())))
        .cloned()
        .collect()
}

/// The section's lines: each registration, then the files that write its key, by folder, each
/// with the lines that write it.
pub fn lines(p: &Project, files: &[(String, bool)], regs: &[Registration]) -> Vec<String> {
    if regs.is_empty() {
        return Vec::new();
    }
    let ins = inputs(files);
    let mut ks: Vec<&str> = Vec::new();
    for r in regs {
        if !ks.contains(&r.key.as_str()) {
            ks.push(&r.key);
        }
    }
    let found = super::sites::of(p, &ins, &ks);
    let mut out: Vec<String> = Vec::new();
    for (k, key) in ks.iter().enumerate() {
        for r in regs.iter().filter(|r| r.key == *key) {
            out.push(format!("  \"{key}\" runs {}  {}:{}: {}\n", r.name, r.file, r.line, r.text));
        }
        // The registration's own line writes the key too; it is not an input. In code, a comment,
        // a definition or a call of that name is the word put to another use (`type handle struct`).
        let hits: Vec<&Site> = found[k].iter().filter(|s| !regs.iter().any(|r| r.file == s.file && r.line == s.line) && matches!(s.kind, "use" | "doc") && !field_only(&s.text, key)).collect();
        let nfiles = hits.iter().map(|s| &s.file).collect::<std::collections::BTreeSet<_>>().len();
        if hits.is_empty() {
            out.push(format!("    no test or input file writes `{key}`\n"));
            continue;
        }
        out.push(format!("    {nfiles} test and input files write `{key}`, by folder (file:lines):\n"));
        let mut by: std::collections::BTreeMap<(&str, &str), Vec<String>> = std::collections::BTreeMap::new();
        for s in &hits {
            let (dir, base) = s.file.rsplit_once('/').unwrap_or(("(root)", s.file.as_str()));
            by.entry((dir, base)).or_default().push(s.line.to_string());
        }
        let mut dir_rows: std::collections::BTreeMap<&str, Vec<String>> = std::collections::BTreeMap::new();
        for ((dir, base), ns) in by {
            dir_rows.entry(dir).or_default().push(format!("{base}:{}", ns.join(",")));
        }
        for (dir, rows) in dir_rows {
            out.push(format!("      {dir}/  {}\n", rows.join("  ")));
        }
    }
    out
}
