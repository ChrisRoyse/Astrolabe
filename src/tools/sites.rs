//! Every line that writes a changed atom's name, for `impact`: the places an edit reaches, not
//! only the call edges the index recorded (#1185 m1: ten of eleven sealed impact sessions called
//! `impact`, then spent 126 more calls finding these by hand; the packet named 67 of the 196 places
//! their correct answers listed, because a caller carried one call line however many it makes,
//! calls the index did not link were left out, and doc examples were not looked at).
//!
//! Files are read from disk now, as `locate` reads them: the indexed ones and the others git knows.

use super::grepterms::ident;
use crate::base::adapter::Project;
use crate::fail::{sql, Res};
use rusqlite::params;
use std::collections::BTreeMap;

/// Files larger than this are not read (generated or vendored data), as in `locate`.
const MAX_FILE: u64 = 4 << 20;

/// Prose, markup, data and configuration: a line in one is not code that calls anything, whatever
/// it looks like (exposed's generated API pages are HTML the base parses).
pub(super) const PROSE: &[&str] = &["md", "mdx", "markdown", "rst", "txt", "adoc", "asciidoc", "html", "htm", "xml", "svg", "json", "yaml", "yml", "toml", "ini", "cfg", "lock", "csv"];

/// Lines that bring a name in or pass it on, read as imports: Rust `pub use` and `mod`, TS/JS
/// `export { .. }` and `export * from`.
const REEXPORT: &[&str] = &["pub use ", "pub(crate) use ", "pub(super) use ", "mod ", "pub mod ", "pub(crate) mod ", "export {", "export * ", "export type {"];

pub struct Site {
    pub file: String,
    pub line: i64,
    /// As `locate` names it: call, member, write, use, comment, import, definition; `doc` in a
    /// prose file or one the base did not parse; `qualifier` where the name only leads a path
    /// (`tokenize.TokenError`: a module, namespace or object of that name, not a call of it).
    pub kind: &'static str,
    pub text: String,
}

impl Site {
    pub fn is_code(&self) -> bool {
        matches!(self.kind, "call" | "member" | "write" | "use")
    }
}

/// The files to read, each with whether the base parsed it: every indexed file, then those git
/// knows that the base did not index. A line in one the base did not parse (generated HTML, data,
/// a language it does not read) is given by number with the docs, not as code (#1185: exposed's
/// generated API pages turned a 2k packet into 680k tokens).
pub fn files(p: &Project) -> Res<Vec<(String, bool)>> {
    let mut st = p.con.prepare_cached("select file_path from nodes where project = ?1 and label = 'File' order by file_path").map_err(|e| sql("list files", e))?;
    let indexed: Vec<String> = st.query_map([&p.name], |r| r.get::<_, String>(0)).map_err(|e| sql("list files", e))?.filter_map(Result::ok).collect();
    let extra = super::scope::unindexed(&p.root, &indexed);
    Ok(indexed.into_iter().map(|f| (f, true)).chain(extra.into_iter().map(|f| (f, false))).collect())
}

/// For each name, each line of `files` that writes it as a whole word, with what kind of
/// occurrence it is. Each file is read once for all the names.
pub fn of(p: &Project, files: &[(String, bool)], names: &[&str]) -> Vec<Vec<Site>> {
    let mut out: Vec<Vec<Site>> = names.iter().map(|_| Vec::new()).collect();
    for (f, parsed) in files {
        let path = p.root.join(f);
        if std::fs::metadata(&path).map(|m| m.len() > MAX_FILE).unwrap_or(true) {
            continue;
        }
        let Ok(bytes) = std::fs::read(&path) else { continue };
        if bytes.iter().take(8000).any(|b| *b == 0) {
            continue;
        }
        let body = String::from_utf8_lossy(&bytes);
        let prose = !parsed || f.rsplit_once('.').is_some_and(|(_, ext)| PROSE.contains(&ext.to_ascii_lowercase().as_str()));
        for (k, name) in names.iter().enumerate() {
            if !body.contains(name) {
                continue;
            }
            let all: Vec<&str> = body.lines().collect();
            for (i, line) in all.iter().enumerate() {
                let ats = words_at(line, name);
                if ats.is_empty() {
                    continue;
                }
                let n = i as i64 + 1;
                let t = line.trim_start();
                let kind = if prose {
                    "doc"
                } else if REEXPORT.iter().any(|r| t.starts_with(r)) {
                    "import"
                } else {
                    // The strongest reading of the name's places on the line.
                    ats.iter().map(|&at| kind_at(line, at, name, n)).max_by_key(|k| rank(k)).unwrap_or("use")
                };
                let text = if kind == "call" { statement_text(&all, n).unwrap_or_default() } else { line.split_whitespace().collect::<Vec<_>>().join(" ") };
                // A minified line carries no reading past its start; its length is said, as in `locate`.
                let text = if text.len() > 2000 { format!("{} … ({} characters on this line)", text.chars().take(300).collect::<String>(), text.len()) } else { text };
                out[k].push(Site { file: f.clone(), line: n, kind, text });
            }
        }
    }
    out
}

/// The statement that starts on line `n`, its lines joined: a call written over several lines
/// is read whole (its arguments are what a change of signature edits).
pub fn statement_text(lines: &[&str], n: i64) -> Option<String> {
    let first = lines.get((n - 1).max(0) as usize)?;
    // As `extent::statement`, and a line that opens any block (a closure's `|x| {`) ends it too:
    // the block's body is its own statements.
    let mut end = super::extent::statement(lines, n, n + 40);
    if let Some(k) = (n..end).find(|k| lines.get((k - 1) as usize).is_some_and(|l| l.trim_end().ends_with('{'))) {
        end = k;
    }
    // A method chain goes on where the next line starts with `.` (`let v = arg` / `.get_names()`).
    while end < n + 40 && !lines.get((end - 1) as usize).is_some_and(|l| l.trim_end().ends_with('{')) {
        let Some(next) = lines.get(end as usize) else { break };
        let t = next.trim_start();
        if !(t.starts_with('.') || t.starts_with("?.")) || t.starts_with("..") {
            break;
        }
        end = super::extent::statement(lines, end + 1, n + 40);
    }
    let text = (n..=end).filter_map(|k| lines.get((k - 1) as usize)).map(|l| l.trim()).collect::<Vec<_>>().join(" ");
    let text = text.split_whitespace().collect::<Vec<_>>().join(" ");
    Some(if text.is_empty() { first.trim().to_string() } else { text })
}

/// Each place `name` stands in `line` as a whole word.
fn words_at(line: &str, name: &str) -> Vec<usize> {
    line.match_indices(name)
        .map(|(i, _)| i)
        .filter(|&i| {
            let before = line[..i].chars().next_back();
            let after = line[i + name.len()..].chars().next();
            !before.is_some_and(ident) && !after.is_some_and(ident)
        })
        .collect()
}

/// `locate`'s kind, or `qualifier` where a path goes on past the name (`name.x`, `name::x`).
fn kind_at(line: &str, at: usize, name: &str, n: i64) -> &'static str {
    let kind = super::find::kind_of(line, at, name, None, n);
    let after = &line[at + name.len()..];
    let leads = (after.starts_with('.') && !after.starts_with("..")) || after.starts_with("::");
    if leads && matches!(kind, "use" | "member") {
        "qualifier"
    } else {
        kind
    }
}

fn rank(kind: &str) -> u8 {
    match kind {
        "definition" => 7,
        "call" => 6,
        "write" => 5,
        "member" => 4,
        "use" => 3,
        "import" => 2,
        "comment" => 1,
        _ => 0,
    }
}

/// The lines of an atom's span: (start, end), a file node standing for the whole file.
pub fn span(p: &Project, id: i64) -> Res<Option<(String, i64, i64)>> {
    let mut st = p.con.prepare_cached("select file_path, start_line, end_line, label from nodes where id = ?1").map_err(|e| sql("atom span", e))?;
    let row = st
        .query_map(params![id], |r| Ok((r.get::<_, String>(0)?, r.get::<_, i64>(1)?, r.get::<_, i64>(2)?, r.get::<_, String>(3)?)))
        .map_err(|e| sql("atom span", e))?
        .filter_map(Result::ok)
        .next();
    Ok(row.map(|(f, s, e, label)| if label == "File" || s <= 0 { (f, 1, i64::MAX) } else { (f, s, e.max(s)) }))
}

/// Lines written as `  12,40,77: text`, lines that read the same once with all their numbers, in
/// line order of their first number.
pub fn grouped<'a>(sites: impl Iterator<Item = &'a Site>, indent: &str) -> String {
    let mut rows: Vec<(Vec<i64>, &str)> = Vec::new();
    for s in sites {
        match rows.iter_mut().find(|r| r.1 == s.text) {
            Some(r) => r.0.push(s.line),
            None => rows.push((vec![s.line], &s.text)),
        }
    }
    rows.sort_by_key(|r| r.0[0]);
    let mut out = String::new();
    for (ns, t) in rows {
        let ns: Vec<String> = ns.iter().map(|n| n.to_string()).collect();
        out.push_str(&format!("{indent}{}: {t}\n", ns.join(",")));
    }
    out
}

/// Line numbers only, by file: `  path:3,17,40`.
pub fn numbers<'a>(sites: impl Iterator<Item = &'a Site>, indent: &str) -> String {
    let mut by: BTreeMap<&str, Vec<String>> = BTreeMap::new();
    for s in sites {
        by.entry(s.file.as_str()).or_default().push(s.line.to_string());
    }
    by.iter().map(|(f, ns)| format!("{indent}{f}:{}\n", ns.join(","))).collect()
}
