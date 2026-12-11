//! Extents read from the text, for code the index has no symbol for (#1185): a definition it
//! did not record, and the block around a line outside any symbol.

use super::find::{strength, Group};
use super::grepterms::{ident, DEFINES};

/// The last line of a definition the index did not record, from the text: braces counted from
/// the definition line (a `{` on it or within the next eight lines), or, for a line ending in `:`,
/// the lines indented deeper than it.
pub fn body_end(lines: &[&str], start: i64) -> i64 {
    let at = (start - 1) as usize;
    let Some(first) = lines.get(at) else { return start };
    let indent = |l: &str| l.len() - l.trim_start().len();
    if first.trim_end().ends_with(':') {
        let base = indent(first);
        let mut end = start;
        for (i, l) in lines.iter().enumerate().skip(at + 1) {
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
    for (i, l) in lines.iter().enumerate().skip(at) {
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
        // The opening brace may follow a long signature or `where` clause; a `;` first means a
        // declaration with no body.
        if !opened && (i > at + 8 || l.trim_end().ends_with(';')) {
            return start;
        }
    }
    start
}

/// The block around line `n` (1-based): from the nearest line above indented less than it (the
/// line that opens the block) to the first line after it indented no deeper than that opener
/// (its close). A line at the left margin gives its paragraph instead (the non-blank lines
/// around it).
pub fn block(lines: &[&str], n: i64) -> (i64, i64) {
    let at = (n - 1) as usize;
    let Some(line) = lines.get(at) else { return (n, n) };
    let indent = |l: &str| l.len() - l.trim_start().len();
    let blank = |l: &str| l.trim().is_empty();
    let own = indent(line);
    if own == 0 {
        let mut s = at;
        while s > 0 && !blank(lines[s - 1]) {
            s -= 1;
        }
        let mut e = at;
        while e + 1 < lines.len() && !blank(lines[e + 1]) {
            e += 1;
        }
        return (s as i64 + 1, e as i64 + 1);
    }
    let Some(s) = (0..at).rev().find(|&i| !blank(lines[i]) && indent(lines[i]) < own) else { return (n, n) };
    let base = indent(lines[s]);
    let mut e = at;
    for (i, l) in lines.iter().enumerate().skip(at + 1) {
        if blank(l) {
            continue;
        }
        if indent(l) <= base {
            // A closing line (`}`, `]`, `)`, `end`, `|||`) belongs to the block; anything else starts the next.
            let t = l.trim_start();
            if t.starts_with(['}', ']', ')']) || t.starts_with("end") || t.starts_with("|||") {
                e = i;
            }
            break;
        }
        e = i;
    }
    (s as i64 + 1, e as i64 + 1)
}

/// The definition around line `n` that the index did not record (code inside a macro
/// invocation, say): walking out through the less-indented lines that open blocks, the first
/// whose first word, after modifiers, defines something (`fn`, `def`, `func`, `class`, ...) and
/// whose body reaches line `n`. Its first line, last line and name.
pub fn enclosing_def(lines: &[&str], n: i64) -> Option<(i64, i64, String)> {
    const MODS: &[&str] = &["pub", "async", "export", "static", "public", "private", "protected", "default", "abstract", "final", "override", "inline", "extern", "unsafe", "const"];
    let at = (n - 1) as usize;
    let indent = |l: &str| l.len() - l.trim_start().len();
    let mut cur = indent(lines.get(at)?);
    for i in (0..at).rev() {
        let l = lines[i];
        if l.trim().is_empty() || indent(l) >= cur {
            continue;
        }
        cur = indent(l);
        let mut words = l.split(|c: char| !ident(c)).filter(|w| !w.is_empty());
        let mut first = words.next().unwrap_or("");
        while MODS.contains(&first) {
            first = words.next().unwrap_or("");
        }
        if DEFINES.contains(&first) {
            let end = body_end(lines, i as i64 + 1);
            if end >= n {
                return Some((i as i64 + 1, end, words.next().unwrap_or(first).to_string()));
            }
        }
        if cur == 0 {
            break;
        }
    }
    None
}

/// A block read from the text (a doc comment above a definition, say) that overlaps another
/// group of the same file joins it: the indexed symbol's group when there is one, else the wider.
pub(super) fn merged(mut gs: Vec<Group>) -> Vec<Group> {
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

/// The outline of a definition from `start` to `end` (1-based): its first line, then each line
/// at the body's own indentation that is code (not blank, not a comment or an annotation): an
/// enum's constants, a class's fields and method signatures, a function's top-level statements;
/// and its closing line.
pub fn outline(lines: &[&str], start: i64, end: i64) -> Vec<i64> {
    let indent = |l: &str| l.len() - l.trim_start().len();
    let (s, e) = ((start - 1).max(0) as usize, (end as usize).min(lines.len()));
    let Some(first) = lines.get(s) else { return vec![] };
    let own = indent(first);
    let mut out = vec![start];
    let mut body: Option<usize> = None;
    for (i, l) in lines.iter().enumerate().take(e).skip(s + 1) {
        let t = l.trim_start();
        if t.is_empty() {
            continue;
        }
        let d = indent(l);
        if d <= own {
            if i + 1 == e {
                out.push(i as i64 + 1);
            }
            continue;
        }
        let level = *body.get_or_insert(d);
        let code = t.trim_end().trim_end_matches([';', ',']).len() > 1 && !["//", "/*", "*", "#", "@", "--", "\"\"\"", "'''"].iter().any(|p| t.starts_with(p));
        if d == level && code {
            out.push(i as i64 + 1);
        }
    }
    out
}

/// The last line of the statement that starts on line `n` (1-based): while its round and square
/// brackets are open, the statement goes on (a call written over several lines). Not past `end`.
pub fn statement(lines: &[&str], n: i64, end: i64) -> i64 {
    let mut depth = 0i64;
    for (i, l) in lines.iter().enumerate().skip((n - 1).max(0) as usize) {
        for c in l.chars() {
            match c {
                '(' | '[' => depth += 1,
                ')' | ']' => depth -= 1,
                _ => {}
            }
        }
        let at = i as i64 + 1;
        // A line that opens a block inside the brackets (`run(ctx, func() {`, `f(x => {`) ends the
        // statement shown: the block's lines are statements of their own, shown when they hit.
        // An object literal (`f({`, `, {`, `: {`) is data of the call and stays.
        let opens_block = l.trim_end().strip_suffix('{').is_some_and(|b| b.trim_end().ends_with([')', '>']));
        if depth <= 0 || at >= end || opens_block {
            return at;
        }
    }
    n
}
