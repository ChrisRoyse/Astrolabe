//! Extents read from the text, for code the index has no symbol for (#1185): a definition it
//! did not record, and the block around a line outside any symbol.

use super::find::MAX_BODY;

/// The last line of a definition the index did not record, from the text: braces counted from
/// the definition line (a `{` on it or within the next two lines), or, for a line ending in `:`,
/// the lines indented deeper than it.
pub fn body_end(lines: &[&str], start: i64) -> i64 {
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

/// The block around line `n` (1-based): from the nearest line above indented less than it (the
/// line that opens the block) to the first line after it indented no deeper than that opener
/// (its close). A line at the left margin gives its paragraph instead (the non-blank lines
/// around it). At most MAX_BODY lines.
pub fn block(lines: &[&str], n: i64) -> (i64, i64) {
    let at = (n - 1) as usize;
    let Some(line) = lines.get(at) else { return (n, n) };
    let indent = |l: &str| l.len() - l.trim_start().len();
    let blank = |l: &str| l.trim().is_empty();
    let own = indent(line);
    if own == 0 {
        let mut s = at;
        while s > 0 && !blank(lines[s - 1]) && at - s < 15 {
            s -= 1;
        }
        let mut e = at;
        while e + 1 < lines.len() && !blank(lines[e + 1]) && e - at < 30 {
            e += 1;
        }
        return (s as i64 + 1, e as i64 + 1);
    }
    let Some(s) = (0..at).rev().take(MAX_BODY as usize).find(|&i| !blank(lines[i]) && indent(lines[i]) < own) else { return (n, n) };
    let base = indent(lines[s]);
    let mut e = at;
    for (i, l) in lines.iter().enumerate().skip(at + 1).take(MAX_BODY as usize) {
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
    (s as i64 + 1, (e as i64 + 1).min(s as i64 + MAX_BODY))
}
