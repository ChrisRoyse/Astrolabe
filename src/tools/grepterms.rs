//! What an agent would grep, read as terms (#1185): names (`a|b|c`), a literal string or log
//! message, a definition pattern (`func (s *store) restore`, `def save`), or regular expression
//! syntax, of which only the identifiers are kept. No regular expression engine runs.

pub const KEYWORDS: &[&str] = &[
    "func", "def", "fn", "class", "struct", "impl", "pub", "async", "static", "const", "let", "var", "function", "interface", "type", "enum", "trait",
    "return", "self", "this", "mut", "void", "new", "private", "public", "protected", "export", "unsafe", "extern",
];
pub const DEFINES: &[&str] = &["func", "def", "fn", "class", "struct", "interface", "type", "trait", "impl", "function", "enum", "async"];

#[derive(Clone, PartialEq)]
pub struct Term {
    pub text: String,
    /// Only where it is defined is wanted (a definition pattern); other hits are still counted.
    pub define: bool,
    /// Other names the pattern put on the definition line (a receiver or owner type, as in
    /// `func (s *store) restore`): a definition counts only when its line holds each as a word.
    pub with: Vec<String>,
}

pub fn ident(c: char) -> bool {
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
            // Names written among words ("freeze() header from_maybe_shared") are searched for
            // each on its own too; a phrase of plain words (a log message) stays one phrase.
            if literal.contains(char::is_whitespace) {
                let raw: String = alt.iter().map(|(c, _)| *c).collect();
                for w in raw.split_whitespace().filter_map(code_word) {
                    let t = Term { text: w, define: false, with: vec![] };
                    if !out.contains(&t) {
                        out.push(t);
                    }
                }
            }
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

/// A whitespace-separated token that is written as code: called (`name(`), or holding `_`, `::`,
/// a dot between names, or a lower-to-upper case change; returned without call parentheses or
/// trailing punctuation.
fn code_word(tok: &str) -> Option<String> {
    let called = tok.contains('(');
    let w: String = tok.split('(').next().unwrap_or("").trim_matches(|c: char| !ident(c)).to_string();
    if w.chars().count() < 3 || !w.chars().next().is_some_and(ident) {
        return None;
    }
    let humps = w.chars().zip(w.chars().skip(1)).any(|(a, b)| a.is_lowercase() && b.is_uppercase());
    let dotted = w.contains('.') && w.split('.').all(|p| !p.is_empty() && p.chars().all(ident));
    (called || w.contains('_') || w.contains("::") || dotted || humps).then_some(w)
}
