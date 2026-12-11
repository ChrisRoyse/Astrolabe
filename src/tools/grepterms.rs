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
    /// Further pieces that must follow `text` on the same line, in this order: what a pattern
    /// such as `assertEquals\(.*Object expected` asks between its gaps.
    pub after: Vec<String>,
}

impl Term {
    pub fn plain(text: String) -> Term {
        Term { text, define: false, with: vec![], after: vec![] }
    }

    /// Where the term starts on the line, when the whole of it is there.
    pub fn find_in(&self, line: &str) -> Option<usize> {
        let mut from = 0;
        while let Some(i) = line[from..].find(self.text.as_str()) {
            let at = from + i;
            let mut end = at + self.text.len();
            if self.after.iter().all(|piece| match line[end..].find(piece.as_str()) {
                Some(j) => {
                    end += j + piece.len();
                    true
                }
                None => false,
            }) {
                return Some(at);
            }
            from = at + self.text.chars().next().map_or(1, char::len_utf8);
        }
        None
    }

    /// The term as the answer names it: its pieces joined by `…`.
    pub fn shown(&self) -> String {
        std::iter::once(self.text.as_str()).chain(self.after.iter().map(String::as_str)).collect::<Vec<_>>().join("…")
    }
}

/// The literal pieces of one alternative, cut where pattern syntax stands: `.`, `*`, `+`, `?`,
/// a class (`[...]`, `\w`), a count (`{2,3}`), anchors. A character made optional by `?`, `*` or a
/// count is left out. Pieces with no letter or digit are dropped.
fn pieces(alt: &[(char, bool)]) -> Vec<String> {
    let mut out: Vec<String> = Vec::new();
    let mut cur = String::new();
    let mut i = 0;
    let cut = |cur: &mut String, out: &mut Vec<String>| {
        let t = cur.trim().to_string();
        if t.chars().any(char::is_alphanumeric) {
            out.push(t);
        }
        cur.clear();
    };
    while i < alt.len() {
        let (c, esc) = alt[i];
        if esc {
            cur.push(c);
        } else {
            match c {
                '(' | ')' => {}
                '?' | '*' => {
                    cur.pop();
                    cut(&mut cur, &mut out);
                }
                '{' => {
                    cur.pop();
                    cut(&mut cur, &mut out);
                    while i < alt.len() && alt[i] != ('}', false) {
                        i += 1;
                    }
                }
                '[' => {
                    cut(&mut cur, &mut out);
                    while i < alt.len() && alt[i] != (']', false) {
                        i += 1;
                    }
                }
                '.' | '+' | '^' | '$' | ']' | '}' => cut(&mut cur, &mut out),
                ' ' if alt.get(i + 1).is_some_and(|n| !n.1 && "*+?".contains(n.0)) => cut(&mut cur, &mut out),
                _ => cur.push(c),
            }
        }
        i += 1;
    }
    cut(&mut cur, &mut out);
    out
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
    terms_with(text, true)
}

/// `quoted_whole`: a text holding a quote is one literal. Without it its words are searched too.
fn terms_with(text: &str, quoted_whole: bool) -> Vec<Term> {
    // Characters with whether a backslash escaped them; `\s`, `\w`, `\d`, `\b` stand for a class (a gap).
    let mut cs: Vec<(char, bool)> = Vec::new();
    let mut it = text.chars().peekable();
    let mut regex = false;
    while let Some(c) = it.next() {
        if c == '\\' {
            match it.next() {
                Some(n) if n.is_ascii_alphanumeric() => {
                    regex = true;
                    cs.push(('.', false));
                }
                Some(n) => cs.push((n, true)),
                None => {}
            }
        } else {
            cs.push((c, false));
        }
    }
    // Basic grep syntax (`a\|b`, `\(x\)`): there the escaped `|`, `(` and `)` are the operators and
    // the bare ones are literal characters.
    if cs.iter().any(|&(c, esc)| esc && c == '|') {
        for x in cs.iter_mut().filter(|x| "|()".contains(x.0)) {
            x.1 = !x.1;
        }
    }
    let mut out: Vec<Term> = Vec::new();
    for alt in alternatives(&cs) {
        let meta = regex || alt.iter().any(|(c, esc)| !esc && ".*+?[]^${}".contains(*c));
        let lead: String = alt.iter().map(|(c, _)| *c).skip_while(|c| c.is_whitespace()).take_while(|c| ident(*c)).collect();
        if meta && alt.iter().any(|(c, _)| c.is_whitespace()) && !DEFINES.contains(&lead.as_str()) {
            // Names listed with spaces (`chunk.moduleIds styles.get`): each name is also its own
            // pattern, read as grep reads it, beside the whole text.
            let raw: String = alt.iter().map(|(c, _)| *c).collect();
            for w in raw.split_whitespace().filter(|w| code_word(w).as_deref() == Some(*w)) {
                for t in terms(w) {
                    if !out.contains(&t) {
                        out.push(t);
                    }
                }
            }
        }
        // Only brackets that pair up are grouping; an unmatched one (`assertTrue(boolean x`) is a
        // character of the text, as grep's basic syntax reads it.
        let mut paired = vec![false; alt.len()];
        let mut open = Vec::new();
        for (i, (c, _)) in alt.iter().enumerate().filter(|(_, (_, esc))| !esc) {
            match c {
                '(' => open.push(i),
                ')' => {
                    if let Some(o) = open.pop() {
                        paired[o] = true;
                        paired[i] = true;
                    }
                }
                _ => {}
            }
        }
        let literal: String = alt.iter().enumerate().filter(|(i, (_, esc))| *esc || !paired[*i]).map(|(_, (c, _))| *c).collect();
        let literal = literal.trim().to_string();
        let words: Vec<String> = literal.split(|c: char| !ident(c)).filter(|w| w.chars().count() >= 3 && !KEYWORDS.contains(w)).map(String::from).collect();
        let first = literal.split(|c: char| !ident(c)).find(|w| !w.is_empty()).unwrap_or("");
        let t = if DEFINES.contains(&first) {
            // The name defined, read from the syntax, at any length (`enum OS`); else the last word.
            // Read from the text with its brackets: `func (wg *watcherGroup) choose` names
            // `choose`, which the literal (brackets taken as grouping) would lose.
            let raw: String = alt.iter().map(|(c, _)| *c).collect();
            let name = defined_name(&raw).or_else(|| defined_name(&literal)).or_else(|| words.last().cloned());
            name.map(|n| Term { with: words.iter().filter(|w| **w != n).cloned().collect(), text: n, define: true, after: vec![] })
        } else if !meta && literal.chars().count() >= 2 {
            // Names written among words ("freeze() header from_maybe_shared") are searched for
            // each on its own too; a phrase of plain words (a log message) stays one phrase.
            // A code fragment (`void f(Object a, Object b`: a comma, `;`, `=`, a quote, or brackets
            // holding something) is one literal, as grep reads it; only words are split. A quote:
            // `test "indexToPosition"` asks for that line, not every line naming the word.
            let fragment = literal.contains([',', ';', '=']) || (quoted_whole && literal.contains('"')) || literal.split('(').skip(1).any(|r| !r.starts_with(')'));
            if literal.contains(char::is_whitespace) && !fragment {
                let raw: String = alt.iter().map(|(c, _)| *c).collect();
                for w in raw.split_whitespace().filter_map(code_word) {
                    let t = Term::plain(w);
                    if !out.contains(&t) {
                        out.push(t);
                    }
                }
            }
            Some(Term::plain(literal))
        } else if let Some((first, rest)) = pieces(&alt).split_first().filter(|(f, _)| f.chars().count() >= 3) {
            // Pattern syntax between literal pieces: a line holding the pieces in order.
            Some(Term { text: first.clone(), define: false, with: vec![], after: rest.to_vec() })
        } else {
            for w in words {
                let t = Term::plain(w);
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
    out
}

/// A text that lists names (some written as code, so `terms` split it) may also hold names spelled
/// as plain words (`maxdownload`): each such word that the index holds as a symbol name is a term
/// too. Whether a word is a name is read from the index, not from its spelling.
/// With `nothing_found`, a phrase that occurs nowhere is a list of names only when every word in it
/// is a name the index holds (`Lock Unlock`); prose (`extension is strongly discouraged`) is not.
pub fn named_words(p: &crate::base::adapter::Project, text: &str, out: &mut Vec<Term>, nothing_found: bool) {
    // A quoted text found nowhere: the names written in it are searched, each on its own.
    if nothing_found {
        for t in terms_with(text, false) {
            if !out.contains(&t) {
                out.push(t);
            }
        }
    }
    let Some(phrase) = out.iter().position(|t| t.text == text.trim()) else { return };
    if out.len() < 2 && !nothing_found {
        return;
    }
    // Keywords and primitive types are syntax, not names, though a parser may leave a node so named.
    const SYNTAX: &[&str] = &[
        "int", "char", "bool", "boolean", "float", "double", "long", "short", "unsigned", "signed", "byte", "string", "str", "uint", "usize",
        "isize", "u8", "u16", "u32", "u64", "i8", "i16", "i32", "i64", "f32", "f64", "size_t", "object", "any", "null", "nil", "none", "true",
        "false", "if", "else", "for", "while", "do", "in", "of", "is", "not", "and", "or", "with", "as", "from", "import", "package", "case",
        "switch", "break", "continue", "default", "try", "catch", "throw", "throws", "final", "inline", "override", "abstract", "yield", "await",
    ];
    let Ok(mut st) = p.con.prepare_cached("select 1 from nodes where project = ?1 and name = ?2 and file_path not like '<%' limit 1") else { return };
    let mut name = |w: &str| w.chars().all(ident) && !KEYWORDS.contains(&w) && !SYNTAX.contains(&w.to_ascii_lowercase().as_str()) && st.exists(rusqlite::params![&p.name, w]).unwrap_or(false);
    if out.len() < 2 && !text.split_whitespace().all(&mut name) {
        return;
    }
    let mut add = Vec::new();
    for w in text.split_whitespace() {
        let known = out.iter().chain(&add).any(|t: &Term| t.text == w);
        if known || w.chars().count() < 3 {
            continue;
        }
        if name(w) {
            add.push(Term::plain(w.to_string()));
        }
    }
    out.splice(phrase..phrase, add);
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
    // A kebab-case name (`cluster-announce-hostname`, `--dry-run`): config keys, flags, CSS names.
    let kebab = w.split('-').count() > 1 && w.split('-').all(|p| !p.is_empty() && p.chars().all(ident));
    // An all-capitals word (`VSETATTR`, `EEXIST`): a command, constant or macro name.
    let caps = w.chars().filter(|c| c.is_alphabetic()).count() >= 3 && w.chars().all(|c| c.is_ascii_uppercase() || c.is_ascii_digit());
    (called || w.contains('_') || w.contains("::") || dotted || humps || kebab || caps).then_some(w)
}

/// `text` with `name` replaced where it stands outside double quotes: a name inside a string is
/// text as written (`@"textDocument/codeAction"`), not a pattern to respell.
pub fn replace_unquoted(text: &str, name: &str, with: &str) -> String {
    let mut out = String::new();
    for (i, part) in text.split('"').enumerate() {
        if i > 0 {
            out.push('"');
        }
        out.push_str(&if i % 2 == 0 { part.replace(name, with) } else { part.to_string() });
    }
    out
}

/// The spellings of `name` that differ from it only in ASCII case, as whole words, in the files
/// (read from disk now), most frequent first.
pub fn case_variants<'a>(p: &crate::base::adapter::Project, files: impl Iterator<Item = &'a String>, name: &str) -> Vec<String> {
    let low = name.to_ascii_lowercase();
    let mut seen: std::collections::BTreeMap<String, usize> = std::collections::BTreeMap::new();
    for f in files {
        let Ok(bytes) = std::fs::read(p.root.join(f)) else { continue };
        if bytes.len() > 4 << 20 || bytes.iter().take(8000).any(|b| *b == 0) {
            continue;
        }
        let body = String::from_utf8_lossy(&bytes);
        let folded = body.to_ascii_lowercase();
        let mut from = 0;
        while let Some(i) = folded[from..].find(&low) {
            let at = from + i;
            let end = at + low.len();
            let word = &body[at..end];
            let whole = body[..at].chars().last().is_none_or(|c| !ident(c)) && body[end..].chars().next().is_none_or(|c| !ident(c));
            if whole && word != name {
                *seen.entry(word.to_string()).or_insert(0) += 1;
            }
            from = end;
        }
    }
    let mut v: Vec<(String, usize)> = seen.into_iter().collect();
    v.sort_by_key(|(w, n)| (std::cmp::Reverse(*n), w.clone()));
    v.into_iter().take(3).map(|(w, _)| w).collect()
}

/// The name a definition line defines, from its syntax: the word after the definition keyword
/// (after modifiers), past a Go receiver `(s *T)`; for `impl X for Y` the type after `for`.
/// None when the line does not open with a definition keyword.
pub fn defined_name(line: &str) -> Option<String> {
    const MODS: &[&str] = &["pub", "export", "static", "public", "private", "protected", "default", "abstract", "final", "override", "inline", "extern", "unsafe", "const", "internal", "open", "sealed", "data"];
    let mut rest = line.trim_start();
    // `pub(crate)` and annotations before the keyword
    loop {
        let w: String = rest.chars().take_while(|c| ident(*c)).collect();
        if MODS.contains(&w.as_str()) {
            rest = rest[w.len()..].trim_start();
            if rest.starts_with('(') {
                rest = rest[rest.find(')').map(|i| i + 1).unwrap_or(rest.len())..].trim_start();
            }
            continue;
        }
        if rest.starts_with('@') {
            let w: String = rest[1..].chars().take_while(|c| ident(*c) || *c == '.').collect();
            rest = rest[1 + w.len()..].trim_start();
            if rest.starts_with('(') {
                rest = rest[rest.find(')').map(|i| i + 1).unwrap_or(rest.len())..].trim_start();
            }
            continue;
        }
        break;
    }
    let mut kw: String = rest.chars().take_while(|c| ident(*c)).collect();
    if !DEFINES.contains(&kw.as_str()) {
        return None;
    }
    rest = rest[kw.len()..].trim_start();
    // `async fn`, `async def`: the keyword is the second word
    let next: String = rest.chars().take_while(|c| ident(*c)).collect();
    if kw == "async" && DEFINES.contains(&next.as_str()) {
        kw = next.clone();
        rest = rest[next.len()..].trim_start();
    }
    if kw == "func" && rest.starts_with('(') {
        rest = rest[rest.find(')').map(|i| i + 1).unwrap_or(rest.len())..].trim_start();
    }
    if kw == "impl" {
        if rest.starts_with('<') {
            rest = rest[rest.find('>').map(|i| i + 1).unwrap_or(rest.len())..].trim_start();
        }
        if let Some(i) = rest.find(" for ") {
            rest = rest[i + 5..].trim_start();
        }
    }
    let name: String = rest.chars().take_while(|c| ident(*c)).collect();
    (!name.is_empty()).then_some(name)
}
