//! Reading source text without a parser: the identifiers in a span, which of them are called,
//! and a name split the way the base splits names for its full-text index.

use std::collections::{HashMap, HashSet};

/// Words that look like calls in C-family, Go, Rust, Python, Java and JavaScript but are not.
const NOT_CALLS: &[&str] = &[
    "if", "for", "while", "switch", "match", "return", "catch", "sizeof", "typeof", "func", "fn", "def", "function", "new", "delete", "and", "or",
    "not", "in", "is", "elif", "else", "assert", "print", "lambda", "yield", "await", "async", "go", "defer", "select", "case", "with", "except",
    "super", "this", "self", "make", "len", "cap", "append", "panic", "recover", "copy", "close", "int", "string", "bool", "byte", "rune",
    "float64", "float32", "int64", "int32", "uint", "uint64", "uint32", "str", "list", "dict", "set", "tuple", "range", "Some", "Ok", "Err",
    "None", "vec", "format", "println", "print!", "write", "writeln", "throw", "try", "do", "loop", "unsafe", "impl", "where", "type", "struct",
    "class", "interface", "enum", "macro_rules", "map", "true", "false", "null", "nil", "void", "auto", "var", "let", "const", "static",
];

fn ident_start(b: u8) -> bool {
    b.is_ascii_alphabetic() || b == b'_' || b >= 0x80
}

fn ident_char(b: u8) -> bool {
    ident_start(b) || b.is_ascii_digit()
}

/// Every identifier in `text`, with whether it is followed by `(` (optionally after `!`, generic
/// arguments in `<..>` or `[..]` on the same line, or spaces), and the 1-based line of its first
/// call. Comments and strings are not skipped: a name in a comment counts as present, which keeps
/// an edge rather than dropping it.
pub struct Idents {
    pub all: HashSet<String>,
    pub called: HashMap<String, i64>,
}

pub fn idents(text: &[u8], first_line: i64) -> Idents {
    let mut all = HashSet::new();
    let mut called = HashMap::new();
    let mut line = first_line;
    let mut i = 0;
    while i < text.len() {
        let b = text[i];
        if b == b'\n' {
            line += 1;
            i += 1;
            continue;
        }
        if !ident_start(b) || (i > 0 && ident_char(text[i - 1])) {
            i += 1;
            continue;
        }
        let s = i;
        while i < text.len() && ident_char(text[i]) {
            i += 1;
        }
        let Ok(word) = std::str::from_utf8(&text[s..i]) else { continue };
        if word.len() < 2 && !word.starts_with('_') && word.chars().all(|c| c.is_ascii_lowercase()) {
            all.insert(word.to_string());
            continue;
        }
        let mut j = i;
        if j < text.len() && text[j] == b'!' {
            j += 1;
        }
        // Generic arguments on the same line: `Foo<T>(` or `Foo[T](`.
        if j < text.len() && (text[j] == b'<' || text[j] == b'[') {
            let (open, shut) = if text[j] == b'<' { (b'<', b'>') } else { (b'[', b']') };
            let mut depth = 0;
            let mut k = j;
            while k < text.len() && text[k] != b'\n' {
                if text[k] == open {
                    depth += 1;
                } else if text[k] == shut {
                    depth -= 1;
                    if depth == 0 {
                        break;
                    }
                }
                k += 1;
            }
            if depth == 0 && k < text.len() && text[k] == shut {
                j = k + 1;
            }
        }
        while j < text.len() && (text[j] == b' ' || text[j] == b'\t') {
            j += 1;
        }
        if j < text.len() && text[j] == b'(' && !NOT_CALLS.contains(&word) {
            called.entry(word.to_string()).or_insert(line);
        }
        all.insert(word.to_string());
    }
    Idents { all, called }
}

/// The lines `start..=end` (1-based) of `bytes`, given the offsets of each line's first byte.
pub fn span<'a>(bytes: &'a [u8], offsets: &[usize], start: i64, end: i64) -> &'a [u8] {
    if start < 1 || offsets.is_empty() {
        return &[];
    }
    let s = (start as usize - 1).min(offsets.len() - 1);
    let e = (end.max(start) as usize).min(offsets.len());
    let from = offsets[s];
    let to = if e < offsets.len() { offsets[e] } else { bytes.len() };
    &bytes[from..to.max(from)]
}

pub fn line_offsets(bytes: &[u8]) -> Vec<usize> {
    let mut v = vec![0];
    v.extend(bytes.iter().enumerate().filter(|(_, b)| **b == b'\n').map(|(i, _)| i + 1));
    v
}

/// The name as the base writes it into its full-text index: the name, then its camel-case and
/// acronym parts (`handleHTTPRequest` -> `handleHTTPRequest handle HTTP Request`; no split after a
/// digit). Read back from the base's index for gin's 2,680 names: the same tokens for 2,678 of
/// them (611 of which the base holds twice); 2 differ (`%2F` in route paths).
/// Used only for symbols a patch adds: a symbol that keeps its id keeps the row the base wrote.
pub fn camel_split(name: &str) -> String {
    let cs: Vec<char> = name.chars().collect();
    let mut parts: Vec<String> = Vec::new();
    let mut cur = String::new();
    for (i, &c) in cs.iter().enumerate() {
        if !c.is_alphanumeric() {
            if !cur.is_empty() {
                parts.push(std::mem::take(&mut cur));
            }
            continue;
        }
        let prev = if i > 0 { Some(cs[i - 1]) } else { None };
        let next = cs.get(i + 1).copied();
        let boundary = match prev {
            Some(p) if c.is_uppercase() && p.is_lowercase() => true,
            Some(p) if c.is_uppercase() && p.is_uppercase() && next.is_some_and(|n| n.is_lowercase()) => true,
            _ => false,
        };
        if boundary && !cur.is_empty() {
            parts.push(std::mem::take(&mut cur));
        }
        cur.push(c);
    }
    if !cur.is_empty() {
        parts.push(cur);
    }
    if parts.len() <= 1 {
        return name.to_string();
    }
    format!("{name} {}", parts.join(" "))
}
