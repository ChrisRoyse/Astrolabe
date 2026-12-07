//! What a path says about a file: its folder, its stem, whether it is a test, and the role
//! it plays in a change. Counting only; no language is special-cased beyond naming habits.

pub fn dir(path: &str) -> &str {
    path.rfind('/').map(|i| &path[..i]).unwrap_or("")
}

pub fn base(path: &str) -> &str {
    path.rfind('/').map(|i| &path[i + 1..]).unwrap_or(path)
}

/// `(stem, extension)` of a file name; the extension is empty when there is none.
pub fn stem_ext(name: &str) -> (&str, &str) {
    match name.rfind('.') {
        Some(i) if i > 0 => (&name[..i], &name[i + 1..]),
        _ => (name, ""),
    }
}

/// The stem a test file's name is built around, when the name follows a test habit.
pub fn tested_stem(name: &str) -> Option<&str> {
    let (stem, _) = stem_ext(name);
    let s = stem
        .strip_prefix("test_")
        .or_else(|| stem.strip_suffix("_test"))
        .or_else(|| stem.strip_suffix(".test"))
        .or_else(|| stem.strip_suffix(".spec"))
        .or_else(|| stem.strip_suffix("_spec"))
        .or_else(|| stem.strip_suffix("Tests"))
        .or_else(|| stem.strip_suffix("Test"))?;
    (!s.is_empty()).then_some(s)
}

pub fn is_test(path: &str) -> bool {
    let lower = path.to_lowercase();
    tested_stem(base(path)).is_some() || lower.split('/').any(|c| matches!(c, "test" | "tests" | "testing" | "__tests__" | "spec" | "e2e" | "testdata"))
}

/// The names a test file for `name` would have under the common habits.
pub fn test_names(name: &str) -> Vec<String> {
    let (stem, ext) = stem_ext(name);
    let dot = if ext.is_empty() { String::new() } else { format!(".{ext}") };
    ["{}_test", "test_{}", "{}.test", "{}.spec", "{}_spec", "{}Test", "{}Tests"].iter().map(|f| format!("{}{dot}", f.replace("{}", stem))).collect()
}

/// The first two folders of a path, or `.` for a file at the root.
pub fn area(path: &str) -> String {
    let d = dir(path);
    if d.is_empty() {
        return ".".to_string();
    }
    d.split('/').take(2).collect::<Vec<_>>().join("/")
}

/// The role a file plays in a change: itself when it is changed often enough to stand alone,
/// otherwise its area, its extension and whether it is a test.
pub fn role(path: &str, own_commits: i64, alone_at: i64) -> String {
    if own_commits >= alone_at {
        return path.to_string();
    }
    let (_, ext) = stem_ext(base(path));
    let kind = if ext.is_empty() { base(path).to_string() } else { format!("*.{ext}") };
    let a = area(path);
    let deep = if dir(path).matches('/').count() >= 2 { "/**" } else { "" };
    let prefix = if a == "." { String::new() } else { format!("{a}{deep}/") };
    format!("{prefix}{kind}{}", if is_test(path) { " (tests)" } else { "" })
}

/// Words of a sentence or an identifier: split on case changes and non-letters, lowercased.
pub fn words(text: &str) -> Vec<String> {
    let mut out = Vec::new();
    let mut cur = String::new();
    let mut prev_lower = false;
    for c in text.chars() {
        if c.is_alphanumeric() {
            if c.is_uppercase() && prev_lower && !cur.is_empty() {
                out.push(std::mem::take(&mut cur));
            }
            prev_lower = c.is_lowercase() || c.is_ascii_digit();
            cur.extend(c.to_lowercase());
        } else {
            prev_lower = false;
            if !cur.is_empty() {
                out.push(std::mem::take(&mut cur));
            }
        }
    }
    if !cur.is_empty() {
        out.push(cur);
    }
    out
}

const STOP: &[&str] = &[
    "the", "and", "for", "with", "from", "that", "this", "into", "when", "not", "are", "was", "use", "using", "new", "add", "adds", "added", "fix", "fixes",
    "fixed", "update", "updated", "remove", "removed", "make", "more", "all", "can", "should", "does", "has", "have", "how", "why", "what", "where", "which",
    "its", "out", "now", "merge", "pull", "request", "branch", "change", "changes",
];

/// Words worth matching on: three letters or more and not a stop word.
pub fn content_words(text: &str) -> Vec<String> {
    let mut out: Vec<String> = Vec::new();
    for w in words(text) {
        if w.len() >= 3 && !STOP.contains(&w.as_str()) && !out.contains(&w) {
            out.push(w);
        }
    }
    out
}
