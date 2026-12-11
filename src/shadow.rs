//! A name-matched call edge whose caller binds the callee's name itself is not a call to that
//! symbol. The base binds a call by name alone (`unique_name`) when one symbol in the repository
//! has that name, so a call to a local function or a parameter of the same name is drawn to it:
//! `let receive_response () = ...` inside an OCaml test, then `receive_response ()`, became a
//! caller of `Rpc.receive_response` in another library. Only edges no resolver backs are checked.
//! Cost: one read of each caller file the edges name, once per `neighbours` call.

use std::collections::HashMap;
use std::path::Path;

/// Keywords that bind the name after them, in the languages the base reads.
const BINDS: &[&str] = &["let", "val", "var", "const", "def", "fn", "func", "function", "local", "my", "our", "fun", "sub"];
/// Words that may sit between a binding keyword and the name.
const BETWEEN: &[&str] = &["rec", "mut", "async", "inline"];

pub struct Files<'a> {
    root: &'a Path,
    lines: HashMap<String, Option<Vec<String>>>,
}

impl<'a> Files<'a> {
    pub fn new(root: &'a Path) -> Self {
        Files { root, lines: HashMap::new() }
    }

    /// True when the caller (named `caller`, in `file` from line `start`) binds `name` before the
    /// call at line `at`: a local definition (`let name`, `def name`, `name :=`), or a parameter on
    /// its first line. A file that cannot be read shadows nothing.
    pub fn shadowed(&mut self, file: &str, start: i64, at: i64, caller: &str, name: &str) -> bool {
        if name.is_empty() || caller == name || at <= start {
            return false;
        }
        let root = self.root;
        let read = self.lines.entry(file.to_string()).or_insert_with(|| {
            std::fs::read(root.join(file)).ok().map(|b| String::from_utf8_lossy(&b).lines().map(str::to_string).collect())
        });
        let Some(lines) = read else {
            return false;
        };
        let (from, to) = ((start - 1).max(0) as usize, ((at - 1) as usize).min(lines.len()));
        (from..to).any(|i| binds(&lines[i], name, i == from))
    }
}

fn is_word(c: char) -> bool {
    c.is_alphanumeric() || c == '_' || c == '\''
}

/// Whole-word occurrences of `name` in `line` that bind it.
fn binds(line: &str, name: &str, header: bool) -> bool {
    let words: Vec<(usize, &str)> = word_spans(line);
    for (k, &(pos, w)) in words.iter().enumerate() {
        // A name inside a string binds nothing (Zig's `test "name" {` header).
        if w != name || line[..pos].matches('"').count() % 2 == 1 {
            continue;
        }
        let mut j = k;
        while j > 0 && BETWEEN.contains(&words[j - 1].1) {
            j -= 1;
        }
        if j > 0 && BINDS.contains(&words[j - 1].1) {
            return true;
        }
        let rest = line[pos + w.len()..].trim_start();
        if rest.starts_with(":=") {
            return true;
        }
        // A parameter: the name on the caller's own first line, not called there.
        if header && !rest.starts_with('(') {
            return true;
        }
    }
    false
}

fn word_spans(line: &str) -> Vec<(usize, &str)> {
    let mut out = Vec::new();
    let mut start = None;
    for (i, c) in line.char_indices() {
        match (is_word(c), start) {
            (true, None) => start = Some(i),
            (false, Some(s)) => {
                out.push((s, &line[s..i]));
                start = None;
            }
            _ => {}
        }
    }
    if let Some(s) = start {
        out.push((s, &line[s..]));
    }
    out
}
