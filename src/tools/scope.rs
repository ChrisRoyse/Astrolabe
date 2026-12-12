//! `locate`'s `in`: the part of the repository to search, written as an agent scopes a grep: a
//! file, a folder, or a glob (`*.go`, `server/**/*.go`, `{pingpong.c,imap.c}`), several separated
//! by spaces, any of them negated with a leading `!`. Matched by hand, as grep's glob matches: `*`
//! and `?` within one path part, `**` across parts, `{a,b}` alternatives. No regular expression.

/// The scope entries of `in`, each already normalised against the repository root.
pub struct Scope {
    keep: Vec<String>,
    drop: Vec<String>,
}

impl Scope {
    /// None when `in` is absent or names nothing.
    pub fn parse(text: Option<&str>, root: &std::path::Path) -> Option<Scope> {
        let root = root.to_string_lossy().replace('\\', "/").trim_end_matches('/').to_lowercase();
        let mut s = Scope { keep: Vec::new(), drop: Vec::new() };
        for raw in text?.split_whitespace() {
            let (neg, e) = match raw.strip_prefix('!') {
                Some(r) => (true, r),
                None => (false, raw),
            };
            let mut e = e.replace('\\', "/");
            // An absolute path inside the repository is written relative to it.
            if e.to_lowercase().starts_with(&root) {
                e = e[root.len()..].to_string();
            }
            let e = e.trim_start_matches("./").trim_start_matches('/').trim_end_matches('/').to_string();
            if e.is_empty() || e == "." {
                continue;
            }
            if neg { s.drop.push(e) } else { s.keep.push(e) }
        }
        (!s.keep.is_empty() || !s.drop.is_empty()).then_some(s)
    }

    /// The plain paths (no glob, not negated) that name no file or folder under `root`.
    pub fn missing(&self, root: &std::path::Path) -> Vec<&str> {
        self.keep.iter().filter(|e| !e.contains(['*', '?', '{', '[']) && !root.join(e.as_str()).exists()).map(String::as_str).collect()
    }

    /// Paths are one choice and globs another, both to be met, as grep's path and glob are:
    /// `src/node *.ts` is the TypeScript under src/node.
    pub fn holds(&self, file: &str) -> bool {
        let is_glob = |e: &&String| e.contains(['*', '?', '{', '[']);
        let paths: Vec<&String> = self.keep.iter().filter(|e| !is_glob(e)).collect();
        let globs: Vec<&String> = self.keep.iter().filter(is_glob).collect();
        (paths.is_empty() || paths.iter().any(|e| entry(e, file))) && (globs.is_empty() || globs.iter().any(|e| entry(e, file))) && !self.drop.iter().any(|e| entry(e, file))
    }
}

fn entry(e: &str, file: &str) -> bool {
    if !e.contains(['*', '?', '{', '[']) {
        return file == e || file.strip_prefix(e).is_some_and(|r| r.starts_with('/'));
    }
    braces(e).iter().any(|g| {
        if g.contains('/') {
            // `dir/**` also holds everything under dir; a folder glob holds the files below it.
            glob(g.as_bytes(), file.as_bytes()) || glob(format!("{g}/**").as_bytes(), file.as_bytes())
        } else {
            glob(g.as_bytes(), file.rsplit('/').next().unwrap_or(file).as_bytes()) || file.split('/').any(|part| glob(g.as_bytes(), part.as_bytes()))
        }
    })
}

/// Every alternative of the `{a,b}` groups, outermost first.
fn braces(g: &str) -> Vec<String> {
    let Some(open) = g.find('{') else { return vec![g.to_string()] };
    let mut depth = 0;
    let mut close = None;
    for (i, c) in g[open..].char_indices() {
        match c {
            '{' => depth += 1,
            '}' => {
                depth -= 1;
                if depth == 0 {
                    close = Some(open + i);
                    break;
                }
            }
            _ => {}
        }
    }
    let Some(close) = close else { return vec![g.to_string()] };
    let (head, inner, tail) = (&g[..open], &g[open + 1..close], &g[close + 1..]);
    let mut parts = Vec::new();
    let mut depth = 0;
    let mut start = 0;
    for (i, c) in inner.char_indices() {
        match c {
            '{' => depth += 1,
            '}' => depth -= 1,
            ',' if depth == 0 => {
                parts.push(&inner[start..i]);
                start = i + 1;
            }
            _ => {}
        }
    }
    parts.push(&inner[start..]);
    parts.iter().flat_map(|p| braces(&format!("{head}{p}{tail}"))).collect()
}

fn glob(p: &[u8], s: &[u8]) -> bool {
    match p.first() {
        None => s.is_empty(),
        Some(b'*') if p.get(1) == Some(&b'*') => {
            let rest = &p[2..];
            // `**/` may also stand for no folder at all.
            if rest.first() == Some(&b'/') && glob(&rest[1..], s) {
                return true;
            }
            (0..=s.len()).any(|i| glob(rest, &s[i..]))
        }
        Some(b'*') => {
            let rest = &p[1..];
            for i in 0..=s.len() {
                if glob(rest, &s[i..]) {
                    return true;
                }
                if s.get(i) == Some(&b'/') {
                    break;
                }
            }
            false
        }
        Some(b'?') => s.first().is_some_and(|c| *c != b'/') && glob(&p[1..], &s[1..]),
        // `[ch]`, `[a-z]`, `[!x]`: one character from (or, negated, outside) the set.
        Some(b'[') if p.iter().skip(2).any(|c| *c == b']') => {
            let close = 2 + p[2..].iter().position(|c| *c == b']').unwrap_or(0);
            let (neg, set) = match p[1] {
                b'!' | b'^' => (true, &p[2..close]),
                _ => (false, &p[1..close]),
            };
            let Some(&c) = s.first() else { return false };
            let mut hit = false;
            let mut i = 0;
            while i < set.len() {
                if i + 2 < set.len() && set[i + 1] == b'-' {
                    hit |= set[i] <= c && c <= set[i + 2];
                    i += 3;
                } else {
                    hit |= set[i] == c;
                    i += 1;
                }
            }
            hit != neg && c != b'/' && glob(&p[close + 1..], &s[1..])
        }
        Some(c) => s.first() == Some(c) && glob(&p[1..], &s[1..]),
    }
}

/// Text files git tracks (or sees as new and not ignored) under `root` that are not in `indexed`,
/// sorted. Empty when `root` is no git checkout. Binary and very large files are skipped later,
/// when read.
pub fn unindexed(root: &std::path::Path, indexed: &[String]) -> Vec<String> {
    let mut c = std::process::Command::new("git");
    c.arg("-C").arg(root).args(["ls-files", "-z", "--cached", "--others", "--exclude-standard"]);
    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;
        c.creation_flags(0x0800_0000); // CREATE_NO_WINDOW
    }
    let Ok(out) = c.output() else { return Vec::new() };
    if !out.status.success() {
        return Vec::new();
    }
    let have: std::collections::HashSet<&str> = indexed.iter().map(String::as_str).collect();
    let mut v: Vec<String> = String::from_utf8_lossy(&out.stdout).split('\0').filter(|f| !f.is_empty() && !have.contains(f)).map(str::to_string).collect();
    v.sort();
    v.dedup();
    v
}
