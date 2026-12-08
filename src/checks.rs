//! Reading the checks a team runs: tests, compilers, linters, type checkers, format checks.
//! `kind_of` names what a command checks, `findings` reads what its output reports
//! (file, line, what), and `ci_commands` lists the checks the repository's CI files run.
//! Nothing is inferred: a line of output either has one of the known shapes or is not read.

use std::path::Path;

pub struct Finding {
    pub file: String,
    pub line: i64,
    pub what: String,
}

impl Finding {
    /// What identifies the same finding in a later run: the file and the message, not the line
    /// (lines move when code above them changes).
    pub fn key(&self) -> String {
        format!("{}|{}", self.file, self.what)
    }
}

const KINDS: &[(&str, &[&str])] = &[
    ("format", &["black --check", "ruff format --check", "cargo fmt --check", "cargo fmt -- --check", "prettier --check", "prettier -c", "gofmt -l", "rustfmt --check", "clang-format --dry-run"]),
    ("lint", &["ruff check", "ruff", "flake8", "pylint", "eslint", "cargo clippy", "golangci-lint", "go vet", "shellcheck", "rubocop", "clang-tidy", "npm run lint", "pnpm lint", "yarn lint", "make lint"]),
    ("types", &["mypy", "pyright", "tsc", "pytype", "cargo check", "npm run typecheck", "pnpm typecheck"]),
    ("test", &["pytest", "py.test", "unittest", "cargo test", "cargo nextest", "go test", "npm test", "npm run test", "pnpm test", "yarn test", "jest", "vitest", "mocha", "tox", "ctest", "dotnet test", "mvn test", "mvn verify", "gradle test", "gradlew test", "rspec", "phpunit", "make test", "make check", "bin/test"]),
    ("build", &["cargo build", "go build", "make", "cmake --build", "mvn compile", "mvn package", "gradle build", "gradlew build", "npm run build", "pnpm build", "yarn build", "gcc", "g++", "clang", "clang++", "javac", "dotnet build", "build"]),
];

/// The check a command line starts, once what stands before the tool is set aside: variable
/// assignments, `sudo`/`time`/`npx`, `uv run` and the like, and an interpreter with `-m`.
fn head(segment: &str) -> String {
    let mut t: Vec<&str> = segment.split_whitespace().collect();
    loop {
        let Some(first) = t.first().map(|x| x.trim_matches(['"', '\''])) else { break };
        let base = first.rsplit('/').next().unwrap_or(first).trim_end_matches(".exe");
        if first.contains('=') && !first.starts_with('-') || matches!(base, "sudo" | "time" | "npx" | "env") {
            t.remove(0);
        } else if matches!(base, "uv" | "poetry" | "pipenv" | "hatch" | "pdm") && t.get(1) == Some(&"run") {
            t.drain(..2);
        } else if (base.starts_with("python") || base == "py") && t.get(1) == Some(&"-m") {
            t.drain(..2);
        } else {
            if let Some(f) = t.first_mut() {
                *f = base;
            }
            break;
        }
    }
    t.join(" ")
}

/// What a shell command checks, if it runs one of the known checks. A command that only
/// mentions a tool (`pip install pytest`, `cat mypy.ini`) is not a check.
pub fn kind_of(command: &str) -> Option<&'static str> {
    let c = command.replace('\\', "/").replace("&&", ";").replace("||", ";").replace('|', ";");
    for segment in c.split(';') {
        let h = head(segment);
        for (kind, tools) in KINDS {
            for tool in *tools {
                let tool = tool.trim_end();
                if h.strip_prefix(tool).is_some_and(|rest| rest.chars().next().is_none_or(|n| n == ' ')) {
                    return Some(kind);
                }
            }
        }
    }
    None
}

/// The command as it would be typed from the repository root, so that two runs of the same
/// check compare: the root is written `.`, a leading `cd . &&` and trailing output plumbing go.
pub fn normal(command: &str, root: &Path) -> String {
    let r = root.to_string_lossy().replace('\\', "/");
    let mut c = command.replace('\\', "/").replace(&r, ".");
    if let Some((drive, rest)) = r.split_once(':') {
        c = c.replace(&format!("/{}{rest}", drive.to_lowercase()), ".");
    }
    let c = c.trim().trim_start_matches("cd . &&").trim();
    let cut = ["2>&1", "| tail", "| head", "| grep", "| tee"].iter().filter_map(|p| c.find(p)).min().unwrap_or(c.len());
    c[..cut].split_whitespace().collect::<Vec<_>>().join(" ")
}

fn source_path(s: &str) -> bool {
    let s = s.trim_start_matches("./");
    !s.is_empty() && !s.contains(' ') && !s.starts_with('<') && s.rsplit('/').next().is_some_and(|n| n.rsplit_once('.').is_some_and(|(a, e)| !a.is_empty() && (1..=5).contains(&e.len()) && e.chars().all(char::is_alphanumeric)))
}

fn clean(file: &str, root: &str) -> String {
    let f = file.replace('\\', "/");
    f.strip_prefix(root).map(|x| x.trim_start_matches('/').to_string()).unwrap_or(f).trim_start_matches("./").to_string()
}

/// `path:line[:col]: message`, with or without a drive letter.
fn colon_form(l: &str) -> Option<(String, i64, String)> {
    let skip = if l.len() > 2 && l.as_bytes()[1] == b':' && l.as_bytes()[0].is_ascii_alphabetic() { 2 } else { 0 };
    let i = skip + l[skip..].find(':')?;
    let rest = &l[i + 1..];
    let digits: String = rest.chars().take_while(char::is_ascii_digit).collect();
    if digits.is_empty() || !source_path(&l[..i]) {
        return None;
    }
    let mut msg = &rest[digits.len()..];
    if let Some(m) = msg.strip_prefix(':') {
        let col: String = m.chars().take_while(char::is_ascii_digit).collect();
        msg = if !col.is_empty() && m[col.len()..].starts_with(':') { &m[col.len() + 1..] } else { m };
    } else if !msg.is_empty() {
        return None;
    }
    Some((l[..i].to_string(), digits.parse().ok()?, msg.trim().to_string()))
}

/// What the output of a check reports. Shapes read: `path:line[:col]: message` (gcc, clang, go,
/// ruff, flake8, mypy, eslint's unix format, pytest's location lines), rustc's `error: message`
/// followed by `--> path:line:col`, tsc's `path(line,col): error ...`, and the failed-test lines
/// of pytest, cargo test and go test.
pub fn findings(output: &str, root: &Path) -> Vec<Finding> {
    let root = root.to_string_lossy().replace('\\', "/");
    let mut out: Vec<Finding> = Vec::new();
    let mut pending: Option<String> = None; // a rustc headline waiting for its `-->` line
    let mut push = |file: &str, line: i64, what: &str| {
        let f = Finding { file: clean(file, &root), line, what: what.split_whitespace().collect::<Vec<_>>().join(" ").chars().take(160).collect() };
        if !out.iter().any(|o| o.key() == f.key()) && out.len() < 200 {
            out.push(f);
        }
    };
    for raw in output.lines() {
        let l = raw.trim_end();
        let t = l.trim_start();
        if let Some(id) = t.strip_prefix("FAILED ").or_else(|| t.strip_prefix("ERROR ")).filter(|x| x.contains("::") || source_path(x.split(' ').next().unwrap_or(""))) {
            let id = id.split(" - ").next().unwrap_or(id).trim();
            push(id.split("::").next().unwrap_or(""), 0, &format!("test failed: {id}"));
        } else if let Some(name) = t.strip_prefix("test ").and_then(|x| x.strip_suffix(" ... FAILED")) {
            push("", 0, &format!("test failed: {name}"));
        } else if let Some(name) = t.strip_prefix("--- FAIL: ") {
            push("", 0, &format!("test failed: {}", name.split(' ').next().unwrap_or(name)));
        } else if t.starts_with("error") && (t.starts_with("error:") || t.starts_with("error[")) {
            pending = Some(t.to_string());
        } else if let Some(at) = t.strip_prefix("--> ") {
            if let (Some(head), Some((file, line, _))) = (pending.take(), colon_form(&format!("{at}:"))) {
                push(&file, line, &head);
            }
        } else if let Some((file, line, msg)) = t.find("): ").and_then(|i| {
            let (head, msg) = (&t[..i], &t[i + 3..]);
            let (file, pos) = head.rsplit_once('(')?;
            let line: i64 = pos.split(',').next()?.parse().ok()?;
            source_path(file).then(|| (file.to_string(), line, msg.to_string()))
        }) {
            push(&file, line, &msg);
        } else if let Some((file, line, msg)) = colon_form(t) {
            // A traceback's own frames and notes are not findings; warnings are kept as said.
            if !msg.is_empty() && !msg.starts_with("in ") && !msg.starts_with("note:") {
                push(&file, line, &msg);
            }
        }
    }
    out
}

/// The check commands the repository's CI files run, with the file each comes from. Read from
/// `run:` entries of `.github/workflows/*.yml` and `script:` lists of `.gitlab-ci.yml`; only
/// lines that are a known check are kept.
pub fn ci_commands(root: &Path) -> Vec<(String, String, &'static str)> {
    let mut files: Vec<std::path::PathBuf> = Vec::new();
    if let Ok(dir) = std::fs::read_dir(root.join(".github").join("workflows")) {
        files.extend(dir.filter_map(Result::ok).map(|e| e.path()).filter(|p| p.extension().is_some_and(|x| x == "yml" || x == "yaml")));
    }
    files.push(root.join(".gitlab-ci.yml"));
    files.sort();
    let mut out: Vec<(String, String, &'static str)> = Vec::new();
    for f in files {
        let Ok(text) = std::fs::read_to_string(&f) else { continue };
        let rel = f.strip_prefix(root).unwrap_or(&f).to_string_lossy().replace('\\', "/");
        for raw in text.lines() {
            let l = raw.trim().trim_start_matches("- ").trim_start_matches("run:").trim().trim_start_matches(['|', '>']).trim();
            if l.is_empty() || l.starts_with('#') || l.starts_with("uses:") || l.starts_with("name:") {
                continue;
            }
            if let Some(kind) = kind_of(l) {
                if !out.iter().any(|(_, c, _)| c == l) && out.len() < 40 {
                    out.push((rel.clone(), l.chars().take(200).collect(), kind));
                }
            }
        }
    }
    out
}
