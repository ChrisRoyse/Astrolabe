//! Security signals: places where a file's text uses a construct that security reviews look
//! at first (running a process, building SQL from strings, turning checks off, unsafe memory
//! access, a literal that looks like a credential). Each is a text match at a line, reported as
//! a place to look and never as a finding: whether it is a problem depends on what reaches it.

pub struct Hit {
    pub line: usize,
    pub what: &'static str,
}

/// (file extensions, text to find, what it is). A needle that starts a call (`eval(`) must not
/// be the tail of a longer name.
const RULES: &[(&[&str], &str, &str)] = &[
    (&["rs"], "unsafe {", "unsafe block"),
    (&["rs"], "unsafe fn ", "unsafe function"),
    (&["rs"], "unsafe impl ", "unsafe impl"),
    (&["rs"], "transmute", "mem::transmute"),
    (&["rs"], "from_raw_parts", "slice built from a raw pointer"),
    (&["rs"], "get_unchecked", "unchecked indexing"),
    (&["rs"], "from_utf8_unchecked", "unchecked UTF-8"),
    (&["rs"], "static mut ", "mutable static"),
    (&["rs"], "Command::new(", "runs a process"),
    (&["rs"], "danger_accept_invalid_certs", "TLS certificate checks turned off"),
    (&["py"], "eval(", "eval"),
    (&["py"], "exec(", "exec"),
    (&["py"], "pickle.load", "unpickles data"),
    (&["py"], "yaml.load(", "yaml.load (safe only with a safe loader)"),
    (&["py"], "shell=True", "runs a shell command"),
    (&["py"], "os.system(", "runs a shell command"),
    (&["py"], "verify=False", "TLS certificate checks turned off"),
    (&["py"], "tempfile.mktemp(", "temporary file name open to a race"),
    (&["js", "jsx", "ts", "tsx", "mjs", "cjs"], "eval(", "eval"),
    (&["js", "jsx", "ts", "tsx", "mjs", "cjs"], "new Function(", "code built from a string"),
    (&["js", "jsx", "ts", "tsx", "mjs", "cjs"], ".innerHTML", "HTML set from a string"),
    (&["js", "jsx", "ts", "tsx", "mjs", "cjs"], "dangerouslySetInnerHTML", "HTML set from a string"),
    (&["js", "jsx", "ts", "tsx", "mjs", "cjs"], "child_process", "runs a process"),
    (&["js", "jsx", "ts", "tsx", "mjs", "cjs"], "rejectUnauthorized: false", "TLS certificate checks turned off"),
    (&["go"], "exec.Command(", "runs a process"),
    (&["go"], "InsecureSkipVerify: true", "TLS certificate checks turned off"),
    (&["go"], "unsafe.Pointer", "unsafe pointer"),
    (&["c", "h", "cc", "cpp", "hpp"], "strcpy(", "unbounded copy"),
    (&["c", "h", "cc", "cpp", "hpp"], "strcat(", "unbounded copy"),
    (&["c", "h", "cc", "cpp", "hpp"], "sprintf(", "unbounded format"),
    (&["c", "h", "cc", "cpp", "hpp"], "gets(", "unbounded read"),
    (&["c", "h", "cc", "cpp", "hpp"], "system(", "runs a shell command"),
];

const SQL: &[&str] = &["SELECT ", "INSERT INTO ", "UPDATE ", "DELETE FROM "];
const BUILT: &[&str] = &["format!(", "f\"", "f'", "\" +", "' +", "\" %", ".format(", "${", "fmt.Sprintf("];
const SECRET: &[&str] = &["password", "passwd", "secret", "api_key", "apikey", "token", "private_key"];

fn starts_call(line: &str, at: usize) -> bool {
    line[..at].chars().next_back().is_none_or(|c| !(c.is_alphanumeric() || c == '_'))
}

/// A quoted literal of eight or more characters with no space, assigned to a name that says
/// it is a credential, and not read from the environment or a placeholder.
fn credential(line: &str) -> bool {
    let lower = line.to_lowercase();
    let Some(k) = SECRET.iter().filter_map(|s| lower.find(s)).min() else { return false };
    let rest = &line[k..];
    let Some(eq) = rest.find(['=', ':']) else { return false };
    let value = rest[eq + 1..].trim_start();
    let Some(q) = value.chars().next().filter(|c| *c == '"' || *c == '\'') else { return false };
    let inner = &value[1..];
    let Some(end) = inner.find(q) else { return false };
    let v = &inner[..end];
    v.len() >= 8 && !v.contains(' ') && !v.contains(['{', '$', '<', '%']) && !v.to_lowercase().contains("example") && !v.chars().all(|c| c == 'x' || c == '*' || c == '.')
}

/// Signals in one file's text. Comment lines are skipped.
pub fn scan(path: &str, text: &str) -> Vec<Hit> {
    let ext = path.rsplit('.').next().unwrap_or("").to_lowercase();
    let rules: Vec<&(&[&str], &str, &str)> = RULES.iter().filter(|r| r.0.contains(&ext.as_str())).collect();
    let code = matches!(ext.as_str(), "rs" | "py" | "js" | "jsx" | "ts" | "tsx" | "mjs" | "cjs" | "go" | "c" | "h" | "cc" | "cpp" | "hpp" | "java" | "rb" | "php" | "cs" | "kt");
    let mut out = Vec::new();
    if !code {
        return out;
    }
    for (i, raw) in text.lines().enumerate() {
        let l = raw.trim_start();
        if l.starts_with("//") || l.starts_with('#') || l.starts_with('*') || l.starts_with("/*") {
            continue;
        }
        let mut what: Option<&'static str> = None;
        for (_, needle, name) in rules.iter().map(|r| **r) {
            if let Some(at) = l.find(needle) {
                // Inside a string literal it is text about the construct, not the construct.
                let quoted = l[..at].matches('"').count() % 2 == 1;
                if !quoted && (!needle.ends_with('(') || starts_call(l, at)) {
                    what = Some(name);
                    break;
                }
            }
        }
        if what.is_none() && SQL.iter().any(|s| l.contains(s)) && BUILT.iter().any(|b| l.contains(b)) {
            what = Some("SQL text built from a string");
        }
        if what.is_none() && credential(l) {
            what = Some("a literal that looks like a credential");
        }
        if let Some(what) = what {
            out.push(Hit { line: i + 1, what });
        }
    }
    out
}
