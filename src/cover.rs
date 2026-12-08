//! Observation from line coverage: which functions a test run reached, for any language whose
//! test runner can say which lines ran. Line counts come from an LCOV report (the common
//! format: llvm-cov, gcov, coverage.py, c8, and others write it), from a Go cover profile or
//! from V8's own coverage files; the functions and their spans come from the index. A function
//! is reached when a line inside its span ran; the count on its first counted line is how
//! often it was entered. No argument values are known this way: that needs a tracer.

use crate::base::adapter::Project;
use crate::fail::{sql, Res};
use crate::observed;
use rusqlite::params;
use serde_json::{json, Value};
use std::collections::HashMap;
use std::path::Path;

/// file (relative to the root, forward slashes) -> (line, times run)
pub type Lines = HashMap<String, Vec<(i64, i64)>>;

/// A path as the index writes it, or None when it is outside the repository.
pub fn relative(path: &str, root: &Path) -> Option<String> {
    let p = path.replace('\\', "/");
    let r = root.to_string_lossy().replace('\\', "/");
    let r = r.trim_end_matches('/');
    let rel = if p.len() > r.len() && p[..r.len()].eq_ignore_ascii_case(r) && p.as_bytes()[r.len()] == b'/' {
        p[r.len() + 1..].to_string()
    } else if p.starts_with('/') || p.get(1..2) == Some(":") {
        return None;
    } else {
        p.trim_start_matches("./").to_string()
    };
    (!rel.starts_with("target/") && !rel.contains("/node_modules/") && !rel.starts_with("node_modules/")).then_some(rel)
}

/// `SF:` and `DA:` records of an LCOV report.
pub fn lcov(text: &str, root: &Path) -> Lines {
    let mut out = Lines::new();
    let mut file: Option<String> = None;
    for l in text.lines() {
        if let Some(f) = l.strip_prefix("SF:") {
            file = relative(f.trim(), root);
        } else if let (Some(d), Some(f)) = (l.strip_prefix("DA:"), file.as_ref()) {
            let mut it = d.split(',');
            if let (Some(line), Some(count)) = (it.next().and_then(|x| x.parse().ok()), it.next().and_then(|x| x.trim().parse::<f64>().ok())) {
                out.entry(f.clone()).or_default().push((line, count as i64));
            }
        } else if l.starts_with("end_of_record") {
            file = None;
        }
    }
    out
}

/// A Go cover profile: `import/path/file.go:12.34,15.2 3 7` (statements, count). The import
/// path is turned into a path under the root by dropping the module name from `go.mod`.
pub fn go_profile(text: &str, root: &Path) -> Lines {
    let module = std::fs::read_to_string(root.join("go.mod")).ok().and_then(|m| m.lines().find_map(|l| l.strip_prefix("module ").map(|x| x.trim().to_string()))).unwrap_or_default();
    let mut out = Lines::new();
    for l in text.lines().filter(|l| !l.starts_with("mode:")) {
        let Some((place, rest)) = l.rsplit_once(':') else { continue };
        let count: i64 = rest.rsplit(' ').next().and_then(|c| c.parse().ok()).unwrap_or(0);
        let span = rest.split(' ').next().unwrap_or("");
        let Some((a, b)) = span.split_once(',') else { continue };
        let (Some(first), Some(last)) = (a.split('.').next().and_then(|x| x.parse::<i64>().ok()), b.split('.').next().and_then(|x| x.parse::<i64>().ok())) else { continue };
        let file = place.strip_prefix(&module).map(|x| x.trim_start_matches('/')).unwrap_or(place).to_string();
        let lines = out.entry(file).or_default();
        for n in first..=last {
            match lines.iter_mut().find(|(l, _)| *l == n) {
                Some(e) => e.1 = e.1.max(count),
                None => lines.push((n, count)),
            }
        }
    }
    out
}

/// V8 coverage files (the folder NODE_V8_COVERAGE names): each function's first range is the
/// whole function with the number of times it was called. Offsets are turned into lines from
/// the file on disk; a script longer than its file was transformed before it ran and is skipped.
pub fn v8(dir: &Path, root: &Path) -> Lines {
    let mut out = Lines::new();
    let Ok(entries) = std::fs::read_dir(dir) else { return out };
    for e in entries.filter_map(Result::ok) {
        let Ok(text) = std::fs::read_to_string(e.path()) else { continue };
        let Ok(v) = serde_json::from_str::<Value>(&text) else { continue };
        for script in v["result"].as_array().into_iter().flatten() {
            let url = script["url"].as_str().unwrap_or("");
            let Some(path) = url.strip_prefix("file:///").map(|p| if p.get(1..2) == Some(":") { p.to_string() } else { format!("/{p}") }) else { continue };
            let Some(rel) = relative(&path.replace("%20", " "), root) else { continue };
            let Ok(source) = std::fs::read_to_string(root.join(&rel)) else { continue };
            let units: Vec<u16> = source.encode_utf16().collect();
            let mut starts = vec![0usize];
            starts.extend(units.iter().enumerate().filter(|(_, c)| **c == 10).map(|(i, _)| i + 1));
            let line_of = |offset: usize| starts.partition_point(|s| *s <= offset) as i64;
            let functions = script["functions"].as_array().cloned().unwrap_or_default();
            if functions.iter().any(|f| f["ranges"][0]["endOffset"].as_u64().unwrap_or(0) as usize > units.len() + 1) {
                continue;
            }
            let lines = out.entry(rel).or_default();
            for f in functions.iter().filter(|f| !f["functionName"].as_str().unwrap_or("").is_empty()) {
                let (Some(start), Some(count)) = (f["ranges"][0]["startOffset"].as_u64(), f["ranges"][0]["count"].as_i64()) else { continue };
                let n = line_of(start as usize);
                match lines.iter_mut().find(|(l, _)| *l == n) {
                    Some(e) => e.1 += count,
                    None => lines.push((n, count)),
                }
            }
        }
    }
    out
}

/// An observer report (the form `observed::ingest` takes) for the functions the lines reached.
/// `label` names the test, or the test run, that produced the lines.
pub fn report(p: &Project, lines: &Lines, label: &str) -> Res<Value> {
    let mut st = p
        .con
        .prepare_cached("select qualified_name, start_line, end_line from nodes where project = ?1 and file_path = ?2 and label in ('Function','Method') order by start_line")
        .map_err(|e| sql("list functions", e))?;
    let mut rows = Vec::new();
    for (file, counted) in lines {
        let atoms: Vec<(String, i64, i64)> = st.query_map(params![p.name, file], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?))).map_err(|e| sql("list functions", e))?.filter_map(Result::ok).collect();
        if atoms.is_empty() {
            continue;
        }
        let Ok(text) = std::fs::read_to_string(p.root.join(file)) else { continue };
        let source: Vec<&str> = text.lines().collect();
        for (i, (name, start, end)) in atoms.iter().enumerate() {
            // A function nested in this one owns its own lines.
            let inner: Vec<(i64, i64)> = atoms[i + 1..].iter().take_while(|a| a.1 <= *end).map(|a| (a.1, a.2)).collect();
            let mut own: Vec<(i64, i64)> = counted.iter().filter(|(l, _)| l >= start && l <= end && !inner.iter().any(|(s, e)| l >= s && l <= e)).copied().collect();
            own.sort();
            if !own.iter().any(|(_, c)| *c > 0) {
                continue;
            }
            let Some(hash) = observed::hash_of(&source, *start as usize, *end as usize) else { continue };
            rows.push(json!({"file": file, "name": name.replace("::", "."), "line": start, "last": end, "hash": hash, "calls": own.first().map(|x| x.1).unwrap_or(0).max(1),
                             "tests": [label], "more_tests": false, "callers": [], "examples": []}));
        }
    }
    Ok(json!({"functions": rows}))
}
