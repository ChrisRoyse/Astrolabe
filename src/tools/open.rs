//! `open`: the exact bytes of file spans, re-hashed against the index.
//!
//! One call may ask for several spans (#1185 W2.3): receipts in `r`, or `file` as one path or as
//! several `path:start-end` joined by commas. Spans of one file that overlap or touch are merged.
//! A span this session was already sent, from a file unchanged since, is answered with one line
//! naming it (W2.4) unless `resend` is set: the agent pays for the bytes once.

use crate::base;
use crate::base::adapter::{hex, Project};
use crate::fail::{io, Fail, Res};
use crate::gate::Status;
use crate::packet::{bytes_for, Packet};
use crate::session::Session;
use serde_json::Value;
use sha2::{Digest, Sha256};
use std::io::Read;

/// A path relative to the project root: as given, or an absolute path inside the root.
fn clean_rel(p: &Project, raw: &str) -> Res<String> {
    let mut rel = raw.trim().replace('\\', "/");
    let root = p.root.to_string_lossy().replace('\\', "/").trim_end_matches('/').to_string();
    if rel.to_lowercase().starts_with(&format!("{}/", root.to_lowercase())) {
        rel = rel[root.len() + 1..].to_string();
    }
    let bad = rel.is_empty() || rel.starts_with('/') || rel.contains(':') || rel.split('/').any(|s| s == "..");
    if bad {
        return Err(Fail::new("path_outside_project", format!("`{raw}` is not a path inside the project"), format!("pass a path relative to {root}")));
    }
    Ok(rel.trim_start_matches("./").to_string())
}

/// One asked span: a file and the lines, where given.
struct Ask {
    file: String,
    start: Option<u64>,
    end: Option<u64>,
}

/// `path`, `path:12`, `path:12-40` or `path#L12-L40`.
fn parse_span(raw: &str) -> Ask {
    let s = raw.trim();
    let (path, lines) = match s.rsplit_once(':').filter(|(a, b)| !a.is_empty() && b.chars().next().is_some_and(|c| c.is_ascii_digit())) {
        Some((a, b)) => (a, Some(b)),
        None => match s.rsplit_once("#L") {
            Some((a, b)) => (a, Some(b)),
            None => (s, None),
        },
    };
    let num = |x: &str| x.trim().trim_start_matches('L').parse::<u64>().ok();
    let (start, end) = match lines {
        Some(l) => match l.split_once('-') {
            Some((a, b)) => (num(a), num(b)),
            None => (num(l), num(l)),
        },
        None => (None, None),
    };
    Ask { file: path.to_string(), start, end }
}

fn asks(p: &Project, args: &Value) -> Res<Vec<Ask>> {
    let mut out = Vec::new();
    if let Some(r) = args["r"].as_str() {
        for one in r.split([',', ' ']).map(str::trim).filter(|x| !x.is_empty()) {
            // A file span passed where a receipt goes is read as the span it names.
            // A receipt written without its `r:` is still one, when it holds no path characters.
            let bare = (!one.contains(['/', '\\', '.', ':'])).then(|| crate::atom::parse_rid(&format!("r:{one}"))).flatten();
            let Some(id) = crate::atom::parse_rid(one).or(bare) else {
                out.push(parse_span(one));
                continue;
            };
            let Some(a) = crate::atom::by_id(p, id)? else {
                if !one.starts_with("r:") {
                    out.push(parse_span(one));
                    continue;
                }
                return Err(Fail::new("bad_args", format!("{one} is not an atom in this index"), "pass a receipt from an answer of this index, or `file`"));
            };
            let (start, end) = if a.start > 0 { (Some(a.start as u64), Some(a.end.max(a.start) as u64)) } else { (None, None) };
            out.push(Ask { file: a.file, start, end });
        }
    }
    // `file_path` and `path` are read as `file`: the names other read tools use.
    let given = ["file", "file_path", "path"].iter().map(|k| &args[*k]).find(|v| !v.is_null()).unwrap_or(&Value::Null);
    let files: Vec<String> = match given {
        Value::String(s) => s.split(',').map(str::to_string).collect(),
        Value::Array(v) => v.iter().filter_map(|x| x.as_str().map(String::from)).collect(),
        _ => Vec::new(),
    };
    let single = files.len() == 1;
    for f in files.iter().filter(|f| !f.trim().is_empty()) {
        let mut a = parse_span(f);
        if single {
            a.start = args["start"].as_u64().or(a.start);
            a.end = args["end"].as_u64().or(a.end);
        }
        out.push(a);
    }
    if out.is_empty() {
        return Err(Fail::new("bad_args", "pass `r` or `file`", "a receipt, or a file with optional start and end lines, or several `path:start-end` joined by commas"));
    }
    Ok(out)
}

/// What one span came to: its status and its lines of answer.
struct Part {
    status: Status,
    stale: Option<String>,
    body: String,
    items: usize,
}

fn note(status: Status, body: String) -> Part {
    Part { status, stale: None, body, items: 0 }
}

/// Reads one file once: the hash of every byte, and the asked lines up to `cap` bytes.
fn span(p: &Project, rel: &str, start: u64, end: u64, cap: usize, sess: &mut Session, resend: bool) -> Res<Part> {
    if end < start {
        return Err(Fail::new("bad_args", format!("end {end} is before start {start} in {rel}"), "pass start <= end"));
    }
    let row = p.file(rel)?;
    // A file the base does not index (a `.txt`, a `.csproj`, a language it does not parse) is still
    // served from disk when it sits inside the repository: `locate` finds such files, and an agent
    // refused here reads the same lines with another tool one turn later (#1185 r10, polly).
    if row.is_none() && !on_disk_inside(p, rel) {
        return Ok(note(Status::NotInIndex, format!("{rel}  is not a file in this index\n")));
    }
    let Ok(mut f) = std::fs::File::open(p.root.join(rel)) else {
        let mut pt = note(Status::Stale, format!("{rel}  is gone from the working tree; re-index\n"));
        pt.stale = Some(rel.to_string());
        return Ok(pt);
    };
    let mut h = Sha256::new();
    let mut buf = vec![0u8; 65536];
    let mut out: Vec<u8> = Vec::new();
    let (mut line, mut cut, mut ended_with_newline, mut fresh) = (1u64, false, true, true);
    loop {
        let n = f.read(&mut buf).map_err(|e| io("file_unreadable", "read the file", e, "check the file"))?;
        if n == 0 {
            break;
        }
        h.update(&buf[..n]);
        for &b in &buf[..n] {
            if line >= start && line <= end {
                // Each line shown starts with its number, as `locate` writes them, so it can be cited.
                if fresh && out.len() < cap {
                    out.extend_from_slice(format!("{line} ").as_bytes());
                }
                fresh = false;
                if out.len() < cap {
                    out.push(b);
                } else {
                    cut = true;
                }
            }
            ended_with_newline = b == b'\n';
            if ended_with_newline {
                line += 1;
                fresh = true;
            }
        }
    }
    let total_lines = if ended_with_newline { line - 1 } else { line };
    let sha = hex(&h.finalize());
    if row.is_none() && out.iter().take(8000).any(|b| *b == 0) {
        return Ok(note(Status::NotInIndex, format!("{rel}  is not in the index and is not text\n")));
    }
    if let Some(row) = row.as_ref().filter(|r| r.sha256 != sha) {
        let mut pt = note(Status::Stale, format!("{rel}  indexed {}  now {}  the file changed after indexing; re-index or read it directly\n", &row.sha256[..8], &sha[..8]));
        pt.stale = Some(rel.to_string());
        return Ok(pt);
    }
    if start > total_lines {
        return Err(Fail::new("span_outside_file", format!("{rel} has {total_lines} lines; start is {start}"), format!("open file={rel}:1-{total_lines}")));
    }
    let end = end.min(total_lines);
    // A short span costs less to send again than the line that says it was sent.
    if !resend && end - start >= 8 {
        if let Some((a, b)) = sess.sent_range(rel, &sha, start, end) {
            let mut pt = note(Status::Exact, format!("{rel}:{start}-{end}  already sent this session (as part of {rel}:{a}-{b}) and unchanged since; pass resend: true to have it again\n"));
            pt.items = 1;
            return Ok(pt);
        }
    }
    if cut {
        while out.last().map(|b| *b != b'\n').unwrap_or(false) {
            out.pop();
        }
        if out.is_empty() {
            return Err(Fail::new("over_budget", format!("line {start} of {rel} alone exceeds the budget"), "raise budget_tokens"));
        }
    }
    let shown_end = if cut { start + out.iter().filter(|b| **b == b'\n').count() as u64 - 1 } else { end };
    sess.mark_range(rel, &sha, start, shown_end);
    let unindexed = if row.is_none() { "  not in the index: as on disk now" } else { "" };
    let mut body = format!("{rel}:{start}-{shown_end}  sha {}  of {total_lines} lines{unindexed}\n", &sha[..8]);
    body.push_str(&String::from_utf8_lossy(&out));
    if !body.ends_with('\n') {
        body.push('\n');
    }
    if cut {
        body.push_str(&format!("cut  at line {shown_end}; next open file={rel}:{}-{end}\n", shown_end + 1));
    }
    Ok(Part { status: Status::Exact, stale: None, body, items: 1 })
}

/// Declared peak: one 64 KiB read buffer plus at most `budget_tokens × 3` bytes of output.
pub fn call(args: &Value, sess: &mut Session) -> Res<String> {
    let p = base::resolve(args["project"].as_str())?;
    let budget = super::budget_or_all(args)?;
    let resend = args["resend"].as_bool().unwrap_or(false);
    // Spans of one file, in the order first asked, merged where they overlap or touch.
    let mut files: Vec<(String, Vec<(u64, u64)>)> = Vec::new();
    for a in asks(&p, args)? {
        let rel = clean_rel(&p, &a.file)?;
        let s = a.start.unwrap_or(1).max(1);
        let r = (s, a.end.unwrap_or(u64::MAX).max(s));
        match files.iter_mut().find(|(f, _)| *f == rel) {
            Some((_, v)) => v.push(r),
            None => files.push((rel, vec![r])),
        }
    }
    let mut parts = Vec::new();
    let mut left = bytes_for(budget).saturating_sub(120);
    for (rel, mut v) in files {
        v.sort();
        let mut merged: Vec<(u64, u64)> = Vec::new();
        for (a, b) in v {
            match merged.last_mut() {
                Some(last) if a <= last.1.saturating_add(1) => last.1 = last.1.max(b),
                _ => merged.push((a, b)),
            }
        }
        for (a, b) in merged {
            if left == 0 {
                parts.push(note(Status::Partial, format!("{rel}:{a}-{}  left out for the budget; open it next\n", if b == u64::MAX { "end".to_string() } else { b.to_string() })));
                continue;
            }
            let pt = span(&p, &rel, a, b, left, sess, resend)?;
            left = left.saturating_sub(pt.body.len());
            parts.push(pt);
        }
    }
    let worst = [Status::Stale, Status::NotInIndex, Status::Partial].into_iter().find(|s| parts.iter().any(|pt| pt.status == *s)).unwrap_or(Status::Exact);
    let body: String = parts.iter().map(|pt| pt.body.as_str()).collect();
    let items = parts.iter().map(|pt| pt.items).sum();
    let stale = parts.iter().filter_map(|pt| pt.stale.clone()).collect();
    Ok(Packet { status: worst, items, generation: p.generation.clone(), stale_files: stale, body, saved: 0, next: vec![], read_as: String::new(), alts: vec![] }.emit(args, usize::MAX))
}

/// A relative path that stays inside the repository root and names a file there.
fn on_disk_inside(p: &Project, rel: &str) -> bool {
    let path = std::path::Path::new(rel);
    !path.is_absolute()
        && path.components().all(|c| matches!(c, std::path::Component::Normal(_) | std::path::Component::CurDir))
        && p.root.join(path).is_file()
}
