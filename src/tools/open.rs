//! `open`: the exact bytes of a file span, re-hashed against the index.

use crate::base;
use crate::base::adapter::hex;
use crate::fail::{io, Fail, Res};
use crate::gate::Status;
use crate::packet::{bytes_for, Packet};
use serde_json::Value;
use sha2::{Digest, Sha256};
use std::io::Read;

fn clean_rel(raw: &str) -> Res<String> {
    let rel = raw.replace('\\', "/");
    let bad = rel.is_empty() || rel.starts_with('/') || rel.contains(':') || rel.split('/').any(|s| s == "..");
    if bad {
        return Err(Fail::new("path_outside_project", format!("`{raw}` is not a path inside the project"), "pass a path relative to the project root"));
    }
    Ok(rel.trim_start_matches("./").to_string())
}

/// Declared peak: one 64 KiB read buffer plus at most `budget_tokens × 3` bytes of output.
/// The file is streamed once; the hash covers every byte, the output only the asked lines.
pub fn call(args: &Value) -> Res<String> {
    let p = base::resolve(args["project"].as_str())?;
    let (file, span) = match args["r"].as_str() {
        Some(r) => {
            let id = crate::atom::parse_rid(r).ok_or_else(|| Fail::new("bad_args", format!("`{r}` is not a receipt"), "pass a receipt like r:1x9k"))?;
            let Some(a) = crate::atom::by_id(&p, id)? else {
                let body = format!("{r}  is not an atom in this index
");
                return Ok(Packet { status: Status::NotInIndex, items: 0, generation: p.generation.clone(), stale_files: vec![], body, saved: 0, next: vec![], read_as: String::new(), alts: vec![] }.render());
            };
            let span = if a.start > 0 { Some((a.start as u64, a.end.max(a.start) as u64)) } else { None };
            (a.file, span)
        }
        None => (args["file"].as_str().ok_or_else(|| Fail::new("bad_args", "pass `r` or `file`", "a receipt, or a file with optional start and end lines"))?.to_string(), None),
    };
    let rel = clean_rel(&file)?;
    let start = args["start"].as_u64().or(span.map(|s| s.0)).unwrap_or(1).max(1);
    let end = args["end"].as_u64().or(span.map(|s| s.1)).unwrap_or(u64::MAX);
    if end < start {
        return Err(Fail::new("bad_args", format!("end {end} is before start {start}"), "pass start <= end"));
    }
    let budget = args["budget_tokens"].as_u64().unwrap_or(1500) as usize;
    let gen = p.generation.clone();
    let Some(row) = p.file(&rel)? else {
        let body = format!("{rel}  is not a file in this index\n");
        return Ok(Packet { status: Status::NotInIndex, items: 0, generation: gen, stale_files: vec![], body, saved: 0, next: vec![], read_as: String::new(), alts: vec![] }.render());
    };
    let path = p.root.join(&rel);
    let mut f = match std::fs::File::open(&path) {
        Ok(f) => f,
        Err(_) => {
            let body = "the file is gone from the working tree; re-index\n".to_string();
            return Ok(Packet { status: Status::Stale, items: 0, generation: gen, stale_files: vec![rel], body, saved: 0, next: vec![], read_as: String::new(), alts: vec![] }.render());
        }
    };
    let cap = bytes_for(budget).saturating_sub(120);
    let mut h = Sha256::new();
    let mut buf = vec![0u8; 65536];
    let mut out: Vec<u8> = Vec::new();
    let (mut line, mut last_kept, mut cut) = (1u64, 0u64, false);
    let mut ended_with_newline = true;
    // Each line shown starts with its number, as `locate` writes them, so it can be cited.
    let mut fresh = true;
    loop {
        let n = f.read(&mut buf).map_err(|e| io("file_unreadable", "read the file", e, "check the file"))?;
        if n == 0 {
            break;
        }
        h.update(&buf[..n]);
        for &b in &buf[..n] {
            if line >= start && line <= end {
                if fresh && out.len() < cap {
                    out.extend_from_slice(format!("{line} ").as_bytes());
                }
                fresh = false;
                if out.len() < cap {
                    out.push(b);
                    last_kept = line;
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
    if sha != row.sha256 {
        let body = format!("indexed {}  now {}  the file changed after indexing; re-index or read it directly\n", &row.sha256[..8], &sha[..8]);
        return Ok(Packet { status: Status::Stale, items: 0, generation: gen, stale_files: vec![rel], body, saved: 0, next: vec![], read_as: String::new(), alts: vec![] }.render());
    }
    if start > total_lines {
        return Err(Fail::new("span_outside_file", format!("{rel} has {total_lines} lines; start is {start}"), "pass a start line inside the file"));
    }
    if cut {
        // Keep whole lines only.
        while out.last().map(|b| *b != b'\n').unwrap_or(false) {
            out.pop();
        }
        if out.is_empty() {
            return Err(Fail::new("over_budget", format!("line {start} of {rel} alone exceeds {budget} tokens"), "raise budget_tokens"));
        }
        last_kept = start + out.iter().filter(|b| **b == b'\n').count() as u64 - 1;
    }
    let shown_end = if cut { last_kept } else { end.min(total_lines) };
    let mut body = format!("{rel}:{start}-{shown_end}  sha {}  of {total_lines} lines\n", &sha[..8]);
    body.push_str(&String::from_utf8_lossy(&out));
    if !body.ends_with('\n') {
        body.push('\n');
    }
    if cut {
        body.push_str(&format!("cut  at line {shown_end}; next open start={}\n", shown_end + 1));
    }
    Ok(Packet { status: Status::Exact, items: 1, generation: gen, stale_files: vec![], body, saved: 0, next: vec![], read_as: String::new(), alts: vec![] }.render())
}
