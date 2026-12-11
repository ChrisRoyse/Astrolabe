//! #1185 W8.2, the ceiling. No answer is longer than `CEILING` tokens. One that would be comes in
//! parts, in order, nothing left out: each part says which part it is, how long the whole answer
//! is, and the exact call that returns the next part. Nothing is cut silently; the agent may also
//! narrow the call instead.

use crate::packet::tokens;
use serde_json::Value;

/// The most tokens one answer may hold, by the packet's own count (three bytes a token, which
/// over-counts code), so a part fits under Claude Code's default 25,000-token tool-result limit.
pub const CEILING: usize = 25_000;

/// Bytes kept back in each part for the status line and the `part` line.
const RESERVE: usize = 1_200;

/// The call an answer belongs to, whichever part is asked for.
pub fn key(tool: &str, args: &Value) -> String {
    let mut a = args.as_object().cloned().unwrap_or_default();
    a.remove("part");
    a.remove("resend");
    format!("{tool} {}", Value::Object(a))
}

/// Returns part `args.part` (1 when absent) of `out`, or `out` itself when it fits.
pub fn page(tool: &str, args: &Value, out: String, ceiling: usize) -> String {
    if tokens(out.len()) <= ceiling {
        return out;
    }
    let want = args["part"].as_u64().unwrap_or(1).max(1) as usize;
    if out.starts_with('{') {
        return page_json(tool, args, out, ceiling, want);
    }
    if !out.starts_with("status ") {
        return out;
    }
    let lines: Vec<&str> = out.split_inclusive('\n').collect();
    let head_n = 1 + lines.iter().skip(1).take_while(|l| l.starts_with("as  ") || l.starts_with("alt  ")).count();
    let head: String = lines[..head_n].concat();
    let pointer = 2 * (next_args(tool, args, 99_999).len() + tool.len() + RESERVE / 4);
    let room = (ceiling.saturating_mul(3)).saturating_sub(head.len() + pointer + RESERVE).max(1_000);
    let parts = split(&lines[head_n..], room);
    let n = parts.len();
    let k = want.min(n);
    let total_tok = tokens(out.len());
    let (from, to) = (parts[..k - 1].iter().map(|p| p.1).sum::<usize>() + 1, parts[..k].iter().map(|p| p.1).sum::<usize>());
    let all_lines: usize = parts.iter().map(|p| p.1).sum();
    let mut line = format!("part {k} of {n}: lines {from}-{to} of {all_lines}; the whole answer is {total_tok} tok, over the {ceiling}-tok ceiling");
    if k < n {
        line.push_str(&format!(" · next part: {tool} {}", next_args(tool, args, k + 1)));
    } else {
        line.push_str(" · this is the last part");
    }
    line.push_str(&format!(" · or narrow the call{}\n", narrower(tool, args)));
    let mut body = head.clone();
    body.push_str(&line);
    body.push_str(&parts[k - 1].0);
    if k < n {
        // The pointer goes at the end as well, where a reader that stops reading will be.
        body.push_str(&line);
    }
    retoken(&body)
}

/// A cheaper call for the same question, where the tool has one.
fn narrower(tool: &str, args: &Value) -> String {
    match tool {
        "locate" if args["detail"].as_u64() != Some(0) => format!(": {tool} {} lists the hit lines alone", with(args, "detail", Value::from(0))),
        "locate" if args["in"].is_null() => ": pass `in` with a folder".to_string(),
        "trace" if args["depth"].as_u64().is_some_and(|d| d > 1) => format!(": {tool} {} gives the shaped answer", without(args, "depth")),
        "open" => ": pass `start` and `end`".to_string(),
        _ => String::new(),
    }
}

fn with(args: &Value, k: &str, v: Value) -> Value {
    let mut a = args.as_object().cloned().unwrap_or_default();
    a.remove("part");
    a.insert(k.into(), v);
    Value::Object(a)
}

fn without(args: &Value, k: &str) -> Value {
    let mut a = args.as_object().cloned().unwrap_or_default();
    a.remove("part");
    a.remove(k);
    Value::Object(a)
}

/// Splits lines into parts of at most `room` bytes; a single longer line is split at characters.
fn split(lines: &[&str], room: usize) -> Vec<(String, usize)> {
    let mut parts: Vec<(String, usize)> = vec![(String::new(), 0)];
    for l in lines {
        let mut rest: &str = l;
        while !rest.is_empty() {
            let cur = parts.last_mut().unwrap();
            if cur.0.len() + rest.len() <= room {
                cur.0.push_str(rest);
                cur.1 += 1;
                break;
            }
            if !cur.0.is_empty() {
                parts.push((String::new(), 0));
                continue;
            }
            // A line longer than a part on its own: cut it at a character boundary.
            let mut at = room.min(rest.len());
            while !rest.is_char_boundary(at) {
                at -= 1;
            }
            cur.0.push_str(&rest[..at]);
            cur.0.push('\n');
            cur.1 += 1;
            rest = &rest[at..];
            parts.push((String::new(), 0));
        }
    }
    if parts.len() > 1 && parts.last().is_some_and(|p| p.0.is_empty()) {
        parts.pop();
    }
    parts
}

/// The same arguments with `part` set; `resend` so a part already sent is not answered by a
/// one-line pointer to itself.
fn next_args(tool: &str, args: &Value, part: usize) -> String {
    let mut a = args.as_object().cloned().unwrap_or_default();
    a.insert("part".into(), Value::from(part));
    if tool == "open" || tool == "explain" {
        a.insert("resend".into(), Value::Bool(true));
    }
    Value::Object(a).to_string()
}

/// Sets the status line's token count to the text's own.
fn retoken(text: &str) -> String {
    let head_end = text.find('\n').unwrap_or(text.len());
    let head = &text[..head_end];
    let Some(t) = head.split(" · ").find(|x| x.ends_with(" tok")) else { return text.to_string() };
    let mut tok = tokens(text.len());
    for _ in 0..2 {
        let h = head.replacen(t, &format!("{tok} tok"), 1);
        tok = tokens(text.len() - head.len() + h.len());
    }
    format!("{}{}", head.replacen(t, &format!("{tok} tok"), 1), &text[head_end..])
}

fn page_json(tool: &str, args: &Value, out: String, ceiling: usize, want: usize) -> String {
    let Ok(mut v) = serde_json::from_str::<Value>(&out) else { return out };
    let Some(lines) = v["lines"].as_array().cloned() else { return out };
    v["lines"] = Value::Array(vec![]);
    v["next_part"] = serde_json::json!({"tool": tool, "args": serde_json::from_str::<Value>(&next_args(tool, args, 99_999)).unwrap_or_default()});
    let rest = v.to_string().len() + 200;
    let room = (ceiling.saturating_mul(3)).saturating_sub(rest).max(1_000);
    // Lines are sized as they will be sent, escaped; a line that could not fit is cut first, at a
    // length no escaping can push past the room (one byte escapes to at most six).
    let mut pieces: Vec<String> = Vec::new();
    for l in &lines {
        let mut r = l.as_str().unwrap_or("");
        loop {
            if r.len() <= room / 6 || Value::from(r).to_string().len() < room {
                pieces.push(r.to_string());
                break;
            }
            let mut at = room / 6;
            while !r.is_char_boundary(at) {
                at -= 1;
            }
            pieces.push(r[..at].to_string());
            r = &r[at..];
        }
    }
    let mut parts: Vec<Vec<String>> = vec![vec![]];
    let mut used = 0;
    for p in pieces {
        let w = Value::from(p.as_str()).to_string().len() + 1;
        if used + w > room && !parts.last().unwrap().is_empty() {
            parts.push(vec![]);
            used = 0;
        }
        used += w;
        parts.last_mut().unwrap().push(p);
    }
    let n = parts.len();
    let k = want.min(n);
    v["lines"] = Value::from(parts[k - 1].clone());
    v["part"] = Value::from(k);
    v["parts"] = Value::from(n);
    v["whole_tok"] = Value::from(tokens(out.len()));
    v["next_part"] = if k < n { serde_json::json!({"tool": tool, "args": serde_json::from_str::<Value>(&next_args(tool, args, k + 1)).unwrap_or_default()}) } else { Value::Null };
    v.to_string()
}
