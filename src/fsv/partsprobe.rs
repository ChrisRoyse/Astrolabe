//! Probe: the answer ceiling (#1185 W8.2).
//!
//! `fsv parts <project>`: large calls (a two-level caller tree of the most-called function, every
//! occurrence of its name, the whole largest file, `diagnose`, `query text`) are made twice, as
//! text and as JSON: once whole (no ceiling) and once through the ceiling, following each part's
//! `next part` call to the end. Checks: every part is within the ceiling by the packet's own count;
//! each status line's token count is the part's own; the parts' rows joined in order are exactly the
//! whole answer's rows; the last part says it is the last. At least one call must need parts, or
//! the probe proves nothing.

use super::{check, record};
use crate::fail::{Fail, Res};
use crate::packet::tokens;
use crate::session::Session;
use crate::tools::{call_within, parts::CEILING};
use serde_json::{json, Value};

/// Rows of a text answer: every line after the status, `as`, `alt` and `part` lines.
fn rows(text: &str) -> Vec<String> {
    text.lines().skip(1).filter(|l| !l.starts_with("as  ") && !l.starts_with("alt  ") && !l.starts_with("part ")).map(str::to_string).collect()
}

fn json_rows(text: &str) -> Vec<String> {
    serde_json::from_str::<Value>(text).ok().and_then(|v| v["lines"].as_array().map(|a| a.iter().filter_map(|l| l.as_str().map(str::to_string)).collect())).unwrap_or_default()
}

/// The `next part` call named in a text part, as arguments.
fn next_of(text: &str, json_mode: bool) -> Option<Value> {
    if json_mode {
        let v: Value = serde_json::from_str(text).ok()?;
        return v["next_part"]["args"].as_object().map(|o| Value::Object(o.clone()));
    }
    let last = text.lines().last()?;
    let at = last.find(" · next part: ")?;
    let rest = &last[at + " · next part: ".len()..];
    // The first JSON object only: the line goes on with a narrower call that has arguments of its own.
    let open = rest.find('{')?;
    serde_json::Deserializer::from_str(&rest[open..]).into_iter::<Value>().next()?.ok()
}

pub fn run(args: &[String]) -> Res<Value> {
    let Some(project) = args.first() else {
        return Err(Fail::new("bad_args", "usage: fsv parts <project>", "name an indexed project"));
    };
    let p = crate::base::resolve(Some(project))?;
    let hub: String = p
        .con
        .query_row(
            "select n.name from edges e join nodes n on n.id = e.target_id where e.project = ?1 and e.type = 'CALLS' and n.label in ('Function','Method') group by e.target_id order by count(*) desc limit 1",
            [&p.name],
            |r| r.get(0),
        )
        .unwrap_or_default();
    let (big, lines): (String, i64) = p
        .con
        .query_row("select file_path, max(end_line) from nodes where project = ?1 and file_path <> '' group by file_path order by max(end_line) desc limit 1", [&p.name], |r| Ok((r.get(0)?, r.get(1)?)))
        .unwrap_or_default();
    drop(p);
    let calls: Vec<(&str, Value)> = vec![
        ("trace", json!({"from": hub, "direction": "up", "depth": 2, "guess": true})),
        ("locate", json!({"text": hub, "detail": 2})),
        ("open", json!({"file": format!("{big}:1-{lines}")})),
        ("diagnose", json!({})),
        ("query", json!({"text": hub})),
    ];
    let mut bad = Vec::new();
    let mut seen = Vec::new();
    let mut split_any = false;
    for (tool, base) in calls {
        for json_mode in [false, true] {
            let mut a = base.clone();
            a["project"] = json!(project);
            if json_mode {
                a["format"] = json!("json");
            }
            let whole = match call_within(tool, &a, &mut Session::default(), usize::MAX) {
                Ok(w) => w,
                Err(f) => {
                    bad.push(json!({"tool": tool, "json": json_mode, "fault": format!("whole answer errored: {}", f.code)}));
                    continue;
                }
            };
            let mut sess = Session::default();
            let mut got: Vec<String> = Vec::new();
            let mut n = 0;
            let mut next = Some(a.clone());
            let mut last_ok = false;
            while let Some(args) = next.take() {
                n += 1;
                if n > 5_000 {
                    bad.push(json!({"tool": tool, "json": json_mode, "fault": "more than 5,000 parts"}));
                    break;
                }
                let part = match call_within(tool, &args, &mut sess, CEILING) {
                    Ok(t) => t,
                    Err(f) => {
                        bad.push(json!({"tool": tool, "json": json_mode, "part": n, "fault": format!("errored: {}", f.code)}));
                        break;
                    }
                };
                let tok = tokens(part.len());
                if tok > CEILING {
                    bad.push(json!({"tool": tool, "json": json_mode, "part": n, "fault": format!("{tok} tok, over the ceiling")}));
                }
                if !json_mode {
                    let stated = part.lines().next().and_then(|h| h.split(" · ").find(|x| x.ends_with(" tok"))).and_then(|t| t.trim_end_matches(" tok").parse::<usize>().ok());
                    if stated != Some(tok) {
                        bad.push(json!({"tool": tool, "part": n, "fault": format!("status line says {stated:?} tok, the part is {tok}")}));
                    }
                }
                got.extend(if json_mode { json_rows(&part) } else { rows(&part) });
                next = next_of(&part, json_mode);
                if next.is_none() {
                    last_ok = n == 1 || if json_mode { part.contains("\"next_part\":null") } else { part.contains("this is the last part") };
                }
            }
            let want = if json_mode { json_rows(&whole) } else { rows(&whole) };
            if n > 1 {
                split_any = true;
            }
            if got != want {
                let at = got.iter().zip(&want).position(|(g, w)| g != w).unwrap_or(got.len().min(want.len()));
                bad.push(json!({"tool": tool, "json": json_mode, "fault": "parts joined differ from the whole", "rows_whole": want.len(), "rows_parts": got.len(), "first_difference": at, "whole": want.get(at), "parts": got.get(at)}));
            }
            if !last_ok {
                bad.push(json!({"tool": tool, "json": json_mode, "fault": "the last part does not say it is the last"}));
            }
            seen.push(json!({"tool": tool, "json": json_mode, "whole_tok": tokens(whole.len()), "parts": n, "rows": want.len()}));
        }
    }
    let checks = vec![
        check("some_call_needs_parts", split_any, json!({"calls": seen.len()}), json!("at least one answer over the ceiling")),
        check("parts_within_ceiling_and_join_to_the_whole", bad.is_empty(), json!({"failed": bad}), json!("no fault")),
    ];
    Ok(record("parts", checks, json!({"project": project, "hub": hub, "largest_file": big, "calls": seen})))
}
