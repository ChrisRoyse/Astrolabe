//! Probe: every tool's `format: json` answer has the one packet shape (#1185 W10).
//!
//! `fsv json <project>`: each of the twelve tools is called through `tools::call` with arguments
//! that make it answer on the named project, plus `format: json`. Each answer must parse as one
//! JSON object with `status` (a status word), `items` (a number), `index` (a string) and `lines`
//! (an array of strings), so a script can filter rows without a model reading them.

use super::{check, record};
use crate::fail::{Fail, Res};
use serde_json::{json, Value};

const STATUSES: [&str; 9] = ["exact", "candidate", "not_in_index", "stale", "ambiguous", "partial", "underpowered", "busy", "error"];

pub fn run(args: &[String]) -> Res<Value> {
    let Some(project) = args.first() else {
        return Err(Fail::new("bad_args", "usage: fsv json <project>", "name an indexed project"));
    };
    let p = crate::base::resolve(Some(project))?;
    let file: String = p.con.query_row("select file_path from nodes where project = ?1 and label = 'Function' and start_line > 0 order by id limit 1", [&p.name], |r| r.get(0)).unwrap_or_default();
    let name: String = p.con.query_row("select name from nodes where project = ?1 and label = 'Function' and file_path = ?2 order by id limit 1", [&p.name, &file], |r| r.get(0)).unwrap_or_default();
    drop(p);
    let calls: Vec<(&str, Value)> = vec![
        ("orient", json!({})),
        ("locate", json!({"text": name})),
        ("explain", json!({"atom": name})),
        ("context", json!({"task": format!("change {name}")})),
        ("trace", json!({"from": name, "direction": "up"})),
        ("history", json!({"atom": name})),
        ("impact", json!({"atoms": [name]})),
        ("check", json!({"files": [file]})),
        ("diagnose", json!({"files": [file]})),
        ("record", json!({"text": "fsv json probe note", "kind": "note"})),
        ("open", json!({"file": format!("{file}:1-3")})),
        ("query", json!({"text": name})),
    ];
    let mut sess = crate::session::Session::default();
    let mut bad = Vec::new();
    let mut seen = Vec::new();
    for (tool, mut a) in calls {
        a["project"] = json!(project);
        a["format"] = json!("json");
        let out = crate::tools::call(tool, &a, &mut sess);
        let v: Option<Value> = out.as_ref().ok().and_then(|s| serde_json::from_str(s.trim()).ok());
        let ok = v.as_ref().is_some_and(|v| {
            v["status"].as_str().is_some_and(|s| STATUSES.contains(&s)) && v["items"].is_u64() && v["index"].is_string() && v["lines"].as_array().is_some_and(|l| l.iter().all(Value::is_string))
        });
        seen.push(json!({"tool": tool, "status": v.as_ref().map(|v| v["status"].clone()), "lines": v.as_ref().and_then(|v| v["lines"].as_array().map(Vec::len))}));
        if !ok {
            bad.push(json!({"tool": tool, "got": out.map(|s| s.chars().take(200).collect::<String>()).unwrap_or_else(|f| format!("error {}", f.code))}));
        }
    }
    let checks = vec![check("every_tool_answers_one_packet_shape_in_json", bad.is_empty(), json!({"failed": bad}), json!("12 of 12"))];
    Ok(record("json", checks, json!({"project": project, "tools": seen})))
}
