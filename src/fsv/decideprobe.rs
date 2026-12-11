//! Probe: `ask` and the decision model (#1185).
//!
//! `fsv decide <project> <selfcheck.jsonl>`: the self-check file holds questions and what the
//! trainer's own reader (`a1.py Model.decide`) made of them. This side must agree; answer within
//! the latency and memory budgets through the real server; an edge answer's total must equal a
//! count read through a separate SQLite connection; and the boundaries must refuse with a typed
//! status: empty question, missing model, malformed model, unknown name, ambiguous name.

use super::{check, record, run_self, status_of, Scratch, Server};
use crate::fail::{io, sql, Fail, Res};
use serde_json::{json, Value};

pub fn run(args: &[String]) -> Res<Value> {
    let (Some(project), Some(selfcheck)) = (args.first(), args.get(1)) else {
        return Err(Fail::new("bad_args", "usage: fsv decide <project> <selfcheck.jsonl>", "write the self-check with a1.py or a2x.py selfcheck"));
    };
    let text = std::fs::read_to_string(selfcheck).map_err(|e| io("probe_input", selfcheck, e, "write the self-check with a1.py or a2x.py selfcheck"))?;
    let cases: Vec<Value> = text.lines().filter_map(|l| serde_json::from_str(l).ok()).collect();
    let mut checks = Vec::new();

    // 1. Parity with the trainer's reader, and the time each decision takes (model load included).
    let (mut same, mut times, mut diffs) = (0usize, Vec::new(), Vec::new());
    for c in &cases {
        let q = c["text"].as_str().unwrap_or("");
        let t = std::time::Instant::now();
        let d = crate::ask::model::decide(q)?;
        times.push(t.elapsed().as_secs_f64() * 1000.0);
        let want = &c["expect"];
        let slots: serde_json::Map<String, Value> = d.slots.iter().map(|(k, v)| (k.clone(), json!(v))).collect();
        let ok = want["id"] == d.id && want["kind"] == d.kind && want["second"] == json!(d.second) && want["slots"] == Value::Object(slots.clone());
        if ok {
            same += 1;
        } else if diffs.len() < 5 {
            diffs.push(json!({"text": q, "python": want, "rust": {"id": d.id, "kind": d.kind, "second": d.second, "slots": slots}}));
        }
    }
    let rate = same as f64 / cases.len().max(1) as f64;
    checks.push(check("rust_matches_trainer", !cases.is_empty() && rate >= 0.995, json!({"same": same, "of": cases.len(), "first_differences": diffs}), json!(">= 0.995 of the self-check")));
    times.sort_by(|a, b| a.partial_cmp(b).unwrap_or(std::cmp::Ordering::Equal));
    let p95 = times.get(times.len() * 95 / 100).copied().unwrap_or(f64::MAX);
    checks.push(check("decide_p95_ms", p95 <= 20.0, json!({"p95_ms": p95, "max_ms": times.last()}), json!("<= 20 ms per question, model load included")));

    // 2. Readback: the callers answer for the most-called atom with a unique name, against the
    //    count of distinct callers read through a separate read-only connection; every one listed.
    let p = crate::base::resolve(Some(project))?;
    let db = crate::paths::base_store()?.join(format!("{project}.db"));
    let other = rusqlite::Connection::open_with_flags(&db, rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY).map_err(|e| sql("open for readback", e))?;
    let (id, name, want): (i64, String, i64) = other
        .query_row(
            "select n.id, n.name, count(distinct e.source_id) c from edges e join nodes n on n.id = e.target_id where e.type = 'CALLS' and n.label in ('Function','Method') \
             and (select count(*) from nodes m where m.name = n.name) = 1 group by n.id order by c desc limit 1",
            [],
            |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
        )
        .map_err(|e| sql("readback pick", e))?;
    let a = crate::atom::by_id(&p, id)?.ok_or_else(|| Fail::new("probe_input", "the picked atom vanished", "re-run"))?;
    let ans = crate::ask::run::edges(&p, &a, &crate::ask::run::Rel { types: vec!["CALLS"], both: false }, false)?;
    checks.push(check("callers_total_matches_sql", ans.total == Some(want) && ans.items == want as usize, json!({"atom": name, "answer_total": ans.total, "answer_items": ans.items}), json!({"sql_count": want})));
    drop(p);

    // 3. The real server: questions answered, memory read from outside the process.
    let mut srv = Server::start(None)?;
    let mut peak = 0u64;
    let mut statuses = std::collections::BTreeMap::new();
    for c in cases.iter().take(60) {
        let pk = srv.call("query", json!({"project": project, "ask": c["text"]}))?;
        *statuses.entry(status_of(&pk)).or_insert(0) += 1;
        if let Some(m) = crate::os::mem(srv.pid()) {
            peak = peak.max(m.peak_working_set);
        }
    }
    let callers = srv.call("query", json!({"project": project, "ask": format!("What calls `{name}`?")}))?;
    let empty = srv.call("query", json!({"project": project, "ask": "   "}))?;
    let unknown = srv.call("query", json!({"project": project, "ask": "What calls `zz_no_such_symbol_qq`?"}))?;
    let amb: Option<String> = other
        .query_row("select name from nodes where label in ('Function','Method') and length(name) > 5 group by name having count(*) between 2 and 6 order by count(*) desc, name limit 1", [], |r| r.get(0))
        .ok();
    let ambiguous = match &amb {
        Some(n) => srv.call("query", json!({"project": project, "ask": format!("What calls `{n}`?")}))?,
        None => String::new(),
    };
    srv.stop();
    checks.push(check("serving_peak_mb", peak > 0 && crate::os::mb(peak) <= 150.0, json!({"peak_mb": crate::os::mb(peak), "statuses": statuses}), json!("<= 150 MB")));
    // A caller reached only through name-matched call edges makes the answer a lead (candidate),
    // as `trace` says of the same edges; counted here on the separate connection.
    let name_matched: i64 = other
        .query_row(
            "select count(*) from (select e.source_id, max(case when coalesce(json_extract(e.properties,'$.strategy'),'') like 'lsp_%' \
             or json_extract(e.properties,'$.strategy') = 'import_map' then 1 else 0 end) f from edges e \
             where e.target_id = ?1 and e.type = 'CALLS' group by e.source_id) where f = 0",
            [id],
            |r| r.get(0),
        )
        .map_err(|e| sql("readback name-matched", e))?;
    let want_status = if name_matched > 0 { "candidate" } else { "exact" };
    checks.push(check(
        "callers_question_answered",
        status_of(&callers) == want_status && callers.contains(&crate::atom::rid(id)) && callers.contains("edge.in.CALLS"),
        json!(callers.lines().take(4).collect::<Vec<_>>()),
        json!({"reading": "edge.in.CALLS about the picked atom", "status": want_status, "name_matched_callers": name_matched}),
    ));
    checks.push(check("empty_question_refused", empty.contains("bad_args"), json!(empty.lines().next()), json!("bad_args")));
    checks.push(check("unknown_name_not_in_index", status_of(&unknown) == "not_in_index", json!(unknown.lines().take(3).collect::<Vec<_>>()), json!("not_in_index")));
    checks.push(check("shared_name_ambiguous", amb.is_some() && status_of(&ambiguous) == "ambiguous", json!({"name": amb, "packet": ambiguous.lines().take(3).collect::<Vec<_>>()}), json!("ambiguous with receipts")));

    // 4. A missing and a malformed model are refused, not guessed around.
    let scratch = Scratch::new("decide")?;
    let junk = scratch.write("junk.bin", "not a model")?;
    let call = format!("{{\"project\":\"{project}\",\"ask\":\"What calls `{name}`?\"}}");
    let (_, out_missing, _) = run_self(&["call", "query", &call], &[("ASTROLABE_DECIDE_MODEL", &scratch.dir.join("none.bin").to_string_lossy())])?;
    let (_, out_junk, _) = run_self(&["call", "query", &call], &[("ASTROLABE_DECIDE_MODEL", &junk.to_string_lossy())])?;
    checks.push(check("missing_model_refused", out_missing.contains("decide_model_missing"), json!(out_missing.lines().next()), json!("decide_model_missing")));
    checks.push(check("malformed_model_refused", out_junk.contains("decide_model_missing"), json!(out_junk.lines().next()), json!("decide_model_missing")));
    Ok(record("decide", checks, json!({"project": project, "selfcheck": selfcheck, "cases": cases.len()})))
}
