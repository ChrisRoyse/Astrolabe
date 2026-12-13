//! Where a function handed to a registrar is run (#1185 trust1: caddy's chain session spent 45
//! calls, most reading from `init`, which `trace up` called the entry point, to the map lookup that
//! runs the directive). `init` registers `parseHandle` with `RegisterHandlerDirective("handle",
//! parseHandle)`; `RegisterHandlerDirective` passes it on, inside a closure, to `RegisterDirective`,
//! which keeps it in `registeredDirectives`; `Setup` and `parseSegmentAsConfig` read that map and
//! run what they find. Execution reaches `parseHandle` through the readers, not through `init`.
//!
//! Read from the text, not the index: the registration line, then the registrar's body (as the
//! index spans it), for the parameter the function arrives in, stored in a container
//! (`m[k] = p`, `m.insert(k, p)`, `m.set(k, p)`, `m.push(p)`, `m = append(m, p)`), or passed on,
//! bare or inside a closure, to another registrar, whose body is read the same way. The readers are
//! the functions that write the container's name outside the registrars.

use super::sites::{statement_text, Site};
use crate::atom::rid;
use crate::base::adapter::Project;
use crate::fail::{sql, Res};
use rusqlite::params;

fn word(c: char) -> bool {
    c.is_alphanumeric() || c == '_'
}

/// The call whose argument list holds position `at` at the top level: the callee's last name
/// segment and the argument's index.
fn call_at(text: &str, at: usize) -> Option<(String, usize)> {
    let b = text.as_bytes();
    let (mut depth, mut commas) = (0i32, 0usize);
    let mut i = at;
    while i > 0 {
        i -= 1;
        match b[i] {
            b')' | b']' | b'}' => depth += 1,
            b'[' | b'{' if depth > 0 => depth -= 1,
            b'[' | b'{' => return None,
            b'(' if depth > 0 => depth -= 1,
            b'(' => {
                let head = text[..i].trim_end();
                let name: String = head.chars().rev().take_while(|c| word(*c)).collect::<Vec<_>>().into_iter().rev().collect();
                return (!name.is_empty() && !matches!(name.as_str(), "if" | "for" | "while" | "match" | "return" | "func" | "fn" | "function")).then_some((name, commas));
            }
            b',' if depth == 0 => commas += 1,
            _ => {}
        }
    }
    None
}

/// Where `name` stands bare as an argument in `text`: before `)` or `,`, after `(` or `,`.
fn bare_at(text: &str, name: &str) -> Option<usize> {
    text.match_indices(name).map(|(i, _)| i).find(|&i| {
        let before = text[..i].trim_end().chars().next_back();
        let after = text[i + name.len()..].trim_start().chars().next();
        !text[..i].chars().next_back().is_some_and(word) && matches!(before, Some('(' | ',')) && matches!(after, Some(')' | ','))
    })
}

/// The parameter names of the definition starting at line `start` of `lines` named `name`.
fn params_of(lines: &[&str], start: i64, name: &str) -> Vec<String> {
    let text: String = lines.iter().skip((start - 1).max(0) as usize).take(12).copied().collect::<Vec<_>>().join(" ");
    let Some(n) = text.find(&format!("{name}(")).or_else(|| text.find(&format!("{name}<"))) else { return Vec::new() };
    let Some(open) = text[n..].find('(').map(|o| n + o) else { return Vec::new() };
    let (mut depth, mut cur, mut out) = (0i32, String::new(), Vec::new());
    for c in text[open + 1..].chars() {
        match c {
            '(' | '[' | '{' | '<' => depth += 1,
            ')' if depth == 0 => break,
            ')' | ']' | '}' | '>' => depth -= 1,
            ',' if depth == 0 => {
                out.push(std::mem::take(&mut cur));
                continue;
            }
            _ => {}
        }
        cur.push(c);
    }
    out.push(cur);
    let names: Vec<String> = out
        .iter()
        .map(|p| p.trim().trim_start_matches("mut ").trim_start_matches('&').trim_start_matches("mut ").chars().take_while(|c| word(*c)).collect::<String>())
        .filter(|s| !s.is_empty())
        .collect();
    // A receiver written in the list is not an argument of the call.
    names.into_iter().filter(|s| !matches!(s.as_str(), "self" | "cls" | "this")).collect()
}

/// The container a line stores `p` in, if it does.
fn stored_in(line: &str, p: &str) -> Option<String> {
    let t = line.trim().trim_end_matches(';');
    let last = |head: &str| -> Option<String> {
        let s: String = head.trim_end().chars().rev().take_while(|c| word(*c)).collect::<Vec<_>>().into_iter().rev().collect();
        (!s.is_empty()).then_some(s)
    };
    // m[k] = p
    if let Some((lhs, rhs)) = t.split_once(" = ").or_else(|| t.split_once("] =").map(|(a, b)| (a, b))) {
        let rhs = rhs.trim();
        if rhs == p && lhs.contains('[') {
            return last(&lhs[..lhs.find('[')?]);
        }
        // m = append(m, p)
        if rhs.starts_with("append(") && bare_at(rhs, p).is_some() {
            return last(lhs);
        }
    }
    // m.insert(k, p), m.set(k, p), m.push(p), ...
    for m in [".insert(", ".set(", ".put(", ".push(", ".push_back(", ".append(", ".add(", ".Store(", ".setdefault("] {
        if let Some(i) = t.find(m) {
            if bare_at(&t[i..], p).is_some() {
                return last(&t[..i]);
            }
        }
    }
    None
}

fn def_of(p: &Project, name: &str) -> Res<Vec<(i64, String, i64, i64)>> {
    let mut st = p
        .con
        .prepare_cached("select id, file_path, start_line, end_line from nodes where project = ?1 and name = ?2 and label in ('Function','Method') limit 8")
        .map_err(|e| sql("registrar", e))?;
    let rows = st.query_map(params![p.name, name], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?))).map_err(|e| sql("registrar", e))?;
    Ok(rows.filter_map(Result::ok).collect())
}

fn read(p: &Project, file: &str) -> Vec<String> {
    std::fs::read(p.root.join(file)).map(|b| String::from_utf8_lossy(&b).lines().map(str::to_string).collect()).unwrap_or_default()
}

/// The steps from a registrar to the container: (registrar, file, line where it stores or passes).
struct Kept {
    steps: Vec<(String, String, i64)>,
    container: String,
    bodies: Vec<(String, i64, i64)>,
}

/// Follows argument `k` into registrar `r`, through at most four registrars.
fn keep(p: &Project, r: &str, k: usize, depth: usize, steps: &mut Vec<(String, String, i64)>, bodies: &mut Vec<(String, i64, i64)>) -> Res<Option<String>> {
    if depth == 4 {
        return Ok(None);
    }
    for (_, file, start, end) in def_of(p, r)? {
        let lines = read(p, &file);
        let refs: Vec<&str> = lines.iter().map(String::as_str).collect();
        let ps = params_of(&refs, start, r);
        let Some(param) = ps.get(k) else { continue };
        bodies.push((file.clone(), start, end));
        for n in (start + 1)..=end.min(refs.len() as i64) {
            let line = refs[(n - 1) as usize];
            if !line.contains(param.as_str()) && !line.contains("func(") && !line.contains('|') && !line.contains("=>") && !line.contains("lambda") {
                continue;
            }
            if let Some(c) = stored_in(line, param) {
                steps.push((r.to_string(), file.clone(), n));
                return Ok(Some(c));
            }
            let stmt = statement_text(&refs, n).unwrap_or_default();
            // Passed on bare: `register(dir, param)`.
            let next = bare_at(&stmt, param).and_then(|i| call_at(&stmt, i));
            // Or inside a closure that calls it, passed on: `RegisterDirective(dir, func(h) { .. param(h) .. })`.
            let next = next.or_else(|| {
                let at = ["func(", "function(", "move |", "lambda", "=>"].iter().filter_map(|m| stmt.find(m)).min()?;
                let uses = (n..=end).any(|m| refs.get((m - 1) as usize).is_some_and(|l| l.match_indices(param.as_str()).any(|(i, _)| !l[..i].chars().next_back().is_some_and(word) && !l[i + param.len()..].chars().next().is_some_and(word))));
                uses.then(|| call_at(&stmt, at)).flatten()
            });
            if let Some((r2, k2)) = next {
                if r2 != r {
                    steps.push((r.to_string(), file.clone(), n));
                    if let Some(c) = keep(p, &r2, k2, depth + 1, steps, bodies)? {
                        return Ok(Some(c));
                    }
                    steps.pop();
                }
            }
        }
        bodies.pop();
    }
    Ok(None)
}

/// The note for an entry point that hands `name` over on line `line` of `file` instead of
/// calling it: the registrars it goes through, the container that keeps it, and the functions
/// that read the container, each with its lines; `None` when the line is not such a registration.
/// `line` is the one the edge records; without one, the first line of the entry point `id` that
/// passes the name bare (a call reference carries no line in the base).
/// `told` holds the containers whose readers this answer has listed already; they are named, not
/// listed again.
pub fn note(p: &Project, id: i64, file: &str, line: Option<i64>, name: &str, told: &mut Vec<String>) -> Res<Option<String>> {
    let lines = read(p, file);
    let refs: Vec<&str> = lines.iter().map(String::as_str).collect();
    let span = super::sites::span(p, id)?.map(|s| (s.1, s.2.min(refs.len() as i64))).unwrap_or((1, refs.len() as i64));
    let candidates: Vec<i64> = match line {
        Some(l) => vec![l],
        None => (span.0..=span.1).filter(|n| refs.get((n - 1) as usize).is_some_and(|l| bare_at(l, name).is_some())).collect(),
    };
    let Some((r, k)) = candidates.iter().find_map(|n| {
        let stmt = statement_text(&refs, *n)?;
        bare_at(&stmt, name).and_then(|i| call_at(&stmt, i))
    }) else {
        return Ok(None);
    };
    let mut steps = Vec::new();
    let mut bodies = Vec::new();
    let Some(container) = keep(p, &r, k, 0, &mut steps, &mut bodies)? else { return Ok(None) };
    let kept = Kept { steps, container, bodies };
    let path: Vec<String> = kept.steps.iter().map(|(r, f, n)| format!("{r} ({f}:{n})")).collect();
    let mut out = format!("      registers {name} with {r}, not a call: {} keeps it in `{}`", path.join(" > "), kept.container);
    if told.contains(&kept.container) {
        out.push_str(&format!("; execution reaches {name} where that is read and run, in the functions listed above for `{}`", kept.container));
        return Ok(Some(out));
    }
    told.push(kept.container.clone());
    // The readers: product code that writes the container's name outside the registrars.
    let files: Vec<(String, bool)> = super::sites::files(p)?.into_iter().filter(|(f, parsed)| *parsed && !crate::pathkind::is_test(f)).collect();
    let found = super::sites::of(p, &files, &[kept.container.as_str()]);
    let inside = |s: &Site| kept.bodies.iter().any(|(f, a, b)| *f == s.file && *a <= s.line && s.line <= *b);
    let mut st = p
        .con
        .prepare_cached("select id, name, start_line from nodes where project = ?1 and file_path = ?2 and label in ('Function','Method') and start_line <= ?3 and end_line >= ?3 order by end_line - start_line limit 1")
        .map_err(|e| sql("reader", e))?;
    let mut readers: Vec<(i64, String, String, i64, Vec<String>)> = Vec::new();
    for s in found[0].iter().filter(|s| s.is_code() && !inside(s)) {
        let row: Option<(i64, String, i64)> = st.query_map(params![p.name, s.file, s.line], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?))).map_err(|e| sql("reader", e))?.filter_map(Result::ok).next();
        let Some((id, fname, start)) = row else { continue };
        let at = format!("{}: {}", s.line, s.text);
        match readers.iter_mut().find(|x| x.0 == id) {
            Some(x) => x.4.push(at),
            None => readers.push((id, fname, s.file.clone(), start, vec![at])),
        }
    }
    if readers.is_empty() {
        out.push_str("; no product function reads it");
        return Ok(Some(out));
    }
    out.push_str(&format!("; execution reaches {name} where that is read and run, in {} function{}:", readers.len(), if readers.len() == 1 { "" } else { "s" }));
    for (id, fname, f, start, ats) in &readers {
        out.push_str(&format!("\n        {fname}  {f}:{start}  {}  {}", rid(*id), ats.join(" · ")));
    }
    out.push_str("\n        the walk goes on up from each: trace from=<its receipt> direction=up");
    Ok(Some(out))
}
