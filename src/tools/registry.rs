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

/// The name the call `r(` is reached through in `text`: `pkg` in `pkg.r(`; empty for a bare call
/// or a receiver (`self`, `this`), which says nothing about where `r` is defined.
fn qual_of(text: &str, r: &str) -> String {
    let Some(i) = text.find(&format!(".{r}(")) else { return String::new() };
    let q: String = text[..i].chars().rev().take_while(|c| word(*c)).collect::<Vec<_>>().into_iter().rev().collect();
    if matches!(q.as_str(), "self" | "this" | "cls" | "super") { String::new() } else { q }
}

/// Whether the text after a container's name stores into it: `[..] = v`.
fn stored_into(after: &str) -> bool {
    let Some(rest) = after.strip_prefix('[') else { return false };
    let mut depth = 1;
    for (i, c) in rest.char_indices() {
        match c {
            '[' => depth += 1,
            ']' => {
                depth -= 1;
                if depth == 0 {
                    let t = rest[i + 1..].trim_start();
                    return t.starts_with('=') && !t.starts_with("==");
                }
            }
            _ => {}
        }
    }
    false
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

/// Which of a registrar's names the function arrives in: the parameter at a position (a call
/// `R(key, f)`), or, for a decorator `@R(..)`, any parameter of R or of a function nested in it
/// (`def dec(func): return self.tag(name, func)`), since the decorator hands the function over.
#[derive(Clone, Copy)]
enum Pick {
    At(usize),
    Any,
}

/// Follows the function into registrar `r`, through at most four registrars.
/// `qual` is what the registrar is reached through (`checks` in `@checks.register`, the package in
/// `httpcaddyfile.RegisterDirective(..)`), `from` the file that reaches it. A name several
/// functions share is read as the one whose path holds `qual`, else the ones in `from`'s folder;
/// when neither narrows it, nothing is said (#1185: `@checks.register` read as admin's
/// `FieldListFilter.register`, a different container).
fn keep(p: &Project, r: &str, pick: Pick, qual: &str, from: &str, depth: usize, steps: &mut Vec<(String, String, i64)>, bodies: &mut Vec<(String, i64, i64)>) -> Res<Option<String>> {
    if depth == 4 {
        return Ok(None);
    }
    let mut defs = def_of(p, r)?;
    if defs.len() > 1 {
        let q = qual.to_ascii_lowercase();
        let by_qual: Vec<_> = defs.iter().filter(|d| !q.is_empty() && d.1.to_ascii_lowercase().split('/').any(|s| s == q || s.split('.').next() == Some(q.as_str()))).cloned().collect();
        let home = crate::pathkind::dir(from);
        let by_dir: Vec<_> = defs.iter().filter(|d| crate::pathkind::dir(&d.1) == home).cloned().collect();
        let narrowed = if !by_qual.is_empty() { by_qual } else { by_dir };
        if narrowed.is_empty() {
            // Nothing narrows the name: the one definition that keeps the function, if only one
            // does (`@register.tag`: `Library.tag` stores, `django.test.utils.tag` does not).
            let mut kept: Vec<(String, Vec<(String, String, i64)>, Vec<(String, i64, i64)>)> = Vec::new();
            for d in defs {
                let (mut s, mut bs) = (steps.clone(), bodies.clone());
                if let Some(c) = keep_in(p, r, pick, vec![d], depth, &mut s, &mut bs)? {
                    if !kept.iter().any(|k| k.0 == c) {
                        kept.push((c, s, bs));
                    }
                }
            }
            if kept.len() != 1 {
                return Ok(None);
            }
            let (c, s, bs) = kept.pop().unwrap();
            *steps = s;
            *bodies = bs;
            return Ok(Some(c));
        }
        defs = narrowed;
    }
    keep_in(p, r, pick, defs, depth, steps, bodies)
}

/// `keep` over the given definitions of `r`, the first that keeps the function.
fn keep_in(p: &Project, r: &str, pick: Pick, defs: Vec<(i64, String, i64, i64)>, depth: usize, steps: &mut Vec<(String, String, i64)>, bodies: &mut Vec<(String, i64, i64)>) -> Res<Option<String>> {
    for (_, file, start, end) in defs {
        let lines = read(p, &file);
        let refs: Vec<&str> = lines.iter().map(String::as_str).collect();
        let ps = params_of(&refs, start, r);
        let cands: Vec<String> = match pick {
            Pick::At(k) => ps.get(k).cloned().into_iter().collect(),
            Pick::Any => {
                let mut c = ps.clone();
                for n in (start + 1)..=end.min(refs.len() as i64) {
                    let t = refs[(n - 1) as usize].trim_start();
                    if let Some(rest) = t.strip_prefix("def ").or_else(|| t.strip_prefix("async def ")) {
                        let inner: String = rest.chars().take_while(|c| word(*c)).collect();
                        c.extend(params_of(&refs, n, &inner));
                        c.push(inner);
                    }
                }
                c
            }
        };
        if cands.is_empty() {
            continue;
        }
        bodies.push((file.clone(), start, end));
        // A store in this body first, then what it passes on.
        for n in (start + 1)..=end.min(refs.len() as i64) {
            let line = refs[(n - 1) as usize];
            if let Some(c) = cands.iter().find_map(|c| stored_in(line, c)) {
                steps.push((r.to_string(), file.clone(), n));
                return Ok(Some(c));
            }
        }
        for n in (start + 1)..=end.min(refs.len() as i64) {
          for param in &cands {
            let line = refs[(n - 1) as usize];
            if !line.contains(param.as_str()) && !line.contains("func(") && !line.contains('|') && !line.contains("=>") && !line.contains("lambda") {
                continue;
            }
            let param = param.as_str();
            let stmt = statement_text(&refs, n).unwrap_or_default();
            // Passed on bare: `register(dir, param)`.
            let next = bare_at(&stmt, param).and_then(|i| call_at(&stmt, i)).filter(|(r2, _)| r2 != param);
            // Or inside a closure that calls it, passed on: `RegisterDirective(dir, func(h) { .. param(h) .. })`.
            let next = next.or_else(|| {
                let at = ["func(", "function(", "move |", "lambda", "=>"].iter().filter_map(|m| stmt.find(m)).min()?;
                let uses = (n..=end).any(|m| refs.get((m - 1) as usize).is_some_and(|l| l.match_indices(param).any(|(i, _)| !l[..i].chars().next_back().is_some_and(word) && !l[i + param.len()..].chars().next().is_some_and(word))));
                uses.then(|| call_at(&stmt, at)).flatten()
            });
            if let Some((r2, k2)) = next {
                if r2 != r {
                    steps.push((r.to_string(), file.clone(), n));
                    let q2 = qual_of(&stmt, &r2);
                    if let Some(c) = keep(p, &r2, Pick::At(k2), &q2, &file, depth + 1, steps, bodies)? {
                        return Ok(Some(c));
                    }
                    steps.pop();
                }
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
    let q = candidates.iter().find_map(|n| statement_text(&refs, *n)).map(|s| qual_of(&s, &r)).unwrap_or_default();
    told_of(p, &r, Pick::At(k), &q, file, &format!("registers {name} with {r}, not a call"), name, told)
}

/// The note for a function decorated by a registrar (`@register.tag("for")` above `do_for`):
/// `None` when no decorator above line `start` of `file` leads to a container.
pub fn decorated(p: &Project, file: &str, start: i64, name: &str, told: &mut Vec<String>) -> Res<Option<String>> {
    let lines = read(p, file);
    let mut n = start - 1;
    while n >= 1 {
        let t = lines.get((n - 1) as usize).map(|l| l.trim()).unwrap_or("");
        let Some(d) = t.strip_prefix('@') else { break };
        // `@register.tag("for")` -> `tag`; `@register.simple_tag` -> `simple_tag`.
        let head = d.split('(').next().unwrap_or(d);
        let r = head.rsplit('.').next().unwrap_or(head).trim();
        let q = head.rsplit('.').nth(1).unwrap_or("").trim();
        if !r.is_empty() && r.chars().all(word) {
            if let Some(out) = told_of(p, r, Pick::Any, q, file, &format!("decorated `@{t_}`, so registered, not called", t_ = d), name, told)? {
                return Ok(Some(out));
            }
        }
        n -= 1;
    }
    Ok(None)
}

/// The registrars from `r` on, the container, and its readers, said after `head`.
fn told_of(p: &Project, r: &str, pick: Pick, qual: &str, from: &str, head: &str, name: &str, told: &mut Vec<String>) -> Res<Option<String>> {
    let mut steps = Vec::new();
    let mut bodies = Vec::new();
    let Some(container) = keep(p, r, pick, qual, from, 0, &mut steps, &mut bodies)? else { return Ok(None) };
    let kept = Kept { steps, container, bodies };
    // A local the registrar stores into stands for what it was set from (`checks =
    // self.deployment_checks if .. else self.registered_checks`; `checks.add(check)`).
    let names = aliases(p, &kept);
    let shown: Vec<String> = names.iter().map(|n| format!("`{n}`")).collect();
    let path: Vec<String> = kept.steps.iter().map(|(r, f, n)| format!("{r} ({f}:{n})")).collect();
    let mut out = format!("      {head}: {} keeps it in {}", path.join(" > "), shown.join(" or "));
    let key = names.join(" ");
    if told.contains(&key) {
        out.push_str(&format!("; execution reaches {name} where that is read and run, in the functions listed above for {}", shown.join(" or ")));
        return Ok(Some(out));
    }
    told.push(key);
    // The readers: product code that writes a container's name outside the registrars.
    let files: Vec<(String, bool)> = super::sites::files(p)?.into_iter().filter(|(f, parsed)| *parsed && !crate::pathkind::is_test(f)).collect();
    let refs: Vec<&str> = names.iter().map(String::as_str).collect();
    let found = super::sites::of(p, &files, &refs);
    let inside = |s: &Site| kept.bodies.iter().any(|(f, a, b)| *f == s.file && *a <= s.line && s.line <= *b);
    // A line that only sets the container up (`self.tags = {}`) or stores into it (another
    // registration, `self.tags[func.__name__] = func`) reads nothing from it.
    let setup = |s: &Site, c: &str| {
        s.text.match_indices(c).all(|(i, _)| {
            let after = s.text[i + c.len()..].trim_start();
            (after.starts_with('=') && !after.starts_with("==")) || after.starts_with(':') || stored_into(after)
        })
    };
    // A reader reaches into it: `x.tags`, `tags[`, `tags.get(`; the word in a docstring does not.
    let reads = |s: &Site, c: &str| {
        s.text.match_indices(c).any(|(i, _)| {
            let after = &s.text[i + c.len()..];
            s.text[..i].ends_with('.') || after.starts_with('[') || (after.starts_with('.') && !after.starts_with(".."))
        })
    };
    let candidate: Vec<&Site> = names.iter().zip(&found).flat_map(|(c, ss)| ss.iter().filter(move |s| s.is_code() && !inside(s) && !setup(s, c) && reads(s, c))).collect();
    // The container's own folder first: a name like `tags` is written for other things elsewhere;
    // readers elsewhere are said only when its folder has none.
    let home = kept.steps.last().map(|s| crate::pathkind::dir(&s.1).to_string()).unwrap_or_default();
    let near = candidate.iter().any(|s| crate::pathkind::dir(&s.file) == home);
    let mut st = p
        .con
        .prepare_cached("select id, name, start_line from nodes where project = ?1 and file_path = ?2 and label in ('Function','Method') and start_line <= ?3 and end_line >= ?3 order by end_line - start_line limit 1")
        .map_err(|e| sql("reader", e))?;
    let mut readers: Vec<(i64, String, String, i64, Vec<String>)> = Vec::new();
    for s in candidate.into_iter().filter(|s| !near || crate::pathkind::dir(&s.file) == home) {
        let row: Option<(i64, String, i64)> = st.query_map(params![p.name, s.file, s.line], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?))).map_err(|e| sql("reader", e))?.filter_map(Result::ok).next();
        let Some((id, fname, start)) = row else { continue };
        let at = format!("{}: {}", s.line, s.text);
        match readers.iter_mut().find(|x| x.0 == id) {
            Some(x) => {
                if !x.4.contains(&at) {
                    x.4.push(at)
                }
            }
            None => readers.push((id, fname, s.file.clone(), start, vec![at])),
        }
    }
    if readers.is_empty() {
        out.push_str("; no product function reads it");
        return Ok(Some(out));
    }
    out.push_str(&format!("; execution reaches {name} where that is read and run, in {} function{}:", readers.len(), if readers.len() == 1 { "" } else { "s" }));
    for (id, fname, f, start, ats) in readers.iter_mut() {
        ats.sort_by_key(|a| a.split(':').next().and_then(|n| n.parse::<i64>().ok()).unwrap_or(0));
        let (id, fname, f, start, ats) = (&*id, &*fname, &*f, &*start, &*ats);
        out.push_str(&format!("\n        {fname}  {f}:{start}  {}  {}", rid(*id), ats.join(" · ")));
    }
    out.push_str("\n        the walk goes on up from each: trace from=<its receipt> direction=up");
    Ok(Some(out))
}

/// The names a container found in the last registrar's body stands for: where that body sets it
/// as a local from fields (`c = self.a if .. else self.b`, `let c = &mut self.a`), those fields;
/// else the container itself.
fn aliases(p: &Project, kept: &Kept) -> Vec<String> {
    let c = kept.container.as_str();
    let Some((file, start, end)) = kept.bodies.last() else { return vec![c.to_string()] };
    let lines = read(p, file);
    let refs: Vec<&str> = lines.iter().map(String::as_str).collect();
    for n in (*start + 1)..=(*end).min(refs.len() as i64) {
        let t = refs[(n - 1) as usize].trim_start();
        let t = t.strip_prefix("let mut ").or_else(|| t.strip_prefix("let ")).or_else(|| t.strip_prefix("var ")).or_else(|| t.strip_prefix("const ")).unwrap_or(t);
        let Some(rest) = t.strip_prefix(c) else { continue };
        let rest = rest.trim_start();
        if !(rest.starts_with('=') || rest.starts_with(":=")) || rest.starts_with("==") {
            continue;
        }
        // The statement, joined over its lines, up to where the body's next statement starts.
        let stmt = statement_text(&refs, n).unwrap_or_default();
        let mut fields: Vec<String> = Vec::new();
        for recv in ["self.", "this."] {
            for (i, _) in stmt.match_indices(recv) {
                let f: String = stmt[i + recv.len()..].chars().take_while(|ch| word(*ch)).collect();
                if !f.is_empty() && !fields.contains(&f) {
                    fields.push(f);
                }
            }
        }
        if !fields.is_empty() {
            return fields;
        }
    }
    vec![c.to_string()]
}

/// The names of the definitions enclosing line `n`, innermost first: each less-indented line
/// above that defines a name (`export const f = (..) =>`, `function f`, `def f`, `fn f`, `func f`).
fn enclosing_names(lines: &[&str], n: i64) -> Vec<String> {
    let indent = |l: &str| l.len() - l.trim_start().len();
    let Some(first) = lines.get((n - 1).max(0) as usize) else { return Vec::new() };
    let mut cur = indent(first);
    let mut out = Vec::new();
    for i in (0..(n - 1).max(0) as usize).rev() {
        let l = lines[i];
        if l.trim().is_empty() || indent(l) >= cur {
            continue;
        }
        cur = indent(l);
        let mut words = l.split(|c: char| !word(c)).filter(|w| !w.is_empty());
        let mut w = words.next().unwrap_or("");
        while matches!(w, "export" | "pub" | "async" | "static" | "default" | "public" | "private") {
            w = words.next().unwrap_or("");
        }
        if matches!(w, "const" | "let" | "var" | "function" | "def" | "fn" | "func") {
            if let Some(name) = words.next() {
                out.push(name.to_string());
            }
        }
        if cur == 0 {
            break;
        }
    }
    out
}

/// The field a line gives `name` as its value: `transformHoist: __BROWSER__ ? null : stringifyStatic,`
/// gives `transformHoist`; `None` when the line does not end in the name after `field:`.
fn field_of(text: &str, name: &str) -> Option<String> {
    let t = text.trim().trim_end_matches(',').trim_end_matches('}').trim_end().trim_end_matches(',').trim_end();
    let head = t.strip_suffix(name)?;
    // Not a name reached through another (`loc.start`, `Self::start`).
    if head.chars().next_back().is_some_and(word) || head.ends_with('.') || head.ends_with("::") || head.ends_with("->") {
        return None;
    }
    let (f, _) = head.split_once(':')?;
    let f = f.trim().trim_start_matches('{').trim().trim_matches('"').trim_matches('\'');
    (!f.is_empty() && f.chars().all(word) && !head.contains("::")).then(|| f.to_string())
}

/// Whether code in `site` can name `name` defined in `home`: the same file or folder (a Go package,
/// sibling modules), or a file that imports the name. kubernetes: `Run: main,` in vishhstress
/// stress.go is that package's own `main`, not the 381 other `main`s it was noted under.
fn sees(p: &Project, site: &str, home: &str, name: &str) -> bool {
    let dir = |f: &str| f.rsplit_once('/').map_or(String::new(), |(d, _)| d.to_string());
    site == home
        || dir(site) == dir(home)
        || read(p, site).iter().any(|l| {
            let t = l.trim_start();
            let lead = t.split(|c: char| !word(c)).next().unwrap_or("");
            (["use", "import", "from", "export"].contains(&lead) || t.contains("require(")) && t.split(|c: char| !word(c)).any(|w| w == name)
        })
}

/// The note for an entry point given as a field's value, itself or a definition enclosing it:
/// the lines that give it, and the product functions that call those fields (`.transformHoist(`),
/// where execution reaches it; when none calls them, the functions that read the object holding
/// the field (`knownAdapters[name]`). `None` when no such line is found.
pub fn field_note(p: &Project, file: &str, start: i64, name: &str, told: &mut Vec<String>) -> Res<Option<String>> {
    let lines = read(p, file);
    let refs: Vec<&str> = lines.iter().map(String::as_str).collect();
    let mut names = vec![name.to_string()];
    names.extend(enclosing_names(&refs, start));
    let files: Vec<(String, bool)> = super::sites::files(p)?.into_iter().filter(|(f, parsed)| *parsed && !crate::pathkind::is_test(f)).collect();
    let nrefs: Vec<&str> = names.iter().map(String::as_str).collect();
    let found = super::sites::of(p, &files, &nrefs);
    let mut st = p
        .con
        .prepare_cached("select id, name, start_line from nodes where project = ?1 and file_path = ?2 and label in ('Function','Method') and start_line <= ?3 and end_line >= ?3 order by end_line - start_line limit 1")
        .map_err(|e| sql("field caller", e))?;
    for (n, ss) in names.iter().zip(&found) {
        let given: Vec<(&Site, String)> = ss.iter().filter(|s| s.is_code() && sees(p, &s.file, file, n)).filter_map(|s| field_of(&s.text, n).map(|f| (s, f))).collect();
        if given.is_empty() {
            continue;
        }
        let mut fields: Vec<&str> = Vec::new();
        for (_, f) in &given {
            if !fields.contains(&f.as_str()) {
                fields.push(f);
            }
        }
        let calls = super::sites::of(p, &files, &fields);
        // (id, function, file, start, lines)
        let mut callers: Vec<(i64, String, String, i64, Vec<String>)> = Vec::new();
        let mut add = |c: &Site, callers: &mut Vec<(i64, String, String, i64, Vec<String>)>| -> Res<()> {
            let row: Option<(i64, String, i64)> = st.query_map(params![p.name, c.file, c.line], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?))).map_err(|e| sql("field caller", e))?.filter_map(Result::ok).next();
            if let Some((id, fname, fstart)) = row {
                let at = format!("{}: {}", c.line, c.text);
                match callers.iter_mut().find(|x| x.0 == id) {
                    Some(x) => {
                        if !x.4.contains(&at) {
                            x.4.push(at)
                        }
                    }
                    None => callers.push((id, fname, c.file.clone(), fstart, vec![at])),
                }
            }
            Ok(())
        };
        for (field, cs) in fields.iter().zip(&calls) {
            for c in cs.iter().filter(|c| c.is_code()) {
                let called = c.text.match_indices(*field).any(|(i, _)| {
                    let after = c.text[i + field.len()..].trim_start();
                    c.text[..i].ends_with('.') && (after.starts_with('(') || after.starts_with("?.(") || after.starts_with(")("))
                });
                if called {
                    add(c, &mut callers)?;
                }
            }
        }
        let whose = if n == name { String::new() } else { format!(" (inside {n})") };
        let shown: Vec<String> = given.iter().map(|(s, _)| format!("{}:{}: {}", s.file, s.line, s.text)).collect();
        let mut out = format!("      handed over as a value{whose}: {}", shown.join(" · "));
        let calls_shown: Vec<String> = fields.iter().map(|f| format!("`.{f}(`")).collect();
        let mut how = format!("where {} is called", calls_shown.join(" or "));
        if callers.is_empty() {
            // The object holding the field, read by name (`knownAdapters[id]`).
            let (s0, _) = &given[0];
            let holder = object_of(p, &s0.file, s0.line);
            if let Some(o) = holder {
                let reads = super::sites::of(p, &files, &[o.as_str()]);
                for c in reads[0].iter().filter(|c| c.is_code()) {
                    let reached = c.text.match_indices(o.as_str()).any(|(i, _)| {
                        let after = &c.text[i + o.len()..];
                        after.starts_with('[') || (after.starts_with('.') && !after.starts_with(".."))
                    });
                    if reached && !(c.file == s0.file && c.text.trim_start().starts_with(&format!("const {o}"))) {
                        add(c, &mut callers)?;
                    }
                }
                how = format!("where nothing calls {}, but `{o}`, the object holding it, is read", calls_shown.join(" or "));
            }
        }
        if callers.is_empty() {
            out.push_str(&format!("; no product function calls {}", calls_shown.join(" or ")));
            return Ok(Some(out));
        }
        // Listed once per answer: kubeadm gives 38 phases as `Run: runX,`, each reached where any of
        // the same 275 functions calls `.Run(`.
        let key = format!("{how} {}", callers.len());
        if told.contains(&key) {
            out.push_str(&format!("; execution reaches it {how}, in the {} functions listed above for that", callers.len()));
            return Ok(Some(out));
        }
        told.push(key);
        out.push_str(&format!("; execution reaches it {how}, in {} function{}:", callers.len(), if callers.len() == 1 { "" } else { "s" }));
        for (id, fname, f, fs, ats) in &callers {
            out.push_str(&format!("\n        {fname}  {f}:{fs}  {}  {}", rid(*id), ats.join(" · ")));
        }
        out.push_str("\n        the walk goes on up from each: trace from=<its receipt> direction=up");
        return Ok(Some(out));
    }
    Ok(None)
}

/// The name of the object literal that holds line `n` of `file` as a field: the line above where
/// its unmatched `{` opens, written `const name = {`, `let name = {`, `name = {` or `name: {`.
fn object_of(p: &Project, file: &str, n: i64) -> Option<String> {
    let lines = read(p, file);
    let mut depth = 0i32;
    for m in (1..n).rev() {
        let l = lines.get((m - 1) as usize)?;
        for (i, c) in l.char_indices().rev() {
            match c {
                '}' => depth += 1,
                '{' if depth > 0 => depth -= 1,
                '{' => {
                    let head = l[..i].trim_end().trim_end_matches('=').trim_end().trim_end_matches(':').trim_end();
                    let name: String = head.chars().rev().take_while(|c| word(*c)).collect::<Vec<_>>().into_iter().rev().collect();
                    return (!name.is_empty() && !matches!(name.as_str(), "return" | "export" | "default")).then_some(name);
                }
                _ => {}
            }
        }
    }
    None
}

/// For a method at the top of the product chain (only tests call it in the index): the product
/// functions that make an object of its class, `Class(...)` or `new Class(...)`; execution reaches
/// the method through that object, from outside the index (pytest: `exec_module` of
/// `AssertionRewritingHook`, run by Python's import system, the hook made in `install_importhook`).
pub fn made_note(p: &Project, id: i64, file: &str, start: i64, told: &mut Vec<String>) -> Res<Option<String>> {
    let label: Option<String> = p.con.query_row("select label from nodes where id = ?1", params![id], |r| r.get(0)).ok();
    if label.as_deref() != Some("Method") {
        return Ok(None);
    }
    let class: Option<String> = p
        .con
        .query_row(
            "select name from nodes where project = ?1 and file_path = ?2 and label = 'Class' and start_line <= ?3 and end_line >= ?3 order by end_line - start_line limit 1",
            params![p.name, file, start],
            |r| r.get(0),
        )
        .ok();
    let Some(class) = class else { return Ok(None) };
    let key = format!("made {class}");
    if told.contains(&key) {
        return Ok(Some(format!("      its class `{class}` is made in the functions listed above for it")));
    }
    let files: Vec<(String, bool)> = super::sites::files(p)?.into_iter().filter(|(f, parsed)| *parsed && !crate::pathkind::is_test(f)).collect();
    let found = super::sites::of(p, &files, &[class.as_str()]);
    let mut st = p
        .con
        .prepare_cached("select id, name, start_line from nodes where project = ?1 and file_path = ?2 and label in ('Function','Method') and start_line <= ?3 and end_line >= ?3 order by end_line - start_line limit 1")
        .map_err(|e| sql("class maker", e))?;
    // (id, function, file, start, lines)
    let mut makers: Vec<(i64, String, String, i64, Vec<String>)> = Vec::new();
    // Not a constructor's own definition (serilog `public MappedSink(KeySelector<TKey> ...)`).
    let defines = |text: &str| {
        let t = text.split_whitespace().skip_while(|w| ["public", "private", "protected", "internal", "static"].contains(w)).collect::<Vec<_>>().join(" ");
        t.starts_with(&format!("{class}("))
    };
    for s in found[0].iter().filter(|s| s.kind == "call" && !defines(&s.text)) {
        let row: Option<(i64, String, i64)> = st.query_map(params![p.name, s.file, s.line], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?))).map_err(|e| sql("class maker", e))?.filter_map(Result::ok).next();
        // Not the method itself (black `show` makes the DebugVisitor it is a method of).
        if let Some((fid, fname, fstart)) = row.filter(|r| r.0 != id) {
            let at = format!("{}: {}", s.line, s.text);
            match makers.iter_mut().find(|m| m.0 == fid) {
                Some(m) => m.4.push(at),
                None => makers.push((fid, fname, s.file.clone(), fstart, vec![at])),
            }
        }
    }
    if makers.is_empty() {
        return Ok(None);
    }
    told.push(key);
    let mut out = format!("      its class `{class}` is made in {} product function{}; execution reaches it through that object:", makers.len(), if makers.len() == 1 { "" } else { "s" });
    for (fid, fname, f, fs, ats) in &makers {
        out.push_str(&format!("\n        {fname}  {f}:{fs}  {}  {}", rid(*fid), ats.join(" · ")));
    }
    out.push_str("\n        the walk goes on up from each: trace from=<its receipt> direction=up");
    Ok(Some(out))
}
