//! `orient`: what this repository is and where to start. Built from sidecar aggregates,
//! so it reads a few dozen rows. `area: "index"` reports the state of the index itself.

use super::{budget_of, Ctx};
use crate::atom::rid;
use crate::base::adapter::Project;
use crate::fail::{sql, Res};
use crate::gate::{self, Status};
use crate::packet::{bytes_for, Packet, OVERHEAD};
use crate::sidecar::{Fact, Side};
use rusqlite::params;
use serde_json::Value;

/// Marker files and the commands they usually mean. Reported as likely, not as fact.
const MARKERS: &[(&str, &str)] = &[
    ("Cargo.toml", "cargo build · cargo test"),
    ("go.mod", "go build ./... · go test ./..."),
    ("pyproject.toml", "pip install -e . · pytest"),
    ("package.json", "npm install · npm test"),
    ("pom.xml", "mvn package · mvn test"),
    ("build.gradle", "gradle build · gradle test"),
    ("Makefile", "make · make test"),
    ("CMakeLists.txt", "cmake -B build · cmake --build build"),
];

fn list(facts: &[Fact], with_ids: bool, max: usize) -> String {
    let mut s = String::new();
    for f in facts.iter().take(max) {
        s.push_str("  ");
        s.push_str(&f.key);
        if f.n > 1 {
            s.push_str(&format!("({})", f.n));
        }
        if let (true, Some(id)) = (with_ids, f.node_id) {
            s.push(' ');
            s.push_str(&rid(id));
        }
    }
    s
}

fn has_file(p: &Project, rel: &str) -> bool {
    p.file(rel).ok().flatten().is_some()
}

/// The first prose line of the README, when it is indexed and unchanged.
fn about(p: &Project) -> Option<String> {
    let name = ["README.md", "README.rst", "README.txt", "README"].into_iter().find(|n| has_file(p, n))?;
    if gate::file_state(p, name).ok()? != gate::FileState::Clean {
        return None;
    }
    let text = std::fs::read_to_string(p.root.join(name)).ok()?;
    let line = text.lines().map(str::trim).find(|l| l.len() > 30 && !l.starts_with(['#', '<', '!', '[', '=', '-', '|', '`', '.']))?;
    Some(line.chars().take(220).collect())
}

/// The kernel: the symbols from which the rest is one step away, the most connected of
/// them grouped by area. Reads 80 kernel rows and their nodes.
fn kernel(p: &Project, side: &Side) -> Res<String> {
    let recall: f64 = side.meta("kernel_recall")?.parse().unwrap_or(0.0);
    let (size, connected): (f64, f64) = (side.meta("kernel_size")?.parse().unwrap_or(0.0), side.meta("kernel_connected")?.parse().unwrap_or(1.0));
    let mut b = format!(
        "kernel  {size} symbols ({:.1}% of those with recorded links) are one step from {:.0}% of every symbol's neighbours; most connected, by area:\n",
        100.0 * size / connected.max(1.0),
        100.0 * recall
    );
    let mut areas: Vec<(String, Vec<String>)> = Vec::new();
    for (id, links) in side.kernel_top(80)? {
        let Some(a) = crate::atom::by_id(p, id)? else { continue };
        if a.file.is_empty() || a.file.starts_with('<') || a.is_test() || crate::pathkind::is_test(&a.file) {
            continue;
        }
        let area = crate::pathkind::area(&a.file);
        let entry = format!("{}({links}) {}", a.name, rid(id));
        match areas.iter().position(|x| x.0 == area) {
            Some(i) if areas[i].1.len() < 5 => areas[i].1.push(entry),
            Some(_) => {}
            None if areas.len() < 8 => areas.push((area, vec![entry])),
            None => {}
        }
    }
    for (area, names) in areas {
        b.push_str(&format!("  {area}  {}\n", names.join("  ")));
    }
    Ok(b)
}

fn overview(p: &Project, side: &Side) -> Res<(String, usize)> {
    let mut b = String::new();
    let labels = side.facts("label", 30)?;
    let count = |l: &str| labels.iter().find(|f| f.key == l).map(|f| f.n).unwrap_or(0);
    b.push_str(&format!(
        "project {} · {} files · {} functions · {} methods · {} types · commit {}\n",
        p.name,
        side.meta("files")?,
        count("Function"),
        count("Method"),
        count("Class") + count("Struct") + count("Interface") + count("Enum") + count("Type"),
        side.meta("commit")?.chars().take(8).collect::<String>()
    ));
    if let Some(a) = about(p) {
        b.push_str(&format!("about  {a}\n"));
    }
    let langs: Vec<Fact> = side.facts("lang", 15)?.into_iter().filter(|f| !f.key.contains('/')).collect();
    b.push_str(&format!("langs{}\n", list(&langs, false, 8)));
    let unread = side.facts("unread", 1000)?;
    if !unread.is_empty() {
        let total: i64 = unread.iter().map(|f| f.n).sum();
        let more = if unread.len() > 8 { format!("  +{} more kinds", unread.len() - 8) } else { String::new() };
        b.push_str(&format!("unread  {total} files with no symbols in the index:{}{more} · `locate` searches their text; trace, impact and the counts above do not see them\n", list(&unread, false, 8)));
    }
    let build: Vec<&str> = MARKERS.iter().filter(|(m, _)| has_file(p, m)).map(|(_, c)| *c).take(3).collect();
    if !build.is_empty() {
        b.push_str(&format!("build  likely: {}\n", build.join(" | ")));
    }
    b.push_str(&format!("areas{}\n", list(&side.facts("area", 40)?, false, 14)));
    let entry = side.facts("entry", 200)?;
    if !entry.is_empty() {
        b.push_str(&format!("entry{}{}\n", list(&entry, true, 8), if entry.len() > 8 { format!("  +{}", entry.len() - 8) } else { String::new() }));
    }
    if side.kernel_admitted() {
        b.push_str(&kernel(p, side)?);
    } else {
        b.push_str(&format!("core  most called:{}\n", list(&side.facts("fanin", 200)?, true, 12)));
    }
    let hot = side.facts("hot", 50)?;
    if !hot.is_empty() {
        b.push_str(&format!("hot  most changed:{}\n", list(&hot, false, 6)));
    }
    Ok((b, 1))
}

fn index_state(p: &Project, side: &Side) -> Res<(String, usize, Vec<String>)> {
    // One `stat` per indexed file; hashes only where size or time differ.
    let mut st = p.con.prepare("select rel_path from file_hashes where project = ?1 and rel_path not like '.codebase-memory/%'").map_err(|e| sql("list files", e))?;
    let files: Vec<String> = st.query_map([&p.name], |r| r.get(0)).map_err(|e| sql("list files", e))?.filter_map(Result::ok).collect();
    let mut changed = Vec::new();
    for f in &files {
        if gate::file_state(p, f)? == gate::FileState::Stale {
            changed.push(f.clone());
        }
    }
    let mut b = format!("project {} · root {}\n", p.name, p.root.display());
    let schema: i64 = p.con.query_row("pragma user_version", [], |r| r.get(0)).unwrap_or(0);
    b.push_str(&format!("index {} · base schema {schema} (releases {}) · commit {}\n", p.generation, crate::paths::SUPPORTED_BASE.join(", "), side.meta("commit")?));
    b.push_str(&format!("files {} · changed since indexing {} · byte spans {} · skipped at enrich {}\n", files.len(), changed.len(), side.meta("spans")?, side.meta("files_skipped")?));
    b.push_str(&format!("coverage gaps{}\n", list(&side.facts("coverage", 10)?, false, 10)));
    b.push_str("budgets  idle 60 MB · query 150 MB · enrich 1 GiB · 12 tools · lenses admitted: none\n");
    for (name, root, last) in crate::sync::watch::status().into_iter().filter(|w| w.0 == p.name) {
        let said = match last {
            None => "no pass yet".to_string(),
            Some(Ok(s)) => format!("last pass {} {} file(s) in {:.1} s", s.action, s.files, s.wall_ms as f64 / 1000.0),
            Some(Err(e)) => format!("last pass failed: {e}"),
        };
        b.push_str(&format!("watching {} for {name}: saved files are patched into the index · {said}\n", root.display()));
    }
    if !changed.is_empty() {
        b.push_str("`orient {\"area\": \"index\", \"refresh\": true}` patches the changed files in now; `astrolabe ensure --force` re-indexes in full\n");
    }
    changed.truncate(10);
    Ok((b, 1, changed))
}

/// What the base alone says: files, languages and top-level folders, when no sidecar exists.
fn base_only(p: &Project) -> Res<(String, usize)> {
    let q = |sql_text: &str| -> Res<Vec<(String, i64)>> {
        let mut st = p.con.prepare(sql_text).map_err(|e| sql("orient", e))?;
        let rows = st.query_map(params![p.name], |r| Ok((r.get::<_, String>(0)?, r.get::<_, i64>(1)?))).map_err(|e| sql("orient", e))?;
        Ok(rows.filter_map(Result::ok).collect())
    };
    let files: i64 = p.con.query_row("select count(*) from file_hashes where project = ?1", params![p.name], |r| r.get(0)).map_err(|e| sql("orient", e))?;
    let langs = q("select case when instr(rel_path,'.') = 0 then '(none)' else lower(replace(rel_path, rtrim(rel_path, replace(rel_path,'.','')), '')) end x, count(*) \
                   from file_hashes where project = ?1 group by x order by 2 desc limit 15")?;
    let areas = q("select case when instr(rel_path,'/') = 0 then '.' else substr(rel_path, 1, instr(rel_path,'/') - 1) end d, count(*) \
                   from file_hashes where project = ?1 group by d order by 2 desc")?;
    let show = |v: &[(String, i64)]| v.iter().map(|(k, n)| format!(" {k} {n}")).collect::<String>();
    let b = format!("repository {} · {files} files · root {}\nlanguages{}\nareas{}\nzoom in: orient area=<folder>\n", p.name, p.root.display(), show(&langs), show(&areas));
    Ok((b, files as usize))
}

fn area(p: &Project, prefix: &str) -> Res<(String, usize)> {
    let prefix = prefix.replace('\\', "/").trim_matches('/').to_string();
    let like = format!("{prefix}/%");
    let files: i64 = p.con.query_row("select count(*) from file_hashes where project = ?1 and rel_path like ?2", params![p.name, like], |r| r.get(0)).map_err(|e| sql("count area", e))?;
    if files == 0 {
        return Ok((format!("no indexed file is under `{prefix}/`\n"), 0));
    }
    let nodes: i64 = p.con.query_row("select count(*) from nodes where project = ?1 and file_path like ?2", params![p.name, like], |r| r.get(0)).map_err(|e| sql("count area", e))?;
    let mut b = format!("area {prefix}/ · {files} files · {nodes} atoms\n");
    let cut = prefix.len() as i64 + 2;
    let mut st = p
        .con
        .prepare("select case when instr(substr(rel_path, ?3), '/') = 0 then substr(rel_path, ?3) else substr(rel_path, ?3, instr(substr(rel_path, ?3), '/')) end d, count(*) \
                  from file_hashes where project = ?1 and rel_path like ?2 group by d order by 2 desc, 1 limit 16")
        .map_err(|e| sql("list area", e))?;
    let subs: Vec<(String, i64)> = st.query_map(params![p.name, like, cut], |r| Ok((r.get(0)?, r.get(1)?))).map_err(|e| sql("list area", e))?.filter_map(Result::ok).collect();
    b.push_str("holds");
    for (d, n) in &subs {
        b.push_str(&format!("  {d}{}", if *n > 1 { format!("({n})") } else { String::new() }));
    }
    b.push('\n');
    if nodes > 20_000 {
        b.push_str("too large to rank its symbols here; pass a narrower area\n");
        return Ok((b, 1));
    }
    let mut st = p
        .con
        .prepare("select n.name, n.id, (select count(*) from edges e where e.target_id = n.id and e.type = 'CALLS') c from nodes n \
                  where n.project = ?1 and n.file_path like ?2 and n.label in ('Function','Method','Class','Struct','Interface') \
                  and coalesce(json_extract(n.properties,'$.is_test'),0) = 0 order by c desc, n.name limit 14")
        .map_err(|e| sql("rank area", e))?;
    let top: Vec<Fact> = st
        .query_map(params![p.name, like], |r| Ok(Fact { key: r.get(0)?, node_id: Some(r.get(1)?), n: r.get(2)? }))
        .map_err(|e| sql("rank area", e))?
        .filter_map(Result::ok)
        .collect();
    b.push_str(&format!("core  most called:{}\n", list(&top, true, 14)));
    Ok((b, 1))
}

pub fn call(args: &Value) -> Res<String> {
    let budget = budget_of(args)?;
    // A refresh runs before any handle on the database is opened.
    let mut refreshed = String::new();
    if args["area"].as_str() == Some("index") && args["refresh"].as_bool() == Some(true) {
        let dir = match args["project"].as_str() {
            // A path is indexed as given, whether or not an index of it exists yet.
            Some(name) if std::path::Path::new(name).is_dir() => std::path::PathBuf::from(name),
            Some(name) => crate::base::resolve(Some(name))?.root.clone(),
            None => std::env::current_dir().map_err(|e| crate::fail::io("no_cwd", "read the working directory", e, "pass `project`"))?,
        };
        // A refresh brings the index up to the files: a new repository is indexed, changed files
        // are patched in (`sync`); a full re-index is `astrolabe ensure --force`. A refresh another
        // job is already running is not a failure: answer from the index as it is.
        refreshed = match crate::refresh::ensure_line(&dir, false) {
            Ok(l) => format!("{l}\n"),
            Err(f) if f.code == "busy" => "a refresh is already running (another index job holds the lease); this answer is from the index as it was\n".to_string(),
            Err(f) => return Err(f),
        };
    }
    let ctx = Ctx::open(args)?;
    if ctx.side.is_none() {
        refreshed.push_str("the summary tables for this index could not be built now (another index job holds the lease); this answer is from the base graph alone\n");
    }
    let Some(side) = ctx.side.as_ref() else {
        let (b, n) = base_only(&ctx.p)?;
        let pk = Packet::new(if n == 0 { Status::NotInIndex } else { Status::Exact }, n, &ctx.p.generation, format!("{refreshed}{b}"));
        return Ok(pk.emit(args, budget));
    };
    let mut stale = Vec::new();
    let (mut body, items) = match args["area"].as_str().map(str::trim).filter(|s| !s.is_empty()) {
        None => overview(&ctx.p, side)?,
        Some("index") => {
            let (b, n, changed) = index_state(&ctx.p, side)?;
            stale = changed;
            (format!("{refreshed}{b}"), n)
        }
        Some(prefix) => area(&ctx.p, prefix)?,
    };
    let cap = bytes_for(budget).saturating_sub(OVERHEAD);
    if body.len() > cap {
        let mut kept = String::new();
        for l in body.lines() {
            if kept.len() + l.len() + 1 > cap {
                break;
            }
            kept.push_str(l);
            kept.push('\n');
        }
        kept.push_str("cut for the budget\n");
        body = kept;
    }
    let status = if items == 0 { Status::NotInIndex } else if stale.is_empty() { Status::Exact } else { Status::Stale };
    let mut pk = Packet::new(status, items, &ctx.p.generation, body);
    pk.stale_files = stale;
    if args["area"].is_null() {
        pk.next = vec!["orient area=<folder>".to_string(), "locate text=<what you need>".to_string()];
    }
    Ok(pk.emit(args, budget))
}
