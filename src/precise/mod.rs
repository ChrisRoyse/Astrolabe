//! Precise call edges (#1185 W5.3): calls read from a compiler-grade index of the repository (SCIP,
//! made by scip-go, scip-typescript, scip-python, rust-analyzer or scip-dotnet), where one is on
//! this machine.
//!
//! Measured against SCIP on 19 repositories (`eval/edges/precision.py`), the base's name-matched
//! call edges were right 3% to 56% of the time and its resolver-backed ones 65% to 99%; syntax
//! checks at answer time moved precision by one to five points (`eval/edges/syntax.py`). So where
//! a precise index exists it decides: a call it records between two function or method nodes is a
//! resolver-backed edge; a name-matched base edge between two files it covers, which it does not
//! record, is dropped, and a resolver-backed one is shown as name-matched (`~>`); a call it records
//! that the base missed is added.
//!
//! Built at index time (`astrolabe precise <project>`, and after `astrolabe index`), never while
//! serving: each indexer runs once as a child, its SCIP file is read one document at a time, and
//! the calls are written to `<cache>/precise/<project>@<generation>.db` with the index generation they were
//! built against, in the file's name. A different generation is not read: the answer falls back to
//! the base alone.
//! The indexers live under `<cache>/tools`; none is required.

pub mod scip;

use crate::base::adapter::Project;
use crate::fail::{io, sql, Fail, Res};
use rusqlite::{params, Connection, OpenFlags};
use std::collections::{HashMap, HashSet};
use std::path::{Path, PathBuf};
use std::process::Command;

fn dir() -> Res<PathBuf> {
    Ok(crate::paths::root()?.join("precise"))
}

/// One file per project and index generation: a rebuild never replaces a file a serving process
/// has open (Windows refuses that); files of other generations are removed when free.
pub fn db_path(name: &str, generation: &str) -> Res<PathBuf> {
    Ok(dir()?.join(format!("{name}@{generation}.db")))
}

/// Whether precise calls were ever built for the project (any generation).
pub fn built_once(name: &str) -> bool {
    let prefix = format!("{name}@");
    dir().ok().and_then(|d| std::fs::read_dir(d).ok()).is_some_and(|rd| rd.flatten().any(|e| e.file_name().to_string_lossy().starts_with(&prefix)))
}

/// The indexer for one language, when its program is under `<cache>/tools`.
fn indexer(lang: &str, name: &str, out: &Path) -> Res<Option<Command>> {
    let t = crate::paths::root()?.join("tools");
    let o = out.to_string_lossy().to_string();
    let (prog, args): (PathBuf, Vec<String>) = match lang {
        "go" => (t.join("bin").join("scip-go.exe"), vec!["--output".into(), o]),
        "ts" => (t.join("npm/node_modules/.bin/scip-typescript.cmd"), vec!["index".into(), "--infer-tsconfig".into(), "--output".into(), o]),
        "py" => (t.join("npm/node_modules/.bin/scip-python.cmd"), vec!["index".into(), ".".into(), "--project-name".into(), name.into(), "--output".into(), o]),
        "rs" => (t.join("bin").join("rust-analyzer.exe"), vec!["scip".into(), ".".into(), "--output".into(), o]),
        // Runs `dotnet restore` first, which writes `obj/` folders (ignored by git) into the tree.
        "cs" => (t.join("dotnet").join("scip-dotnet.exe"), vec!["index".into(), "--output".into(), o]),
        _ => return Ok(None),
    };
    if !prog.is_file() {
        return Ok(None);
    }
    let mut c = Command::new(prog);
    c.args(args);
    Ok(Some(c))
}

/// Languages of the project an indexer exists for, by the extensions of its indexed files.
fn languages(p: &Project) -> Res<Vec<&'static str>> {
    let mut st = p.con.prepare("select rel_path from file_hashes where project = ?1").map_err(|e| sql("precise", e))?;
    let files: Vec<String> = st.query_map([&p.name], |r| r.get(0)).map_err(|e| sql("precise", e))?.filter_map(Result::ok).collect();
    let has = |exts: &[&str]| files.iter().any(|f| exts.iter().any(|e| f.ends_with(e)));
    let mut out = Vec::new();
    for (lang, exts) in [("go", &[".go"][..]), ("ts", &[".ts", ".tsx", ".js", ".jsx", ".mjs"][..]), ("py", &[".py"][..]), ("rs", &[".rs"][..]), ("cs", &[".cs"][..])] {
        if has(exts) {
            out.push(lang);
        }
    }
    Ok(out)
}

/// Seconds one indexer may run (`ASTROLABE_PRECISE_SECS`, default 600): scip-python ran past 11
/// minutes on astropy without finishing.
fn limit_secs() -> u64 {
    std::env::var("ASTROLABE_PRECISE_SECS").ok().and_then(|v| v.parse().ok()).unwrap_or(600)
}

/// Runs the indexer to its end, or stops it and its children at the time limit.
fn run_bounded(c: &mut Command) -> bool {
    let Ok(mut child) = c.spawn() else { return false };
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(limit_secs());
    loop {
        match child.try_wait() {
            Ok(Some(_)) => return true,
            Ok(None) if std::time::Instant::now() < deadline => std::thread::sleep(std::time::Duration::from_millis(500)),
            _ => {
                let _ = Command::new("taskkill").args(["/T", "/F", "/PID", &child.id().to_string()]).output();
                let _ = child.wait();
                return false;
            }
        }
    }
}

fn hash(s: &str) -> u64 {
    let mut h: u64 = 0xcbf29ce484222325;
    for b in s.as_bytes() {
        h ^= *b as u64;
        h = h.wrapping_mul(0x100000001b3);
    }
    h
}

/// Function and method spans per file, innermost found by `at`.
struct Spans(HashMap<String, Vec<(i64, i64, i64)>>);

impl Spans {
    fn at(&self, file: &str, line: i64) -> Option<i64> {
        self.0.get(file)?.iter().filter(|(s, e, _)| *s <= line && line <= *e).min_by_key(|(s, e, _)| e - s).map(|x| x.2)
    }
}

pub struct Built {
    pub languages: Vec<String>,
    /// Indexers stopped at the time limit: their language falls back to the base's edges.
    pub skipped: Vec<String>,
    pub files: usize,
    pub calls: usize,
    pub wall_ms: u128,
}

/// Runs each available indexer and writes the precise calls for the project's current generation.
pub fn build(p: &Project) -> Res<Built> {
    let t0 = std::time::Instant::now();
    std::fs::create_dir_all(dir()?).map_err(|e| io("precise_write", "create the precise folder", e, "check the cache folder"))?;
    let mut scips = Vec::new();
    let mut langs = Vec::new();
    let mut skipped = Vec::new();
    for lang in languages(p)? {
        let out = dir()?.join(format!("{}.{lang}.scip", p.name));
        let _ = std::fs::remove_file(&out);
        let Some(mut c) = indexer(lang, &p.name, &out)? else { continue };
        let ok = run_bounded(c.current_dir(&p.root).stdout(std::process::Stdio::null()).stderr(std::process::Stdio::null()));
        if !ok {
            skipped.push(format!("{lang} (indexer ran past {} s and was stopped)", limit_secs()));
            let _ = std::fs::remove_file(&out);
            continue;
        }
        if out.is_file() && std::fs::metadata(&out).map(|m| m.len() > 0).unwrap_or(false) {
            scips.push(out);
            langs.push(lang.to_string());
        }
    }
    let mut spans: HashMap<String, Vec<(i64, i64, i64)>> = HashMap::new();
    {
        let mut st = p
            .con
            .prepare("select id, file_path, start_line, end_line from nodes where project = ?1 and label in ('Function','Method') and start_line > 0")
            .map_err(|e| sql("precise", e))?;
        let rows = st.query_map([&p.name], |r| Ok((r.get::<_, i64>(0)?, r.get::<_, String>(1)?, r.get::<_, i64>(2)?, r.get::<_, i64>(3)?))).map_err(|e| sql("precise", e))?;
        for (id, f, s, e) in rows.filter_map(Result::ok) {
            spans.entry(f).or_default().push((s, e.max(s), id));
        }
    }
    let spans = Spans(spans);
    // Pass 1: the node each callable symbol is defined in. Pass 2: calls between nodes.
    let mut defs: HashMap<u64, i64> = HashMap::new();
    let mut covered: HashSet<String> = HashSet::new();
    for s in &scips {
        scip::each_document(s, |d| {
            covered.insert(d.path.clone());
            for o in d.occs.iter().filter(|o| o.def && o.symbol.ends_with(").")) {
                if let Some(n) = spans.at(&d.path, o.line as i64 + 1) {
                    defs.entry(hash(&o.symbol)).or_insert(n);
                }
            }
            Ok(())
        })?;
    }
    let mut calls: HashMap<(i64, i64), i64> = HashMap::new();
    for s in &scips {
        scip::each_document(s, |d| {
            for o in d.occs.iter().filter(|o| !o.def) {
                let Some(&callee) = defs.get(&hash(&o.symbol)) else { continue };
                let line = o.line as i64 + 1;
                if let Some(caller) = spans.at(&d.path, line).filter(|c| *c != callee) {
                    calls.entry((caller, callee)).or_insert(line);
                }
            }
            Ok(())
        })?;
    }
    let final_path = db_path(&p.name, &p.generation)?;
    let tmp = final_path.with_extension("db.tmp");
    let _ = std::fs::remove_file(&tmp);
    {
        let w = |e| sql("write precise calls", e);
        let mut con = Connection::open(&tmp).map_err(w)?;
        con.execute_batch(
            "pragma journal_mode = off; create table meta(k text primary key, v text); create table covered(file text primary key) without rowid; \
             create table calls(source_id integer, target_id integer, line integer, primary key(source_id, target_id)) without rowid; \
             create index calls_target on calls(target_id);",
        )
        .map_err(w)?;
        let tx = con.transaction().map_err(w)?;
        tx.execute("insert into meta values ('generation', ?1), ('languages', ?2)", params![p.generation, langs.join(",")]).map_err(w)?;
        for f in &covered {
            tx.execute("insert or ignore into covered values (?1)", [f]).map_err(w)?;
        }
        for ((s, t), l) in &calls {
            tx.execute("insert into calls values (?1, ?2, ?3)", params![s, t, l]).map_err(w)?;
        }
        tx.commit().map_err(w)?;
    }
    // A rebuild that lost a language to the time limit does not replace a whole one.
    if !skipped.is_empty() && final_path.is_file() {
        let _ = std::fs::remove_file(&tmp);
        skipped.push("the earlier file for this generation was kept".to_string());
        return Ok(Built { languages: langs, skipped, files: covered.len(), calls: calls.len(), wall_ms: t0.elapsed().as_millis() });
    }
    let _ = std::fs::remove_file(&final_path);
    if let Err(e) = std::fs::rename(&tmp, &final_path) {
        // The same generation's file is open in a serving process (Windows will not replace it):
        // it was built from the same index, so it is kept and the new copy dropped.
        let _ = std::fs::remove_file(&tmp);
        if !final_path.is_file() {
            return Err(io("precise_write", "swap in the precise calls", e, "check the cache folder"));
        }
        skipped.push("rebuild not swapped in: this generation's file is open in a serving process and was kept".to_string());
    }
    // Other generations' files: removed where no process holds them open.
    let prefix = format!("{}@", p.name);
    if let Ok(rd) = std::fs::read_dir(dir()?) {
        for e in rd.flatten() {
            let n = e.file_name().to_string_lossy().to_string();
            if n.starts_with(&prefix) && n.ends_with(".db") && e.path() != final_path {
                let _ = std::fs::remove_file(e.path());
            }
        }
    }
    for s in &scips {
        let _ = std::fs::remove_file(s);
    }
    Ok(Built { languages: langs, skipped, files: covered.len(), calls: calls.len(), wall_ms: t0.elapsed().as_millis() })
}

/// The precise calls of one project, when built against its current generation.
pub struct Precise {
    con: Connection,
}

pub fn open(name: &str, generation: &str) -> Option<Precise> {
    let path = db_path(name, generation).ok()?;
    if !path.is_file() {
        return None;
    }
    let con = Connection::open_with_flags(path, OpenFlags::SQLITE_OPEN_READ_ONLY | OpenFlags::SQLITE_OPEN_NO_MUTEX).ok()?;
    let g: String = con.query_row("select v from meta where k = 'generation'", [], |r| r.get(0)).ok()?;
    (g == generation).then_some(Precise { con })
}

impl Precise {
    pub fn covers(&self, file: &str) -> bool {
        self.con.prepare_cached("select 1 from covered where file = ?1").and_then(|mut s| s.exists([file])).unwrap_or(false)
    }
    /// Calls out of (`out`) or into the node: the other node and the call line.
    pub fn calls(&self, id: i64, out: bool) -> Res<Vec<(i64, i64)>> {
        let q = if out { "select target_id, line from calls where source_id = ?1" } else { "select source_id, line from calls where target_id = ?1" };
        let mut st = self.con.prepare_cached(q).map_err(|e| sql("read precise calls", e))?;
        let rows = st.query_map([id], |r| Ok((r.get(0)?, r.get(1)?))).map_err(|e| sql("read precise calls", e))?;
        Ok(rows.filter_map(Result::ok).collect())
    }
}

/// `astrolabe precise <project>`: build the precise calls now.
pub fn command(args: &[String]) -> Res<String> {
    let name = args.first().ok_or_else(|| Fail::new("bad_args", "usage: astrolabe precise <project>", "name an indexed project"))?;
    let p = crate::base::resolve(Some(name))?;
    let b = build(&p)?;
    Ok(format!(
        "{{\"project\":\"{}\",\"languages\":\"{}\",\"skipped\":{:?},\"files\":{},\"calls\":{},\"seconds\":{:.1}}}\n",
        p.name,
        b.languages.join(","),
        b.skipped.join("; "),
        b.files,
        b.calls,
        b.wall_ms as f64 / 1000.0
    ))
}
