//! Conventions and recipes pass of enrich. Everything here is a count over the history
//! already in the sidecar or over the base graph; nothing is learned.
//!
//! Conventions (`motifs`), each with its support and the total it was counted against:
//!   companion         a file that changes when another does (same commits)
//!   folder-companion  a file name that changes when another name in the same folder does,
//!                     seen across several folders
//!   sibling-test      source files of an area and extension that have a test file by name
//!   extends           classes of a folder that inherit one base
//! Recipes: sets of two to five roles (see `pathkind::role`) that recur as the whole of a
//! commit, with the files of the newest such commit as exemplars.
//!
//! Cost (kubernetes: 10,000 commits, 79,826 touches, 22,830 files): two ordered reads of
//! `touches`, one of the file list, two grouped reads of `INHERITS` edges. The pair counter
//! holds same-folder name pairs only, at most 870 a commit.

use crate::base::adapter::Project;
use crate::fail::{Fail, Res};
use crate::pathkind::{self, area, base, dir, is_test, role, stem_ext, test_names};
use rusqlite::{params, Connection};
use std::collections::{HashMap, HashSet};

pub const SCHEMA: &str = "
create table motifs(id integer primary key, kind text not null, a text not null, b text not null, support integer not null, total integer not null);
create index motifs_a on motifs(kind, a);
create table recipes(id integer primary key, n integer not null, steps text not null, files text not null, words text not null, commit_id integer not null);
create virtual table names using fts5(words, content='', tokenize='unicode61');
create virtual table filewords using fts5(words, content='', tokenize='trigram');
";

const MAX_FILES: usize = 30;
/// A convention needs at least this share of its cases.
const SHARE: (i64, i64) = (7, 10);
const MAX_RECIPES: usize = 30;
const TEST_FORMS: &[&str] = &["<stem>_test", "test_<stem>", "<stem>.test", "<stem>.spec", "<stem>_spec", "<stem>Test", "<stem>Tests"];

#[derive(Default)]
pub struct Stats {
    pub companion: u64,
    pub folder_companion: u64,
    pub sibling_test: u64,
    pub extends: u64,
    pub recipes: u64,
    pub names: u64,
    pub filewords: u64,
}

fn w(what: &str, e: rusqlite::Error) -> Fail {
    Fail::new("sidecar_write_failed", format!("{what}: {e}"), "check free disk space under the cache root, then re-run enrich")
}

fn r(what: &str, e: rusqlite::Error) -> Fail {
    crate::fail::sql(what, e)
}

fn holds(support: i64, total: i64) -> bool {
    support * SHARE.1 >= total * SHARE.0
}

/// Calls `each` with every commit's files, newest commit first.
fn commits(side: &Connection, mut each: impl FnMut(i64, &str, &[(i64, String)])) -> Res<()> {
    let mut st = side
        .prepare("select t.commit_id, t.file_id, f.path, c.subject from touches t join hfiles f on f.id = t.file_id join commits c on c.id = t.commit_id order by t.commit_id")
        .map_err(|e| w("read touches", e))?;
    let mut rows = st.query([]).map_err(|e| w("read touches", e))?;
    let (mut cur, mut subject, mut files): (i64, String, Vec<(i64, String)>) = (0, String::new(), Vec::new());
    while let Some(row) = rows.next().map_err(|e| w("read touches", e))? {
        let id: i64 = row.get(0).map_err(|e| w("read touches", e))?;
        if id != cur {
            if !files.is_empty() {
                each(cur, &subject, &files);
            }
            files.clear();
            cur = id;
            subject = row.get(3).map_err(|e| w("read touches", e))?;
        }
        files.push((row.get(1).map_err(|e| w("read touches", e))?, row.get(2).map_err(|e| w("read touches", e))?));
    }
    if !files.is_empty() {
        each(cur, &subject, &files);
    }
    Ok(())
}

/// How many commits a file needs before it is a role of its own.
pub fn alone_at(total_commits: i64) -> i64 {
    (total_commits * 15 / 1000).max(8)
}

fn step_order(role: &str) -> u8 {
    if role.ends_with("(tests)") {
        1
    } else if role.contains('*') {
        0
    } else {
        2
    }
}

fn history(p: &Project, side: &Connection, stats: &mut Stats) -> Res<()> {
    side.execute(
        "insert into motifs(kind, a, b, support, total) select 'companion', fa.path, fb.path, x.n, x.t from ( \
           select a, b, n, (select count(*) from touches where file_id = a) t from cochange where n >= 5 \
           union all select b, a, n, (select count(*) from touches where file_id = b) t from cochange where n >= 5) x \
         join hfiles fa on fa.id = x.a join hfiles fb on fb.id = x.b where x.n * ?2 >= x.t * ?1 order by x.n desc limit 5000",
        params![SHARE.0, SHARE.1],
    )
    .map_err(|e| w("write companions", e))?;
    stats.companion = side.changes();

    let total_commits: i64 = side.query_row("select count(*) from commits", [], |x| x.get(0)).map_err(|e| w("count commits", e))?;
    let alone_at = alone_at(total_commits);
    let mut own: HashMap<i64, i64> = HashMap::new();
    {
        let mut st = side.prepare("select file_id, count(*) from touches group by file_id").map_err(|e| w("count touches", e))?;
        let rows = st.query_map([], |x| Ok((x.get::<_, i64>(0)?, x.get::<_, i64>(1)?))).map_err(|e| w("count touches", e))?;
        own.extend(rows.filter_map(Result::ok));
    }
    // Same-folder name pairs: (count, up to three distinct folders seen).
    let mut seen_name: HashMap<String, i64> = HashMap::new();
    let mut pair: HashMap<(String, String), (i64, Vec<String>)> = HashMap::new();
    // Role sets: (count, newest commit, its files in role order).
    let mut sets: HashMap<String, (i64, i64, String)> = HashMap::new();
    let role_set = |files: &[(i64, String)], own: &HashMap<i64, i64>| -> Option<(String, String)> {
        let mut roles: Vec<(String, &str)> = files.iter().map(|(id, path)| (role(path, own.get(id).copied().unwrap_or(0), alone_at), path.as_str())).collect();
        roles.sort_by(|x, y| (step_order(&x.0), &x.0).cmp(&(step_order(&y.0), &y.0)));
        roles.dedup_by(|x, y| x.0 == y.0);
        (2..=5).contains(&roles.len()).then(|| (roles.iter().map(|x| x.0.as_str()).collect::<Vec<_>>().join("\n"), roles.iter().map(|x| x.1).collect::<Vec<_>>().join("\n")))
    };
    commits(side, |commit, _, files| {
        if files.len() > MAX_FILES {
            return;
        }
        let mut by_dir: HashMap<&str, Vec<&str>> = HashMap::new();
        for (_, path) in files {
            by_dir.entry(dir(path)).or_default().push(base(path));
        }
        for (d, names) in &by_dir {
            for x in names {
                *seen_name.entry(x.to_string()).or_insert(0) += 1;
                for y in names.iter().filter(|y| *y != x) {
                    let e = pair.entry((x.to_string(), y.to_string())).or_insert((0, Vec::new()));
                    e.0 += 1;
                    if e.1.len() < 3 && !e.1.iter().any(|s| s == d) {
                        e.1.push(d.to_string());
                    }
                }
            }
        }
        if let Some((key, exemplars)) = role_set(files, &own) {
            let e = sets.entry(key).or_insert((0, commit, exemplars));
            e.0 += 1;
        }
    })?;
    let mut put = side.prepare("insert into motifs(kind, a, b, support, total) values (?1, ?2, ?3, ?4, ?5)").map_err(|e| w("write motifs", e))?;
    let mut found: Vec<(&(String, String), i64, i64)> = pair
        .iter()
        .filter(|(k, v)| v.0 >= 8 && v.1.len() >= 3 && holds(v.0, seen_name.get(&k.0).copied().unwrap_or(i64::MAX)))
        .map(|(k, v)| (k, v.0, seen_name[&k.0]))
        .collect();
    found.sort_by(|x, y| y.1.cmp(&x.1).then(x.0.cmp(y.0)));
    for (k, n, total) in found.into_iter().take(500) {
        put.execute(params!["folder-companion", k.0, k.1, n, total]).map_err(|e| w("write motifs", e))?;
        stats.folder_companion += 1;
    }
    drop(pair);

    let floor = (total_commits / 200).max(5);
    // A recipe whose newest exemplar names a file that is gone describes how the code used to be.
    let live = |files: &str| files.lines().all(|f| p.file(f).ok().flatten().is_some());
    let mut chosen: Vec<(&String, &(i64, i64, String))> = sets.iter().filter(|(_, v)| v.0 >= floor && live(&v.2)).collect();
    chosen.sort_by(|x, y| y.1 .0.cmp(&x.1 .0).then(x.0.cmp(y.0)));
    chosen.truncate(MAX_RECIPES);
    let mut said: HashMap<&str, HashMap<String, u32>> = chosen.iter().map(|(k, _)| (k.as_str(), HashMap::new())).collect();
    commits(side, |_, subject, files| {
        if files.len() > MAX_FILES {
            return;
        }
        if let Some((key, _)) = role_set(files, &own) {
            if let Some(counts) = said.get_mut(key.as_str()) {
                for word in pathkind::content_words(subject) {
                    *counts.entry(word).or_insert(0) += 1;
                }
            }
        }
    })?;
    let mut put_recipe = side.prepare("insert into recipes(n, steps, files, words, commit_id) values (?1, ?2, ?3, ?4, ?5)").map_err(|e| w("write recipes", e))?;
    for (key, (n, commit, exemplars)) in chosen {
        let mut top: Vec<(&String, &u32)> = said[key.as_str()].iter().filter(|(_, c)| **c >= 2).collect();
        top.sort_by(|x, y| y.1.cmp(x.1).then(x.0.cmp(y.0)));
        let words: Vec<&str> = top.iter().take(12).map(|x| x.0.as_str()).collect();
        put_recipe.execute(params![n, key, exemplars, words.join(" "), commit]).map_err(|e| w("write recipes", e))?;
        stats.recipes += 1;
    }
    Ok(())
}

fn structure(p: &Project, side: &Connection, stats: &mut Stats) -> Res<()> {
    let mut put = side.prepare("insert into motifs(kind, a, b, support, total) values (?1, ?2, ?3, ?4, ?5)").map_err(|e| w("write motifs", e))?;
    // Source files that have a test file by name, per area and extension.
    let files: Vec<String> = {
        let mut st = p.con.prepare("select rel_path from file_hashes where project = ?1 and rel_path not like '.codebase-memory/%'").map_err(|e| r("list files", e))?;
        let rows = st.query_map([&p.name], |x| x.get(0)).map_err(|e| r("list files", e))?;
        rows.filter_map(Result::ok).collect()
    };
    let names: HashSet<&str> = files.iter().map(|f| base(f)).collect();
    let mut groups: HashMap<(String, String), (i64, i64, [i64; 7])> = HashMap::new();
    for f in files.iter().filter(|f| !is_test(f)) {
        let (_, ext) = stem_ext(base(f));
        if ext.is_empty() {
            continue;
        }
        let g = groups.entry((area(f), ext.to_string())).or_insert((0, 0, [0; 7]));
        g.1 += 1;
        if let Some(form) = test_names(base(f)).iter().position(|t| names.contains(t.as_str())) {
            g.0 += 1;
            g.2[form] += 1;
        }
    }
    let mut found: Vec<_> = groups.iter().filter(|(_, v)| v.1 >= 8 && holds(v.0, v.1)).collect();
    found.sort_by(|x, y| x.0.cmp(y.0));
    for (k, v) in found {
        let form = (0..7).max_by_key(|i| v.2[*i]).unwrap_or(0);
        put.execute(params!["sibling-test", format!("{}|{}", k.0, k.1), format!("{}.{}", TEST_FORMS[form], k.1), v.0, v.1]).map_err(|e| w("write motifs", e))?;
        stats.sibling_test += 1;
    }
    // Classes of a folder that inherit one base.
    let folder = "rtrim(n.file_path, replace(n.file_path, '/', ''))";
    let mut totals: HashMap<String, i64> = HashMap::new();
    {
        let q = format!("select {folder}, count(*) from nodes n where n.project = ?1 and n.label = 'Class' and n.file_path <> '' group by 1 having count(*) >= 5");
        let mut st = p.con.prepare(&q).map_err(|e| r("count classes", e))?;
        let rows = st.query_map([&p.name], |x| Ok((x.get::<_, String>(0)?, x.get::<_, i64>(1)?))).map_err(|e| r("count classes", e))?;
        totals.extend(rows.filter_map(Result::ok));
    }
    let q = format!(
        "select {folder}, t.name, count(distinct n.id) from edges e join nodes n on n.id = e.source_id join nodes t on t.id = e.target_id \
         where e.project = ?1 and e.type = 'INHERITS' and n.label = 'Class' group by 1, 2 having count(distinct n.id) >= 4 order by 1, 2"
    );
    let mut st = p.con.prepare(&q).map_err(|e| r("count bases", e))?;
    let rows: Vec<(String, String, i64)> = st.query_map([&p.name], |x| Ok((x.get(0)?, x.get(1)?, x.get(2)?))).map_err(|e| r("count bases", e))?.filter_map(Result::ok).collect();
    for (d, parent, n) in rows {
        if let Some(total) = totals.get(&d).filter(|t| holds(n, **t)) {
            put.execute(params!["extends", d, parent, n, total]).map_err(|e| w("write motifs", e))?;
            stats.extends += 1;
        }
    }
    Ok(())
}

/// Names split into words, so that `volume manager` finds `VolumeManager` and `volume_manager.go`.
fn names(p: &Project, side: &Connection, stats: &mut Stats) -> Res<()> {
    let mut st = p
        .con
        .prepare("select id, name from nodes where project = ?1 and label in ('Function','Method','Class','Struct','Interface','Enum','Type','File')")
        .map_err(|e| r("read names", e))?;
    let mut rows = st.query([&p.name]).map_err(|e| r("read names", e))?;
    let mut put = side.prepare("insert into names(rowid, words) values (?1, ?2)").map_err(|e| w("write names", e))?;
    while let Some(row) = rows.next().map_err(|e| r("read names", e))? {
        let (id, name): (i64, String) = (row.get(0).map_err(|e| r("name", e))?, row.get(1).map_err(|e| r("name", e))?);
        let words = pathkind::words(&name);
        if !words.is_empty() {
            put.execute(params![id, words.join(" ")]).map_err(|e| w("write names", e))?;
            stats.names += 1;
        }
    }
    Ok(())
}

/// Per code file, the words of its path and of the names it defines, indexed by character
/// trigram so that `evict` finds `eviction_manager.go` and `config` finds `Configuration`.
/// Measured before it was built (flask, 150 later commits): the changed file is in the first
/// ten for 74% of tasks by this ranking alone, against 69% for `context` without it.
fn filewords(p: &Project, side: &Connection, stats: &mut Stats) -> Res<()> {
    let mut ids: HashMap<String, i64> = HashMap::new();
    {
        let mut st = p.con.prepare("select file_path, id from nodes where project = ?1 and label = 'File'").map_err(|e| r("read files", e))?;
        let rows = st.query_map([&p.name], |x| Ok((x.get::<_, String>(0)?, x.get::<_, i64>(1)?))).map_err(|e| r("read files", e))?;
        ids.extend(rows.filter_map(Result::ok));
    }
    let mut st = p
        .con
        .prepare("select file_path, name from nodes where project = ?1 and label in ('Function','Method','Class','Struct','Interface','Enum','Type') and file_path <> '' order by file_path")
        .map_err(|e| r("read names", e))?;
    let mut rows = st.query([&p.name]).map_err(|e| r("read names", e))?;
    let mut put = side.prepare("insert into filewords(rowid, words) values (?1, ?2)").map_err(|e| w("write file words", e))?;
    let (mut cur, mut words): (String, Vec<String>) = (String::new(), Vec::new());
    let mut flush = |file: &str, words: &mut Vec<String>, stats: &mut Stats| -> Res<()> {
        if let Some(id) = ids.get(file).filter(|_| !words.is_empty()) {
            let mut text = String::new();
            let mut seen: HashSet<&str> = HashSet::new();
            for word in words.iter().filter(|x| seen.insert(x.as_str())) {
                if text.len() > 4000 {
                    break;
                }
                text.push_str(word);
                text.push(' ');
            }
            put.execute(params![id, text]).map_err(|e| w("write file words", e))?;
            stats.filewords += 1;
        }
        words.clear();
        Ok(())
    };
    while let Some(row) = rows.next().map_err(|e| r("read names", e))? {
        let (file, name): (String, String) = (row.get(0).map_err(|e| r("name", e))?, row.get(1).map_err(|e| r("name", e))?);
        if file != cur {
            flush(&cur, &mut words, stats)?;
            words = pathkind::words(&file);
            cur = file;
        }
        words.extend(pathkind::words(&name));
    }
    flush(&cur, &mut words, stats)
}

pub fn run(p: &Project, side: &Connection) -> Res<Stats> {
    side.execute_batch(SCHEMA).map_err(|e| w("create the conventions schema", e))?;
    let mut stats = Stats::default();
    history(p, side, &mut stats)?;
    structure(p, side, &mut stats)?;
    names(p, side, &mut stats)?;
    filewords(p, side, &mut stats)?;
    Ok(stats)
}
