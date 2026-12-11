//! Writes the overlay's rows for the changed files into the project's index, in one transaction.
//!
//! A symbol the changed files still define (same qualified name) keeps its row id: the edges of
//! unchanged code into it stay as the full index resolved them. Its own edges are replaced by the
//! overlay's. Where the overlay did not reproduce one of the full index's edges and the symbol's
//! new source still names the other end, the full index's edge is kept. A call in new or changed
//! code that neither resolved is matched by name when exactly one function or method in the
//! repository has that name (strategy `astrolabe_unique_name`, not resolver-backed). Symbols gone
//! from the files are deleted with their edges; an edge of unchanged code into one of them moves
//! to a symbol the patch added with the same name and kind, when there is exactly one.

use super::overlay::{Plan, Read};
use super::text;
use crate::base::adapter::Project;
use crate::fail::{Fail, Res};
use rusqlite::{params, Connection, OptionalExtension};
use std::collections::{HashMap, HashSet};

/// Edge types the base derives from history or similarity rather than from the file's text: an
/// overlay cannot recompute them, so the full index's rows are kept as they are.
const NOT_FROM_TEXT: &[&str] = &["FILE_CHANGES_WITH", "SIMILAR_TO", "SEMANTICALLY_RELATED"];

#[derive(Default, Debug, Clone)]
pub struct Stats {
    pub kept_nodes: usize,
    pub added_nodes: usize,
    pub removed_nodes: usize,
    pub conflicts: usize,
    pub overlay_edges: usize,
    pub kept_edges: usize,
    pub named_edges: usize,
    pub retargeted: usize,
}

/// What the sidecar needs afterwards: removed ids, and every symbol of the changed files with its span.
pub struct Applied {
    pub stats: Stats,
    pub removed: Vec<i64>,
    pub spans: Vec<(i64, String, i64, i64)>,
}

fn w(what: &str, e: rusqlite::Error) -> Fail {
    Fail::new("patch_failed", format!("{what}: {e}"), "the index is left as it was; `orient {\"refresh\": true}` re-indexes in full")
}

struct ONode {
    label: String,
    name: String,
    qn: String,
    file: String,
    start: i64,
    end: i64,
    props: String,
}

/// The body text the base fingerprints a symbol by; equal text means the symbol did not change.
fn body_key(props: &str) -> Option<String> {
    let v: serde_json::Value = serde_json::from_str(props).ok()?;
    Some(format!("{}|{}", v["bt"].as_str()?, v["signature"].as_str().unwrap_or("")))
}

pub fn apply(main: &Project, o: Option<&Project>, plan: &Plan, read: &[Read]) -> Res<Applied> {
    let db = crate::paths::base_store()?.join(format!("{}.db", main.name));
    let con = Connection::open(&db).map_err(|e| w("open the index for writing", e))?;
    con.busy_timeout(std::time::Duration::from_secs(60)).map_err(|e| w("set busy_timeout", e))?;
    con.execute_batch("pragma foreign_keys = on; begin immediate").map_err(|e| w("begin", e))?;
    match write(&con, main, o, plan, read) {
        Ok(a) => {
            con.execute_batch("commit").map_err(|e| w("commit", e))?;
            Ok(a)
        }
        Err(f) => {
            let _ = con.execute_batch("rollback");
            Err(f)
        }
    }
}

fn write(con: &Connection, main: &Project, o: Option<&Project>, plan: &Plan, read: &[Read]) -> Res<Applied> {
    let m = &main.name;
    let owned: HashSet<&str> = plan.present.iter().chain(plan.removed.iter()).map(String::as_str).collect();
    let present: HashSet<&str> = plan.present.iter().map(String::as_str).collect();
    let mut st = Stats::default();

    // The rows the changed files had: qualified name -> (id, name, label, properties, start line).
    let mut old: HashMap<String, (i64, String, String, String, i64)> = HashMap::new();
    {
        let mut q = con.prepare("select id, qualified_name, name, label, properties, start_line from nodes where project = ?1 and file_path = ?2").map_err(|e| w("read nodes", e))?;
        for f in &owned {
            let rows = q
                .query_map(params![m, f], |r| Ok((r.get::<_, String>(1)?, (r.get(0)?, r.get(2)?, r.get(3)?, r.get::<_, Option<String>>(4)?.unwrap_or_default(), r.get::<_, Option<i64>>(5)?.unwrap_or(0)))))
                .map_err(|e| w("read nodes", e))?;
            for r in rows.flatten() {
                old.insert(r.0, r.1);
            }
        }
    }

    // The overlay's rows.
    let mut onodes: HashMap<i64, ONode> = HashMap::new();
    let oname = o.map(|o| o.name.clone()).unwrap_or_default();
    if let Some(o) = o {
        let mut q = o.con.prepare("select id, label, name, qualified_name, file_path, start_line, end_line, properties from nodes where project = ?1").map_err(|e| w("read the overlay", e))?;
        let rows = q
            .query_map([&o.name], |r| {
                Ok((r.get::<_, i64>(0)?, ONode { label: r.get(1)?, name: r.get(2)?, qn: r.get(3)?, file: r.get::<_, Option<String>>(4)?.unwrap_or_default(), start: r.get::<_, Option<i64>>(5)?.unwrap_or(0), end: r.get::<_, Option<i64>>(6)?.unwrap_or(0), props: r.get::<_, Option<String>>(7)?.unwrap_or_default() }))
            })
            .map_err(|e| w("read the overlay", e))?;
        for r in rows.flatten() {
            onodes.insert(r.0, r.1);
        }
    }
    let main_qn = |oqn: &str| -> String {
        if oqn == oname {
            m.clone()
        } else {
            format!("{m}.{}", oqn.strip_prefix(&format!("{oname}.")).unwrap_or(oqn))
        }
    };
    let mut by_qn = con.prepare_cached("select id from nodes where project = ?1 and qualified_name = ?2").map_err(|e| w("read nodes", e))?;
    let mut ins_node = con
        .prepare_cached("insert into nodes(project, label, name, qualified_name, file_path, start_line, end_line, properties) values (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8)")
        .map_err(|e| w("add a node", e))?;
    let mut ins_fts = con.prepare_cached("insert into nodes_fts(rowid, name, qualified_name, label, file_path, body) values (?1, ?2, ?3, ?4, ?5, ?6)").map_err(|e| w("add to the search index", e))?;
    let mut add_node = |n: &ONode, qn: &str| -> Res<i64> {
        ins_node.execute(params![m, n.label, n.name, qn, n.file, n.start, n.end, n.props]).map_err(|e| w("add a node", e))?;
        let id = con.last_insert_rowid();
        let doc = serde_json::from_str::<serde_json::Value>(&n.props).ok().and_then(|v| v["docstring"].as_str().map(str::to_string));
        ins_fts.execute(params![id, text::camel_split(&n.name), qn, n.label, n.file, doc]).map_err(|e| w("add to the search index", e))?;
        Ok(id)
    };

    // Symbols of the changed files: kept (same qualified name) or added.
    let mut idmap: HashMap<i64, i64> = HashMap::new();
    let mut matched: HashSet<String> = HashSet::new();
    let mut added: Vec<(i64, String, String)> = Vec::new();
    let mut changed_body: HashSet<i64> = HashSet::new();
    let mut spans: Vec<(i64, String, i64, i64)> = Vec::new();
    // Kept symbols whose text did not change, and how far they moved.
    let mut moved: Vec<(i64, i64)> = Vec::new();
    {
        let mut upd = con.prepare_cached("update nodes set label = ?2, name = ?3, file_path = ?4, start_line = ?5, end_line = ?6, properties = ?7 where id = ?1").map_err(|e| w("update a node", e))?;
        let mut own: Vec<(&i64, &ONode)> = onodes.iter().filter(|(_, n)| present.contains(n.file.as_str())).collect();
        own.sort_by_key(|(id, _)| **id);
        for (oid, n) in own {
            let qn = main_qn(&n.qn);
            if let Some((id, _, _, oprops, ostart)) = old.get(&qn) {
                upd.execute(params![id, n.label, n.name, n.file, n.start, n.end, n.props]).map_err(|e| w("update a node", e))?;
                if body_key(oprops) != body_key(&n.props) {
                    changed_body.insert(*id);
                } else if n.start != *ostart {
                    moved.push((*id, n.start - ostart));
                }
                idmap.insert(*oid, *id);
                matched.insert(qn);
                spans.push((*id, n.file.clone(), n.start, n.end));
                st.kept_nodes += 1;
            } else if by_qn.query_row(params![m, qn], |r| r.get::<_, i64>(0)).optional().map_err(|e| w("read nodes", e))?.is_some() {
                // Held by an unchanged file under the same name: the base would have told them apart.
                st.conflicts += 1;
            } else {
                let id = add_node(n, &qn)?;
                idmap.insert(*oid, id);
                added.push((id, n.name.clone(), n.label.clone()));
                changed_body.insert(id);
                spans.push((id, n.file.clone(), n.start, n.end));
                st.added_nodes += 1;
            }
        }
    }

    // Edges of unchanged code into symbols that are gone, kept aside to move; then the symbols go.
    let mut orphans: Vec<(i64, String, String, String, String)> = Vec::new();
    let mut removed: Vec<i64> = Vec::new();
    {
        let mut inc = con
            .prepare_cached("select e.source_id, e.type, e.properties, s.file_path from edges e join nodes s on s.id = e.source_id where e.target_id = ?1")
            .map_err(|e| w("read edges", e))?;
        for (qn, (id, name, label, _, _)) in &old {
            if matched.contains(qn) {
                continue;
            }
            let rows = inc.query_map([id], |r| Ok((r.get::<_, i64>(0)?, r.get::<_, String>(1)?, r.get::<_, Option<String>>(2)?.unwrap_or_default(), r.get::<_, Option<String>>(3)?.unwrap_or_default()))).map_err(|e| w("read edges", e))?;
            for (src, ty, props, file) in rows.flatten() {
                if !owned.contains(file.as_str()) {
                    orphans.push((src, ty, props, name.clone(), label.clone()));
                }
            }
            con.execute("delete from node_vectors where node_id = ?1", [id]).map_err(|e| w("remove a node", e))?;
            con.execute("delete from nodes where id = ?1", [id]).map_err(|e| w("remove a node", e))?;
            removed.push(*id);
            st.removed_nodes += 1;
        }
    }

    // A kept symbol whose text did not change keeps the full index's edges, which the full index
    // resolved with the whole repository in view; the call lines in them move with the symbol.
    for (id, by) in &moved {
        con.execute(
            "update edges set properties = json_set(properties, '$.line', json_extract(properties, '$.line') + ?2) \
             where source_id = ?1 and json_valid(properties) and json_type(properties, '$.line') = 'integer'",
            params![id, by],
        )
        .map_err(|e| w("move call lines", e))?;
    }

    // A changed symbol's own edges: set aside the ones into unchanged code, then all are replaced.
    let mut before: Vec<(i64, i64, String, String, String)> = Vec::new();
    {
        let mut out = con
            .prepare_cached("select e.target_id, e.type, e.properties, t.name, t.file_path from edges e join nodes t on t.id = e.target_id where e.source_id = ?1")
            .map_err(|e| w("read edges", e))?;
        for (oid, id) in &idmap {
            if !matched.contains(&main_qn(&onodes[oid].qn)) || !changed_body.contains(id) {
                continue;
            }
            let rows = out
                .query_map([id], |r| Ok((r.get::<_, i64>(0)?, r.get::<_, String>(1)?, r.get::<_, Option<String>>(2)?.unwrap_or_default(), r.get::<_, String>(3)?, r.get::<_, Option<String>>(4)?.unwrap_or_default())))
                .map_err(|e| w("read edges", e))?;
            for (t, ty, props, tname, tfile) in rows.flatten() {
                if !owned.contains(tfile.as_str()) {
                    before.push((*id, t, ty, props, tname));
                }
            }
            con.execute("delete from edges where source_id = ?1", [id]).map_err(|e| w("remove edges", e))?;
        }
    }

    let added_ids: HashSet<i64> = added.iter().map(|a| a.0).collect();
    // Where a changed symbol still calls a name it called before, the full index's target for it.
    let mut was: HashMap<(i64, &str, &str), i64> = HashMap::new();
    for (s, t, ty, _, tname) in &before {
        was.entry((*s, ty.as_str(), tname.as_str())).or_insert(*t);
    }
    // The overlay's edges that touch the changed files.
    let mut ins_edge = con.prepare_cached("insert or ignore into edges(project, source_id, target_id, type, properties) values (?1, ?2, ?3, ?4, ?5)").map_err(|e| w("add an edge", e))?;
    if let Some(o) = o {
        let mut ctx_ids: HashMap<i64, Option<i64>> = HashMap::new();
        let mut q = o.con.prepare("select source_id, target_id, type, properties from edges where project = ?1").map_err(|e| w("read the overlay", e))?;
        let rows: Vec<(i64, i64, String, String)> =
            q.query_map([&o.name], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get::<_, Option<String>>(3)?.unwrap_or_default()))).map_err(|e| w("read the overlay", e))?.flatten().collect();
        for (s, t, ty, props) in rows {
            let (Some(sn), Some(tn)) = (onodes.get(&s), onodes.get(&t)) else { continue };
            let (so, to) = (present.contains(sn.file.as_str()), present.contains(tn.file.as_str()));
            if !so && !to {
                continue;
            }
            // Unchanged code into the changed files: the full index's edges into kept symbols stay;
            // the overlay parsed unchanged files without all of their own targets, so only its
            // edges into symbols the patch added are taken (calls that had nothing to resolve to).
            if !so && !idmap.get(&t).is_some_and(|id| added_ids.contains(id)) {
                continue;
            }
            let mut map = |oid: i64, n: &ONode, own: bool| -> Res<Option<i64>> {
                if own {
                    return Ok(idmap.get(&oid).copied());
                }
                if let Some(v) = ctx_ids.get(&oid) {
                    return Ok(*v);
                }
                let qn = main_qn(&n.qn);
                let mut v = by_qn.query_row(params![m, qn], |r| r.get::<_, i64>(0)).optional().map_err(|e| w("read nodes", e))?;
                if v.is_none() && n.label == "Folder" {
                    v = Some(add_node(n, &qn)?);
                }
                ctx_ids.insert(oid, v);
                Ok(v)
            };
            let (Some(a), Some(mut b)) = (map(s, sn, so)?, map(t, tn, to)?) else { continue };
            if so && !changed_body.contains(&a) && !added_ids.contains(&b) {
                // Unchanged text: its edges are the full index's, kept above.
                continue;
            }
            if let Some(t_was) = was.get(&(a, ty.as_str(), tn.name.as_str())) {
                b = *t_was;
            }
            st.overlay_edges += ins_edge.execute(params![m, a, b, ty, props]).map_err(|e| w("add an edge", e))?;
        }
    }

    // The new text of each changed file, for the checks below.
    let texts: HashMap<&str, (&[u8], Vec<usize>)> = read.iter().map(|r| (r.rel.as_str(), (r.bytes.as_slice(), text::line_offsets(&r.bytes)))).collect();
    let span_of: HashMap<i64, (String, i64, i64)> = spans.iter().map(|(id, f, s, e)| (*id, (f.clone(), *s, *e))).collect();
    let idents_of = |id: i64| -> Option<text::Idents> {
        let (f, s, e) = span_of.get(&id)?;
        let (bytes, offs) = texts.get(f.as_str())?;
        Some(text::idents(text::span(bytes, offs, *s, *e), *s))
    };
    let mut has_named = con
        .prepare_cached("select 1 from edges e join nodes t on t.id = e.target_id where e.source_id = ?1 and e.type = ?2 and t.name = ?3 limit 1")
        .map_err(|e| w("read edges", e))?;

    // The full index's edges the overlay did not reproduce, where the source still names the other end.
    let mut cache: HashMap<i64, Option<text::Idents>> = HashMap::new();
    for (s, t, ty, props, tname) in &before {
        if !NOT_FROM_TEXT.contains(&ty.as_str()) {
            if has_named.exists(params![s, ty, tname]).map_err(|e| w("read edges", e))? {
                continue;
            }
            let ids = cache.entry(*s).or_insert_with(|| idents_of(*s));
            if !ids.as_ref().is_some_and(|i| i.all.contains(tname.as_str())) {
                continue;
            }
        }
        st.kept_edges += ins_edge.execute(params![m, s, t, ty, props]).map_err(|e| w("add an edge", e))?;
    }

    // Calls in new or changed code that nothing resolved: matched by a unique name.
    let mut cands = con
        .prepare_cached("select id, file_path from nodes where project = ?1 and name = ?2 and label in ('Function','Method') limit 8")
        .map_err(|e| w("read nodes", e))?;
    let callers: Vec<(i64, String, String)> = idmap
        .iter()
        .filter(|(_, id)| changed_body.contains(id))
        .filter_map(|(oid, id)| onodes.get(oid).filter(|n| n.label == "Function" || n.label == "Method").map(|n| (*id, n.file.clone(), n.name.clone())))
        .collect();
    for (id, file, own) in callers {
        let Some(ids) = cache.entry(id).or_insert_with(|| idents_of(id)).take() else { continue };
        let folder = file.rsplit_once('/').map(|(d, _)| d).unwrap_or("");
        let mut called: Vec<(&String, &i64)> = ids.called.iter().collect();
        called.sort();
        for (name, line) in called {
            // Its own name is on its definition line; a recursive call is the overlay's to find.
            if *name == own || has_named.exists(params![id, "CALLS", name]).map_err(|e| w("read edges", e))? {
                continue;
            }
            let found: Vec<(i64, String)> = cands.query_map(params![m, name], |r| Ok((r.get(0)?, r.get::<_, Option<String>>(1)?.unwrap_or_default()))).map_err(|e| w("read nodes", e))?.flatten().collect();
            let same: Vec<&(i64, String)> = found.iter().filter(|(_, f)| f.rsplit_once('/').map(|(d, _)| d).unwrap_or("") == folder).collect();
            let (target, how) = match (found.len(), same.len()) {
                (1, _) => (found[0].0, "astrolabe_unique_name"),
                (_, 1) => (same[0].0, "astrolabe_same_folder"),
                _ => continue,
            };
            let props = serde_json::json!({"callee": name, "confidence": 0.5, "strategy": how, "candidates": found.len(), "line": line}).to_string();
            st.named_edges += ins_edge.execute(params![m, id, target, "CALLS", props]).map_err(|e| w("add an edge", e))?;
        }
    }

    // A new file is held where its folder's other files are held (the overlay has no git branch).
    {
        let mut holder = con
            .prepare_cached(
                "select e.source_id from nodes f join edges e on e.target_id = f.id and e.type = 'CONTAINS_FILE' \
                 where f.project = ?1 and f.label = 'File' and f.file_path > ?2 and f.file_path < ?3 and f.id <> ?4 and instr(substr(f.file_path, ?5), '/') = 0 limit 1",
            )
            .map_err(|e| w("read edges", e))?;
        let mut held = con.prepare_cached("select 1 from edges where target_id = ?1 and type = 'CONTAINS_FILE'").map_err(|e| w("read edges", e))?;
        for (id, _, label) in &added {
            let Some((_, file, _, _)) = spans.iter().find(|s| s.0 == *id) else { continue };
            if label != "File" || held.exists([id]).map_err(|e| w("read edges", e))? {
                continue;
            }
            let dir = file.rsplit_once('/').map(|(d, _)| format!("{d}/")).unwrap_or_default();
            let hi = if dir.is_empty() { "\u{10FFFF}".to_string() } else { format!("{}0", dir.trim_end_matches('/')) };
            let src: Option<i64> = holder.query_row(params![m, dir, hi, id, dir.len() as i64 + 1], |r| r.get(0)).optional().map_err(|e| w("read edges", e))?;
            if let Some(src) = src {
                st.overlay_edges += ins_edge.execute(params![m, src, id, "CONTAINS_FILE", "{}"]).map_err(|e| w("add an edge", e))?;
            }
        }
    }

    // Edges of unchanged code into symbols that went: to the one added symbol of that name and kind.
    for (src, ty, props, name, label) in &orphans {
        let to: Vec<i64> = added.iter().filter(|(_, n, l)| n == name && l == label).map(|(id, _, _)| *id).collect();
        if to.len() == 1 {
            st.retargeted += ins_edge.execute(params![m, src, to[0], ty, props]).map_err(|e| w("add an edge", e))?;
        }
    }

    // What the index records of each file, and which files patches rewrote.
    for r in read {
        con.execute("insert or replace into file_hashes(project, rel_path, sha256, mtime_ns, size) values (?1, ?2, ?3, ?4, ?5)", params![m, r.rel, r.sha256, r.mtime_ns, r.size]).map_err(|e| w("record a file", e))?;
    }
    for f in &plan.removed {
        con.execute("delete from file_hashes where project = ?1 and rel_path = ?2", params![m, f]).map_err(|e| w("forget a file", e))?;
    }
    for f in &owned {
        con.execute("delete from index_coverage where project = ?1 and rel_path = ?2", params![m, f]).map_err(|e| w("record coverage", e))?;
    }
    if let Some(o) = o {
        let mut q = o.con.prepare("select rel_path, kind, detail from index_coverage where project = ?1").map_err(|e| w("read the overlay", e))?;
        let rows: Vec<(String, String, Option<String>)> = q.query_map([&o.name], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?))).map_err(|e| w("read the overlay", e))?.flatten().collect();
        for (rel, kind, detail) in rows.into_iter().filter(|r| present.contains(r.0.as_str())) {
            con.execute("insert or replace into index_coverage(project, rel_path, kind, detail) values (?1, ?2, ?3, ?4)", params![m, rel, kind, detail]).map_err(|e| w("record coverage", e))?;
        }
    }
    let n: u64 = con
        .query_row("select v from store_meta where k = ?1", [super::PATCH_KEY], |r| r.get::<_, String>(0))
        .optional()
        .map_err(|e| w("read store_meta", e))?
        .and_then(|v| v.parse().ok())
        .unwrap_or(0)
        + 1;
    con.execute("insert or replace into store_meta(k, v) values (?1, ?2)", params![super::PATCH_KEY, n.to_string()]).map_err(|e| w("write store_meta", e))?;
    Ok(Applied { stats: st, removed, spans })
}
