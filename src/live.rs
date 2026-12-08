//! The live overlay: the index of the files that changed since the project was indexed.
//!
//! The base indexes a repository as a whole (about twenty seconds for fifty thousand symbols),
//! so an edit leaves the index behind until the next full pass. The overlay closes that gap:
//! the changed files alone are copied, under their own paths, to a folder of their own and the
//! base indexes that folder as a small project (a second or two). While the full index is
//! behind, a symbol in a changed file is answered with its place and signature from the
//! overlay, and a symbol the change added is found there. What the overlay cannot hold is said:
//! it knows the changed files alone, so calls between them and the rest are the full index's,
//! as of its last pass.

use crate::atom::Atom;
use crate::base::adapter::Project;
use crate::base::{self, child};
use crate::fail::{io, sql, Res};
use crate::{gate, paths, refresh};
use rusqlite::params;
use serde_json::Value;
use std::path::PathBuf;

/// One node row of the overlay as `find_new` reads it: id, label, name, qualified name, start
/// line, end line, properties, file path.
type OverlayRow = (i64, String, String, String, i64, i64, String, String);

pub fn overlay_name(project: &str) -> String {
    format!("{project}-live")
}

fn folder(project: &str) -> Res<PathBuf> {
    Ok(paths::root()?.join("live").join(project))
}

/// Rebuilds the overlay from the files that differ from the index now. Returns how many files
/// it holds and how long the base took. With nothing changed the overlay is removed.
pub fn sync(p: &Project) -> Res<(usize, u128)> {
    let changed = refresh::changed_files(p)?;
    let dir = folder(&p.name)?;
    let name = overlay_name(&p.name);
    let _ = std::fs::remove_dir_all(&dir);
    let present: Vec<&String> = changed.iter().filter(|f| p.root.join(f).is_file()).collect();
    if present.is_empty() {
        if base::project_names()?.contains(&name) {
            child::delete(&name)?;
        }
        return Ok((0, 0));
    }
    for f in &present {
        let to = dir.join(f);
        if let Some(parent) = to.parent() {
            std::fs::create_dir_all(parent).map_err(|e| io("cache_unwritable", "create the overlay folder", e, "check ASTROLABE_HOME"))?;
        }
        std::fs::copy(p.root.join(f), &to).map_err(|e| io("cache_unwritable", "copy a changed file to the overlay", e, "check ASTROLABE_HOME"))?;
    }
    let done = child::index(&dir, Some(&name))?;
    Ok((present.len(), done.wall_ms))
}

/// The overlay project, when it exists and holds `rel` exactly as the file is now.
fn holding(p: &Project, rel: &str) -> Option<Project> {
    let o = base::resolve(Some(&overlay_name(&p.name))).ok()?;
    let row = o.file(rel).ok()??;
    (gate::hash_file(&p.root.join(rel)).ok()? == row.sha256).then_some(o)
}

fn read(r: &rusqlite::Row) -> rusqlite::Result<(i64, String, String, String, i64, i64, String)> {
    Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?, r.get(4)?, r.get(5)?, r.get(6)?))
}

/// A qualified name without the project it was indexed under.
fn tail(qn: &str) -> &str {
    qn.split_once('.').map(|x| x.1).unwrap_or(qn)
}

/// Brings an atom of a changed file up to date from the overlay: where it is now and its
/// signature. False when the overlay does not hold the file as it is, or the symbol is gone.
pub fn freshen(p: &Project, a: &mut Atom) -> Res<bool> {
    let Some(o) = holding(p, &a.file) else { return Ok(false) };
    let mut st = o
        .con
        .prepare("select id, label, name, qualified_name, start_line, end_line, properties from nodes where project = ?1 and file_path = ?2 and name = ?3 and label = ?4")
        .map_err(|e| sql("read the overlay", e))?;
    let rows: Vec<_> = st.query_map(params![o.name, a.file, a.name, a.label], read).map_err(|e| sql("read the overlay", e))?.filter_map(Result::ok).collect();
    let want = tail(&a.qn);
    let best = rows.iter().filter(|r| tail(&r.3) == want).min_by_key(|r| (r.4 - a.start).abs()).or_else(|| if rows.len() == 1 { rows.first() } else { None });
    let Some(r) = best else { return Ok(false) };
    a.start = r.4;
    a.end = r.5;
    a.props = serde_json::from_str(&r.6).unwrap_or(Value::Null);
    Ok(true)
}

/// A symbol the full index does not have yet, found in the overlay by name (and owner, when
/// the reference names one). Its id is the overlay's, negated: it has no edges in the full index.
pub fn find_new(p: &Project, reference: &str) -> Res<Option<Atom>> {
    let Ok(o) = base::resolve(Some(&overlay_name(&p.name))) else { return Ok(None) };
    let dotted = reference.trim().replace("::", ".");
    let last = dotted.rsplit('.').next().unwrap_or(&dotted).trim_end_matches("()").to_string();
    let mut st = o
        .con
        .prepare("select id, label, name, qualified_name, start_line, end_line, properties, file_path from nodes where project = ?1 and name = ?2 and label not in ('File','Folder','Module','Project','Branch') limit 20")
        .map_err(|e| sql("read the overlay", e))?;
    let rows: Vec<OverlayRow> = st
        .query_map(params![o.name, last], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?, r.get(4)?, r.get(5)?, r.get(6)?, r.get(7)?)))
        .map_err(|e| sql("read the overlay", e))?
        .filter_map(Result::ok)
        .collect();
    let suffix = format!(".{}", dotted.trim_end_matches("()")).to_lowercase();
    let mut hits: Vec<_> = rows.into_iter().filter(|r| !dotted.contains('.') || r.3.to_lowercase().ends_with(&suffix)).collect();
    if hits.len() != 1 {
        return Ok(None);
    }
    let r = hits.remove(0);
    // Only if the overlay holds that file as it is now.
    if holding(p, &r.7).is_none() {
        return Ok(None);
    }
    Ok(Some(Atom { id: -r.0, label: r.1, name: r.2, qn: r.3, file: r.7, start: r.4, end: r.5, props: serde_json::from_str(&r.6).unwrap_or(Value::Null) }))
}

/// The indexed project that holds a directory.
pub fn project_at(dir: &std::path::Path) -> Res<Project> {
    let before = std::env::current_dir().ok();
    let _ = std::env::set_current_dir(dir);
    let p = base::resolve(None);
    if let Some(b) = before {
        let _ = std::env::set_current_dir(b);
    }
    p
}

/// `astrolabe live <path>`: rebuild the overlay for the project that holds the path.
pub fn run(args: &[String]) -> Res<String> {
    let dir = args.first().map(PathBuf::from).or_else(|| std::env::current_dir().ok()).unwrap_or_default();
    let p = project_at(&dir)?;
    let t = std::time::Instant::now();
    let (files, base_ms) = sync(&p)?;
    Ok(if files == 0 { format!("live {}: nothing changed since the index", p.name) } else { format!("live {}: {files} changed files indexed in {:.1} s (base {:.1} s)", p.name, t.elapsed().as_secs_f64(), base_ms as f64 / 1000.0) })
}
