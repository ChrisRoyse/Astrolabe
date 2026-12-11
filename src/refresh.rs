//! Indexing on request: the base indexes, then Astrolabe enriches. Synchronous, one job at a
//! time under the index lock, nothing left running. Used by `astrolabe index`, by
//! `astrolabe ensure` (index the repository here if it is new or has changed) and by
//! `orient area=index refresh=true` from inside a session.

use crate::base::{self, adapter::Project, child};
use crate::fail::{io, Fail, Res};
use crate::{enrich, gate, sidecar};
use serde_json::{json, Value};
use std::path::{Path, PathBuf};

/// Indexes a repository and builds its sidecar, under the project's sync lock (no patch of it runs
/// meanwhile). Returns what was read.
pub fn index_path(path: &Path, name: Option<&str>) -> Res<Value> {
    let n = name.map(str::to_string).unwrap_or_else(|| child::default_name(path));
    let _held = crate::sync::lock(&n, std::time::Duration::from_secs(600))?;
    index_unlocked(path, name)
}

/// `index_path` for a caller that already holds the project's sync lock.
pub fn index_unlocked(path: &Path, name: Option<&str>) -> Res<Value> {
    let r = child::index(path, name)?;
    let e = enrich_project(&r.name)?;
    Ok(json!({"project": r.name, "nodes": r.nodes, "edges": r.edges, "files": r.files,
              "declared_peak_mb": r.declared_mb, "base_wall_ms": r.wall_ms as u64, "enrich": e}))
}

pub fn enrich_project(name: &str) -> Res<Value> {
    let p = base::resolve(Some(name))?;
    let e = enrich::run(&p)?;
    let size = std::fs::metadata(sidecar::path(name)?).map(|m| m.len()).unwrap_or(0);
    Ok(json!({"project": name, "files": e.files, "files_changed": e.files_changed, "files_skipped": e.files_skipped,
              "spans": e.spans, "source_bytes_read": e.bytes, "commits": e.history.commits, "touches": e.history.touches,
              "cochange_pairs": e.history.pairs, "hunk_commits": e.history.hunk_commits, "sidecar_bytes": size, "wall_ms": e.wall_ms as u64,
              "kernel": {"symbols": e.kernel.symbols, "connected": e.kernel.connected, "size": e.kernel.size, "train_cover": e.kernel.train_cover,
                         "heldout_recall": e.kernel.recall, "heldout_recall_low": e.kernel.recall_low, "heldout_queries": e.kernel.queries,
                         "admitted": e.kernel.admitted, "reason": e.kernel.reason},
              "conventions": {"companion": e.motifs.companion, "folder_companion": e.motifs.folder_companion, "sibling_test": e.motifs.sibling_test,
                              "extends": e.motifs.extends, "recipes": e.motifs.recipes, "names": e.motifs.names, "filewords": e.motifs.filewords},
              "declared_peak_mb": enrich::DECLARED_PEAK_MB}))
}

/// Indexed files whose bytes no longer match the index. One `stat` per file; a hash only
/// where size or time differ. (`sync::changed` adds new files.)
pub fn changed_files(p: &Project) -> Res<Vec<String>> {
    let mut st = p
        .con
        .prepare("select rel_path from file_hashes where project = ?1 and rel_path not like '.codebase-memory/%'")
        .map_err(|e| crate::fail::sql("list files", e))?;
    let files: Vec<String> = st.query_map([&p.name], |r| r.get(0)).map_err(|e| crate::fail::sql("list files", e))?.filter_map(Result::ok).collect();
    let mut changed = Vec::new();
    for f in files {
        if gate::file_state(p, &f)? == gate::FileState::Stale {
            changed.push(f);
        }
    }
    Ok(changed)
}

/// The top of the git repository that holds `dir`, or `dir` itself when it is not in one.
fn repository_root(dir: &Path) -> PathBuf {
    let out = std::process::Command::new("git").arg("-C").arg(dir).args(["rev-parse", "--show-toplevel"]).output();
    match out {
        Ok(o) if o.status.success() => PathBuf::from(String::from_utf8_lossy(&o.stdout).trim()),
        _ => dir.to_path_buf(),
    }
}

/// What `ensure` found and did.
pub struct Ensured {
    pub project: String,
    pub action: &'static str,
    pub changed: usize,
    pub wall_ms: u128,
}

/// Makes the index of the repository at `dir` current: indexes it when no project holds it,
/// patches the changed files into it when files changed (`sync`), re-indexes in full when
/// `force`, and otherwise does nothing.
pub fn ensure(dir: &Path, force: bool) -> Res<Ensured> {
    let dir = std::fs::canonicalize(dir).map_err(|e| io("repo_missing", "resolve the directory", e, "pass an existing directory"))?;
    let dir = PathBuf::from(dir.to_string_lossy().trim_start_matches(r"\\?\").to_string());
    let t = std::time::Instant::now();
    let known = {
        let before = std::env::current_dir().ok();
        let set = std::env::set_current_dir(&dir).is_ok();
        let found = if set { base::resolve(None).ok() } else { None };
        if let Some(b) = before {
            let _ = std::env::set_current_dir(b);
        }
        found
    };
    match known {
        None => {
            let root = repository_root(&dir);
            let v = index_path(&root, None)?;
            Ok(Ensured { project: v["project"].as_str().unwrap_or("").to_string(), action: "indexed", changed: 0, wall_ms: t.elapsed().as_millis() })
        }
        Some(p) => {
            let changed = crate::sync::changed(&p).len();
            let stale_side = sidecar::open(&p).is_err();
            let (name, root) = (p.name.clone(), p.root.clone());
            drop(p); // no handle on the database while the base child runs
            if changed > 0 && !force {
                let s = crate::sync::current(&name, None, std::time::Duration::from_secs(600))?;
                if s.action == "patched" {
                    let _ = crate::sync::refresh_facts(&name);
                }
                if !stale_side || s.action == "re-indexed" {
                    return Ok(Ensured { project: name, action: s.action, changed: s.files, wall_ms: t.elapsed().as_millis() });
                }
            }
            if force {
                // Precise calls, where built once for this project, are rebuilt for the new index.
                let had_precise = crate::precise::built_once(&name);
                index_path(&root, Some(&name))?;
                if had_precise {
                    if let Ok(p) = base::resolve(Some(&name)) {
                        let _ = crate::precise::build(&p);
                    }
                }
                return Ok(Ensured { project: name, action: "re-indexed", changed, wall_ms: t.elapsed().as_millis() });
            }
            if stale_side {
                enrich_project(&name)?;
                return Ok(Ensured { project: name, action: "enriched", changed, wall_ms: t.elapsed().as_millis() });
            }
            Ok(Ensured { project: name, action: "current", changed, wall_ms: t.elapsed().as_millis() })
        }
    }
}

pub fn ensure_line(dir: &Path, force: bool) -> Res<String> {
    let e = ensure(dir, force)?;
    Ok(match e.action {
        "current" => format!("index of {} is current", e.project),
        "re-indexed" => format!("re-indexed {} ({} files had changed) in {:.1} s", e.project, e.changed, e.wall_ms as f64 / 1000.0),
        "patched" => format!("patched {} ({} files had changed) in {:.1} s", e.project, e.changed, e.wall_ms as f64 / 1000.0),
        other => format!("{other} {} in {:.1} s", e.project, e.wall_ms as f64 / 1000.0),
    })
}

/// A failure that tells a model how to get an index for where it is.
pub fn hint(f: Fail) -> Fail {
    if f.code == "project_unknown" {
        let fix = format!("{}; or call `orient` with `area: \"index\"` and `refresh: true` to index the repository that holds the working directory (seconds to a minute)", f.remediation);
        Fail::new("project_unknown", f.message, fix)
    } else {
        f
    }
}
