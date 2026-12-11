//! The overlay a patch is read from: the changed files, with the files they need around them,
//! copied under their own paths to a folder of their own and indexed by the base as a small
//! project of its own.
//!
//! The base resolves a call only to a definition it parsed in the same run. A changed file
//! indexed alone loses its calls into the rest of the repository (kubelet.go alone kept 66 of its
//! 669 calls), so the overlay also holds the files the changed files' symbols had edges to, and
//! the other files of their folders (same package, same module). With those, kubelet.go's calls
//! came back as 658 rows, 575 of them the full index's own; the patch keeps the full index's row
//! wherever the source still names the callee (`patch`).

use crate::base::adapter::Project;
use crate::base::child;
use crate::fail::{io, sql, Res};
use crate::paths;
use std::collections::BTreeSet;
use std::path::PathBuf;

/// What a patch covers: changed files still present, changed files gone, and the unchanged
/// files parsed with them.
pub struct Plan {
    pub present: Vec<String>,
    pub removed: Vec<String>,
    pub context: Vec<String>,
}

impl Plan {
    pub fn files(&self) -> usize {
        self.present.len() + self.context.len()
    }
}

/// One changed file as it was read for the overlay: what the index records for it afterwards.
pub struct Read {
    pub rel: String,
    pub sha256: String,
    pub mtime_ns: i64,
    pub size: i64,
    pub bytes: Vec<u8>,
}

pub fn name_for(project: &str) -> String {
    format!("_patch-{project}")
}

fn folder(project: &str) -> Res<PathBuf> {
    Ok(paths::root()?.join("patch").join(project))
}

fn parent(rel: &str) -> &str {
    rel.rsplit_once('/').map(|(d, _)| d).unwrap_or("")
}

/// The overlay for `changed`: their folders' other files, and the files their symbols had edges to.
pub fn plan(p: &Project, changed: &[String]) -> Res<Plan> {
    let (present, removed): (Vec<String>, Vec<String>) = changed.iter().cloned().partition(|f| p.root.join(f).is_file());
    let owned: BTreeSet<&str> = changed.iter().map(String::as_str).collect();
    let mut ctx: BTreeSet<String> = BTreeSet::new();
    let mut dirs: BTreeSet<&str> = BTreeSet::new();
    for f in changed {
        dirs.insert(parent(f));
    }
    let mut sib = p
        .con
        .prepare_cached("select rel_path from file_hashes where project = ?1 and rel_path > ?2 and rel_path < ?3")
        .map_err(|e| sql("list a folder's files", e))?;
    for d in dirs {
        let (lo, hi) = if d.is_empty() { (String::new(), "\u{10FFFF}".to_string()) } else { (format!("{d}/"), format!("{d}0")) };
        let rows = sib.query_map(rusqlite::params![p.name, lo, hi], |r| r.get::<_, String>(0)).map_err(|e| sql("list a folder's files", e))?;
        for r in rows.flatten() {
            if parent(&r) == d && !r.starts_with(".codebase-memory/") {
                ctx.insert(r);
            }
        }
    }
    let mut partners = p
        .con
        .prepare_cached(
            "select distinct t.file_path from nodes s join edges e on e.source_id = s.id join nodes t on t.id = e.target_id \
             where s.project = ?1 and s.file_path = ?2 and t.file_path <> '' and t.file_path <> ?2 \
             and e.type not in ('FILE_CHANGES_WITH', 'SIMILAR_TO', 'SEMANTICALLY_RELATED')",
        )
        .map_err(|e| sql("list the files a file's symbols reach", e))?;
    for f in changed {
        let rows = partners.query_map(rusqlite::params![p.name, f], |r| r.get::<_, String>(0)).map_err(|e| sql("list the files a file's symbols reach", e))?;
        for r in rows.flatten() {
            // Folder nodes carry a folder as their path; only files are copied.
            if p.root.join(&r).is_file() {
                ctx.insert(r);
            }
        }
    }
    let context: Vec<String> = ctx.into_iter().filter(|f| !owned.contains(f.as_str()) && p.root.join(f).is_file()).collect();
    Ok(Plan { present, removed, context })
}

/// Copies the plan's files to the overlay folder and indexes it. Returns the changed files as
/// read, the overlay's project name, and the base's wall time.
pub fn build(p: &Project, plan: &Plan) -> Res<(Vec<Read>, String, u128)> {
    let dir = folder(&p.name)?;
    let _ = std::fs::remove_dir_all(&dir);
    let put = |rel: &str, bytes: &[u8]| -> Res<()> {
        let to = dir.join(rel);
        if let Some(d) = to.parent() {
            std::fs::create_dir_all(d).map_err(|e| io("cache_unwritable", "create the overlay folder", e, "check ASTROLABE_HOME"))?;
        }
        std::fs::write(&to, bytes).map_err(|e| io("cache_unwritable", "copy a file to the overlay", e, "check ASTROLABE_HOME"))
    };
    let mut read = Vec::with_capacity(plan.present.len());
    for rel in &plan.present {
        let path = p.root.join(rel);
        // The time is taken before the bytes: if the file changes in between, the next scan sees a
        // newer time, hashes, and patches again.
        let meta = std::fs::metadata(&path).map_err(|e| io("file_unreadable", "read a changed file", e, "check the file"))?;
        let bytes = std::fs::read(&path).map_err(|e| io("file_unreadable", "read a changed file", e, "check the file"))?;
        put(rel, &bytes)?;
        use sha2::Digest;
        read.push(Read {
            rel: rel.clone(),
            sha256: crate::base::adapter::hex(&sha2::Sha256::digest(&bytes)),
            mtime_ns: crate::gate::mtime_ns(&meta),
            size: meta.len() as i64,
            bytes,
        });
    }
    for rel in &plan.context {
        if let Ok(bytes) = std::fs::read(p.root.join(rel)) {
            put(rel, &bytes)?;
        }
    }
    if read.is_empty() {
        // Only deletions: nothing to parse.
        return Ok((read, String::new(), 0));
    }
    let done = child::index_overlay(&dir, &name_for(&p.name), plan.files() as u64)?;
    Ok((read, done.name, done.wall_ms))
}
