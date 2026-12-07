//! The base engine: where its databases are, which project a call means, and the one-shot child.

pub mod adapter;
pub mod child;

use crate::fail::{io, Fail, Res};
use crate::paths;
use adapter::Project;
use std::path::{Path, PathBuf};

/// Names of the projects in Astrolabe's base store (one `<name>.db` each).
pub fn project_names() -> Res<Vec<String>> {
    let dir = paths::base_store()?;
    let rd = match std::fs::read_dir(&dir) {
        Ok(r) => r,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(Vec::new()),
        Err(e) => return Err(io("base_store_unreadable", "list the base store", e, "check ASTROLABE_HOME")),
    };
    let mut names = Vec::new();
    for ent in rd.flatten() {
        let f = ent.file_name().to_string_lossy().to_string();
        if let Some(stem) = f.strip_suffix(".db") {
            if !stem.starts_with('_') && stem != "activity" {
                names.push(stem.to_string());
            }
        }
    }
    names.sort();
    Ok(names)
}

fn db_path(name: &str) -> Res<PathBuf> {
    Ok(paths::base_store()?.join(format!("{name}.db")))
}

fn norm(p: &Path) -> String {
    p.to_string_lossy().replace('\\', "/").trim_end_matches('/').to_lowercase()
}

/// Opens the named project, or the one whose root contains the working directory.
pub fn resolve(name: Option<&str>) -> Res<Project> {
    let names = project_names()?;
    let none = |why: String| {
        Fail::new("project_unknown", why, format!("pass `project` as one of [{}] or run `astrolabe index <path>`", names.join(", ")))
    };
    if let Some(n) = name {
        if !names.iter().any(|x| x == n) {
            return Err(none(format!("no indexed project is named `{n}`")));
        }
        return adapter::open(&db_path(n)?, n);
    }
    let cwd = std::env::current_dir().map_err(|e| io("no_cwd", "read the working directory", e, "pass `project`"))?;
    let here = norm(&cwd);
    let mut best: Option<(usize, Project)> = None;
    for n in &names {
        let p = adapter::open(&db_path(n)?, n)?;
        let root = norm(&p.root);
        let inside = here == root || here.starts_with(&format!("{root}/"));
        if inside && best.as_ref().map(|b| root.len() > b.0).unwrap_or(true) {
            best = Some((root.len(), p));
        }
    }
    best.map(|b| b.1).ok_or_else(|| none(format!("no indexed project contains {}", cwd.display())))
}
