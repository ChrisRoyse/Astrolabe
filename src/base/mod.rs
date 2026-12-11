//! The base engine: where its databases are, which project a call means, and the one-shot child.

pub mod adapter;
pub mod child;
pub mod warm;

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
            // `<name>.db.adr.db` and the like are the base's sidecars beside a project (0.13.0),
            // not projects; a project name may hold a dot (`dataframes.jl`), never `.db.`.
            if !stem.starts_with('_') && stem != "activity" && !stem.contains(".db.") {
                names.push(stem.to_string());
            }
        }
    }
    names.sort();
    Ok(names)
}

/// Opens a project by its exact name, including the store's own (`_patch-*`) that `resolve` hides.
pub fn open_exact(name: &str) -> Res<Project> {
    let db = db_path(name)?;
    if !db.is_file() {
        return Err(Fail::new("project_unknown", format!("no database for `{name}`"), "index it first"));
    }
    adapter::open(&db, name)
}

fn db_path(name: &str) -> Res<PathBuf> {
    Ok(paths::base_store()?.join(format!("{name}.db")))
}

fn norm(p: &Path) -> String {
    p.to_string_lossy().replace('\\', "/").trim_end_matches('/').to_lowercase()
}

/// The indexed project with the deepest root that is `dir` or contains it.
fn containing(names: &[String], dir: &Path) -> Res<Option<Project>> {
    let here = norm(dir);
    let mut best: Option<(usize, Project)> = None;
    // One database that cannot be read (another release's, half written) does not hide the
    // others; its error is the answer only when no readable project holds `dir`.
    let mut unreadable: Option<Fail> = None;
    for n in names {
        let p = match adapter::open(&db_path(n)?, n) {
            Ok(p) => p,
            Err(e) => {
                unreadable.get_or_insert(e);
                continue;
            }
        };
        let root = norm(&p.root);
        let inside = here == root || here.starts_with(&format!("{root}/"));
        if inside && best.as_ref().map(|b| root.len() > b.0).unwrap_or(true) {
            best = Some((root.len(), p));
        }
    }
    match (best, unreadable) {
        (Some(b), _) => Ok(Some(b.1)),
        (None, Some(e)) => Err(e),
        (None, None) => Ok(None),
    }
}

/// Opens the named project, or the one whose root contains the working directory. A project
/// being rebuilt for a new base build (deleted, then indexed again) is waited for, as a query waits
/// for an index job, instead of being reported unknown.
pub fn resolve(name: Option<&str>) -> Res<Project> {
    match resolve_now(name) {
        Err(f) if f.code == "project_unknown" && rebuilding(name)? => {
            drop(crate::lease::admit_waiting(64, paths::base_index_max_mb(), 120)?);
            resolve_now(name)
        }
        other => other,
    }
}

/// Whether a rebuild mark (`child::Mark`) names this project, or a root that holds the path given
/// or the working directory.
fn rebuilding(name: Option<&str>) -> Res<bool> {
    let n = name.map(str::trim).filter(|n| !n.is_empty());
    let here = match n {
        Some(n) if n.contains(['/', '\\']) || Path::new(n).is_dir() => Some(PathBuf::from(n)),
        Some(_) => None,
        None => std::env::current_dir().ok(),
    };
    let Ok(rd) = std::fs::read_dir(paths::base_store()?) else { return Ok(false) };
    for ent in rd.flatten() {
        let f = ent.file_name().to_string_lossy().to_string();
        let Some(mark) = f.strip_prefix("_rebuild-").and_then(|m| m.strip_suffix(".root")) else { continue };
        let root = norm(Path::new(&std::fs::read_to_string(ent.path()).unwrap_or_default()));
        let holds = here.as_ref().is_some_and(|h| {
            let h = norm(h);
            h == root || h.starts_with(&format!("{root}/"))
        });
        if holds || n == Some(mark) {
            return Ok(true);
        }
    }
    Ok(false)
}

/// The lookup itself: a `project` that is not a name is read as a path (the project whose root is
/// it or holds it), then as the last part of exactly one project's root or name (`gin` for
/// `corpus-gin`).
fn resolve_now(name: Option<&str>) -> Res<Project> {
    let names = project_names()?;
    let Some(n) = name.map(str::trim).filter(|n| !n.is_empty()) else {
        let cwd = std::env::current_dir().map_err(|e| io("no_cwd", "read the working directory", e, "pass `project`"))?;
        return containing(&names, &cwd)?.ok_or_else(|| {
            Fail::new("project_unknown", format!("no indexed project contains {}", cwd.display()), format!("index it: astrolabe index \"{}\"; or pass `project` as a path inside an indexed repository", cwd.display()))
        });
    };
    if names.iter().any(|x| x == n) {
        return adapter::open(&db_path(n)?, n);
    }
    let path = Path::new(n);
    if n.contains(['/', '\\']) || path.is_dir() {
        let abs = if path.is_absolute() { path.to_path_buf() } else { std::env::current_dir().map(|c| c.join(path)).unwrap_or_else(|_| path.to_path_buf()) };
        return containing(&names, &abs)?.ok_or_else(|| {
            Fail::new("project_unknown", format!("no indexed project contains {n}"), format!("index it: astrolabe index \"{n}\"; or pass `project` as a path inside an indexed repository"))
        });
    }
    let want = n.to_lowercase();
    let mut hits = Vec::new();
    for x in &names {
        let Ok(p) = adapter::open(&db_path(x)?, x) else { continue };
        let last = norm(&p.root).rsplit('/').next().unwrap_or("").to_string();
        if last == want || x.to_lowercase().ends_with(&format!("-{want}")) {
            hits.push(p);
        }
    }
    if hits.len() == 1 {
        return Ok(hits.remove(0));
    }
    let close: Vec<&String> = names.iter().filter(|x| x.to_lowercase().contains(&want)).take(12).collect();
    let why = if hits.len() > 1 { format!("`{n}` could be any of {} projects", hits.len()) } else { format!("no indexed project is named `{n}`") };
    let fix = if close.is_empty() {
        "pass `project` as a path inside an indexed repository, or leave it out to use the working directory's".to_string()
    } else {
        format!("pass `project` as one of [{}], or as a path inside the repository", close.iter().map(|s| s.as_str()).collect::<Vec<_>>().join(", "))
    };
    Err(Fail::new("project_unknown", why, fix))
}
