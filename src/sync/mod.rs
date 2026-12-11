//! Keeping the index current as files change (#1185 freshness).
//!
//! The base re-indexes a repository as a whole: 40 to 63 s for kubernetes whether one file changed
//! or all of them (its own incremental path fell back to a full rebuild every time it was tried,
//! and even on gin it renumbered every row). Astrolabe therefore patches its index itself: the
//! changed files, with the files they need around them, are indexed as a small overlay
//! (`overlay`), and the overlay's rows for the changed files are written into the index in one
//! transaction (`patch`), with the sidecar's spans after them (`side`). In a serving process a
//! watcher (`watch`) patches as files are saved; every call waits for a patch under way, so no
//! answer is read from an index older than the files. A change too large to patch (a branch
//! switch) is a full re-index instead.
//!
//! One patch at a time per project, across processes: a file lock per project. Agents in other
//! processes on the same project find the work done when they get the lock; agents on other
//! projects do not wait at all.

pub mod overlay;
pub mod patch;
pub mod side;
pub mod text;
pub mod watch;

use crate::base::{self, adapter::Project};
use crate::fail::{io, Fail, Res};
use crate::gate::{self, FileState};
use std::collections::BTreeSet;
use std::fs::File;
use std::path::Path;

/// `store_meta` key holding how many patches the index has had since the base wrote it.
pub const PATCH_KEY: &str = "astrolabe.patch";
/// Above this many files to parse (changed ones and the ones around them), a full re-index.
/// `ASTROLABE_SYNC_FULL_AT` overrides it.
fn full_at() -> usize {
    std::env::var("ASTROLABE_SYNC_FULL_AT").ok().and_then(|v| v.parse().ok()).unwrap_or(4000)
}

/// What one pass did.
#[derive(Debug, Clone)]
pub struct Synced {
    pub project: String,
    pub action: &'static str,
    pub files: usize,
    pub parsed: usize,
    pub base_ms: u128,
    pub wall_ms: u128,
    pub stats: patch::Stats,
}

/// The per-project lock, held while a patch or a full index of that project runs.
pub fn lock(project: &str, wait: std::time::Duration) -> Res<File> {
    let dir = crate::paths::root()?.join("locks");
    std::fs::create_dir_all(&dir).map_err(|e| io("cache_unwritable", "create the lock folder", e, "check ASTROLABE_HOME"))?;
    let f = std::fs::OpenOptions::new()
        .create(true)
        .truncate(false)
        .read(true)
        .write(true)
        .open(dir.join(format!("sync-{project}.lock")))
        .map_err(|e| io("cache_unwritable", "open the project lock", e, "check ASTROLABE_HOME"))?;
    let until = std::time::Instant::now() + wait;
    loop {
        if f.try_lock().is_ok() {
            return Ok(f);
        }
        if std::time::Instant::now() >= until {
            return Err(Fail::new("busy", format!("another process is updating the index of {project}"), "retry when it finishes"));
        }
        std::thread::sleep(std::time::Duration::from_millis(100));
    }
}

fn indexed(p: &Project) -> Vec<String> {
    let Ok(mut st) = p.con.prepare("select rel_path from file_hashes where project = ?1 and rel_path not like '.codebase-memory/%'") else { return vec![] };
    st.query_map([&p.name], |r| r.get(0)).map(|it| it.filter_map(Result::ok).collect()).unwrap_or_default()
}

/// The new files git would show (untracked, not ignored) among `paths`, or among all files when
/// `paths` is empty; `None` when the root is not a git repository.
fn git_new(root: &Path, paths: &[String]) -> Option<Vec<String>> {
    let mut c = std::process::Command::new("git");
    c.arg("-C").arg(root).args(["ls-files", "-z", "--others", "--exclude-standard"]);
    if !paths.is_empty() {
        c.arg("--").args(paths);
    }
    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;
        c.creation_flags(0x0800_0000); // CREATE_NO_WINDOW
    }
    let o = c.output().ok().filter(|o| o.status.success())?;
    Some(String::from_utf8_lossy(&o.stdout).split('\0').filter(|f| !f.is_empty()).map(str::to_string).collect())
}

fn ext(f: &str) -> Option<&str> {
    let name = f.rsplit('/').next().unwrap_or(f);
    name.rsplit_once('.').map(|(_, e)| e)
}

/// Indexed files whose bytes differ from the index (or that are gone), and new files of the
/// index's languages that git does not ignore. One `stat` per indexed file; a hash only where
/// size or time differ (0.36 s for kubernetes' 22,833 files).
pub fn changed(p: &Project) -> Vec<String> {
    let files = indexed(p);
    let mut out: Vec<String> = files.iter().filter(|f| gate::file_state(p, f).is_ok_and(|s| s == FileState::Stale)).cloned().collect();
    let exts: BTreeSet<&str> = files.iter().filter_map(|f| ext(f)).collect();
    let have: BTreeSet<&str> = files.iter().map(String::as_str).collect();
    for f in git_new(&p.root, &[]).unwrap_or_default() {
        if !have.contains(f.as_str()) && ext(&f).is_some_and(|e| exts.contains(e)) {
            out.push(f);
        }
    }
    out.sort();
    out
}

/// Of the paths a watcher saw (relative, `/`-separated), the ones that differ from the index:
/// indexed files changed or gone (a gone folder stands for every indexed file under it), and new
/// files of the index's languages that git does not ignore.
pub fn changed_among(p: &Project, seen: &BTreeSet<String>) -> Vec<String> {
    let files = indexed(p);
    let have: BTreeSet<&str> = files.iter().map(String::as_str).collect();
    let exts: BTreeSet<&str> = files.iter().filter_map(|f| ext(f)).collect();
    let mut out: BTreeSet<String> = BTreeSet::new();
    let mut new: Vec<String> = Vec::new();
    for s in seen {
        if s.split('/').any(|c| c == ".git") {
            continue;
        }
        let full = p.root.join(s);
        if have.contains(s.as_str()) {
            if gate::file_state(p, s).is_ok_and(|st| st == FileState::Stale) {
                out.insert(s.clone());
            }
        } else if full.is_dir() {
            // A folder that appeared (moved or copied in): what it holds.
            let mut stack = vec![full];
            while let Some(d) = stack.pop() {
                for e in std::fs::read_dir(&d).into_iter().flatten().flatten() {
                    let path = e.path();
                    if path.is_dir() {
                        if e.file_name() != ".git" {
                            stack.push(path);
                        }
                    } else if let Ok(rel) = path.strip_prefix(&p.root) {
                        let rel = rel.to_string_lossy().replace('\\', "/");
                        if have.contains(rel.as_str()) {
                            if gate::file_state(p, &rel).is_ok_and(|st| st == FileState::Stale) {
                                out.insert(rel);
                            }
                        } else if ext(&rel).is_some_and(|e| exts.contains(e)) {
                            new.push(rel);
                        }
                    }
                }
            }
        } else if full.is_file() {
            if ext(s).is_some_and(|e| exts.contains(e)) {
                new.push(s.clone());
            }
        } else {
            // Gone: the file, or every indexed file under the folder.
            let under = format!("{s}/");
            for f in files.iter().filter(|f| f.starts_with(&under)) {
                out.insert(f.clone());
            }
        }
    }
    if !new.is_empty() {
        match git_new(&p.root, &new) {
            Some(ok) => out.extend(ok),
            None => out.extend(new),
        }
    }
    out.into_iter().collect()
}

/// Brings the index of `project` up to the files: patches what changed, or re-indexes in full when
/// the change is too large. `seen`: paths a watcher reported; `None` compares every file.
pub fn current(project: &str, seen: Option<&BTreeSet<String>>, wait: std::time::Duration) -> Res<Synced> {
    let t = std::time::Instant::now();
    // `ASTROLABE_SYNC_TRACE=1` prints each phase's time to stderr.
    let trace = std::env::var_os("ASTROLABE_SYNC_TRACE").is_some();
    let mut last = std::time::Instant::now();
    let mut phase = |what: &str| {
        if trace {
            eprintln!("sync {project}: {what} {} ms", last.elapsed().as_millis());
        }
        last = std::time::Instant::now();
    };
    let _held = lock(project, wait)?;
    let p = base::resolve(Some(project))?;
    phase("lock and open");
    let ch = match seen {
        Some(s) => changed_among(&p, s),
        None => changed(&p),
    };
    phase("compare files");
    let mut out = Synced { project: project.to_string(), action: "current", files: ch.len(), parsed: 0, base_ms: 0, wall_ms: 0, stats: patch::Stats::default() };
    // Another base binary built this index (an upgrade): its parse is not this base's, and a
    // patch would mix the two. Indexed whole, once.
    if !crate::base::child::same_build(project) {
        let root = p.root.clone();
        drop(p);
        crate::refresh::index_unlocked(&root, Some(project))?;
        out.action = "re-indexed";
        out.wall_ms = t.elapsed().as_millis();
        return Ok(out);
    }
    if ch.is_empty() {
        out.wall_ms = t.elapsed().as_millis();
        return Ok(out);
    }
    let plan = overlay::plan(&p, &ch)?;
    out.parsed = plan.files();
    phase("plan");
    if plan.files() > full_at() {
        let root = p.root.clone();
        drop(p);
        crate::refresh::index_unlocked(&root, Some(project))?;
        out.action = "re-indexed";
        out.wall_ms = t.elapsed().as_millis();
        return Ok(out);
    }
    let (read, oname, base_ms) = overlay::build(&p, &plan)?;
    out.base_ms = base_ms;
    phase("copy and index the overlay");
    let o = if oname.is_empty() { None } else { Some(base::open_exact(&oname)?) };
    let before = p.generation.clone();
    let applied = patch::apply(&p, o.as_ref(), &plan, &read)?;
    drop(o);
    drop(p);
    phase("patch");
    let after = base::resolve(Some(project))?;
    let _ = side::update(&after, &before, &applied, &read, &plan.removed);
    phase("sidecar");
    out.action = "patched";
    out.stats = applied.stats;
    out.wall_ms = t.elapsed().as_millis();
    Ok(out)
}

/// Recomputes the sidecar's aggregates after patches, under the project's lock.
pub fn refresh_facts(project: &str) -> Res<bool> {
    let _held = lock(project, std::time::Duration::from_secs(600))?;
    let p = base::resolve(Some(project))?;
    side::refresh_facts(&p)
}

/// Before a tool answers: the index of the project the call names is brought up to the files.
/// In a serving process the watcher does the work and this waits for it; elsewhere (`astrolabe
/// call`, probes) the files are compared here. A failure leaves the answer to say it is stale.
pub fn before_call(args: &serde_json::Value) {
    let Ok(p) = base::resolve(args["project"].as_str()) else { return };
    let (name, root) = (p.name.clone(), p.root.clone());
    drop(p);
    if watch::running() {
        watch::wait(&name, &root, std::time::Duration::from_secs(120));
    } else if current(&name, None, std::time::Duration::from_secs(120)).is_ok_and(|s| s.action == "patched") {
        let _ = refresh_facts(&name);
    }
}

/// `astrolabe sync [path]`: bring the index of the project that holds the path up to the files now.
pub fn run(args: &[String]) -> Res<String> {
    let dir = args.first().map(std::path::PathBuf::from).or_else(|| std::env::current_dir().ok()).unwrap_or_default();
    let p = crate::live::project_at(&dir)?;
    let name = p.name.clone();
    drop(p);
    let s = current(&name, None, std::time::Duration::from_secs(600))?;
    if s.action == "patched" {
        refresh_facts(&name)?;
    }
    Ok(format!(
        "{} {}: {} {} file(s), {} parsed, base {:.1} s, {:.1} s in all · {:?}",
        s.action,
        s.project,
        if s.action == "current" { "nothing changed in" } else { "changed" },
        s.files,
        s.parsed,
        s.base_ms as f64 / 1000.0,
        s.wall_ms as f64 / 1000.0,
        s.stats
    ))
}
