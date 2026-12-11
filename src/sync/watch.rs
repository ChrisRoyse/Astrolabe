//! The watcher of a serving process: the operating system reports saved, created, renamed and
//! deleted files under each project root the session has used (ReadDirectoryChangesW on Windows,
//! through `notify`); a worker thread patches them in shortly after the last change; a tool call
//! waits until no patch of its project is due or under way.

use super::Synced;
use notify::{Event, RecommendedWatcher, RecursiveMode, Watcher};
use std::collections::{BTreeSet, HashMap};
use std::path::{Path, PathBuf};
use std::sync::{Condvar, Mutex, OnceLock};
use std::time::{Duration, Instant};

/// Quiet time after the last change before a patch starts: an editor's save is several events.
const SETTLE: Duration = Duration::from_millis(150);
/// Quiet time after the last save before the sidecar's aggregates are recomputed.
const QUIET: Duration = Duration::from_secs(2);
/// Paths held for one project before a full comparison is cheaper than looking at each.
const MAX_SEEN: usize = 20_000;

struct Proj {
    root: PathBuf,
    /// The root as compared with event paths: `/`-separated, lower case, with a trailing `/`.
    key: String,
    seen: BTreeSet<String>,
    /// Compare every file (first use, or the operating system lost events).
    full: bool,
    busy: bool,
    /// Patched since the sidecar's aggregates were last computed.
    facts_due: bool,
    last_event: Instant,
    retry_at: Option<Instant>,
    pub last: Option<Result<Synced, String>>,
}

impl Proj {
    fn due(&self) -> bool {
        !self.busy && (self.full || !self.seen.is_empty()) && self.last_event.elapsed() >= SETTLE && self.retry_at.is_none_or(|t| Instant::now() >= t)
    }
    fn pending(&self) -> bool {
        self.busy || ((self.full || !self.seen.is_empty()) && self.retry_at.is_none_or(|t| Instant::now() >= t))
    }
}

struct Shared {
    projects: Mutex<HashMap<String, Proj>>,
    cv: Condvar,
    watcher: Mutex<Option<RecommendedWatcher>>,
}

static SHARED: OnceLock<Shared> = OnceLock::new();

fn norm(p: &Path) -> String {
    let s = p.to_string_lossy().replace('\\', "/");
    let s = s.trim_start_matches("//?/");
    format!("{}/", s.trim_end_matches('/').to_lowercase())
}

pub fn running() -> bool {
    SHARED.get().is_some()
}

/// Starts the worker; projects are watched from their first call on.
pub fn start() {
    crate::base::warm::enable();
    let shared = SHARED.get_or_init(|| Shared { projects: Mutex::new(HashMap::new()), cv: Condvar::new(), watcher: Mutex::new(None) });
    let w = RecommendedWatcher::new(on_event, notify::Config::default()).ok();
    if let Ok(mut g) = shared.watcher.lock() {
        *g = w;
    }
    std::thread::spawn(worker);
}

fn on_event(res: notify::Result<Event>) {
    let Some(sh) = SHARED.get() else { return };
    let Ok(mut map) = sh.projects.lock() else { return };
    let ev = match res {
        Ok(ev) => ev,
        Err(_) => {
            for p in map.values_mut() {
                p.full = true;
                p.last_event = Instant::now();
            }
            sh.cv.notify_all();
            return;
        }
    };
    if matches!(ev.kind, notify::EventKind::Access(_)) {
        return;
    }
    let rescan = ev.need_rescan();
    for path in &ev.paths {
        let raw = path.to_string_lossy().replace('\\', "/");
        let raw = raw.trim_start_matches("//?/");
        let low = raw.to_lowercase();
        for p in map.values_mut() {
            if !low.starts_with(&p.key) {
                continue;
            }
            let rel = &raw[p.key.len()..];
            if rel.is_empty() || rel == ".git" || rel.starts_with(".git/") {
                continue;
            }
            if p.seen.len() >= MAX_SEEN {
                p.full = true;
                p.seen.clear();
            } else if !p.full {
                p.seen.insert(rel.trim_end_matches('/').to_string());
            }
            p.last_event = Instant::now();
        }
    }
    if rescan {
        for p in map.values_mut() {
            p.full = true;
            p.last_event = Instant::now();
        }
    }
    sh.cv.notify_all();
}

fn worker() {
    let Some(sh) = SHARED.get() else { return };
    loop {
        let (name, seen, full) = {
            let Ok(mut map) = sh.projects.lock() else { return };
            loop {
                if let Some((n, p)) = map.iter_mut().find(|(_, p)| p.due()) {
                    p.busy = true;
                    let seen = std::mem::take(&mut p.seen);
                    let full = std::mem::replace(&mut p.full, false);
                    break (n.clone(), seen, full);
                }
                // In a quiet moment (nothing due, two seconds since the last save), the aggregates.
                if let Some((n, p)) = map.iter_mut().find(|(_, p)| p.facts_due && !p.pending() && p.last_event.elapsed() >= QUIET) {
                    p.facts_due = false;
                    let n = n.clone();
                    drop(map);
                    let _ = super::refresh_facts(&n);
                    map = match sh.projects.lock() {
                        Ok(m) => m,
                        Err(_) => return,
                    };
                    continue;
                }
                map = match sh.cv.wait_timeout(map, Duration::from_millis(100)) {
                    Ok((m, _)) => m,
                    Err(_) => return,
                };
            }
        };
        let r = super::current(&name, if full { None } else { Some(&seen) }, Duration::from_secs(600));
        let Ok(mut map) = sh.projects.lock() else { return };
        if let Some(p) = map.get_mut(&name) {
            p.busy = false;
            match &r {
                Err(f) => {
                    // Try again later, with everything it was given.
                    p.full |= full;
                    p.seen.extend(seen);
                    p.retry_at = Some(Instant::now() + if f.code == "busy" { Duration::from_secs(1) } else { Duration::from_secs(30) });
                }
                Ok(s) => {
                    p.retry_at = None;
                    p.facts_due |= s.action == "patched";
                }
            }
            p.last = Some(r.map_err(|f| format!("{}: {}", f.code, f.message)));
        }
        sh.cv.notify_all();
    }
}

/// Watches `root` for `project` from now on (a first call compares every file), then waits until
/// no patch of it is due or under way, up to `timeout`.
pub fn wait(project: &str, root: &Path, timeout: Duration) {
    let Some(sh) = SHARED.get() else { return };
    let fresh = {
        let Ok(mut map) = sh.projects.lock() else { return };
        if map.contains_key(project) {
            false
        } else {
            map.insert(project.to_string(), Proj { root: root.to_path_buf(), key: norm(root), seen: BTreeSet::new(), full: true, busy: false, facts_due: false, last_event: Instant::now() - SETTLE, retry_at: None, last: None });
            true
        }
    };
    if fresh {
        if let Ok(mut g) = sh.watcher.lock() {
            if let Some(w) = g.as_mut() {
                let _ = w.watch(root, RecursiveMode::Recursive);
            }
        }
        sh.cv.notify_all();
    }
    let until = Instant::now() + timeout;
    let Ok(mut map) = sh.projects.lock() else { return };
    while map.get(project).is_some_and(|p| p.pending()) && Instant::now() < until {
        map = match sh.cv.wait_timeout(map, Duration::from_millis(50)) {
            Ok((m, _)) => m,
            Err(_) => return,
        };
    }
}

/// Whether the watcher vouches that `project`'s index equals its files: watched, nothing due or
/// under way, and the last pass succeeded. The operating system reports every save, and a lost
/// report makes the next pass compare every file, so a settled project needs no comparison.
pub fn settled(project: &str) -> bool {
    let Some(sh) = SHARED.get() else { return false };
    let Ok(map) = sh.projects.lock() else { return false };
    map.get(project).is_some_and(|p| !p.pending() && p.retry_at.is_none() && matches!(p.last, Some(Ok(_))))
}

/// A watched project: its name, root and last pass.
pub type Watched = (String, PathBuf, Option<Result<Synced, String>>);

/// The last pass for each watched project, for `orient area=index`.
pub fn status() -> Vec<Watched> {
    let Some(sh) = SHARED.get() else { return vec![] };
    let Ok(map) = sh.projects.lock() else { return vec![] };
    map.iter().map(|(n, p)| (n.clone(), p.root.clone(), p.last.clone())).collect()
}
