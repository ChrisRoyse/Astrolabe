//! Declared-peak admission and the single index lock.
//!
//! Work is admitted against the peak it declares, never against a reading of free memory.
//! The lock is an operating-system file lock, so it is released when the holder exits.

use crate::fail::{io, Fail, Res};
use crate::paths;
use std::fs::{File, OpenOptions};
use std::io::Write;
use std::path::Path;

pub struct Lease {
    _lock: File,
    pub declared_mb: u64,
}

/// Declared peak of a base index child for a repository with `files` tracked files.
/// Projected from the M0 measurements (104 MB at 236 files, 189 MB at 892, 3,065 MB at 32,103).
pub fn base_index_peak_mb(files: u64) -> u64 {
    256 + files / 10
}

/// Counts the files the base will see: tracked files when the path is a git repository,
/// otherwise every file under it. Streams; holds one directory listing at a time.
pub fn count_files(repo: &Path) -> Res<u64> {
    if repo.join(".git").exists() {
        let out = std::process::Command::new("git").arg("-C").arg(repo).args(["ls-files", "-z"]).output();
        if let Ok(o) = out {
            if o.status.success() {
                return Ok(o.stdout.iter().filter(|b| **b == 0).count() as u64);
            }
        }
    }
    let mut n = 0u64;
    let mut stack = vec![repo.to_path_buf()];
    while let Some(dir) = stack.pop() {
        let rd = std::fs::read_dir(&dir).map_err(|e| io("repo_unreadable", "list the repository", e, "check the path"))?;
        for ent in rd.flatten() {
            match ent.file_type() {
                Ok(t) if t.is_dir() => {
                    if ent.file_name() != ".git" {
                        stack.push(ent.path());
                    }
                }
                Ok(t) if t.is_file() => n += 1,
                _ => {}
            }
        }
    }
    Ok(n)
}

/// Admits one index job: refuses a declared peak above the ceiling, then takes the machine-wide lock.
pub fn admit_index(declared_mb: u64, ceiling_mb: u64) -> Res<Lease> {
    if declared_mb > ceiling_mb {
        return Err(Fail::new(
            "lease_refused",
            format!("the index job declares a peak of {declared_mb} MB and the ceiling is {ceiling_mb} MB"),
            "raise ASTROLABE_BASE_INDEX_MAX_MB if this machine can spare the memory, or index a smaller directory",
        ));
    }
    let path = paths::lock_file()?;
    if let Some(dir) = path.parent() {
        std::fs::create_dir_all(dir).map_err(|e| io("cache_unwritable", "create the cache root", e, "check ASTROLABE_HOME"))?;
    }
    let mut f = OpenOptions::new()
        .create(true)
        .truncate(false)
        .read(true)
        .write(true)
        .open(&path)
        .map_err(|e| io("cache_unwritable", "open the index lock", e, "check ASTROLABE_HOME"))?;
    if f.try_lock().is_err() {
        return Err(Fail::new("busy", "another index job holds the lease", "retry when it finishes"));
    }
    let _ = f.set_len(0);
    let _ = writeln!(f, "pid {} declared_mb {declared_mb}", std::process::id());
    Ok(Lease { _lock: f, declared_mb })
}

/// The lease for a short read-only job (a graph query): waits for an index job to let go, up to
/// `secs`, rather than answering busy at once and costing the agent a turn (#1185: seven `query`
/// calls in one benchmark run were refused while an index job ran).
pub fn admit_waiting(declared_mb: u64, ceiling_mb: u64, secs: u64) -> Res<Lease> {
    let until = std::time::Instant::now() + std::time::Duration::from_secs(secs);
    loop {
        match admit_index(declared_mb, ceiling_mb) {
            Err(f) if f.code == "busy" && std::time::Instant::now() < until => std::thread::sleep(std::time::Duration::from_millis(250)),
            Err(f) if f.code == "busy" => return Err(Fail::new("busy", format!("an index job held the lease for all of {secs} s"), "retry when it finishes (`orient area=index` shows its state)")),
            other => return other,
        }
    }
}
