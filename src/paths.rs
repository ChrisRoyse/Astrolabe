//! Where things live. Everything Astrolabe writes is under one cache root named `astrolabe`.

use crate::fail::{Fail, Res};
use std::path::PathBuf;

/// Base releases with a schema adapter.
pub const SUPPORTED_BASE: &[&str] = &["0.13.0", "0.12.1"];

fn home() -> Res<PathBuf> {
    let v = std::env::var_os("USERPROFILE").or_else(|| std::env::var_os("HOME"));
    v.map(PathBuf::from).ok_or_else(|| {
        Fail::new("no_home", "neither USERPROFILE nor HOME is set", "set ASTROLABE_HOME to a writable directory")
    })
}

/// The cache root. `ASTROLABE_HOME` overrides the default `~/.cache/astrolabe`.
pub fn root() -> Res<PathBuf> {
    if let Some(v) = std::env::var_os("ASTROLABE_HOME") {
        return Ok(PathBuf::from(v));
    }
    Ok(home()?.join(".cache").join("astrolabe"))
}

/// The base's store as used by Astrolabe (passed to the base as `CBM_CACHE_DIR`).
pub fn base_store() -> Res<PathBuf> {
    Ok(root()?.join("base"))
}

pub fn lock_file() -> Res<PathBuf> {
    Ok(root()?.join("index.lock"))
}

/// The base binary. `ASTROLABE_BASE_BIN` overrides the default install location.
pub fn base_bin() -> Res<PathBuf> {
    if let Some(v) = std::env::var_os("ASTROLABE_BASE_BIN") {
        return Ok(PathBuf::from(v));
    }
    let exe = if cfg!(windows) { "codebase-memory-mcp.exe" } else { "codebase-memory-mcp" };
    let mut tried = Vec::new();
    // Astrolabe's own base first: 0.13.0 with its F# member patch (`<cache>/bin`), so the base the
    // user runs on its own is neither needed nor changed.
    if let Ok(r) = root() {
        tried.push(r.join("bin").join(exe));
    }
    if let Some(l) = std::env::var_os("LOCALAPPDATA") {
        tried.push(PathBuf::from(l).join("Programs").join("codebase-memory-mcp").join(exe));
    }
    if let Ok(h) = home() {
        tried.push(h.join(".local").join("bin").join(exe));
    }
    if let Some(p) = std::env::var_os("PATH") {
        tried.extend(std::env::split_paths(&p).map(|d| d.join(exe)));
    }
    tried.into_iter().find(|p| p.is_file()).ok_or_else(|| {
        Fail::new(
            "base_missing",
            "codebase-memory-mcp was not found",
            format!("install release {} from DeusData/codebase-memory-mcp or set ASTROLABE_BASE_BIN", SUPPORTED_BASE.join(", ")),
        )
    })
}

/// Largest declared peak, in MB, a base index child may have. System RAM is free to use
/// while indexing; VRAM is the hard limit (decisions #1166, #1169).
pub fn base_index_max_mb() -> u64 {
    std::env::var("ASTROLABE_BASE_INDEX_MAX_MB").ok().and_then(|v| v.parse().ok()).unwrap_or(32_768)
}
