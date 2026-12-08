//! The base as a short-lived child. One at a time, with Astrolabe's own base store,
//! UI and watcher off, below-normal priority. Nothing is left running (measured at M0).

use crate::fail::{io, Fail, Res};
use crate::{lease, paths};
use std::path::Path;
use std::process::{Command, Stdio};

fn command() -> Res<Command> {
    let store = paths::base_store()?;
    std::fs::create_dir_all(&store).map_err(|e| io("cache_unwritable", "create the base store", e, "check ASTROLABE_HOME"))?;
    // The base keeps one daemon per runtime directory and refuses a second cache directory
    // there. Its own runtime directory keeps Astrolabe's children apart from any base session
    // the user's editor or agent has open.
    let runtime = store.join("run");
    std::fs::create_dir_all(&runtime).map_err(|e| io("cache_unwritable", "create the base runtime directory", e, "check ASTROLABE_HOME"))?;
    let mut c = Command::new(paths::base_bin()?);
    // The base reads a `--name` that is also a directory under its working directory as a path
    // and names the project after that path instead. Its children run from the runtime
    // directory, where no such directory exists.
    c.env("CBM_CACHE_DIR", &store).env("CBM_RUNTIME_DIR", &runtime).current_dir(&runtime).stdin(Stdio::null());
    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;
        c.creation_flags(0x0000_4000 | 0x0800_0000); // BELOW_NORMAL_PRIORITY_CLASS | CREATE_NO_WINDOW
    }
    Ok(c)
}

fn run(mut c: Command, what: &str) -> Res<(bool, String, String)> {
    let out = c.output().map_err(|e| io("base_spawn_failed", what, e, "check ASTROLABE_BASE_BIN"))?;
    Ok((
        out.status.success(),
        String::from_utf8_lossy(&out.stdout).to_string(),
        String::from_utf8_lossy(&out.stderr).to_string(),
    ))
}

/// The base's version, refused unless an adapter exists for it.
pub fn version() -> Res<String> {
    let mut c = command()?;
    c.arg("--version");
    let (ok, out, _) = run(c, "run the base for its version")?;
    let v = out.split_whitespace().last().unwrap_or("").to_string();
    if !ok || v.is_empty() {
        return Err(Fail::new("base_version_unreadable", format!("`--version` printed `{}`", out.trim()), "reinstall the base"));
    }
    if !paths::SUPPORTED_BASE.contains(&v.as_str()) {
        return Err(Fail::new(
            "base_version_unsupported",
            format!("the base is version {v}"),
            format!("install a supported release: {}", paths::SUPPORTED_BASE.join(", ")),
        ));
    }
    Ok(v)
}

fn configure() -> Res<()> {
    for (k, v) in [("ui_enabled", "false"), ("watcher_enabled", "false"), ("auto_watch", "false"), ("auto_index", "false")] {
        let mut c = command()?;
        c.args(["config", "set", k, v]);
        let (ok, out, err) = run(c, "configure the base")?;
        if !ok {
            return Err(Fail::new("base_config_failed", format!("config set {k}: {} {}", out.trim(), err.trim()), "check the base install"));
        }
    }
    Ok(())
}

pub struct Indexed {
    pub name: String,
    pub nodes: i64,
    pub edges: i64,
    pub files: u64,
    pub declared_mb: u64,
    pub wall_ms: u128,
}

pub fn default_name(repo: &Path) -> String {
    let raw = repo.file_name().map(|s| s.to_string_lossy().to_string()).unwrap_or_else(|| "project".into());
    let s: String = raw.chars().map(|c| if c.is_ascii_alphanumeric() { c.to_ascii_lowercase() } else { '-' }).collect();
    s.trim_matches('-').to_string()
}

/// Removes what an aborted child leaves in the base store. Called only while the index lock is held.
fn clean_debris(name: &str) -> Res<Vec<String>> {
    let store = paths::base_store()?;
    let mut gone = Vec::new();
    let stage = format!("{name}.db.stage.");
    for (dir, keep) in [(store.clone(), Some(stage)), (store.join("spill"), None)] {
        let Ok(rd) = std::fs::read_dir(&dir) else { continue };
        for ent in rd.flatten() {
            let f = ent.file_name().to_string_lossy().to_string();
            let hit = match &keep {
                Some(prefix) => f.starts_with(prefix.as_str()),
                None => f.starts_with("spill-") && f.ends_with(".bin"),
            };
            if hit && ent.file_type().map(|t| t.is_file()).unwrap_or(false) && std::fs::remove_file(ent.path()).is_ok() {
                gone.push(f);
            }
        }
    }
    Ok(gone)
}

/// Indexes one repository with the base. Declares the child's peak, takes the lease, runs, reads the result.
pub fn index(repo: &Path, name: Option<&str>) -> Res<Indexed> {
    if !repo.is_dir() {
        return Err(Fail::new("repo_missing", format!("{} is not a directory", repo.display()), "pass the repository root"));
    }
    version()?;
    let files = lease::count_files(repo)?;
    if files == 0 {
        return Err(Fail::new("repo_empty", format!("{} holds no files", repo.display()), "pass a directory with source files"));
    }
    let held = lease::admit_index(lease::base_index_peak_mb(files), paths::base_index_max_mb())?;
    configure()?;
    let name = name.map(str::to_string).unwrap_or_else(|| default_name(repo));
    // The child does not run from here, so the path it is given must not depend on here.
    let full = std::fs::canonicalize(repo).map_err(|e| io("repo_missing", "resolve the repository path", e, "pass the repository root"))?;
    let repo = &std::path::PathBuf::from(full.to_string_lossy().trim_start_matches(r"\\?\").to_string());
    // `full` is the base's complete index. A lighter mode can be asked for where speed matters more.
    let mode = std::env::var("ASTROLABE_INDEX_MODE").ok().filter(|m| matches!(m.as_str(), "full" | "moderate" | "fast")).unwrap_or_else(|| "full".to_string());
    let mut c = command()?;
    c.args(["cli", "--quiet", "index_repository", "--repo-path"]).arg(repo).args(["--name", &name, "--mode", &mode]);
    let t = std::time::Instant::now();
    let (ok, out, err) = run(c, "run the base indexer")?;
    let wall_ms = t.elapsed().as_millis();
    let payload: Option<serde_json::Value> = out.lines().rev().find_map(|l| serde_json::from_str(l.trim()).ok());
    let status = payload.as_ref().and_then(|p| p["status"].as_str()).unwrap_or("");
    if !ok || status != "indexed" {
        let removed = clean_debris(&name)?;
        let said = payload.map(|p| p.to_string()).unwrap_or_else(|| format!("{} {}", out.trim(), err.trim()));
        return Err(Fail::new(
            "base_index_failed",
            format!("the base did not index {}: {said}; removed {} leftover files", repo.display(), removed.len()),
            "check the path and the base log under the base store's logs directory",
        ));
    }
    let p = payload.unwrap_or_default();
    // The base says which name it stored the project under; that name is the one that resolves.
    let name = p["project"].as_str().filter(|n| !n.is_empty()).map(str::to_string).unwrap_or(name);
    Ok(Indexed {
        name,
        nodes: p["nodes"].as_i64().unwrap_or(-1),
        edges: p["edges"].as_i64().unwrap_or(-1),
        files,
        declared_mb: held.declared_mb,
        wall_ms,
    })
}

/// Deletes a project: its database through the base, then its sidecar by exact path.
pub fn delete(name: &str) -> Res<()> {
    let _held = lease::admit_index(64, paths::base_index_max_mb())?;
    let mut c = command()?;
    c.args(["cli", "--quiet", "delete_project", "--project", name]);
    let (_, out, err) = run(c, "run the base to delete a project")?;
    if out.contains("\"deleted\"") {
        let side = crate::sidecar::path(name)?;
        if side.is_file() {
            std::fs::remove_file(&side).map_err(|e| io("sidecar_write_failed", "remove the sidecar", e, "delete it by hand"))?;
        }
        return Ok(());
    }
    Err(Fail::new("base_delete_failed", format!("{} {}", out.trim(), err.trim()), "check the project name with `astrolabe projects`"))
}

/// Runs one graph query through the base's own query language and returns its text output.
pub fn graph_query(project: &str, query: &str, max_rows: u64, max_tokens: u64) -> Res<String> {
    version()?;
    let _held = lease::admit_index(64, paths::base_index_max_mb())?;
    let mut c = command()?;
    c.args(["cli", "--quiet", "query_graph", "--project", project, "--query", query]);
    c.args(["--max-rows", &max_rows.to_string(), "--max-output-tokens", &max_tokens.to_string()]);
    let (ok, out, err) = run(c, "run the base query")?;
    let text = out.trim();
    if let Ok(v) = serde_json::from_str::<serde_json::Value>(text) {
        if let Some(e) = v.get("error") {
            let hint = v.get("hint").and_then(|h| h.as_str()).unwrap_or("check the query");
            return Err(Fail::new("base_query_failed", e.to_string(), hint.to_string()));
        }
    }
    if !ok || text.is_empty() {
        return Err(Fail::new("base_query_failed", format!("{} {}", text, err.trim()), "check the query syntax"));
    }
    Ok(text.to_string())
}
