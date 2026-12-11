//! The base as a short-lived child. One at a time, with Astrolabe's own base store,
//! UI and watcher off, below-normal priority. Nothing is left running (measured at M0).

use crate::fail::{io, Fail, Res};
use crate::{lease, paths};
use std::path::Path;
use std::process::{Command, Stdio};

fn command() -> Res<Command> {
    command_at(true)
}

const EXTRA_EXTENSIONS: &str = r#"{"extra_extensions":{".t":"perl",".bats":"bash",".fypp":"fortran",".rockspec":"lua"}}"#;

/// The base command with Astrolabe's store; `low`: below-normal priority (full indexes, which run
/// for a minute; a patch's base runs at normal priority, an agent is waiting on it).
pub fn command_at(low: bool) -> Res<Command> {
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
    // The base reads `<config dir>/codebase-memory-mcp/config.json` (`APPDATA` on Windows,
    // `XDG_CONFIG_HOME` elsewhere). Astrolabe's own one maps code files the base would otherwise
    // skip, measured on the benchmark corpora: Perl tests `.t` (110 files in mojo), Bats tests,
    // Fortran templates `.fypp`, Lua `.rockspec`. The user's own base settings are not read.
    let config = store.join("config");
    let file = config.join("codebase-memory-mcp").join("config.json");
    if std::fs::read_to_string(&file).ok().as_deref() != Some(EXTRA_EXTENSIONS) {
        let _ = std::fs::create_dir_all(file.parent().unwrap_or(&config));
        let _ = std::fs::write(&file, EXTRA_EXTENSIONS);
    }
    c.env("APPDATA", &config).env("XDG_CONFIG_HOME", &config);
    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;
        c.creation_flags(if low { 0x0000_4000 | 0x0800_0000 } else { 0x0800_0000 }); // BELOW_NORMAL_PRIORITY_CLASS | CREATE_NO_WINDOW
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

/// The settings as the base stores them (`config` and `runtime_settings` in `_config.db`), read
/// directly: each `config set` is a child of half a second.
fn configured(want: &[(&str, &str)]) -> bool {
    let Ok(store) = paths::base_store() else { return false };
    let flags = rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY | rusqlite::OpenFlags::SQLITE_OPEN_NO_MUTEX;
    let Ok(con) = rusqlite::Connection::open_with_flags(store.join("_config.db"), flags) else { return false };
    want.iter().all(|(k, v)| {
        let q = "select value from config where key = ?1 union all select value from runtime_settings where key = ?1";
        con.query_row(q, [k], |r| r.get::<_, String>(0)).is_ok_and(|got| got == *v)
    })
}

fn configure() -> Res<()> {
    const WANT: [(&str, &str); 4] = [("ui_enabled", "false"), ("watcher_enabled", "false"), ("auto_watch", "false"), ("auto_index", "false")];
    if configured(&WANT) {
        return Ok(());
    }
    for (k, v) in WANT {
        let mut c = command()?;
        c.args(["config", "set", k, v]);
        let (ok, out, err) = run(c, "configure the base")?;
        if !ok {
            // The base refuses a cache folder that users other than the owner may write to (seen with
            // ASTROLABE_HOME on a drive root's inherited permissions): it then cannot load its settings.
            let root = paths::root().map(|r| r.display().to_string()).unwrap_or_default();
            let fix = if format!("{out}{err}").contains("runtime settings") || format!("{out}{err}").contains("untrusted identity") {
                format!("the base needs a folder only you can write to: icacls \"{root}\" /inheritance:r /grant:r \"%USERNAME%:(OI)(CI)F\" /grant:r \"SYSTEM:(OI)(CI)F\"")
            } else {
                "check the base install".to_string()
            };
            return Err(Fail::new("base_config_failed", format!("config set {k}: {} {}", out.trim(), err.trim()), fix));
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

/// The base's version and settings, checked and set once per process: every index needs them,
/// and each is a child of its own (#1185 freshness: a patch is a few seconds in all).
fn ready() -> Res<()> {
    static DONE: std::sync::OnceLock<()> = std::sync::OnceLock::new();
    if DONE.get().is_some() {
        return Ok(());
    }
    version()?;
    configure()?;
    let _ = DONE.set(());
    Ok(())
}

/// Indexes one repository with the base. Declares the child's peak, takes the lease, runs, reads the result.
pub fn index(repo: &Path, name: Option<&str>) -> Res<Indexed> {
    if !repo.is_dir() {
        return Err(Fail::new("repo_missing", format!("{} is not a directory", repo.display()), "pass the repository root"));
    }
    let files = lease::count_files(repo)?;
    if files == 0 {
        return Err(Fail::new("repo_empty", format!("{} holds no files", repo.display()), "pass a directory with source files"));
    }
    let held = lease::admit_index(lease::base_index_peak_mb(files), paths::base_index_max_mb())?;
    ready()?;
    run_index(repo, name, files, held.declared_mb, true)
}

/// Indexes a patch overlay: a few files to a few thousand, for one project, under that project's
/// sync lock rather than the machine-wide index lease, so that a full index of one repository
/// does not hold up the patches of another. Its declared peak is checked against the ceiling.
pub fn index_overlay(dir: &Path, name: &str, files: u64) -> Res<Indexed> {
    let declared = lease::base_index_peak_mb(files);
    if declared > paths::base_index_max_mb() {
        return Err(Fail::new("lease_refused", format!("the overlay declares {declared} MB"), "raise ASTROLABE_BASE_INDEX_MAX_MB"));
    }
    ready()?;
    // A serving process keeps a base running for this (`warm`); elsewhere, or if it fails, a child.
    let t = std::time::Instant::now();
    if let Some(r) = super::warm::index(dir, name) {
        let p = r?;
        if p["status"].as_str() == Some("indexed") {
            let name = p["project"].as_str().filter(|n| !n.is_empty()).unwrap_or(name).to_string();
            return Ok(Indexed { name, nodes: p["nodes"].as_i64().unwrap_or(-1), edges: p["edges"].as_i64().unwrap_or(-1), files, declared_mb: declared, wall_ms: t.elapsed().as_millis() });
        }
    }
    run_index(dir, Some(name), files, declared, false)
}

fn run_index(repo: &Path, name: Option<&str>, files: u64, declared_mb: u64, locked: bool) -> Res<Indexed> {
    let name = name.map(str::to_string).unwrap_or_else(|| default_name(repo));
    // The child does not run from here, so the path it is given must not depend on here.
    let full = std::fs::canonicalize(repo).map_err(|e| io("repo_missing", "resolve the repository path", e, "pass the repository root"))?;
    let repo = &std::path::PathBuf::from(full.to_string_lossy().trim_start_matches(r"\\?\").to_string());
    // `full` is the base's complete index. A lighter mode can be asked for where speed matters more.
    let mode = std::env::var("ASTROLABE_INDEX_MODE").ok().filter(|m| matches!(m.as_str(), "full" | "moderate" | "fast")).unwrap_or_else(|| "full".to_string());
    // The base keeps a file's old parse while its hash is unchanged, so a project another base
    // binary built keeps that binary's extraction through a re-index (0.13.0 over 0.12.1 kept
    // every fused Go method). Such a project is deleted first and parsed whole.
    let build = base_build()?;
    // Held until this function returns: while it exists, a call that finds no project for this
    // root waits for the rebuild instead of answering project_unknown (`super::rebuilding`).
    let mut _mark = None;
    if paths::base_store()?.join(format!("{name}.db")).is_file() && built_by(&name).as_deref() != Some(build.as_str()) {
        _mark = Some(Mark::new(&name, repo)?);
        let mut c = command()?;
        c.args(["cli", "--quiet", "delete_project", "--project", &name]);
        let _ = run(c, "run the base to delete a project another base built")?;
    }
    let mut c = command_at(locked)?;
    c.args(["cli", "--quiet", "index_repository", "--repo-path"]).arg(repo).args(["--name", &name, "--mode", &mode]);
    let t = std::time::Instant::now();
    let (ok, out, err) = run(c, "run the base indexer")?;
    let wall_ms = t.elapsed().as_millis();
    let payload: Option<serde_json::Value> = out.lines().rev().find_map(|l| serde_json::from_str(l.trim()).ok());
    let status = payload.as_ref().and_then(|p| p["status"].as_str()).unwrap_or("");
    if !ok || status != "indexed" {
        // Spill files are shared by every job in the store: only the lease holder may remove them.
        let removed = if locked { clean_debris(&name)? } else { Vec::new() };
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
    record_build(&name, &build)?;
    Ok(Indexed {
        name,
        nodes: p["nodes"].as_i64().unwrap_or(-1),
        edges: p["edges"].as_i64().unwrap_or(-1),
        files,
        declared_mb,
        wall_ms,
    })
}

const BUILT_BY: &str = "astrolabe.base_build";

/// `_rebuild-<name>.root` in the base store, holding the repository root, while a project is
/// deleted and indexed again for a new base build (#1185 p3r2: 13 calls in 3 benchmark sessions
/// got project_unknown while another session's first call rebuilt the project).
struct Mark(std::path::PathBuf);

impl Mark {
    fn new(name: &str, repo: &Path) -> Res<Mark> {
        let path = paths::base_store()?.join(format!("_rebuild-{name}.root"));
        std::fs::write(&path, repo.to_string_lossy().as_bytes()).map_err(|e| io("cache_unwritable", "write the rebuild mark", e, "check ASTROLABE_HOME"))?;
        Ok(Mark(path))
    }
}

impl Drop for Mark {
    fn drop(&mut self) {
        let _ = std::fs::remove_file(&self.0);
    }
}

/// The base binary as it is now: version, size and modification time of the file.
fn base_build() -> Res<String> {
    let bin = paths::base_bin()?;
    let m = std::fs::metadata(&bin).map_err(|e| io("base_missing", "read the base binary", e, "check ASTROLABE_BASE_BIN"))?;
    let t = m.modified().ok().and_then(|t| t.duration_since(std::time::UNIX_EPOCH).ok()).map(|d| d.as_secs()).unwrap_or(0);
    Ok(format!("{}|{}|{t}", paths::SUPPORTED_BASE.join(","), m.len()))
}

/// Whether the base binary now in use built this project.
pub fn same_build(name: &str) -> bool {
    base_build().ok().is_some_and(|b| built_by(name).as_deref() == Some(b.as_str()))
}

/// The base build recorded in a project's database, if any.
fn built_by(name: &str) -> Option<String> {
    let db = paths::base_store().ok()?.join(format!("{name}.db"));
    let con = rusqlite::Connection::open_with_flags(db, rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY).ok()?;
    con.query_row("select v from store_meta where k = ?1", [BUILT_BY], |r| r.get(0)).ok()
}

fn record_build(name: &str, build: &str) -> Res<()> {
    let db = paths::base_store()?.join(format!("{name}.db"));
    let con = rusqlite::Connection::open(db).map_err(|e| crate::fail::sql("open the project database", e))?;
    con.busy_timeout(std::time::Duration::from_secs(30)).map_err(|e| crate::fail::sql("set busy_timeout", e))?;
    con.execute("insert or replace into store_meta (k, v) values (?1, ?2)", [BUILT_BY, build]).map_err(|e| crate::fail::sql("record the base build", e))?;
    Ok(())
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
        // The project's patch overlay (`sync`) goes with it: its database and its folder.
        let overlay = crate::sync::overlay::name_for(name);
        if paths::base_store()?.join(format!("{overlay}.db")).is_file() {
            let mut c = command()?;
            c.args(["cli", "--quiet", "delete_project", "--project", &overlay]);
            let _ = run(c, "run the base to delete a patch overlay")?;
        }
        let folder = paths::root()?.join("patch").join(name);
        if folder.is_dir() {
            let _ = std::fs::remove_dir_all(&folder);
        }
        return Ok(());
    }
    Err(Fail::new("base_delete_failed", format!("{} {}", out.trim(), err.trim()), "check the project name with `astrolabe projects`"))
}

/// Runs one graph query through the base's own query language and returns its text output.
pub fn graph_query(project: &str, query: &str, max_rows: u64, max_tokens: u64) -> Res<String> {
    version()?;
    let _held = lease::admit_waiting(64, paths::base_index_max_mb(), 120)?;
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
