//! `astrolabe observe`: run a repository's tests under the observer and store what was seen.
//! Python only so far (pytest, Python 3.12 or later). The observer is a pytest plugin shipped
//! inside this binary; it is written to the cache and named on the test command line. The
//! tests run exactly as the repository runs them, slower, and nothing in the repository is
//! changed.

use crate::fail::{io, Fail, Res};
use crate::{base, observed, paths};
use std::process::Command;

const PLUGIN: &str = include_str!("../harness/observe/astrolabe_observe.py");
const USAGE: &str = "usage: astrolabe observe <project> --python <interpreter> [-- <pytest arguments>]   Python: calls, callers, values
       astrolabe observe <project> --cargo [-- <cargo test arguments>]              Rust: which tests reach which functions
       astrolabe observe <project> --go [-- <go test arguments>]                    Go: functions reached
       astrolabe observe <project> --node -- <test command>                         JavaScript run by Node: functions reached
       astrolabe observe <project> --lcov <file> [--label <text>]                   any language: an LCOV report
       astrolabe observe <project> --ingest <report.json>";

pub fn run(args: &[String]) -> Res<String> {
    let name = args.first().filter(|a| !a.starts_with("--")).ok_or_else(|| Fail::new("bad_args", USAGE, "name an indexed project"))?;
    // A project name, or a directory inside an indexed repository.
    let p = if std::path::Path::new(name).is_dir() { crate::live::project_at(std::path::Path::new(name))? } else { base::resolve(Some(name))? };
    let after = |flag: &str| args.iter().position(|a| a == flag).and_then(|i| args.get(i + 1));
    let has = |flag: &str| args.iter().any(|a| a == flag);
    let tail: Vec<&String> = args.iter().position(|a| a == "--").map(|i| args[i + 1..].iter().collect()).unwrap_or_default();
    if has("--cargo") {
        return crate::cover_run::cargo(&p, &tail);
    } else if has("--go") {
        return crate::cover_run::go(&p, &tail);
    } else if has("--node") {
        return crate::cover_run::node(&p, &tail);
    } else if let Some(file) = after("--lcov") {
        return crate::cover_run::lcov_file(&p, file, after("--label").map(String::as_str).unwrap_or("a coverage run"));
    }
    let report = if let Some(file) = after("--ingest") {
        std::path::PathBuf::from(file)
    } else {
        let python = after("--python").ok_or_else(|| Fail::new("bad_args", USAGE, "pass the interpreter that runs this repository's tests"))?;
        let dir = paths::root()?.join("observe");
        std::fs::create_dir_all(&dir).map_err(|e| io("cache_unwritable", "create the observer folder", e, "check ASTROLABE_HOME"))?;
        std::fs::write(dir.join("astrolabe_observe.py"), PLUGIN).map_err(|e| io("cache_unwritable", "write the observer plugin", e, "check ASTROLABE_HOME"))?;
        let out = dir.join(format!("{}.json", p.name));
        let _ = std::fs::remove_file(&out);
        let rest: Vec<&String> = args.iter().position(|a| a == "--").map(|i| args[i + 1..].iter().collect()).unwrap_or_default();
        let sep = if cfg!(windows) { ";" } else { ":" };
        let mut path = format!("{}{sep}{}", p.root.display(), dir.display());
        if let Ok(had) = std::env::var("PYTHONPATH") {
            path = format!("{path}{sep}{had}");
        }
        let status = Command::new(python)
            .args(["-m", "pytest", "-q", "-p", "no:cacheprovider", "-p", "astrolabe_observe"])
            .args(rest)
            .current_dir(&p.root)
            .env("PYTHONPATH", path)
            .env("ASTROLABE_OBSERVE_ROOT", &p.root)
            .env("ASTROLABE_OBSERVE_OUT", &out)
            .stdout(std::process::Stdio::null())
            .status()
            .map_err(|e| io("observe_failed", "start the test run", e, "check the interpreter path"))?;
        if !out.is_file() {
            return Err(Fail::new("observe_failed", format!("the test run ended ({status}) without writing a report"), "run the same pytest command by hand to see why"));
        }
        out
    };
    let text = std::fs::read_to_string(&report).map_err(|e| io("observe_failed", "read the observer report", e, "check the path"))?;
    let v: serde_json::Value = serde_json::from_str(&text).map_err(|e| Fail::new("bad_report", format!("the observer report is not JSON: {e}"), "run `astrolabe observe` again"))?;
    let (functions, examples) = observed::ingest(&p.name, &v)?;
    Ok(format!("observed {}: {functions} functions, {examples} example calls, test run {} s (pytest exit {})", p.name, v["seconds"], v["exit"]))
}
