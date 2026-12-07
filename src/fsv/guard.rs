//! Probe: the refusals. An unsupported base version, an unknown schema, a missing base,
//! a held lease and a declared peak above the ceiling must each fail closed and write nothing.

use super::{check, record, run_self, status_of, Scratch, Server};
use crate::base::child;
use crate::fail::{io, Res};
use crate::{lease, paths};
use serde_json::{json, Value};

fn stub_base(scratch: &Scratch) -> Res<String> {
    #[cfg(windows)]
    let p = scratch.write("stub-base.cmd", "@echo codebase-memory-mcp 9.9.9\r\n")?;
    #[cfg(not(windows))]
    let p = {
        use std::os::unix::fs::PermissionsExt;
        let p = scratch.write("stub-base.sh", "#!/bin/sh\necho codebase-memory-mcp 9.9.9\n")?;
        std::fs::set_permissions(&p, std::fs::Permissions::from_mode(0o755)).map_err(|e| io("probe_io", "mark the stub executable", e, "retry"))?;
        p
    };
    Ok(p.to_string_lossy().to_string())
}

fn code_of(stderr: &str) -> String {
    serde_json::from_str::<Value>(stderr.trim()).ok().and_then(|v| v["code"].as_str().map(str::to_string)).unwrap_or_else(|| stderr.trim().to_string())
}

pub fn run() -> Res<Value> {
    let scratch = Scratch::new("guard")?;
    let me = std::process::id();
    scratch.write("repo/main.py", "def main():\n    return 0\n")?;
    let repo = scratch.dir.join("repo").to_string_lossy().to_string();
    let name = format!("fsv-guard-{me}");
    let store = paths::base_store()?;
    let db = store.join(format!("{name}.db"));
    let mut checks = Vec::new();
    let mut audits = Vec::new();
    let index = |env: &[(&str, &str)]| run_self(&["index", &repo, "--name", &name], env);

    let v = child::version()?;
    checks.push(check("the installed base is a supported version", paths::SUPPORTED_BASE.contains(&v.as_str()), json!(v), json!(paths::SUPPORTED_BASE)));

    // Boundary 1: a base that reports another version.
    let stub = stub_base(&scratch)?;
    let (code, _, err) = index(&[("ASTROLABE_BASE_BIN", &stub)])?;
    audits.push(json!({"boundary": "base reports 9.9.9", "before": db.exists(), "action": "index", "after": {"exit": code, "code": code_of(&err), "db": db.exists()}}));
    checks.push(check("an unsupported base version is refused", code != 0 && code_of(&err) == "base_version_unsupported" && !db.exists(), json!(code_of(&err)), json!("base_version_unsupported")));

    // Boundary 2: no base at all.
    let gone = scratch.dir.join("no-such-base.exe").to_string_lossy().to_string();
    let (code, _, err) = index(&[("ASTROLABE_BASE_BIN", &gone)])?;
    audits.push(json!({"boundary": "base binary missing", "before": db.exists(), "action": "index", "after": {"exit": code, "code": code_of(&err), "db": db.exists()}}));
    checks.push(check("a missing base is a typed failure", code != 0 && code_of(&err) == "base_spawn_failed" && !db.exists(), json!(code_of(&err)), json!("base_spawn_failed")));

    // Boundary 3: a declared peak above the ceiling.
    let (code, _, err) = index(&[("ASTROLABE_BASE_INDEX_MAX_MB", "100")])?;
    audits.push(json!({"boundary": "ceiling 100 MB, declared 256 MB", "before": db.exists(), "action": "index", "after": {"exit": code, "code": code_of(&err), "db": db.exists()}}));
    checks.push(check("a declared peak above the ceiling is refused", code != 0 && code_of(&err) == "lease_refused" && !db.exists(), json!(code_of(&err)), json!("lease_refused")));

    // Boundary 4: the lease is held by another process (this one).
    {
        let held = lease::admit_index(64, paths::base_index_max_mb())?;
        let (code, _, err) = index(&[])?;
        audits.push(json!({"boundary": "lease held elsewhere", "before": format!("held, declared {} MB", held.declared_mb), "action": "index", "after": {"exit": code, "code": code_of(&err), "db": db.exists()}}));
        checks.push(check("a second index job returns busy", code != 0 && code_of(&err) == "busy" && !db.exists(), json!(code_of(&err)), json!("busy")));
    }

    // Boundary 5: the lease is free again, and the same command now succeeds.
    let (code, out, err) = index(&[])?;
    audits.push(json!({"boundary": "lease released", "before": false, "action": "index", "after": {"exit": code, "db": db.exists(), "out": out.trim(), "err": err.trim()}}));
    checks.push(check("the lease is released when its holder lets go", code == 0 && db.exists(), json!(code), json!(0)));

    // Boundary 6: a project database with a schema this build does not know.
    let bad_name = format!("fsv-badschema-{me}");
    let bad = store.join(format!("{bad_name}.db"));
    {
        let con = rusqlite::Connection::open(&bad).map_err(|e| crate::fail::sql("create a probe database", e))?;
        con.execute_batch("pragma user_version = 99; create table projects(name text, root_path text);")
            .map_err(|e| crate::fail::sql("create a probe database", e))?;
    }
    let mut s = Server::start(None)?;
    let pk = s.call("open", json!({"project": bad_name, "file": "x"}))?;
    s.stop();
    std::fs::remove_file(&bad).map_err(|e| io("probe_io", "remove the probe database", e, "delete it by hand"))?;
    audits.push(json!({"boundary": "database with user_version 99", "before": "file created", "action": "open through the server", "after": pk.lines().next()}));
    checks.push(check("an unknown schema is refused", status_of(&pk) == "error" && pk.contains("base_schema_unsupported"), json!(pk.lines().next()), json!("error base_schema_unsupported")));

    child::delete(&name)?;
    checks.push(check("probe projects are removed from the base store", !db.exists() && !bad.exists(), json!([db.exists(), bad.exists()]), json!([false, false])));
    Ok(record("guard", checks, json!({"audits": audits, "source": "exit codes and failure records of the spawned binary; files in the base store"})))
}
