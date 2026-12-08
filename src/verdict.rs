//! `astrolabe verdict`: an answer about the work from outside the session that did it.
//!
//! A session's own checks agree with the session: it wrote the change and it chose what to run.
//! What moved a failed attempt in the measurements was an answer it did not write: the
//! project's own tests run afterwards, with the assertion that failed. This command is how such
//! an answer gets in. It runs a command in the repository (or reads the newest CI run, or takes
//! the words given), keeps what failed as printed, and ties it to the newest remembered attempt
//! in that project, so the next session on the same task starts from it.

use crate::fail::{io, Fail, Res};
use crate::{checks, ledger, live, memory};
use std::path::PathBuf;
use std::process::Command;

const USAGE: &str = "usage: astrolabe verdict <path> -- <command ...>    run the command there; its result is the verdict
       astrolabe verdict <path> --gh                  the newest CI run of this repository (GitHub CLI)
       astrolabe verdict <path> --pass|--fail <words> a verdict in words (a reviewer's, a user's)";

/// The lines of a run's output that say what failed, as printed: summary lines, the failing
/// statement and what it compared, panics and compiler errors.
pub fn failed_lines(output: &str, most: usize) -> String {
    let mut out: Vec<String> = Vec::new();
    let mut take_next = 0;
    for l in output.lines() {
        let t = l.trim();
        let hit = t.starts_with("FAILED ") || t.starts_with("ERROR ") || l.starts_with("E  ") || l.starts_with(">  ") || t.starts_with("--- FAIL") || t.contains("panicked at")
            || t.starts_with("error[E") || t.starts_with("error:") || t.contains("error TS") || t.starts_with("assertion ") || t.contains("test result: FAILED")
            || (t.contains(": ") && (t.contains("Error") || t.contains("Exception")) && (t.contains(".py:") || t.ends_with("Error") || t.contains("Error: ")));
        if hit {
            take_next = if t.contains("panicked at") || t.starts_with("assertion ") || t.starts_with("error") { 2 } else { 0 };
        } else if take_next == 0 {
            continue;
        } else {
            take_next -= 1;
        }
        if !t.is_empty() && !out.iter().any(|o| o == t) {
            out.push(t.to_string());
        }
    }
    let joined = out.join(" | ");
    // The end of a long failure says the most (the summary); keep the end.
    if joined.len() > most {
        let cut = joined.len() - most;
        let at = (cut..joined.len()).find(|i| joined.is_char_boundary(*i)).unwrap_or(cut);
        format!("... {}", &joined[at..])
    } else {
        joined
    }
}

fn gh(root: &std::path::Path) -> Res<(Option<bool>, String)> {
    let ask = |args: &[&str]| Command::new("gh").args(args).current_dir(root).output().map_err(|e| io("verdict_failed", "run the GitHub CLI", e, "install `gh` and sign in"));
    let list = ask(&["run", "list", "--limit", "1", "--json", "databaseId,status,conclusion,workflowName,headSha"])?;
    let v: serde_json::Value = serde_json::from_slice(&list.stdout).unwrap_or_default();
    let Some(run) = v.as_array().and_then(|a| a.first()) else { return Err(Fail::new("verdict_failed", "this repository has no CI run to read", "push, or pass a command after `--`")) };
    let name = format!("CI run `{}` on commit {}", run["workflowName"].as_str().unwrap_or("?"), run["headSha"].as_str().unwrap_or("?").chars().take(10).collect::<String>());
    if run["status"] != "completed" {
        return Ok((None, format!("{name} has not finished")));
    }
    if run["conclusion"] == "success" {
        return Ok((Some(true), format!("{name} passed")));
    }
    let id = run["databaseId"].to_string();
    let log = ask(&["run", "view", &id, "--log-failed"])?;
    let lines = failed_lines(&String::from_utf8_lossy(&log.stdout), 1400);
    Ok((Some(false), format!("{name} failed ({}): {lines}", run["conclusion"].as_str().unwrap_or("failure"))))
}

pub fn run(args: &[String]) -> Res<String> {
    let dir = args.first().filter(|a| !a.starts_with("--")).map(PathBuf::from).ok_or_else(|| Fail::new("bad_args", USAGE, "name a directory inside an indexed repository"))?;
    let p = live::project_at(&dir)?;
    let after = |flag: &str| args.iter().position(|a| a == flag).map(|i| args[i + 1..].join(" "));
    let (pass, text) = if let Some(i) = args.iter().position(|a| a == "--") {
        let cmd = &args[i + 1..];
        let first = cmd.first().ok_or_else(|| Fail::new("bad_args", USAGE, "give the command after `--`"))?;
        let out = Command::new(first).args(&cmd[1..]).current_dir(&p.root).output().map_err(|e| io("verdict_failed", "run the command", e, "check that the command exists"))?;
        let all = format!("{}\n{}", String::from_utf8_lossy(&out.stdout), String::from_utf8_lossy(&out.stderr));
        let pass = out.status.success();
        let line = cmd.join(" ");
        // The run is also a check like any other: kept in the ledger and compared with its last run.
        let found = if pass { Vec::new() } else { checks::findings(&all, &p.root) };
        let _ = ledger::add(&p.name, checks::kind_of(&line).unwrap_or("test"), &checks::normal(&line, &p.root), pass, &found, "");
        let said = if pass { format!("`{line}`, run after the session ended, passed") } else { format!("`{line}`, run after the session ended, failed: {}", failed_lines(&all, 1400)) };
        (pass, said)
    } else if args.iter().any(|a| a == "--gh") {
        match gh(&p.root)? {
            (None, said) => return Ok(format!("verdict {}: {said}; nothing recorded", p.name)),
            (Some(pass), said) => (pass, said),
        }
    } else if let Some(words) = after("--pass").filter(|w| !w.is_empty()) {
        (true, format!("accepted: {words}"))
    } else if let Some(words) = after("--fail").filter(|w| !w.is_empty()) {
        (false, format!("rejected: {words}"))
    } else {
        return Err(Fail::new("bad_args", USAGE, "say where the verdict comes from"));
    };
    let text: String = text.chars().take(3000).collect();
    let tied = memory::verdict(&p.name, &text)?;
    if !tied {
        // No attempt to tie it to: still an experience of this project, found again by what it names.
        memory::add(&p.name, "", "ci", "", &text)?;
    }
    Ok(format!("verdict {}: {}; {}\n{text}", p.name, if pass { "pass" } else { "fail" }, if tied { "kept with the newest attempt" } else { "no attempt is remembered here, kept as an experience" }))
}
