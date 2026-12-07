//! Astrolabe: one process, stdio MCP, no async runtime.

mod atom;
mod base;
mod card;
mod enrich;
mod fail;
mod fsv;
mod gate;
mod history;
mod kernel;
mod motifs;
mod lease;
mod mcp;
mod mined;
mod notes;
mod os;
mod packet;
mod pathkind;
mod paths;
mod session;
mod sidecar;
mod tools;

use fail::{Fail, Res};
use serde_json::json;

const HELP: &str = "astrolabe            serve MCP on stdio
astrolabe index <path> [--name <name>]   index a repository with the base
astrolabe enrich <project>               rebuild the sidecar for an indexed project
astrolabe forget <project>               delete a project's index and sidecar
astrolabe projects                       list indexed projects
astrolabe call <tool> '<json-args>'      run one tool and print its packet
astrolabe fsv <probe> [args]             run a verification probe (budget, manifest, open, guard, enrich, history)
astrolabe --version";

fn index(args: &[String]) -> Res<String> {
    let path = args.first().ok_or_else(|| Fail::new("bad_args", "usage: astrolabe index <path> [--name <name>]", "pass the repository root"))?;
    let name = args.iter().position(|a| a == "--name").and_then(|i| args.get(i + 1)).map(String::as_str);
    let r = base::child::index(std::path::Path::new(path), name)?;
    let e = enrich_project(&r.name)?;
    Ok(json!({"project": r.name, "nodes": r.nodes, "edges": r.edges, "files": r.files,
              "declared_peak_mb": r.declared_mb, "base_wall_ms": r.wall_ms as u64, "enrich": e}).to_string())
}

fn enrich_project(name: &str) -> Res<serde_json::Value> {
    let p = base::resolve(Some(name))?;
    let e = enrich::run(&p)?;
    let size = std::fs::metadata(sidecar::path(name)?).map(|m| m.len()).unwrap_or(0);
    Ok(json!({"project": name, "files": e.files, "files_changed": e.files_changed, "files_skipped": e.files_skipped,
              "spans": e.spans, "source_bytes_read": e.bytes, "commits": e.history.commits, "touches": e.history.touches,
              "cochange_pairs": e.history.pairs, "hunk_commits": e.history.hunk_commits, "sidecar_bytes": size, "wall_ms": e.wall_ms as u64,
              "kernel": {"symbols": e.kernel.symbols, "connected": e.kernel.connected, "size": e.kernel.size, "train_cover": e.kernel.train_cover,
                         "heldout_recall": e.kernel.recall, "heldout_recall_low": e.kernel.recall_low, "heldout_queries": e.kernel.queries,
                         "admitted": e.kernel.admitted, "reason": e.kernel.reason},
              "conventions": {"companion": e.motifs.companion, "folder_companion": e.motifs.folder_companion, "sibling_test": e.motifs.sibling_test,
                              "extends": e.motifs.extends, "recipes": e.motifs.recipes, "names": e.motifs.names},
              "declared_peak_mb": enrich::DECLARED_PEAK_MB}))
}

fn forget(name: &str) -> Res<String> {
    base::child::delete(name)?;
    Ok(format!("forgot {name}"))
}

fn projects() -> Res<String> {
    let mut out = String::new();
    for n in base::project_names()? {
        match base::resolve(Some(&n)) {
            Ok(p) => out.push_str(&format!("{n}  {}  index {}  nodes {}  edges {}\n",
                p.root.display(), packet::short_gen(&p.generation), p.count("nodes")?, p.count("edges")?)),
            Err(f) => out.push_str(&format!("{n}  unreadable: {}\n", f.code)),
        }
    }
    Ok(out)
}

fn call(args: &[String]) -> Res<String> {
    let tool = args.first().ok_or_else(|| Fail::new("bad_args", "usage: astrolabe call <tool> '<json-args>'", "name a tool"))?;
    let raw = args.get(1).map(String::as_str).unwrap_or("{}");
    let v = serde_json::from_str(raw).map_err(|e| Fail::new("bad_args", format!("arguments are not JSON: {e}"), "pass a JSON object"))?;
    tools::call(tool, &v, &mut session::Session::default())
}

fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let cmd = args.first().map(String::as_str).unwrap_or("serve");
    let rest = if args.is_empty() { &args[..] } else { &args[1..] };
    let result = match cmd {
        "serve" => std::process::exit(mcp::serve()),
        "fsv" => std::process::exit(fsv::run(rest)),
        "index" => index(rest),
        "enrich" => rest.first().ok_or_else(|| Fail::new("bad_args", "usage: astrolabe enrich <project>", "name an indexed project"))
            .and_then(|n| enrich_project(n)).map(|v| v.to_string()),
        "forget" => rest.first().ok_or_else(|| Fail::new("bad_args", "usage: astrolabe forget <project>", "name an indexed project"))
            .and_then(|n| forget(n)),
        "projects" => projects(),
        "call" => call(rest),
        "--version" | "version" => Ok(format!("astrolabe {}", env!("CARGO_PKG_VERSION"))),
        "--help" | "help" => Ok(HELP.to_string()),
        other => Err(Fail::new("bad_args", format!("unknown command `{other}`"), HELP)),
    };
    match result {
        Ok(text) => print!("{}{}", text, if text.ends_with('\n') { "" } else { "\n" }),
        Err(f) => {
            if cmd == "call" {
                print!("{}", f.packet());
            }
            eprintln!("{}", f.json());
            std::process::exit(1);
        }
    }
}
