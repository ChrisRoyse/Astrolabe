//! Astrolabe: one process, stdio MCP, no async runtime.

mod base;
mod fail;
mod fsv;
mod gate;
mod lease;
mod mcp;
mod os;
mod packet;
mod paths;
mod tools;

use fail::{Fail, Res};
use serde_json::json;

const HELP: &str = "astrolabe            serve MCP on stdio
astrolabe index <path> [--name <name>]   index a repository with the base
astrolabe projects                       list indexed projects
astrolabe call <tool> '<json-args>'      run one tool and print its packet
astrolabe fsv <probe> [args]             run a verification probe (budget, manifest, open, guard)
astrolabe --version";

fn index(args: &[String]) -> Res<String> {
    let path = args.first().ok_or_else(|| Fail::new("bad_args", "usage: astrolabe index <path> [--name <name>]", "pass the repository root"))?;
    let name = args.iter().position(|a| a == "--name").and_then(|i| args.get(i + 1)).map(String::as_str);
    let r = base::child::index(std::path::Path::new(path), name)?;
    Ok(json!({"project": r.name, "nodes": r.nodes, "edges": r.edges, "files": r.files,
              "declared_peak_mb": r.declared_mb, "base_wall_ms": r.wall_ms as u64}).to_string())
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
    tools::call(tool, &v)
}

fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let cmd = args.first().map(String::as_str).unwrap_or("serve");
    let rest = if args.is_empty() { &args[..] } else { &args[1..] };
    let result = match cmd {
        "serve" => std::process::exit(mcp::serve()),
        "fsv" => std::process::exit(fsv::run(rest)),
        "index" => index(rest),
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
