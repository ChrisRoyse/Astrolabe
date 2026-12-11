//! Astrolabe: one process, stdio MCP, no async runtime.

mod atom;
mod base;
mod card;
mod checks;
mod cover;
mod cover_run;
mod danger;
mod enrich;
mod fail;
mod firm;
mod fsv;
mod gate;
mod history;
mod kernel;
mod motifs;
mod lease;
mod live;
mod ledger;
mod mcp;
mod memory;
mod mined;
mod notes;
mod observe;
mod observed;
mod os;
mod packet;
mod pathkind;
mod paths;
mod precise;
mod refresh;
mod risks;
mod session;
mod shadow;
mod sidecar;
mod sync;
mod tools;
mod readings;
mod understand;
mod track;
mod verdict;

use fail::{Fail, Res};

const HELP: &str = "astrolabe            serve MCP on stdio
astrolabe index <path> [--name <name>]   index a repository with the base
astrolabe ensure [path] [--force]        index the repository here if it is new or has changed
astrolabe enrich <project>               rebuild the sidecar for an indexed project
astrolabe live [path]                    index the files changed since the last full index, in a second or two
astrolabe sync [path]                    patch the files changed since the index into it now (a serving process does this as files are saved)
astrolabe verdict <path> -- <command>    run the project's own check after a session; its result is kept with the attempt
astrolabe forget <project>               delete a project's index and sidecar
astrolabe observe <project> --python <exe> | --cargo | --go | --node | --lcov <file>  [-- <test arguments>]
                                         run the tests and record what the code did
astrolabe projects                       list indexed projects
astrolabe precise <project>              build precise call edges from the SCIP indexers under <cache>/tools
astrolabe call <tool> '<json-args>'      run one tool and print its packet
astrolabe fsv <probe> [args]             run a verification probe (budget, manifest, open, guard, enrich, history)
astrolabe --version";

fn index(args: &[String]) -> Res<String> {
    let path = args.first().ok_or_else(|| Fail::new("bad_args", "usage: astrolabe index <path> [--name <name>]", "pass the repository root"))?;
    let name = args.iter().position(|a| a == "--name").and_then(|i| args.get(i + 1)).map(String::as_str);
    refresh::index_path(std::path::Path::new(path), name).map(|v| v.to_string())
}

fn enrich_project(name: &str) -> Res<serde_json::Value> {
    refresh::enrich_project(name)
}

/// `astrolabe ensure [path]`: index the repository there if it is new or has changed.
fn ensure(args: &[String]) -> Res<String> {
    let dir = args.first().map(std::path::PathBuf::from).or_else(|| std::env::current_dir().ok()).ok_or_else(|| Fail::new("no_cwd", "no directory to index", "pass a path"))?;
    refresh::ensure_line(&dir, args.iter().any(|a| a == "--force"))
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
        "ensure" => ensure(rest),
        "enrich" => rest.first().ok_or_else(|| Fail::new("bad_args", "usage: astrolabe enrich <project>", "name an indexed project"))
            .and_then(|n| enrich_project(n)).map(|v| v.to_string()),
        "forget" => rest.first().ok_or_else(|| Fail::new("bad_args", "usage: astrolabe forget <project>", "name an indexed project"))
            .and_then(|n| forget(n)),
        "observe" => observe::run(rest),
        "live" => live::run(rest),
        "sync" => sync::run(rest),
        "verdict" => verdict::run(rest),
        "track" => track::report(),
        "projects" => projects(),
        "precise" => precise::command(rest),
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
