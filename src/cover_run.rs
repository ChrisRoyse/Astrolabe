//! Test runs that produce coverage, for `astrolabe observe`: Rust through the compiler's own
//! instrumentation and the `llvm-tools` component, Go through `go test -coverprofile`, anything
//! run by Node through V8's coverage files, and any other language through an LCOV file its
//! own tools wrote.

use crate::base::adapter::Project;
use crate::cover;
use crate::fail::{io, Fail, Res};
use crate::{observed, paths};
use serde_json::Value;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

/// Tests are run one at a time, so that each function knows which tests reach it, up to this
/// many; a larger suite is run once per test binary and labelled with the binary.
const PER_TEST: usize = 400;

fn scratch(p: &Project, tag: &str) -> Res<PathBuf> {
    let dir = paths::root()?.join("observe").join(format!("{}-{tag}", p.name));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).map_err(|e| io("cache_unwritable", "create the observer folder", e, "check ASTROLABE_HOME"))?;
    Ok(dir)
}

fn store(p: &Project, lines: &cover::Lines, label: &str, total: &mut (usize, usize)) -> Res<()> {
    let report = cover::report(p, lines, label)?;
    let (functions, _) = observed::ingest(&p.name, &report)?;
    total.0 = total.0.max(functions);
    total.1 += 1;
    Ok(())
}

/// `llvm-profdata` and `llvm-cov` of the toolchain that builds this repository.
fn llvm_tools(root: &Path) -> Res<(PathBuf, PathBuf)> {
    let ask = |args: &[&str]| Command::new("rustc").args(args).current_dir(root).output().ok().map(|o| String::from_utf8_lossy(&o.stdout).to_string()).unwrap_or_default();
    let sysroot = ask(&["--print", "sysroot"]).trim().to_string();
    let host = ask(&["-vV"]).lines().find_map(|l| l.strip_prefix("host: ").map(str::to_string)).unwrap_or_default();
    let bin = Path::new(&sysroot).join("lib").join("rustlib").join(&host).join("bin");
    let exe = |n: &str| bin.join(if cfg!(windows) { format!("{n}.exe") } else { n.to_string() });
    if !exe("llvm-cov").is_file() || !exe("llvm-profdata").is_file() {
        return Err(Fail::new("observe_failed", format!("llvm-cov and llvm-profdata are not in {}", bin.display()), "run `rustup component add llvm-tools` in this repository"));
    }
    Ok((exe("llvm-profdata"), exe("llvm-cov")))
}

/// Rust: build the tests with coverage instrumentation in a target folder of their own, run
/// them (one test at a time while the suite is small enough), and read what each run reached.
pub fn cargo(p: &Project, rest: &[&String]) -> Res<String> {
    let (profdata, cov) = llvm_tools(&p.root)?;
    let dir = scratch(p, "cargo")?;
    let target = p.root.join("target").join("astrolabe-observe");
    let build = Command::new("cargo")
        .args(["test", "--no-run", "--message-format=json"])
        .args(rest)
        .current_dir(&p.root)
        .env("RUSTFLAGS", "-C instrument-coverage")
        .env("CARGO_TARGET_DIR", &target)
        .env("LLVM_PROFILE_FILE", dir.join("build-%p.profraw"))
        .stderr(Stdio::null())
        .output()
        .map_err(|e| io("observe_failed", "start cargo", e, "check that cargo is on PATH"))?;
    if !build.status.success() {
        return Err(Fail::new("observe_failed", "the tests did not build with coverage instrumentation", "run `cargo test --no-run` by hand to see why"));
    }
    let binaries: Vec<PathBuf> = String::from_utf8_lossy(&build.stdout)
        .lines()
        .filter_map(|l| serde_json::from_str::<Value>(l).ok())
        .filter(|v| v["reason"] == "compiler-artifact" && v["profile"]["test"] == true)
        .filter_map(|v| v["executable"].as_str().map(PathBuf::from))
        .collect();
    let mut tests: Vec<(usize, String)> = Vec::new();
    for (i, b) in binaries.iter().enumerate() {
        let out = Command::new(b).args(["--list", "--format", "terse"]).current_dir(&p.root).env("LLVM_PROFILE_FILE", dir.join("list-%p.profraw")).output();
        for l in String::from_utf8_lossy(&out.map(|o| o.stdout).unwrap_or_default()).lines() {
            if let Some(name) = l.strip_suffix(": test") {
                tests.push((i, name.to_string()));
            }
        }
    }
    let each = tests.len() <= PER_TEST;
    let runs: Vec<(usize, Option<String>)> = if each { tests.iter().map(|(i, n)| (*i, Some(n.clone()))).collect() } else { (0..binaries.len()).map(|i| (i, None)).collect() };
    let started = std::time::Instant::now();
    let (mut total, mut failed) = ((0, 0), 0);
    for (n, (i, test)) in runs.iter().enumerate() {
        let raw = dir.join(format!("{n}.profraw"));
        let mut c = Command::new(&binaries[*i]);
        if let Some(t) = test {
            c.args(["--exact", t]);
        }
        let ok = c.current_dir(&p.root).env("LLVM_PROFILE_FILE", &raw).stdout(Stdio::null()).stderr(Stdio::null()).status().map(|s| s.success()).unwrap_or(false);
        failed += usize::from(!ok);
        let data = dir.join(format!("{n}.profdata"));
        let merged = Command::new(&profdata).arg("merge").arg("-sparse").arg(&raw).arg("-o").arg(&data).stderr(Stdio::null()).status().map(|s| s.success()).unwrap_or(false);
        if !merged {
            continue;
        }
        let export = Command::new(&cov)
            .args(["export", "-format=lcov", "--ignore-filename-regex", r"[/\\]\.cargo[/\\]|[/\\]rustc[/\\]|[/\\]\.rustup[/\\]"])
            .arg(format!("-instr-profile={}", data.display()))
            .arg(&binaries[*i])
            .stderr(Stdio::null())
            .output()
            .map_err(|e| io("observe_failed", "run llvm-cov", e, "check the llvm-tools component"))?;
        let label = test.clone().unwrap_or_else(|| format!("all tests of {}", binaries[*i].file_stem().map(|s| s.to_string_lossy().to_string()).unwrap_or_default()));
        store(p, &cover::lcov(&String::from_utf8_lossy(&export.stdout), &p.root), &label, &mut total)?;
        let _ = std::fs::remove_file(&raw);
        let _ = std::fs::remove_file(&data);
    }
    let _ = std::fs::remove_dir_all(&dir);
    Ok(format!("observed {}: {} test binaries, {} tests, {} runs{} ({} failed), {:.1} s; up to {} functions reached by one run",
        p.name, binaries.len(), tests.len(), total.1, if each { " (one per test)" } else { " (one per binary: too many tests to run singly)" }, failed, started.elapsed().as_secs_f64(), total.0))
}

/// Go: one run of `go test` with a count profile.
pub fn go(p: &Project, rest: &[&String]) -> Res<String> {
    let dir = scratch(p, "go")?;
    let profile = dir.join("cover.out");
    let mut c = Command::new("go");
    c.args(["test", "-covermode=count"]).arg(format!("-coverprofile={}", profile.display()));
    if rest.is_empty() {
        c.arg("./...");
    }
    let status = c.args(rest).current_dir(&p.root).stdout(Stdio::null()).stderr(Stdio::null()).status().map_err(|e| io("observe_failed", "start go", e, "check that go is on PATH"))?;
    let text = std::fs::read_to_string(&profile).map_err(|e| io("observe_failed", "read the cover profile", e, "run `go test ./...` by hand to see why"))?;
    let mut total = (0, 0);
    let label = format!("go test {}", if rest.is_empty() { "./...".to_string() } else { rest.iter().map(|s| s.as_str()).collect::<Vec<_>>().join(" ") });
    store(p, &cover::go_profile(&text, &p.root), &label, &mut total)?;
    let _ = std::fs::remove_dir_all(&dir);
    Ok(format!("observed {}: {} functions reached by `{label}` (go exit {})", p.name, total.0, status.code().unwrap_or(-1)))
}

/// Anything Node runs: the command is run with V8's coverage switched on.
pub fn node(p: &Project, rest: &[&String]) -> Res<String> {
    let Some((program, args)) = rest.split_first() else { return Err(Fail::new("bad_args", "pass the test command after `--`", "for example: astrolabe observe <project> --node -- node --test")) };
    let dir = scratch(p, "node")?;
    let mut c = if cfg!(windows) { let mut c = Command::new("cmd"); c.arg("/C").arg(program); c } else { Command::new(program) };
    let status = c.args(args).current_dir(&p.root).env("NODE_V8_COVERAGE", &dir).stdout(Stdio::null()).stderr(Stdio::null()).status().map_err(|e| io("observe_failed", "start the test command", e, "check the command"))?;
    let mut total = (0, 0);
    let label = rest.iter().map(|s| s.as_str()).collect::<Vec<_>>().join(" ");
    store(p, &cover::v8(&dir, &p.root), &label, &mut total)?;
    let _ = std::fs::remove_dir_all(&dir);
    Ok(format!("observed {}: {} functions reached by `{label}` (exit {})", p.name, total.0, status.code().unwrap_or(-1)))
}

/// Any language: an LCOV file written by its own coverage tool.
pub fn lcov_file(p: &Project, file: &str, label: &str) -> Res<String> {
    let text = std::fs::read_to_string(file).map_err(|e| io("observe_failed", "read the LCOV file", e, "check the path"))?;
    let mut total = (0, 0);
    store(p, &cover::lcov(&text, &p.root), label, &mut total)?;
    Ok(format!("observed {}: {} functions reached according to {file}", p.name, total.0))
}
