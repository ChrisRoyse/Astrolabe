//! History pass of enrich: commits as events, which files each touched, which files change
//! together, and for the most recent commits which hunks they changed.
//!
//! Cost (kubernetes, 144,150 commits): only the newest `HISTORY_COMMITS` non-merge commits are
//! read (10,000 by default: `git log --name-status -M`), streamed line by line. Hunk
//! contexts cost about 6 ms a commit, so they are read for the newest `HUNK_COMMITS` only and
//! the read stops at a time limit. The pair counter is the one structure that grows: commits
//! touching more than `MAX_FILES` files add no pairs, which bounds it at 435 pairs a commit.
//! Declared peak with the rest of enrich: 512 MB.

use crate::base::adapter::hex;
use crate::fail::{Fail, Res};
use rusqlite::{params, Connection};
use sha2::{Digest, Sha256};
use std::collections::HashMap;
use std::io::{BufRead, BufReader};
use std::path::Path;
use std::process::{Command, Stdio};

const MAX_FILES: usize = 30;
const HUNK_SECONDS: u64 = 20;

pub const SCHEMA: &str = "
create table commits(id integer primary key, hash text not null, author text not null, author_time integer not null,
                     commit_time integer not null, class text not null, subject text not null, nfiles integer not null);
create table hfiles(id integer primary key, path text not null unique);
create table touches(file_id integer not null, commit_id integer not null, primary key(file_id, commit_id)) without rowid;
create table cochange(a integer not null, b integer not null, n integer not null, primary key(a, b)) without rowid;
create index cochange_b on cochange(b);
create table hunks(file_id integer not null, commit_id integer not null, ctx text not null, primary key(file_id, commit_id)) without rowid;
";

#[derive(Default)]
pub struct Stats {
    pub commits: u64,
    pub touches: u64,
    pub pairs: u64,
    pub hunk_commits: u64,
    pub until: String,
}

fn env_num(name: &str, default: u64) -> u64 {
    std::env::var(name).ok().and_then(|v| v.parse().ok()).unwrap_or(default)
}

fn w(what: &str, e: rusqlite::Error) -> Fail {
    Fail::new("sidecar_write_failed", format!("{what}: {e}"), "check free disk space under the cache root, then re-run enrich")
}

/// Classifies a commit by its subject. Counting words, nothing learned.
pub fn classify(subject: &str) -> &'static str {
    let s = subject.to_lowercase();
    let has = |words: &[&str]| s.split(|c: char| !c.is_alphanumeric()).any(|w| words.contains(&w));
    if s.starts_with("revert") {
        "revert"
    } else if has(&["fix", "fixes", "fixed", "bug", "bugfix", "hotfix", "regression", "crash", "panic", "leak", "race"]) {
        "fix"
    } else if has(&["refactor", "refactoring", "cleanup", "rename", "simplify", "move", "extract", "tidy"]) {
        "refactor"
    } else if has(&["add", "adds", "added", "feat", "feature", "implement", "implements", "support", "introduce", "new"]) {
        "feature"
    } else {
        "other"
    }
}

fn git(root: &Path, args: &[&str]) -> Option<std::process::Child> {
    let mut c = Command::new("git");
    c.arg("-C").arg(root).args(args).stdin(Stdio::null()).stdout(Stdio::piped()).stderr(Stdio::null());
    c.spawn().ok()
}

struct Files<'a> {
    ids: HashMap<String, i64>,
    /// An earlier path of a file → the path it has now. The log is read newest first, so a
    /// rename is seen before the older commits that used the earlier path.
    renamed: HashMap<String, String>,
    put: rusqlite::Statement<'a>,
}

impl Files<'_> {
    fn now<'p>(&'p self, path: &'p str) -> &'p str {
        self.renamed.get(path).map(String::as_str).unwrap_or(path)
    }

    /// At the end of a commit: an earlier path now stands for the later one, unless the
    /// commit also kept a file at the earlier path (a split, not a move).
    fn settle(&mut self, moves: &mut Vec<(String, String)>, kept: &mut Vec<String>) {
        for (earlier, later) in moves.drain(..) {
            if !kept.contains(&earlier) {
                self.renamed.insert(earlier, later);
            }
        }
        kept.clear();
    }

    fn id(&mut self, path: &str) -> Res<i64> {
        let path = self.now(path).to_string();
        let path = path.as_str();
        if let Some(i) = self.ids.get(path) {
            return Ok(*i);
        }
        let i = self.ids.len() as i64 + 1;
        self.put.execute(params![i, path]).map_err(|e| w("write hfiles", e))?;
        self.ids.insert(path.to_string(), i);
        Ok(i)
    }
}

/// Reads history into the sidecar. A repository without git history yields zero commits.
pub fn run(root: &Path, side: &Connection) -> Res<Stats> {
    side.execute_batch(SCHEMA).map_err(|e| w("create the history schema", e))?;
    let mut stats = Stats::default();
    let max_commits = env_num("ASTROLABE_HISTORY_COMMITS", 10_000).to_string();
    let hunk_commits = env_num("ASTROLABE_HUNK_COMMITS", 1_500).to_string();
    // A cut for evaluation: read history as it stood at this commit.
    let until = std::env::var("ASTROLABE_HISTORY_UNTIL").unwrap_or_else(|_| "HEAD".to_string());
    stats.until = until.clone();

    let mut files = Files { ids: HashMap::new(), renamed: HashMap::new(), put: side.prepare("insert into hfiles(id, path) values (?1, ?2)").map_err(|e| w("write hfiles", e))? };
    let mut put_commit = side.prepare("insert into commits(id, hash, author, author_time, commit_time, class, subject, nfiles) values (?1,?2,?3,?4,?5,?6,?7,?8)").map_err(|e| w("write commits", e))?;
    let mut put_touch = side.prepare("insert or ignore into touches(file_id, commit_id) values (?1, ?2)").map_err(|e| w("write touches", e))?;
    let mut pairs: HashMap<(i64, i64), u32> = HashMap::new();
    let mut by_hash: HashMap<String, i64> = HashMap::new();

    // A clone without file contents (a partial clone) would fetch old blobs from the network to
    // compare contents or print patches: 205 s of enrich on one such repository against 12 s of
    // base indexing. There, only renames with identical content are followed and no hunks are read.
    let partial = Command::new("git").arg("-C").arg(root).args(["config", "--get", "remote.origin.promisor"]).output().map(|o| String::from_utf8_lossy(&o.stdout).trim() == "true").unwrap_or(false);
    let renames = if partial { "-M100%" } else { "-M" };
    let Some(mut child) = git(root, &["log", &until, "-n", &max_commits, "--no-merges", "--relative", "--name-status", renames, "--format=%x01%H%x02%ae%x02%at%x02%ct%x02%s"]) else {
        return Ok(stats);
    };
    let Some(out) = child.stdout.take() else { return Ok(stats) };
    let mut head: Option<(String, String, i64, i64, String)> = None;
    let mut touched: Vec<i64> = Vec::new();
    let (mut moves, mut kept): (Vec<(String, String)>, Vec<String>) = (Vec::new(), Vec::new());
    let mut flush = |head: &mut Option<(String, String, i64, i64, String)>, touched: &mut Vec<i64>, stats: &mut Stats, pairs: &mut HashMap<(i64, i64), u32>, by_hash: &mut HashMap<String, i64>| -> Res<()> {
        let Some((hash, email, at, ct, subject)) = head.take() else { return Ok(()) };
        stats.commits += 1;
        let id = stats.commits as i64;
        let author = hex(&Sha256::digest(email.as_bytes()))[..8].to_string();
        let short: String = subject.chars().take(140).collect();
        put_commit.execute(params![id, hash, author, at, ct, classify(&subject), short, touched.len() as i64]).map_err(|e| w("write commits", e))?;
        by_hash.insert(hash, id);
        touched.sort_unstable();
        touched.dedup();
        for f in touched.iter() {
            put_touch.execute(params![f, id]).map_err(|e| w("write touches", e))?;
            stats.touches += 1;
        }
        if touched.len() >= 2 && touched.len() <= MAX_FILES {
            for (i, a) in touched.iter().enumerate() {
                for b in &touched[i + 1..] {
                    *pairs.entry((*a, *b)).or_insert(0) += 1;
                }
            }
        }
        touched.clear();
        Ok(())
    };
    for line in BufReader::new(out).split(b'\n') {
        let Ok(raw) = line else { break };
        let line = String::from_utf8_lossy(&raw);
        if let Some(rest) = line.strip_prefix('\u{1}') {
            files.settle(&mut moves, &mut kept);
            flush(&mut head, &mut touched, &mut stats, &mut pairs, &mut by_hash)?;
            let mut f = rest.splitn(5, '\u{2}');
            let (h, e, at, ct, s) = (f.next().unwrap_or(""), f.next().unwrap_or(""), f.next().unwrap_or("0"), f.next().unwrap_or("0"), f.next().unwrap_or(""));
            head = Some((h.to_string(), e.to_string(), at.parse().unwrap_or(0), ct.parse().unwrap_or(0), s.trim_end().to_string()));
        } else if !line.trim().is_empty() && head.is_some() {
            // `M<tab>path`, or `R<score><tab>earlier<tab>later` for a rename.
            let mut f = line.trim_end().split('\t');
            let (status, first, second) = (f.next().unwrap_or(""), f.next().unwrap_or(""), f.next());
            match second {
                Some(later) if status.starts_with('R') => {
                    let later = files.now(later).to_string();
                    touched.push(files.id(&later)?);
                    moves.push((first.to_string(), later));
                }
                Some(later) => touched.push(files.id(later)?),
                None if !first.is_empty() => {
                    touched.push(files.id(first)?);
                    kept.push(first.to_string());
                }
                None => {}
            }
        }
    }
    files.settle(&mut moves, &mut kept);
    flush(&mut head, &mut touched, &mut stats, &mut pairs, &mut by_hash)?;
    let _ = child.wait();

    let mut put_pair = side.prepare("insert into cochange(a, b, n) values (?1, ?2, ?3)").map_err(|e| w("write cochange", e))?;
    for ((a, b), n) in pairs.iter().filter(|(_, n)| **n >= 2) {
        put_pair.execute(params![a, b, n]).map_err(|e| w("write cochange", e))?;
        stats.pairs += 1;
    }
    drop(pairs);

    // Hunk contexts for the newest commits: the text git prints after `@@ … @@`.
    let started = std::time::Instant::now();
    let mut put_hunk = side.prepare("insert or replace into hunks(file_id, commit_id, ctx) values (?1, ?2, ?3)").map_err(|e| w("write hunks", e))?;
    if partial {
        return Ok(stats);
    }
    if let Some(mut child) = git(root, &["log", &until, "-n", &hunk_commits, "--no-merges", "--relative", "-p", "-U0", "--format=%x01%H"]) {
        if let Some(out) = child.stdout.take() {
            let (mut commit, mut file, mut ctx) = (0i64, 0i64, String::new());
            let mut save = |commit: i64, file: i64, ctx: &mut String| -> Res<()> {
                if commit > 0 && file > 0 && !ctx.is_empty() {
                    put_hunk.execute(params![file, commit, ctx.as_str()]).map_err(|e| w("write hunks", e))?;
                }
                ctx.clear();
                Ok(())
            };
            for line in BufReader::new(out).split(b'\n') {
                let Ok(raw) = line else { break };
                if raw.first() == Some(&1) {
                    save(commit, file, &mut ctx)?;
                    if started.elapsed().as_secs() >= HUNK_SECONDS {
                        break;
                    }
                    commit = by_hash.get(String::from_utf8_lossy(&raw[1..]).trim()).copied().unwrap_or(0);
                    file = 0;
                    stats.hunk_commits += 1;
                } else if raw.starts_with(b"+++ b/") {
                    save(commit, file, &mut ctx)?;
                    file = files.ids.get(files.now(String::from_utf8_lossy(&raw[6..]).trim_end())).copied().unwrap_or(0);
                } else if raw.starts_with(b"@@ ") {
                    let text = String::from_utf8_lossy(&raw);
                    if let Some(c) = text.splitn(3, "@@").nth(2).map(str::trim).filter(|c| !c.is_empty()) {
                        if ctx.len() < 600 && !ctx.contains(c) {
                            ctx.push_str(c);
                            ctx.push('\n');
                        }
                    }
                }
            }
            save(commit, file, &mut ctx)?;
        }
        let _ = child.kill();
        let _ = child.wait();
    }
    Ok(stats)
}
