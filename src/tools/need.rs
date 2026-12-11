//! What each group of a `locate` answer shows (#1185), decided by a trained model, not a hand rule:
//! none, count (the symbol and its hit line numbers), statement (each hit's whole statement under
//! the signature), outline (a type's members) or whole (the body). A mirror of
//! `train/decide/needmodel.py` (`text`, `feats`, `H.logits`, `pick`); `astrolabe fsv need` checks
//! the two agree.
//!
//! The model reads one line built from what `locate` holds: the group's kind, size, rank and place
//! among the answer's groups, the search and its scope, the signature and the hit lines. It never
//! sees the agent's task. Syntax limits the choice: `outline` only for a type, `whole` and
//! `outline` only where there is a body.
//!
//! The weights are a trained artifact under the cache root (`decide/need.bin`);
//! `train/decide/need.json` (compiled in) names its SHA-256 and a file with another hash is
//! refused. Read once, then kept while its path, size and modification time stay the same.

use crate::fail::{Fail, Res};
use sha2::{Digest, Sha256};
use std::collections::{BTreeSet, HashMap};
use std::path::PathBuf;
use std::sync::{Arc, Mutex};
use std::time::SystemTime;

const RECORD: &str = include_str!("../../train/decide/need.json");
pub const NAMES: [&str; 5] = ["none", "count", "statement", "outline", "whole"];
const TYPES: [&str; 9] = ["Class", "Enum", "Interface", "Struct", "Trait", "Type", "Impl", "Union", "Record"];
const TYPE_WORDS: [&str; 9] = ["class", "enum", "struct", "interface", "trait", "impl", "union", "record", "object"];

/// What the model reads about one group.
pub struct Facts<'a> {
    pub label: &'a str,
    pub kinds: BTreeSet<&'a str>,
    pub rank: usize,
    pub groups: usize,
    pub files: usize,
    pub start: i64,
    pub end: i64,
    pub terms_here: usize,
    pub terms: usize,
    pub test: bool,
    pub indexed: bool,
    pub search: &'a str,
    pub scope: &'a str,
    pub signature: &'a str,
    pub hits: Vec<&'a str>,
}

fn bucket(n: usize, edges: &[usize]) -> String {
    edges.iter().find(|e| n <= **e).map(|e| e.to_string()).unwrap_or_else(|| format!("{}+", edges[edges.len() - 1]))
}

pub fn is_type(f: &Facts) -> bool {
    TYPES.contains(&f.label) || f.signature.replace('(', " ").split_whitespace().take(6).any(|w| TYPE_WORDS.contains(&w))
}

/// The entries syntax allows for a group: `outline` for a type with a body, `whole` with a body.
/// Add-only (#1185 amendment): every group shows at least its statements; the model chooses only
/// statement, outline (a type with a body) or whole (a body).
pub fn allowed(f: &Facts) -> [bool; 5] {
    let body = f.end > f.start;
    [false, false, true, body && is_type(f), body]
}

/// The one line every arm reads (`needmodel.text`).
pub fn text(f: &Facts) -> String {
    let lines = (f.end - f.start + 1).max(1) as usize;
    let kinds: Vec<&str> = f.kinds.iter().copied().collect();
    let label = if f.label.is_empty() { "top level" } else { f.label };
    let head = format!(
        "{label} · {} · rank {} of {} · files {} · lines {} · terms {} of {}{}{}",
        kinds.join(","),
        bucket(f.rank + 1, &[1, 2, 3, 5, 10, 20]),
        bucket(f.groups, &[1, 2, 3, 5, 10, 20, 50]),
        bucket(f.files, &[1, 2, 3, 5, 10, 20]),
        bucket(lines, &[1, 3, 10, 30, 100, 300]),
        f.terms_here,
        f.terms,
        if f.test { " · test" } else { "" },
        if f.indexed { "" } else { " · unindexed" },
    );
    let hits: Vec<&str> = f.hits.iter().map(|h| h.trim()).collect();
    let scope = if f.scope.is_empty() { String::new() } else { format!(" in {}", f.scope) };
    format!("{head} · search: {}{scope} · {} · {}", f.search, f.signature.trim(), hits.join(" | "))
}

fn fnv(s: &str, buckets: u64) -> u32 {
    let mut h: u64 = 0xCBF29CE484222325;
    for b in s.as_bytes() {
        h ^= *b as u64;
        h = h.wrapping_mul(0x100000001B3);
    }
    (h % buckets) as u32
}

const IDENT_EXTRA: &str = "_./:-#$\\";
const TRIM: &str = ".:,-/";

fn ident(c: char) -> bool {
    c.is_alphanumeric() || IDENT_EXTRA.contains(c)
}

/// Tokens as `a1.tokens` cuts them, which `needmodel.feats` reads: identifier runs whole (trailing `.:,-/` split off),
/// every other non-space char alone.
fn tokens(text: &str) -> Vec<String> {
    let cs: Vec<char> = text.chars().collect();
    let mut out = Vec::new();
    let mut i = 0;
    while i < cs.len() {
        let c = cs[i];
        if c.is_whitespace() {
            i += 1;
            continue;
        }
        if ident(c) {
            let mut j = i;
            while j < cs.len() && ident(cs[j]) {
                j += 1;
            }
            let mut k = j;
            while k > i + 1 && TRIM.contains(cs[k - 1]) {
                k -= 1;
            }
            out.push(cs[i..k].iter().collect());
            out.extend(cs[k..j].iter().map(|ch| ch.to_string()));
            i = j;
        } else {
            out.push(c.to_string());
            i += 1;
        }
    }
    out
}

/// Hashed words and word pairs of the line, lower-cased (`needmodel.feats`).
pub fn feats(t: &str, buckets: u64) -> Vec<u32> {
    let toks: Vec<String> = tokens(t).into_iter().map(|w| w.to_lowercase()).collect();
    let mut f: BTreeSet<u32> = BTreeSet::new();
    f.insert(fnv("n|bias", buckets));
    for w in &toks {
        f.insert(fnv(&format!("n|w={w}"), buckets));
    }
    for p in toks.windows(2) {
        f.insert(fnv(&format!("n|p={}|{}", p[0], p[1]), buckets));
    }
    f.into_iter().collect()
}

pub struct Need {
    buckets: u64,
    w: HashMap<u32, [f32; 5]>,
}

impl Need {
    pub fn logits(&self, t: &str) -> [f32; 5] {
        let mut z = [0f32; 5];
        for b in feats(t, self.buckets) {
            if let Some(r) = self.w.get(&b) {
                for (a, x) in z.iter_mut().zip(r) {
                    *a += x;
                }
            }
        }
        z
    }

    /// The best entry syntax allows (`needmodel.pick`): 0 none .. 4 whole.
    pub fn decide(&self, f: &Facts) -> usize {
        self.decide_text(&text(f), allowed(f))
    }

    pub fn decide_text(&self, t: &str, ok: [bool; 5]) -> usize {
        let z = self.logits(t);
        (0..5).filter(|&c| ok[c]).fold(None, |best: Option<usize>, c| match best {
            Some(b) if z[b] >= z[c] => Some(b),
            _ => Some(c),
        }).unwrap_or(2)
    }
}

fn missing(msg: String) -> Fail {
    Fail::new("need_model_missing", msg, "train it: python train/decide/needmodel.py h ... then record its hash in train/decide/need.json")
}

fn path() -> Res<PathBuf> {
    match std::env::var_os("ASTROLABE_NEED_MODEL") {
        Some(p) => Ok(p.into()),
        None => Ok(crate::paths::root()?.join("decide").join("need.bin")),
    }
}

type Key = (PathBuf, u64, Option<SystemTime>);
static CACHE: Mutex<Option<(Key, Arc<Need>)>> = Mutex::new(None);

pub fn model() -> Res<Arc<Need>> {
    let p = path()?;
    let md = std::fs::metadata(&p).map_err(|e| missing(format!("cannot read the need model at {}: {e}", p.display())))?;
    let key: Key = (p.clone(), md.len(), md.modified().ok());
    let mut cache = CACHE.lock().unwrap_or_else(|e| e.into_inner());
    if let Some((k, m)) = cache.as_ref() {
        if *k == key {
            return Ok(m.clone());
        }
    }
    let m = Arc::new(read(&p, std::env::var_os("ASTROLABE_NEED_MODEL").is_none())?);
    *cache = Some((key, m.clone()));
    Ok(m)
}

/// The model file; with `recorded`, only the file whose hash `need.json` names.
pub fn read(p: &std::path::Path, recorded: bool) -> Res<Need> {
    let raw = std::fs::read(p).map_err(|e| missing(format!("cannot read the need model at {}: {e}", p.display())))?;
    let want: serde_json::Value = serde_json::from_str(RECORD).unwrap_or_default();
    let got = crate::base::adapter::hex(&Sha256::digest(&raw));
    if recorded && want["sha256"].as_str() != Some(got.as_str()) {
        return Err(missing(format!("the need model at {} has sha256 {}, not the recorded {}", p.display(), &got[..12], want["sha256"].as_str().unwrap_or("(none)"))));
    }
    if raw.len() < 17 || &raw[..9] != b"ASTNEED1\n" {
        return Err(missing(format!("{} is not a need model file", p.display())));
    }
    let u32at = |o: usize| u32::from_le_bytes([raw[o], raw[o + 1], raw[o + 2], raw[o + 3]]);
    let (n, k) = (u32at(9) as usize, u32at(13) as usize);
    let meta: serde_json::Value = serde_json::from_slice(raw.get(17..17 + n).unwrap_or(&[])).map_err(|e| missing(format!("bad need model header: {e}")))?;
    let buckets = meta["buckets"].as_u64().unwrap_or(0);
    if buckets == 0 || raw.len() != 17 + n + k * 24 {
        return Err(missing(format!("{} has {} bytes, its header says {}", p.display(), raw.len(), 17 + n + k * 24)));
    }
    let mut w = HashMap::with_capacity(k);
    for i in 0..k {
        let o = 17 + n + i * 24;
        let row: [f32; 5] = std::array::from_fn(|c| f32::from_le_bytes([raw[o + 4 + c * 4], raw[o + 5 + c * 4], raw[o + 6 + c * 4], raw[o + 7 + c * 4]]));
        w.insert(u32at(o), row);
    }
    Ok(Need { buckets, w })
}

/// The model's choice for each group of an answer: `None` for left out, else the level to render
/// (0 count, 1 statement, 2 outline, 3 whole). `order` is the groups in rank order.
pub(super) fn decide_all(m: &Need, groups: &[super::find::Group], order: &[usize], lines: &std::collections::BTreeMap<&String, Vec<&str>>, search: &str, scope: &str, terms: usize) -> Vec<Option<u8>> {
    let mut rank = vec![0usize; groups.len()];
    for (r, &i) in order.iter().enumerate() {
        rank[i] = r;
    }
    let files = groups.iter().map(|g| &g.file).collect::<BTreeSet<_>>().len();
    groups
        .iter()
        .enumerate()
        .map(|(i, g)| {
            let ls = &lines[&g.file];
            let at = |n: i64| ls.get((n - 1).max(0) as usize).map(|t| t.trim_end()).unwrap_or("");
            let (label, start, end, id) = g.sym.as_ref().map_or(("", 0, 0, 0), |s| (s.label.as_str(), s.start, s.end, s.id));
            let f = Facts {
                label,
                kinds: g.hits.iter().map(|h| h.kind).collect(),
                rank: rank[i],
                groups: groups.len(),
                files,
                start,
                end,
                terms_here: g.hits.iter().map(|h| h.term).collect::<BTreeSet<_>>().len(),
                terms,
                test: crate::pathkind::is_test(&g.file),
                indexed: id > 0,
                search,
                scope,
                signature: if start > 0 { at(start) } else { "" },
                hits: g.hits.iter().map(|h| at(h.line)).collect(),
            };
            match m.decide(&f) {
                0 => None,
                d => Some((d - 1) as u8),
            }
        })
        .collect()
}
