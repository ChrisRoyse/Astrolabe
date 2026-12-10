//! The decision model (#1185). The file's magic names the arm: `ASTDEC1` is A1, hashed n-gram
//! embedding bags, read here as a mirror of `train/decide/a1.py` (`tokens`, `shape`,
//! `tag_feats`, `intent_feats`, `Model.decide`); `ASTDEC2` is A2, a small fine-tuned encoder,
//! read in `bert.rs`. The probe `astrolabe fsv decide` checks either against its trainer.
//!
//! The weights are a trained artifact under the cache root (`decide/model.bin`), not in the
//! repository. `train/decide/model.json` (tracked, compiled in) names its SHA-256; a file with
//! another hash is refused. Read and checked once, then kept while its path, size and
//! modification time stay the same (A1 about 7 MB, A2 about 20 MB, both int8).

use super::Decision;
use crate::fail::{Fail, Res};
use sha2::{Digest, Sha256};
use std::collections::BTreeMap;
use std::path::PathBuf;
use std::sync::{Arc, Mutex};
use std::time::SystemTime;

const RECORD: &str = include_str!("../../train/decide/model.json");

struct Bag {
    scale: Vec<f32>,
    q: Vec<i8>,
    heads: Vec<(Vec<f32>, Vec<f32>, usize)>,
}

struct Model {
    buckets: usize,
    dim: usize,
    tags: Vec<String>,
    classes: Vec<String>,
    kinds: Vec<String>,
    /// Each catalog question as (operation, relation, direction) indices into the three heads.
    factors: Vec<[usize; 3]>,
    bags: Vec<Bag>,
}

fn path() -> Res<std::path::PathBuf> {
    match std::env::var_os("ASTROLABE_DECIDE_MODEL") {
        Some(p) => Ok(p.into()),
        None => Ok(crate::paths::root()?.join("decide").join("model.bin")),
    }
}

fn missing(msg: String) -> Fail {
    Fail::new("decide_model_missing", msg, "train it: python train/decide/a1.py train ... then record its hash in train/decide/model.json")
}

enum Loaded {
    A1(Model),
    A2(Box<super::bert::Bert>),
}

type Key = (PathBuf, u64, Option<SystemTime>);

static CACHE: Mutex<Option<(Key, Arc<Loaded>)>> = Mutex::new(None);

fn loaded() -> Res<Arc<Loaded>> {
    let p = path()?;
    let md = std::fs::metadata(&p).map_err(|e| missing(format!("cannot read the decision model at {}: {e}", p.display())))?;
    let key: Key = (p.clone(), md.len(), md.modified().ok());
    let mut cache = CACHE.lock().unwrap_or_else(|e| e.into_inner());
    if let Some((k, m)) = cache.as_ref() {
        if *k == key {
            return Ok(m.clone());
        }
    }
    let m = Arc::new(load(&p)?);
    *cache = Some((key, m.clone()));
    Ok(m)
}

fn load(p: &std::path::Path) -> Res<Loaded> {
    let raw = std::fs::read(p).map_err(|e| missing(format!("cannot read the decision model at {}: {e}", p.display())))?;
    let want: serde_json::Value = serde_json::from_str(RECORD).unwrap_or_default();
    let got = crate::base::adapter::hex(&Sha256::digest(&raw));
    if std::env::var_os("ASTROLABE_DECIDE_MODEL").is_none() && want["sha256"].as_str() != Some(got.as_str()) {
        return Err(missing(format!("the decision model at {} has sha256 {}, not the recorded {}", p.display(), &got[..12], want["sha256"].as_str().unwrap_or("(none)"))));
    }
    if raw.len() < 12 || (&raw[..8] != b"ASTDEC1\n" && &raw[..8] != b"ASTDEC2\n") {
        return Err(missing(format!("{} is not a decision model file", p.display())));
    }
    let n = u32::from_le_bytes([raw[8], raw[9], raw[10], raw[11]]) as usize;
    let meta: serde_json::Value = serde_json::from_slice(raw.get(12..12 + n).unwrap_or(&[])).map_err(|e| missing(format!("bad model header: {e}")))?;
    if &raw[..8] == b"ASTDEC2\n" {
        return Ok(Loaded::A2(Box::new(super::bert::Bert::parse(&meta, &raw, 12 + n, &missing)?)));
    }
    let strs = |k: &str| meta[k].as_array().map(|a| a.iter().filter_map(|v| v.as_str().map(String::from)).collect::<Vec<_>>()).unwrap_or_default();
    let (buckets, dim) = (meta["buckets"].as_u64().unwrap_or(0) as usize, meta["dim"].as_u64().unwrap_or(0) as usize);
    let (tags, classes, kinds) = (strs("tags"), strs("classes"), strs("kinds"));
    let sizes = [strs("ops").len(), strs("rels").len(), strs("dirs").len()];
    let factors: Vec<[usize; 3]> = meta["factors"]
        .as_array()
        .map(|a| a.iter().map(|f| [0, 1, 2].map(|i| f[i].as_u64().unwrap_or(0) as usize)).collect())
        .unwrap_or_default();
    if factors.len() != classes.len() || sizes.contains(&0) {
        return Err(missing(format!("{} has no factored heads (ops, rels, dirs, factors)", p.display())));
    }
    let mut off = 12 + n;
    let mut bags = Vec::new();
    for heads in [vec![tags.len()], vec![sizes[0], sizes[1], sizes[2], kinds.len()]] {
        // scale (f32 per row), then int8 rows, then each head's W and b.
        let scale = f32s(&raw, &mut off, buckets)?;
        let q: Vec<i8> = raw.get(off..off + buckets * dim).ok_or_else(|| missing("model file is truncated".into()))?.iter().map(|b| *b as i8).collect();
        off += buckets * dim;
        let mut hs = Vec::new();
        for c in heads {
            let w = f32s(&raw, &mut off, dim * c)?;
            let b = f32s(&raw, &mut off, c)?;
            hs.push((w, b, c));
        }
        bags.push(Bag { scale, q, heads: hs });
    }
    let at = off;
    if at != raw.len() {
        return Err(missing(format!("model file has {} bytes after the last table", raw.len() - at)));
    }
    Ok(Loaded::A1(Model { buckets, dim, tags, classes, kinds, factors, bags }))
}

fn f32s(raw: &[u8], off: &mut usize, count: usize) -> Res<Vec<f32>> {
    let bytes = raw.get(*off..*off + count * 4).ok_or_else(|| missing("model file is truncated".into()))?;
    *off += count * 4;
    Ok(bytes.chunks_exact(4).map(|c| f32::from_le_bytes([c[0], c[1], c[2], c[3]])).collect())
}

const IDENT_EXTRA: &str = "_./:-#$\\";
const TRIM: &str = ".:,-/";

fn ident(c: char) -> bool {
    c.is_alphanumeric() || IDENT_EXTRA.contains(c)
}

/// (token, start, end) in bytes: identifier runs kept whole, every other non-space char alone.
pub fn tokens(text: &str) -> Vec<(String, usize, usize)> {
    let cs: Vec<(usize, char)> = text.char_indices().collect();
    let end_of = |k: usize| if k < cs.len() { cs[k].0 } else { text.len() };
    let mut out = Vec::new();
    let mut i = 0;
    while i < cs.len() {
        let c = cs[i].1;
        if c.is_whitespace() {
            i += 1;
            continue;
        }
        if ident(c) {
            let mut j = i;
            while j < cs.len() && ident(cs[j].1) {
                j += 1;
            }
            let mut k = j;
            while k > i + 1 && TRIM.contains(cs[k - 1].1) {
                k -= 1;
            }
            out.push((text[cs[i].0..end_of(k)].to_string(), cs[i].0, end_of(k)));
            for (t, (at, ch)) in cs[k..j].iter().enumerate() {
                out.push((ch.to_string(), *at, end_of(k + t + 1)));
            }
            i = j;
        } else {
            out.push((c.to_string(), cs[i].0, end_of(i + 1)));
            i += 1;
        }
    }
    out
}

fn fnv(s: &str, buckets: usize) -> usize {
    let mut h: u64 = 0xCBF29CE484222325;
    for b in s.as_bytes() {
        h ^= *b as u64;
        h = h.wrapping_mul(0x100000001B3);
    }
    (h % buckets as u64) as usize
}

fn shape(t: &str) -> String {
    if t == "`" {
        return "tick".into();
    }
    let up = |c: char| c.is_ascii_uppercase();
    let low = |c: char| c.is_ascii_lowercase();
    let dig = |c: char| c.is_ascii_digit();
    let mut s: Vec<&str> = Vec::new();
    if t.chars().skip(1).any(up) && t.chars().any(low) {
        s.push("camel");
    }
    if t.chars().next().is_some_and(up) {
        s.push("cap");
    }
    for (ch, name) in [('_', "us"), ('.', "dot"), ('/', "sl"), (':', "col"), ('-', "dash")] {
        if t.contains(ch) {
            s.push(name);
        }
    }
    if t.chars().all(dig) {
        s.push("num");
    } else if t.chars().any(dig) {
        s.push("dig");
    }
    if t.chars().count() == 1 && s.is_empty() && !t.chars().any(|c| low(c) || dig(c) || up(c)) {
        s.push("p");
    }
    if t.starts_with("r:") {
        s.push("rcpt");
    }
    if s.is_empty() {
        return if t.chars().any(low) && !t.chars().any(up) { "low".into() } else { "w".into() };
    }
    s.join("+")
}

/// Python's `str.lower()` for the text these models see.
fn lower(t: &str) -> String {
    t.to_lowercase()
}

fn tag_feats(toks: &[(String, usize, usize)], i: usize, buckets: usize) -> Vec<usize> {
    let n = toks.len() as isize;
    let w = |j: isize| if j < 0 { "<s>".to_string() } else if j >= n { "</s>".to_string() } else { lower(&toks[j as usize].0) };
    let sh = |j: isize| if j < 0 || j >= n { "edge".to_string() } else { shape(&toks[j as usize].0) };
    let i = i as isize;
    let t = &toks[i as usize].0;
    let mut f = vec![
        format!("w={}", w(i)),
        format!("s={}", sh(i)),
        format!("w-1={}", w(i - 1)),
        format!("w+1={}", w(i + 1)),
        format!("w-2={}", w(i - 2)),
        format!("w+2={}", w(i + 2)),
        format!("s-1={}", sh(i - 1)),
        format!("s+1={}", sh(i + 1)),
        format!("s-1s+1={}|{}", sh(i - 1), sh(i + 1)),
        format!("w-1w-2={}|{}", w(i - 2), w(i - 1)),
        format!("len={}", t.chars().count().min(12)),
        format!("pos={}", i.min(6)),
        format!("rpos={}", (n - 1 - i).min(6)),
        "bias".to_string(),
    ];
    let cs: Vec<char> = t.chars().collect();
    if cs.len() > 2 {
        f.push(format!("suf={}", lower(&cs[cs.len() - 3..].iter().collect::<String>())));
        f.push(format!("pre={}", lower(&cs[..3].iter().collect::<String>())));
    }
    f.iter().map(|x| fnv(&format!("t|{x}"), buckets)).collect()
}

fn intent_feats(words: &[String], buckets: usize) -> Vec<usize> {
    let mut f = vec!["bias".to_string()];
    let x = words.iter().position(|w| w == "<x>");
    for (i, w) in words.iter().enumerate() {
        f.push(format!("u={w}"));
        if let Some(x) = x.filter(|x| *x != i) {
            f.push(format!("{}={w}", if i < x { "L" } else { "R" }));
        }
        if i > 0 {
            f.push(format!("b={}|{w}", words[i - 1]));
        }
        if !w.starts_with('<') && w.chars().count() > 2 {
            let g: Vec<char> = format!("<{w}>").chars().collect();
            for n in [3, 4, 5] {
                for k in 0..(g.len() + 1).saturating_sub(n) {
                    f.push(format!("c={}", g[k..k + n].iter().collect::<String>()));
                }
            }
        }
    }
    f.iter().map(|x| fnv(&format!("i|{x}"), buckets)).collect()
}

impl Model {
    fn logits(&self, bag: usize, feats: &[usize], head: usize) -> Vec<f32> {
        let b = &self.bags[bag];
        let mut h = vec![0f32; self.dim];
        for &r in feats {
            let s = b.scale[r];
            for (d, v) in h.iter_mut().enumerate() {
                *v += b.q[r * self.dim + d] as f32 * s;
            }
        }
        for v in h.iter_mut() {
            *v /= feats.len().max(1) as f32;
        }
        let (w, bias, c) = &b.heads[head];
        (0..*c).map(|j| bias[j] + (0..self.dim).map(|d| h[d] * w[d * c + j]).sum::<f32>()).collect()
    }
}

pub(super) fn log_softmax(z: &[f32]) -> Vec<f32> {
    let mx = z.iter().cloned().fold(f32::NEG_INFINITY, f32::max);
    let lse = z.iter().map(|v| (v - mx).exp()).sum::<f32>().ln();
    z.iter().map(|v| v - mx - lse).collect()
}

fn argmax(v: &[f32]) -> usize {
    let mut best = 0;
    for (i, x) in v.iter().enumerate() {
        if *x > v[best] {
            best = i;
        }
    }
    best
}

pub fn decide(text: &str) -> Res<Decision> {
    let l = loaded()?;
    let m = match l.as_ref() {
        Loaded::A2(b) => return Ok(b.decide(text)),
        Loaded::A1(m) => m,
    };
    let toks = tokens(text);
    let tags: Vec<&str> = (0..toks.len()).map(|i| m.tags[argmax(&m.logits(0, &tag_feats(&toks, i, m.buckets), 0))].as_str()).collect();
    let mut spans: BTreeMap<String, (usize, usize)> = BTreeMap::new();
    let mut cur: Option<String> = None;
    for ((_, s, e), g) in toks.iter().zip(&tags) {
        if *g == "O" {
            cur = None;
            continue;
        }
        let key = g[2..].to_string();
        if g.starts_with("B-") || cur.as_deref() != Some(key.as_str()) {
            if spans.contains_key(&key) {
                cur = None;
                continue;
            }
            spans.insert(key.clone(), (*s, *e));
            cur = Some(key);
        } else if let Some(sp) = spans.get_mut(&key) {
            sp.1 = *e;
        }
    }
    let mut words = Vec::new();
    for (t, s, e) in &toks {
        match spans.iter().find(|(_, (a, b))| a <= s && e <= b) {
            None => words.push(lower(t)),
            Some((k, (a, _))) if a == s => words.push(format!("<{k}>")),
            Some(_) => {}
        }
    }
    let f = intent_feats(&words, m.buckets);
    let lp: Vec<Vec<f32>> = (0..3).map(|h| log_softmax(&m.logits(1, &f, h))).collect();
    let lk = m.logits(1, &f, 3);
    let li: Vec<f32> = m.factors.iter().map(|[a, b, c]| lp[0][*a] + lp[1][*b] + lp[2][*c]).collect();
    let first = argmax(&li);
    let mut rest = li.clone();
    rest[first] = f32::NEG_INFINITY;
    let second = argmax(&rest);
    Ok(Decision {
        id: m.classes[first].clone(),
        kind: m.kinds[argmax(&lk)].clone(),
        slots: spans.into_iter().map(|(k, (a, b))| (k, text[a..b].to_string())).collect(),
        second: Some(m.classes[second].clone()),
        act: None,
        perf: None,
    })
}
