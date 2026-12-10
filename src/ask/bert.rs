//! The decision model, arm A2 (#1185): a small BERT encoder (all-MiniLM-L6-v2, cut to the
//! layers it was trained with), fine-tuned to read a question as a catalog question and its slot
//! words. A mirror of `train/decide/a2x.py` `Model`, which reads the same file; the probe
//! `astrolabe fsv decide` checks the two agree.
//!
//! Tokenization is BERT uncased WordPiece. The character tables it needs (whitespace, dropped,
//! punctuation, each character's lower-cased accent-stripped form) are in the model file,
//! generated from Python's `unicodedata`, so no Unicode library is needed here. Matrices stay
//! int8 in memory with one f32 scale per row; each row is read once per layer and dotted with
//! every token, with AVX2 and FMA where the processor has them.

use super::Decision;
use crate::fail::{Fail, Res};
use std::collections::{BTreeMap, HashMap};

const MAXLEN: usize = 64;

struct Mat {
    rows: usize,
    cols: usize,
    scale: Vec<f32>,
    q: Vec<i8>,
}

pub struct Bert {
    tags: Vec<String>,
    classes: Vec<String>,
    kinds: Vec<String>,
    /// Empty for a model without the act and speed heads.
    acts: Vec<String>,
    factors: Vec<[usize; 3]>,
    layers: usize,
    heads: usize,
    hidden: usize,
    vocab: HashMap<String, u32>,
    sets: [Vec<(u32, u32)>; 3],
    fold: HashMap<u32, Vec<char>>,
    mats: HashMap<String, Mat>,
    vecs: HashMap<String, Vec<f32>>,
}

fn strs(v: &serde_json::Value) -> Vec<String> {
    v.as_array().map(|a| a.iter().filter_map(|x| x.as_str().map(String::from)).collect()).unwrap_or_default()
}

impl Bert {
    /// `raw` is the whole file; `off` is where the tensors start, after the json header.
    pub fn parse(meta: &serde_json::Value, raw: &[u8], mut off: usize, bad: &dyn Fn(String) -> Fail) -> Res<Bert> {
        let cfg = &meta["cfg"];
        let num = |v: &serde_json::Value| v.as_u64().unwrap_or(0) as usize;
        let factors: Vec<[usize; 3]> = meta["factors"].as_array().map(|a| a.iter().map(|f| [0, 1, 2].map(|i| num(&f[i]))).collect()).unwrap_or_default();
        let classes = strs(&meta["classes"]);
        if factors.len() != classes.len() || num(&cfg["hidden_size"]) == 0 {
            return Err(bad("the A2 model header has no factored heads or no hidden size".into()));
        }
        let vocab = strs(&meta["vocab"]).into_iter().enumerate().filter(|(_, w)| !w.is_empty()).map(|(i, w)| (w, i as u32)).collect();
        let tx = &meta["text"];
        let set = |k: &str| -> Vec<(u32, u32)> { tx[k].as_array().map(|a| a.iter().map(|r| (num(&r[0]) as u32, num(&r[1]) as u32)).collect()).unwrap_or_default() };
        let fold = tx["fold"].as_object().map(|o| o.iter().filter_map(|(k, v)| Some((k.parse::<u32>().ok()?, v.as_str()?.chars().collect()))).collect()).unwrap_or_default();
        let (mut mats, mut vecs) = (HashMap::new(), HashMap::new());
        let take = |off: &mut usize, n: usize| -> Res<&[u8]> {
            let s = raw.get(*off..*off + n).ok_or_else(|| bad("model file is truncated".into()))?;
            *off += n;
            Ok(s)
        };
        let f32s = |b: &[u8]| b.chunks_exact(4).map(|c| f32::from_le_bytes([c[0], c[1], c[2], c[3]])).collect::<Vec<f32>>();
        for t in meta["tensors"].as_array().into_iter().flatten() {
            let (name, rows, cols, kind) = (t[0].as_str().unwrap_or(""), num(&t[1]), num(&t[2]), t[3].as_str().unwrap_or(""));
            if kind == "q8" {
                let scale = f32s(take(&mut off, rows * 4)?);
                let q = take(&mut off, rows * cols)?.iter().map(|b| *b as i8).collect();
                mats.insert(name.to_string(), Mat { rows, cols, scale, q });
            } else {
                vecs.insert(name.to_string(), f32s(take(&mut off, rows * cols * 4)?));
            }
        }
        if off != raw.len() {
            return Err(bad(format!("model file has {} bytes after the last tensor", raw.len() - off)));
        }
        let b = Bert {
            tags: strs(&meta["tags"]),
            classes,
            kinds: strs(&meta["kinds"]),
            acts: strs(&meta["acts"]),
            factors,
            layers: num(&meta["layers"]),
            heads: num(&cfg["num_attention_heads"]),
            hidden: num(&cfg["hidden_size"]),
            vocab,
            sets: [set("space"), set("drop"), set("punct")],
            fold,
            mats,
            vecs,
        };
        let mut need: Vec<String> = ["word"].iter().map(|s| s.to_string()).collect();
        for i in 0..b.layers {
            need.extend(["q", "k", "v", "o", "i", "out"].iter().map(|m| format!("{i}.{m}.w")));
        }
        for n in &need {
            if !b.mats.get(n).is_some_and(|m| m.cols > 0 && m.q.len() == m.rows * m.cols) {
                return Err(bad(format!("the A2 model lacks the matrix {n}")));
            }
        }
        if b.mats["word"].cols != b.hidden || b.heads == 0 || !b.hidden.is_multiple_of(b.heads) || b.vecs.get("pos").map_or(0, Vec::len) < MAXLEN * b.hidden {
            return Err(bad("the A2 model's shapes do not fit its config".into()));
        }
        let mut sizes = vec![strs(&meta["ops"]).len(), strs(&meta["rels"]).len(), strs(&meta["dirs"]).len(), b.kinds.len()];
        if !b.acts.is_empty() {
            sizes.extend([b.acts.len(), 2]);
        }
        for (j, want) in sizes.iter().enumerate() {
            let (w, bias) = (b.vec(&format!("head{j}.w")).len(), b.vec(&format!("head{j}.b")).len());
            if *want == 0 || bias != *want || w != want * b.hidden {
                return Err(bad(format!("the A2 model's head {j} has {bias} outputs, its header says {want}")));
            }
        }
        if b.vec("tag.b").len() != b.tags.len() {
            return Err(bad("the A2 model's tag head does not match its tags".into()));
        }
        Ok(b)
    }

    fn is_in(&self, k: usize, c: char) -> bool {
        let cp = c as u32;
        self.sets[k].iter().any(|(a, b)| *a <= cp && cp <= *b)
    }

    /// Words with their spans in characters, as `a2x.Model.words`.
    fn words(&self, text: &[char]) -> Vec<(Vec<char>, usize, usize)> {
        let mut out = Vec::new();
        let mut cur: Vec<(char, usize)> = Vec::new();
        let flush = |cur: &mut Vec<(char, usize)>, out: &mut Vec<(Vec<char>, usize, usize)>| {
            if let (Some(f), Some(l)) = (cur.first(), cur.last()) {
                out.push((cur.iter().map(|(c, _)| *c).collect(), f.1, l.1 + 1));
            }
            cur.clear();
        };
        for (i, &ch) in text.iter().enumerate() {
            if self.is_in(0, ch) {
                flush(&mut cur, &mut out);
            } else if self.is_in(1, ch) {
                continue;
            } else if self.is_in(2, ch) {
                flush(&mut cur, &mut out);
                out.push((vec![ch], i, i + 1));
            } else {
                match self.fold.get(&(ch as u32)) {
                    Some(f) => cur.extend(f.iter().map(|d| (*d, i))),
                    None => cur.push((ch, i)),
                }
            }
        }
        flush(&mut cur, &mut out);
        out
    }

    /// (piece id, start, end) in characters, without [CLS] and [SEP].
    fn pieces(&self, text: &[char]) -> Vec<(u32, usize, usize)> {
        let unk = self.vocab.get("[UNK]").copied().unwrap_or(0);
        let mut out = Vec::new();
        for (w, s, e) in self.words(text) {
            if w.len() > 100 {
                out.push((unk, s, e));
                continue;
            }
            let mut got: Option<Vec<(u32, usize, usize)>> = Some(Vec::new());
            let mut i = 0;
            while i < w.len() {
                let mut j = w.len();
                let mut hit = None;
                while j > i {
                    let sub: String = if i == 0 { w[i..j].iter().collect() } else { "##".chars().chain(w[i..j].iter().copied()).collect() };
                    if let Some(id) = self.vocab.get(&sub) {
                        hit = Some(*id);
                        break;
                    }
                    j -= 1;
                }
                match (hit, got.as_mut()) {
                    (Some(id), Some(g)) => g.push((id, i, j)),
                    _ => {
                        got = None;
                        break;
                    }
                }
                i = j;
            }
            match got {
                None => out.push((unk, s, e)),
                Some(g) => out.extend(g.into_iter().map(|(id, a, b)| (id, (s + a).min(e), if b < w.len() { (s + b).min(e) } else { e }))),
            }
        }
        out
    }

    fn vec(&self, name: &str) -> &[f32] {
        self.vecs.get(name).map(Vec::as_slice).unwrap_or(&[])
    }

    /// x (n rows of `m.cols`) times the int8 matrix, plus the bias: n rows of `m.rows`.
    fn linear(&self, x: &[f32], n: usize, name: &str) -> Vec<f32> {
        let m = &self.mats[&format!("{name}.w")];
        let b = self.vec(&format!("{name}.b"));
        let mut y = vec![0f32; n * m.rows];
        #[cfg(target_arch = "x86_64")]
        {
            if std::is_x86_feature_detected!("avx2") && std::is_x86_feature_detected!("fma") {
                // SAFETY: the processor was just found to have AVX2 and FMA.
                unsafe { linear_avx2(x, n, m, b, &mut y) };
                return y;
            }
        }
        let mut row = vec![0f32; m.cols];
        for j in 0..m.rows {
            for (r, q) in row.iter_mut().zip(&m.q[j * m.cols..(j + 1) * m.cols]) {
                *r = *q as f32;
            }
            for t in 0..n {
                y[t * m.rows + j] = dot(&x[t * m.cols..(t + 1) * m.cols], &row) * m.scale[j] + b.get(j).copied().unwrap_or(0.0);
            }
        }
        y
    }

    /// A small f32 matrix stored as plain rows (the tag and decision heads).
    fn dense(&self, x: &[f32], n: usize, name: &str) -> Vec<f32> {
        let (w, b) = (self.vec(&format!("{name}.w")), self.vec(&format!("{name}.b")));
        let h = self.hidden;
        let out = b.len();
        let mut y = vec![0f32; n * out];
        for t in 0..n {
            for j in 0..out {
                y[t * out + j] = dot(&x[t * h..(t + 1) * h], &w[j * h..(j + 1) * h]) + b[j];
            }
        }
        y
    }

    fn norm(&self, x: &mut [f32], name: &str) {
        let (w, b) = (self.vec(&format!("{name}.w")), self.vec(&format!("{name}.b")));
        for r in x.chunks_exact_mut(self.hidden) {
            let mu = r.iter().sum::<f32>() / self.hidden as f32;
            let var = r.iter().map(|v| (v - mu) * (v - mu)).sum::<f32>() / self.hidden as f32;
            let inv = 1.0 / (var + 1e-12).sqrt();
            for (k, v) in r.iter_mut().enumerate() {
                *v = (*v - mu) * inv * w[k] + b[k];
            }
        }
    }

    fn forward(&self, ids: &[u32]) -> (Vec<f32>, Vec<Vec<f32>>) {
        let (n, h) = (ids.len(), self.hidden);
        let word = &self.mats["word"];
        let (pos, typ) = (self.vec("pos"), self.vec("typ"));
        let mut x = vec![0f32; n * h];
        for (t, id) in ids.iter().enumerate() {
            let r = (*id as usize).min(word.rows - 1);
            for k in 0..h {
                x[t * h + k] = word.q[r * h + k] as f32 * word.scale[r] + pos[t * h + k] + typ[k];
            }
        }
        self.norm(&mut x, "ln");
        let d = h / self.heads;
        let sd = (d as f32).sqrt();
        for l in 0..self.layers {
            let (q, k, v) = (self.linear(&x, n, &format!("{l}.q")), self.linear(&x, n, &format!("{l}.k")), self.linear(&x, n, &format!("{l}.v")));
            let mut ctx = vec![0f32; n * h];
            let mut a = vec![0f32; n];
            for hd in 0..self.heads {
                let o = hd * d;
                for t in 0..n {
                    for (s, av) in a.iter_mut().enumerate() {
                        *av = dot(&q[t * h + o..t * h + o + d], &k[s * h + o..s * h + o + d]) / sd;
                    }
                    let mx = a.iter().cloned().fold(f32::NEG_INFINITY, f32::max);
                    let mut z = 0f32;
                    for av in a.iter_mut() {
                        *av = (*av - mx).exp();
                        z += *av;
                    }
                    for (s, av) in a.iter().enumerate() {
                        let p = av / z;
                        for e in 0..d {
                            ctx[t * h + o + e] += p * v[s * h + o + e];
                        }
                    }
                }
            }
            let att = self.linear(&ctx, n, &format!("{l}.o"));
            for (xv, av) in x.iter_mut().zip(&att) {
                *xv += av;
            }
            self.norm(&mut x, &format!("{l}.ln1"));
            let mut u = self.linear(&x, n, &format!("{l}.i"));
            for g in u.iter_mut() {
                *g = 0.5 * *g * (1.0 + erf(*g as f64 / std::f64::consts::SQRT_2) as f32);
            }
            let ff = self.linear(&u, n, &format!("{l}.out"));
            for (xv, fv) in x.iter_mut().zip(&ff) {
                *xv += fv;
            }
            self.norm(&mut x, &format!("{l}.ln2"));
        }
        let mut pooled = vec![0f32; h];
        for r in x.chunks_exact(h) {
            for (p, v) in pooled.iter_mut().zip(r) {
                *p += v;
            }
        }
        for p in pooled.iter_mut() {
            *p /= n as f32;
        }
        let tags = self.dense(&x, n, "tag");
        let n_heads = if self.acts.is_empty() { 4 } else { 6 };
        let heads = (0..n_heads).map(|j| self.dense(&pooled, 1, &format!("head{j}"))).collect();
        (tags, heads)
    }

    pub fn decide(&self, text: &str) -> Decision {
        let chars: Vec<char> = text.chars().collect();
        let mut ps = self.pieces(&chars);
        ps.truncate(MAXLEN - 2);
        let tok = |w: &str| self.vocab.get(w).copied().unwrap_or(0);
        let ids: Vec<u32> = std::iter::once(tok("[CLS]")).chain(ps.iter().map(|p| p.0)).chain(std::iter::once(tok("[SEP]"))).collect();
        let (lt, heads) = self.forward(&ids);
        let nt = self.tags.len();
        let mut spans: BTreeMap<String, (usize, usize)> = BTreeMap::new();
        let mut cur: Option<String> = None;
        for (t, (_, s, e)) in ps.iter().enumerate() {
            let g = self.tags[argmax(&lt[(t + 1) * nt..(t + 2) * nt])].as_str();
            if g == "O" {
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
        let lp: Vec<Vec<f32>> = (0..3).map(|j| super::model::log_softmax(&heads[j])).collect();
        let li: Vec<f32> = self.factors.iter().map(|[a, b, c]| lp[0][*a] + lp[1][*b] + lp[2][*c]).collect();
        let first = argmax(&li);
        let mut rest = li.clone();
        rest[first] = f32::NEG_INFINITY;
        Decision {
            id: self.classes[first].clone(),
            kind: self.kinds[argmax(&heads[3])].clone(),
            slots: spans.into_iter().map(|(k, (a, b))| (k, chars[a..b].iter().collect())).collect(),
            second: Some(self.classes[argmax(&rest)].clone()),
            act: heads.get(4).map(|h| self.acts[argmax(h)].clone()),
            perf: heads.get(5).map(|h| argmax(h) == 1),
        }
    }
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

/// erf through the Numerical Recipes erfc approximation: fractional error below 1.2e-7.
fn erf(x: f64) -> f64 {
    let z = x.abs();
    let t = 1.0 / (1.0 + 0.5 * z);
    let r = t * (-z * z - 1.265_512_23
        + t * (1.000_023_68 + t * (0.374_091_96 + t * (0.096_784_18 + t * (-0.186_288_06 + t * (0.278_868_07 + t * (-1.135_203_98 + t * (1.488_515_87 + t * (-0.822_152_23 + t * 0.170_872_77)))))))))
        .exp();
    if x >= 0.0 {
        1.0 - r
    } else {
        r - 1.0
    }
}

fn dot(a: &[f32], b: &[f32]) -> f32 {
    #[cfg(target_arch = "x86_64")]
    {
        if std::is_x86_feature_detected!("avx2") && std::is_x86_feature_detected!("fma") {
            // SAFETY: the processor was just found to have AVX2 and FMA.
            return unsafe { dot_avx2(a, b) };
        }
    }
    a.iter().zip(b).map(|(x, y)| x * y).sum()
}

#[cfg(target_arch = "x86_64")]
#[target_feature(enable = "avx2,fma")]
unsafe fn dot_avx2(a: &[f32], b: &[f32]) -> f32 {
    use std::arch::x86_64::*;
    let n = a.len().min(b.len());
    let (pa, pb) = (a.as_ptr(), b.as_ptr());
    let mut acc = [_mm256_setzero_ps(); 4];
    let mut i = 0;
    while i + 32 <= n {
        for (k, s) in acc.iter_mut().enumerate() {
            *s = _mm256_fmadd_ps(_mm256_loadu_ps(pa.add(i + 8 * k)), _mm256_loadu_ps(pb.add(i + 8 * k)), *s);
        }
        i += 32;
    }
    let s = _mm256_add_ps(_mm256_add_ps(acc[0], acc[1]), _mm256_add_ps(acc[2], acc[3]));
    let mut lanes = [0f32; 8];
    _mm256_storeu_ps(lanes.as_mut_ptr(), s);
    let mut total: f32 = lanes.iter().sum();
    while i < n {
        total += a[i] * b[i];
        i += 1;
    }
    total
}

/// `linear` with AVX2: each int8 row is widened once, then dotted with eight tokens at a time
/// (eight independent accumulators; about 40 GMAC/s measured on the 4-layer model).
#[cfg(target_arch = "x86_64")]
#[target_feature(enable = "avx2,fma")]
unsafe fn linear_avx2(x: &[f32], n: usize, m: &Mat, b: &[f32], y: &mut [f32]) {
    use std::arch::x86_64::*;
    let cols = m.cols;
    let mut row = vec![0f32; cols];
    let hsum = |v: __m256| {
        let mut l = [0f32; 8];
        _mm256_storeu_ps(l.as_mut_ptr(), v);
        l.iter().sum::<f32>()
    };
    for j in 0..m.rows {
        let q = &m.q[j * cols..(j + 1) * cols];
        let mut i = 0;
        while i + 8 <= cols {
            let v = _mm_loadl_epi64(q.as_ptr().add(i) as *const __m128i);
            _mm256_storeu_ps(row.as_mut_ptr().add(i), _mm256_cvtepi32_ps(_mm256_cvtepi8_epi32(v)));
            i += 8;
        }
        for k in i..cols {
            row[k] = q[k] as f32;
        }
        let (s, bj) = (m.scale[j], b.get(j).copied().unwrap_or(0.0));
        let mut t = 0;
        while t + 8 <= n {
            let mut acc = [_mm256_setzero_ps(); 8];
            let mut i = 0;
            while i + 8 <= cols {
                let w = _mm256_loadu_ps(row.as_ptr().add(i));
                for (u, a) in acc.iter_mut().enumerate() {
                    *a = _mm256_fmadd_ps(_mm256_loadu_ps(x.as_ptr().add((t + u) * cols + i)), w, *a);
                }
                i += 8;
            }
            for (u, a) in acc.iter().enumerate() {
                let mut v = hsum(*a);
                for k in i..cols {
                    v += x[(t + u) * cols + k] * row[k];
                }
                y[(t + u) * m.rows + j] = v * s + bj;
            }
            t += 8;
        }
        while t < n {
            y[t * m.rows + j] = dot_avx2(&x[t * cols..(t + 1) * cols], &row) * s + bj;
            t += 1;
        }
    }
}
