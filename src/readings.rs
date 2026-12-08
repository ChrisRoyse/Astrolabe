//! Readings: each thing the harness observed about an attempt, kept apart and typed, and
//! measured against the verdict of a judge the attempt did not write.
//!
//! The harness writes one line into an attempt's account, `readings: name=count name=count`.
//! Each name is its own reading (how many checks said no, whether a test that existed before
//! the session was edited, how often the attempt was sent back). They are never added up into
//! one score. A reading is worth feeding to a model only if it says something about the
//! outcome that the state the attempt ends in does not already say, so each is measured as a
//! conditional gain: every judged attempt is forecast twice from the attempts judged before
//! it, once from its end state alone and once from its end state with the reading's level, and
//! the gain in log score is averaged. Forecasts are held out, and the finer forecast pays for
//! having fewer cases behind it, so the mean cannot flatter the reading.
//!
//! The owner's measurement contract fixes the decision: ADMITTED when the lower end of the
//! interval is at least 0.05 bits on at least 50 judged attempts against verdicts that hold at
//! least 0.30 bits; NOT ADMITTED when the upper end is under 0.05; otherwise UNDERPOWERED,
//! which says nothing for or against. Three controls go through the same code as every
//! reading, and when one fails no reading is admitted: a copy of the state (must add exactly
//! nothing), a coin tossed per session (must not be admitted), and the verdict itself with one
//! case in ten flipped (must be admitted once there are enough cases).
//!
//! What is not measured here: the baseline is the layer's own forecast from the state, an
//! estimate and not the exact conditional, so the gain is a working lower estimate, not a
//! proved bound; and readings are not yet tested against each other for saying the same thing.

use rusqlite::{params, Connection};
use std::collections::HashMap;

pub const FLOOR_BITS: f64 = 0.05;
pub const FLOOR_CASES: usize = 50;
pub const FLOOR_ENTROPY: f64 = 0.30;

pub const TABLE: &str = "create table if not exists readings(session text not null, project text not null, name text not null, value integer not null, primary key(session, project, name));";

/// The readings line of an account, as (name, count).
pub fn parse(account: &str) -> Vec<(String, i64)> {
    let Some(line) = account.lines().find_map(|l| l.strip_prefix("readings: ")) else { return Vec::new() };
    line.split_whitespace().filter_map(|w| w.split_once('=')).filter_map(|(k, v)| Some((k.to_string(), v.parse().ok()?))).filter(|(k, _)| !k.is_empty() && k.len() <= 40).take(24).collect()
}

/// Keeps an attempt's readings, replacing what was kept for it before.
pub fn store(con: &Connection, project: &str, session: &str, readings: &[(String, i64)]) {
    for (name, value) in readings {
        let _ = con.execute("insert into readings(session, project, name, value) values (?1,?2,?3,?4) on conflict(session, project, name) do update set value = ?4", params![session, project, name, value]);
    }
}

/// A count as a level: none, one, more than one.
pub fn level(value: i64) -> &'static str {
    match value {
        i64::MIN..=0 => "0",
        1 => "1",
        _ => "2+",
    }
}

fn entropy(p: f64) -> f64 {
    if p <= 0.0 || p >= 1.0 { 0.0 } else { -(p * p.log2() + (1.0 - p) * (1.0 - p).log2()) }
}

pub struct Gain {
    pub n: usize,
    pub mean: f64,
    pub lo: f64,
    pub hi: f64,
    pub entropy: f64,
}

#[derive(PartialEq, Clone, Copy)]
pub enum Verdict {
    Admitted,
    NotAdmitted,
    Underpowered,
    Degenerate,
}

impl Gain {
    pub fn verdict(&self) -> Verdict {
        if self.n < FLOOR_CASES {
            Verdict::Underpowered
        } else if self.entropy < FLOOR_ENTROPY {
            Verdict::Degenerate
        } else if self.lo >= FLOOR_BITS {
            Verdict::Admitted
        } else if self.hi < FLOOR_BITS {
            Verdict::NotAdmitted
        } else {
            Verdict::Underpowered
        }
    }

    fn words(&self) -> String {
        let why = match self.verdict() {
            Verdict::Admitted => "ADMITTED".to_string(),
            Verdict::NotAdmitted => "NOT ADMITTED".to_string(),
            Verdict::Degenerate => format!("DEGENERATE TARGET ({:.2} bits in the verdicts)", self.entropy),
            Verdict::Underpowered if self.n < FLOOR_CASES => format!("UNDERPOWERED ({} of {FLOOR_CASES} judged attempts)", self.n),
            Verdict::Underpowered => "UNDERPOWERED (the interval spans the floor)".to_string(),
        };
        format!("{:+.3} [{:+.3}, {:+.3}] bits on {} | {why}", self.mean, self.lo, self.hi, self.n)
    }
}

/// The held-out gain in log score of forecasting from (state, level) over forecasting from the
/// state alone. `rows` are judged attempts in the order they were made: state, level, verdict.
pub fn gain(rows: &[(String, String, bool)]) -> Gain {
    let n = rows.len();
    if n == 0 {
        return Gain { n, mean: 0.0, lo: 0.0, hi: 0.0, entropy: 0.0 };
    }
    let mut coarse: HashMap<&str, (f64, f64)> = HashMap::new();
    let mut fine: HashMap<(&str, &str), (f64, f64)> = HashMap::new();
    let mut gains = Vec::with_capacity(n);
    for (state, lvl, y) in rows {
        let (cn, cy) = coarse.get(state.as_str()).copied().unwrap_or((0.0, 0.0));
        let (fn_, fy) = fine.get(&(state.as_str(), lvl.as_str())).copied().unwrap_or((0.0, 0.0));
        let (p0, p1) = ((cy + 1.0) / (cn + 2.0), (fy + 1.0) / (fn_ + 2.0));
        gains.push(if *y { p1.log2() - p0.log2() } else { (1.0 - p1).log2() - (1.0 - p0).log2() });
        let c = coarse.entry(state.as_str()).or_insert((0.0, 0.0));
        c.0 += 1.0;
        c.1 += f64::from(*y);
        let f = fine.entry((state.as_str(), lvl.as_str())).or_insert((0.0, 0.0));
        f.0 += 1.0;
        f.1 += f64::from(*y);
    }
    let mean = gains.iter().sum::<f64>() / n as f64;
    let sd = if n > 1 { (gains.iter().map(|g| (g - mean).powi(2)).sum::<f64>() / (n as f64 - 1.0)).sqrt() } else { 0.0 };
    let half = 1.96 * sd / (n as f64).sqrt();
    let yes = rows.iter().filter(|r| r.2).count();
    Gain { n, mean, lo: mean - half, hi: mean + half, entropy: entropy(yes as f64 / n as f64) }
}

/// A fixed hash of a session's name, so the controls are the same on every reading of the record.
fn hash(s: &str) -> u64 {
    s.bytes().fold(0xcbf2_9ce4_8422_2325u64, |h, b| (h ^ u64::from(b)).wrapping_mul(0x0000_0100_0000_01b3))
}

/// Judged attempts in the order they were made: session, state, verdict.
fn judged(con: &Connection) -> Vec<(String, String, bool)> {
    let Ok(mut st) = con.prepare("select session, state, outcome from attempts where outcome is not null order by at, rowid") else { return Vec::new() };
    st.query_map([], |r| Ok((r.get::<_, String>(0)?, r.get::<_, String>(1)?, r.get::<_, i64>(2)? == 1))).map(|rows| rows.filter_map(Result::ok).collect()).unwrap_or_default()
}

/// One judged reading with its gain and whether it is admitted; and the three controls beside it.
type Readings = Vec<(String, Gain, bool)>;
type Controls = Vec<(&'static str, Gain, Option<bool>)>;

/// The three controls, through `gain` like any reading: (name, result, passed). `None` for
/// passed means it cannot be judged yet.
fn controls(all: &[(String, String, bool)]) -> Controls {
    let with = |f: &dyn Fn(&(String, String, bool)) -> String| all.iter().map(|r| (r.1.clone(), f(r), r.2)).collect::<Vec<_>>();
    let copy = gain(&with(&|r| (r.1.len() % 3).to_string()));
    let coin = gain(&with(&|r| (hash(&r.0) >> 7 & 1).to_string()));
    let planted = gain(&with(&|r| (r.2 != hash(&r.0).is_multiple_of(10)).to_string()));
    let enough = planted.n >= FLOOR_CASES && planted.entropy >= FLOOR_ENTROPY;
    let (copy_ok, coin_ok, planted_ok) = (copy.mean.abs() < 1e-9, coin.verdict() != Verdict::Admitted, planted.verdict() == Verdict::Admitted);
    vec![
        ("control, a copy of the end state (must add exactly nothing)", copy, Some(copy_ok)),
        ("control, a coin tossed per session (must not be admitted)", coin, Some(coin_ok)),
        ("control, the verdict with one case in ten flipped (must be admitted)", planted, enough.then_some(planted_ok)),
    ]
}

/// Every reading with its measured gain: (name, gain, admitted). Nothing is admitted when a control fails.
pub fn measure(con: &Connection) -> (Readings, Controls) {
    let all = judged(con);
    let ctl = controls(&all);
    let standing = ctl.iter().all(|c| c.2 == Some(true));
    let mut values: HashMap<String, HashMap<String, i64>> = HashMap::new();
    if let Ok(mut st) = con.prepare("select name, session, value from readings") {
        if let Ok(rows) = st.query_map([], |r| Ok((r.get::<_, String>(0)?, r.get::<_, String>(1)?, r.get::<_, i64>(2)?))) {
            for (name, session, value) in rows.filter_map(Result::ok) {
                values.entry(name).or_default().insert(session, value);
            }
        }
    }
    let mut out: Readings = values
        .into_iter()
        .map(|(name, by)| {
            let rows: Vec<_> = all.iter().filter_map(|(s, state, y)| Some((state.clone(), level(*by.get(s)?).to_string(), *y))).collect();
            let g = gain(&rows);
            let ok = standing && g.verdict() == Verdict::Admitted;
            (name, g, ok)
        })
        .filter(|r| r.1.n > 0)
        .collect();
    out.sort_by(|a, b| b.1.mean.total_cmp(&a.1.mean).then(a.0.cmp(&b.0)));
    (out, ctl)
}

/// The table of readings for `astrolabe track`.
pub fn report(con: &Connection) -> String {
    let (rows, ctl) = measure(con);
    if rows.is_empty() {
        return String::new();
    }
    let mut out = format!("what each reading adds to the end state about the outside verdict (held-out log-score gain; floor {FLOOR_BITS} bits on {FLOOR_CASES} judged attempts)\n");
    for (name, g, ok) in &rows {
        out.push_str(&format!("  {name} | {}{}\n", g.words(), if *ok { " | fed to the attempt" } else { "" }));
    }
    for (name, g, passed) in &ctl {
        let how = match passed {
            Some(true) => "passed",
            Some(false) => "FAILED: no reading is admitted while this fails",
            None => "cannot be judged yet: until it can, no reading is admitted",
        };
        out.push_str(&format!("  {name} | {} | {how}\n", g.words()));
    }
    out
}

/// For an attempt that stands in `state`: what the record holds for the admitted reading that
/// adds most, at the level this attempt has. Empty when nothing is admitted.
pub fn sentence(con: &Connection, project: &str, session: &str, state: &str) -> String {
    let (rows, _) = measure(con);
    let Some((name, _, _)) = rows.iter().find(|r| r.2) else { return String::new() };
    let Ok(mine) = con.query_row("select value from readings where session = ?1 and project = ?2 and name = ?3", params![session, project, name], |r| r.get::<_, i64>(0)) else { return String::new() };
    let Ok(mut st) = con.prepare("select r.value, a.outcome from readings r join attempts a on a.session = r.session and a.project = r.project where r.name = ?1 and a.state = ?2 and a.outcome is not null and a.session <> ?3") else { return String::new() };
    let like: Vec<i64> = st.query_map(params![name, state, session], |r| Ok((r.get::<_, i64>(0)?, r.get::<_, i64>(1)?))).map(|rows| rows.filter_map(Result::ok).filter(|(v, _)| level(*v) == level(mine)).map(|(_, y)| y).collect()).unwrap_or_default();
    if like.len() < 10 {
        return String::new();
    }
    format!(" Of those, {} also stood as this one does on `{}` ({}), and the judge agreed with {}.", like.len(), name.replace('-', " "), level(mine), like.iter().sum::<i64>())
}
