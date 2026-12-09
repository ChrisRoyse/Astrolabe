//! How a request was read, stated in the packet so the calling model can check it (#1182).
//!
//! A receipt proves the bytes, not that the question was read as meant. Every tool that had to
//! interpret its input says how, in one `as` line rendered from what actually ran: the reading,
//! its grade, and an id. Input that needed no reading (a receipt, a path, a single name found as
//! written) gets no line and costs nothing. Other readings that were possible follow as `alt`
//! lines, each ready to run. A model that meant something else calls again with the corrected
//! input and `corrects: u:<id>`; the correction is kept in the project's notes file and decides
//! the same input next time (a pin), which the `as` line then says.

use crate::atom::Atom;
use crate::base::adapter::{hex, Project};
use crate::fail::{sql, Res};
use sha2::{Digest, Sha256};

/// The admission file `eval/understand/run.py admit` writes from a stored misread run (#1183
/// phase 3). Compiled in, so no rate is typed by hand: a kind is admitted only if that file says so.
const ADMISSION: &str = include_str!("../eval/understand/admission.json");

/// Whether a reading kind's held-out misread rate was shown to be at or below the declared level.
pub fn admitted(kind: &str) -> bool {
    static KINDS: std::sync::OnceLock<Vec<String>> = std::sync::OnceLock::new();
    KINDS
        .get_or_init(|| {
            let v: serde_json::Value = serde_json::from_str(ADMISSION).unwrap_or_default();
            v["kinds"].as_object().map(|m| m.iter().filter(|(_, x)| x["admitted"].as_bool() == Some(true)).map(|(k, _)| k.clone()).collect()).unwrap_or_default()
        })
        .iter()
        .any(|k| k == kind)
}

/// Kind of the notes row that keeps a correction.
pub const KIND: &str = "misread";
/// A word in more rows than this was not used to rank (the same bound `locate` uses).
const COMMON: i64 = 3000;

pub struct Reading {
    pub tool: &'static str,
    /// The reading, rendered from the executed plan; never an echo of the input.
    pub plan: String,
    /// Content words of the input that no shown item used, each with the reason.
    pub unused: Vec<(String, &'static str)>,
    /// What the reading chose among (`2 test atoms set aside`), when it chose.
    pub chose: Option<String>,
    /// Other readings, each the arguments of a ready call, with what it would give.
    pub alts: Vec<String>,
    /// The day of the correction that decided this reading.
    pub pinned: Option<String>,
}

impl Reading {
    pub fn new(tool: &'static str, plan: String) -> Reading {
        Reading { tool, plan, unused: vec![], chose: None, alts: vec![], pinned: None }
    }

    /// `u:` and the first 8 hex digits of SHA-256 over the tool and the reading.
    pub fn uid(&self) -> String {
        uid(self.tool, &self.plan)
    }

    /// `whole` when one reading used every content word; otherwise what was chosen, pinned or left unused.
    pub fn grade(&self) -> String {
        let mut g: Vec<String> = Vec::new();
        if let Some(day) = &self.pinned {
            g.push(format!("pinned {day}"));
        }
        if let Some(c) = &self.chose {
            g.push(format!("chosen: {c}"));
        } else if !self.alts.is_empty() && self.pinned.is_none() {
            g.push("chosen".into());
        }
        if !self.unused.is_empty() {
            let w: Vec<String> = self.unused.iter().map(|(w, why)| format!("{w} ({why})")).collect();
            g.push(format!("partial: {}", w.join(", ")));
        }
        if g.is_empty() {
            g.push("whole".into());
        }
        if self.kind().is_some_and(|k| !admitted(&k)) {
            g.push("unmeasured".into());
        }
        g.join(" · ")
    }

    /// The reading kind, keyed exactly as `eval/understand/run.py` `kind()` keys a printed line:
    /// for locate, query and context the keys of the plan's parts in order; for an atom reference
    /// the reasons chosen. A pinned reading is the model's own and has no kind to admit.
    pub fn kind(&self) -> Option<String> {
        if self.pinned.is_some() {
            return None;
        }
        if matches!(self.tool, "locate" | "query" | "context") {
            let mut keys: Vec<&str> = Vec::new();
            for part in self.plan.split(" + ") {
                let k = part.split('=').next().unwrap_or(part);
                if !keys.contains(&k) {
                    keys.push(k);
                }
            }
            return Some(format!("{}:{}", self.tool, keys.join("+")));
        }
        let reasons: Vec<&str> = match &self.chose {
            Some(c) => c.split(", ").map(|r| if r.contains("test atom") { "tests set aside" } else if r.contains("type above") { "type above" } else { r }).collect(),
            None => vec!["chosen"],
        };
        Some(format!("atom:{}", reasons.join("+")))
    }

    pub fn as_line(&self) -> String {
        format!("as  {} {} · {} · {}\n", self.tool, self.plan, self.grade(), self.uid())
    }

    pub fn alt_lines(&self) -> Vec<String> {
        self.alts.iter().take(2).map(|a| format!("alt  {} {a}\n", self.tool)).collect()
    }

    /// Bytes the lines take in a packet, for a tool that fills a budget.
    pub fn bytes(&self) -> usize {
        self.as_line().len() + self.alt_lines().iter().map(String::len).sum::<usize>()
    }
}

pub fn uid(tool: &str, plan: &str) -> String {
    let mut h = Sha256::new();
    h.update(tool.as_bytes());
    h.update(b"\n");
    h.update(plan.as_bytes());
    format!("u:{}", &hex(&h.finalize())[..8])
}

/// The `as` line of a packet, split into (tool, plan, id). Used to remember what a session was told.
pub fn parse_as(packet: &str) -> Option<(String, String, String)> {
    let line = packet.lines().find_map(|l| l.strip_prefix("as  "))?;
    let (tool, rest) = line.split_once(' ')?;
    let id = rest.rsplit(" · ").next()?.trim().to_string();
    let plan = rest.split(" · ").next()?.to_string();
    id.starts_with("u:").then(|| (tool.to_string(), plan, id))
}

/// Content words of `text` (three letters or more, not a stop word) that none of `shown` used.
/// A word is used when a lookup was built from it (`by_lookup`), when it is a sub-word of a shown
/// item's name, qualified name or path, or when the item's indexed text holds it (one FTS read
/// restricted to the shown rows, for uncommon words only). Cost: at most 12 vocabulary reads, which
/// are remembered, and one bounded FTS read per word not settled by names.
pub fn unused(p: &Project, text: &str, by_lookup: &[String], shown: &[&Atom], cut_after: usize) -> Res<Vec<(String, &'static str)>> {
    let looked: Vec<String> = by_lookup.iter().flat_map(|l| crate::pathkind::words(l)).collect();
    let mut item_words: Vec<String> = Vec::new();
    for a in shown {
        for s in [&a.name, &a.qn, &a.file] {
            item_words.extend(crate::pathkind::words(s));
        }
    }
    let ids: Vec<String> = shown.iter().filter(|a| a.id >= 0).map(|a| a.id.to_string()).collect();
    let raw: Vec<String> = crate::pathkind::words(text);
    let mut out = Vec::new();
    for w in crate::pathkind::content_words(text) {
        if looked.contains(&w) || item_words.contains(&w) || by_lookup.iter().any(|l| l.eq_ignore_ascii_case(&w)) {
            continue;
        }
        // Words past the cap were never searched.
        if raw.iter().position(|x| *x == w).is_some_and(|i| i >= cut_after) {
            out.push((w, "past the word limit"));
            continue;
        }
        if crate::tools::locate::commonness(p, &w) > COMMON {
            out.push((w, "too common"));
            continue;
        }
        if !ids.is_empty() {
            let q = format!("select count(*) from nodes_fts where nodes_fts match ?1 and rowid in ({})", ids.join(","));
            let n: i64 = p.con.query_row(&q, [format!("\"{w}\"")], |r| r.get(0)).map_err(|e| sql("account for a word", e))?;
            if n > 0 {
                continue;
            }
        }
        out.push((w, "in no answer"));
    }
    Ok(out)
}

/// Lower case, single spaces: the key under which a correction is kept.
pub fn norm(text: &str) -> String {
    text.split_whitespace().collect::<Vec<_>>().join(" ").to_lowercase()
}

/// The reading an earlier correction fixed for this input, with the day it was kept.
pub fn pin(project: &str, subject: &str) -> Res<Option<(String, String)>> {
    Ok(crate::notes::about(project, subject, 8)?
        .into_iter()
        .find(|n| n.kind == KIND)
        .and_then(|n| n.text.lines().next().map(|l| (l.to_string(), crate::notes::day(n.at)))))
}

/// Keeps a correction: the reading meant (first line, the pin) and the one it replaces.
pub fn keep(project: &str, subject: &str, meant: &str, wrong: &str) -> Res<i64> {
    crate::notes::add(project, KIND, subject, "", "corrected", &format!("{meant}\nwas {wrong}"))
}

/// The input a tool read, as given: what a reading is remembered against.
pub fn input_of(tool: &str, args: &serde_json::Value) -> String {
    let key = match tool {
        "locate" | "query" => "text",
        "explain" | "history" => "atom",
        "trace" => "from",
        "context" => "task",
        _ => return String::new(),
    };
    args[key].as_str().unwrap_or("").trim().to_string()
}

/// `corrects: u:<id>`: the model says a reading it was given was not what it meant. The
/// correction is kept as a `misread` note whatever happens; it becomes a pin when both the
/// original input and the reading meant are known: `locate` with `mean`, or an atom tool given
/// a receipt for a name this session asked about. Returns the `kept` line for the packet.
pub fn correct(tool: &str, args: &serde_json::Value, uid: &str, sess: &crate::session::Session) -> Res<String> {
    use crate::fail::Fail;
    if !uid.starts_with("u:") || uid.len() != 10 || !uid[2..].chars().all(|c| c.is_ascii_hexdigit()) {
        return Err(Fail::new("bad_args", format!("`corrects` is `{uid}`, not a reading id"), "pass the u:<8 hex> id from the `as` line that was wrong"));
    }
    let p = crate::base::resolve(args["project"].as_str())?;
    let told = sess.told(uid).filter(|t| t.tool == tool).cloned();
    let wrong = told.as_ref().map(|t| format!("{uid} {}", t.plan)).unwrap_or_else(|| format!("{uid} (not told in this session)"));
    let given = input_of(tool, args);
    let pinned: Option<(String, String, String)> = match tool {
        "locate" => args["mean"].as_str().map(|m| m.trim().trim_matches('"').to_string()).filter(|m| !m.is_empty()).and_then(|m| {
            let text = if given.is_empty() { told.as_ref().map(|t| t.input.clone()).unwrap_or_default() } else { given.clone() };
            (!text.is_empty()).then(|| (format!("locate:{}", norm(&text)), text, m))
        }),
        "explain" | "history" | "trace" => match (told.as_ref(), crate::atom::find(&p, &given, None)?) {
            (Some(t), crate::atom::Found::One(a)) if norm(&t.input) != norm(&given) => Some((format!("atom:{}", norm(&t.input)), t.input.clone(), a.full())),
            _ => None,
        },
        _ => None,
    };
    Ok(match pinned {
        Some((subject, input, meant)) => {
            let n = keep(&p.name, &subject, &meant, &wrong)?;
            format!("kept  {uid} was a misreading; `{input}` reads as {meant} from now on  n:{n}\n")
        }
        None => {
            let n = keep(&p.name, &format!("unpinned:{tool}"), &given, &wrong)?;
            format!("kept  {uid} marked as a misreading (no pin: pass the original input with a receipt or `mean`)  n:{n}\n")
        }
    })
}
