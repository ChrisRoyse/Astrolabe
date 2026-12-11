//! `context`: what to read for a task, in the order to read it, within the budget.
//! Seeds come from the caller's focus atoms and from `locate` on the task text. Around the
//! seeds it adds the atoms they are joined to by resolver-backed calls (kept when linked to
//! several seeds, in the kernel, or named in the task), the tests that reach them, the files
//! that change with them, and a recipe when the task reads like one. Bodies of the top seeds
//! fill what budget remains. Exact views and lexical search only.

use super::impact::strings;
use super::{budget_of, locate, Ctx};
use crate::atom::{self, rid, Atom, Found};
use crate::card;
use crate::fail::{Fail, Res};
use crate::gate::{self, FileState, Status};
use crate::mined::Recipe;
use crate::packet::{bytes_for, Packet, OVERHEAD};
use crate::pathkind::{content_words, words};
use serde_json::Value;

const SEEDS: usize = 8;
const Q: char = '"';
const NL: char = '\n';
/// Most files named by sub-word match.
const FILES: usize = 6;
/// Most names read back when picking seeds by the words in them.
const NAME_LEADS: usize = 40;
const EXPAND: usize = 4;
const JOINED: usize = 6;
const BODIES: usize = 3;
/// A word in more names than this is too common to pick seeds by.
const COMMON: i64 = 3000;
/// Most bytes of one body; the rest is one `open` away.
const BODY_BYTES: usize = 1500;

struct Seed {
    atom: Atom,
    why: String,
    sure: bool,
}

struct Joined {
    id: i64,
    name: String,
    file: String,
    start: i64,
    score: i64,
    how: String,
}

/// Words of the task that are written as code names: `quoted`, dotted, CamelCase, snake_case,
/// UPPER_CASE or followed by `(`. These are looked up exactly before any word search.
fn code_names(task: &str) -> Vec<String> {
    let mut out: Vec<String> = Vec::new();
    for raw in task.split(|c: char| !(c.is_alphanumeric() || matches!(c, '_' | '.' | ':' | '`' | '('))) {
        let quoted = raw.starts_with('`');
        let lead = raw.trim_start_matches(['`', '.', ':', '(']);
        let called = lead.find('(').is_some_and(|i| i > 0);
        let w = lead.split('(').next().unwrap_or("").trim_end_matches(['`', '.', ':']);
        if w.len() < 3 || w.len() > 80 || !w.chars().next().is_some_and(|c| c.is_alphabetic() || c == '_') {
            continue;
        }
        let inner_upper = w.chars().skip(1).any(char::is_uppercase) && w.chars().any(char::is_lowercase);
        let all_upper = w.len() >= 4 && w.chars().all(|c| c.is_uppercase() || c == '_' || c.is_ascii_digit());
        let dotted = w.contains('.') && !w.ends_with(|c: char| c.is_ascii_digit()) && w.split('.').all(|x| x.len() >= 2);
        if (quoted || called || inner_upper || all_upper || dotted || w.contains('_') || w.contains("::")) && !out.iter().any(|x| x == w) {
            out.push(w.to_string());
        }
    }
    // `Integer // Rational` names a method too: the operator's method on the left-hand type.
    let words: Vec<&str> = task.split_whitespace().collect();
    for w in words.windows(2) {
        let method = match w[1] {
            "//" => "__floordiv__",
            "%" => "__mod__",
            "**" => "__pow__",
            "@" => "__matmul__",
            "<<" => "__lshift__",
            ">>" => "__rshift__",
            _ => continue,
        };
        let left = w[0].trim_matches(|c: char| !(c.is_alphanumeric() || c == '_'));
        if left.len() >= 3 && left.chars().next().is_some_and(char::is_uppercase) && left.chars().all(|c| c.is_alphanumeric() || c == '_') {
            let name = format!("{left}.{method}");
            if !out.contains(&name) {
                out.push(name);
            }
        }
    }
    out.truncate(6);
    out
}

fn callable(a: &Atom) -> bool {
    matches!(a.label.as_str(), "Function" | "Method")
}

/// The recipe whose words and steps best match the task, if any matches at all.
fn recipe<'a>(all: &'a [Recipe], task_words: &[String], seed_files: &[&str]) -> Option<&'a Recipe> {
    let score = |r: &Recipe| -> usize {
        let in_words = task_words.iter().filter(|w| r.words.contains(w)).count();
        let in_steps = task_words.iter().filter(|w| r.steps.iter().any(|s| words(s).contains(w))).count();
        let on_seed = r.files.iter().filter(|f| seed_files.contains(&f.as_str())).count();
        if in_words + on_seed == 0 {
            return 0;
        }
        in_words * 2 + in_steps + on_seed * 2
    };
    all.iter().map(|r| (score(r), r)).filter(|x| x.0 >= 3).max_by_key(|x| (x.0, x.1.n)).map(|x| x.1)
}

pub fn call(args: &Value) -> Res<String> {
    let task = args["task"].as_str().map(str::trim).unwrap_or("");
    let focus = strings(&args["focus"]);
    if task.is_empty() && focus.is_empty() {
        return Err(Fail::new("bad_args", "nothing to gather context for", "pass `task` (what you are about to do) and, if you have them, `focus` atoms"));
    }
    let budget = budget_of(args)?;
    let cap = bytes_for(budget).saturating_sub(OVERHEAD);
    let ctx = Ctx::open(args)?;
    let p = &ctx.p;
    let side = ctx.side.as_ref();
    let task_words = content_words(task);

    // How many names hold each word of the task: asked once per word, used by two passes below.
    let in_names: Vec<i64> = task_words.iter().map(|w| side.map(|sd| sd.name_common(w)).unwrap_or(i64::MAX)).collect();
    let mut seeds: Vec<Seed> = Vec::new();
    let mut notes: Vec<String> = Vec::new();
    // Names of the task that were taken as code, for the reading (#1182).
    let mut named_as_code: Vec<String> = Vec::new();
    for f in &focus {
        match atom::find(p, f, None)? {
            Found::One(a) => seeds.push(Seed { atom: *a, why: "focus".to_string(), sure: true }),
            Found::Many(l) => notes.push(format!("skipped  {f} (names {} atoms; pass a receipt)\n", l.len())),
            Found::None => notes.push(format!("skipped  {f} (not in the index)\n")),
        }
    }
    if !task.is_empty() {
        // Names written as code in the task are looked up exactly, before anything is searched.
        let mut one_of: Vec<Seed> = Vec::new();
        for n in code_names(task) {
            match atom::find(p, &n, None)? {
                Found::One(a) if !seeds.iter().any(|s| s.atom.id == a.id) => {
                    named_as_code.push(n.clone());
                    seeds.push(Seed { atom: *a, why: "named in the task".to_string(), sure: true })
                }
                Found::Many(l) if l.len() <= 4 => {
                    named_as_code.push(n.clone());
                    let k = l.len();
                    one_of.extend(l.into_iter().filter(|a| !a.is_test()).map(|a| Seed { atom: a, why: format!("one of {k} named `{n}`"), sure: false }));
                }
                _ => {}
            }
        }
        let named = seeds.len() + one_of.len();
        // A sentence gets its word search below; a short phrase may be a name, so it gets `locate`'s too.
        let (hits, common) = locate::search(&ctx, task, SEEDS, task_words.len() <= 4)?;
        let mut leads: Vec<Seed> = Vec::new();
        for h in hits {
            let seed = Seed { atom: h.atom, why: h.why, sure: h.sure };
            if seed.sure {
                seeds.push(seed);
            } else if seed.why != "one word is its name" {
                leads.push(seed);
            }
        }
        // Words of the task inside names, the uncommon ones only; names holding more of them first.
        if let Some(sd) = side {
            let rare: Vec<&String> = task_words.iter().zip(&in_names).filter(|(_, n)| (1..=COMMON).contains(*n)).map(|(w, _)| w).collect();
            if !rare.is_empty() {
                let expr = rare.iter().map(|w| format!("\"{w}\"")).collect::<Vec<_>>().join(" OR ");
                let need = if rare.len() >= 3 { 2 } else { 1 };
                let mut found: Vec<(usize, Seed)> = Vec::new();
                for id in sd.name_ids(&expr, NAME_LEADS)?.0 {
                    let Some(a) = atom::by_id(p, id)? else { continue };
                    if a.is_test() || crate::pathkind::is_test(&a.file) {
                        continue;
                    }
                    let in_name = words(&a.name);
                    let hit: Vec<&str> = rare.iter().filter(|w| in_name.contains(w)).map(|w| w.as_str()).collect();
                    if hit.len() >= need {
                        found.push((hit.len(), Seed { atom: a, why: format!("name has {}", hit.join(" ")), sure: false }));
                    }
                }
                found.sort_by_key(|x| std::cmp::Reverse(x.0));
                found.truncate(SEEDS / 2);
                leads.splice(0..0, found.into_iter().map(|x| x.1));
            }
        }
        // Then the task's uncommon words anywhere in an atom's indexed text, best match first.
        let rare: Vec<String> = task_words.iter().filter(|w| locate::commonness(p, w) <= COMMON).map(|w| format!("{Q}{w}{Q}")).collect();
        if !rare.is_empty() {
            let mut text: Vec<locate::Hit> = Vec::new();
            locate::fts_hits(p, &rare.join(" OR "), "text has some words", "any", 2 * SEEDS, &mut text)?;
            // Code before prose, keeping the rank order within each.
            text.sort_by_key(|h| !matches!(h.atom.label.as_str(), "Function" | "Method" | "Class" | "Struct" | "Interface" | "Enum" | "Type"));
            leads.extend(text.into_iter().filter(|h| !h.atom.is_test() && !crate::pathkind::is_test(&h.atom.file)).map(|h| Seed { atom: h.atom, why: h.why, sure: false }));
        }
        // Where the task names its code, word matches are only a few extra leads.
        let named_code = seeds.iter().any(|s| s.why == "named in the task" && callable(&s.atom));
        let most = if named_code { (named + 1).min(SEEDS) } else if named > 0 { (named + 3).min(SEEDS) } else { SEEDS };
        let mut more = 0usize;
        for lead in one_of.into_iter().chain(leads) {
            if seeds.iter().any(|s| s.atom.id == lead.atom.id) {
                continue;
            }
            if seeds.len() < most {
                seeds.push(lead);
            } else {
                more += 1;
            }
        }
        // Leads ranked below those shown are counted, with the call that lists every match.
        if more > 0 {
            notes.push(format!("and {more} more matches ranked lower; every one: locate text=<the task's key words>\n"));
        }
        if seeds.is_empty() && !common.is_empty() {
            notes.push(format!("too common to rank alone: {}; add a rarer word\n", common.join(" ")));
        }
    }
    if seeds.is_empty() {
        let mut body = format!("nothing in project {} matches this task\n", p.name);
        notes.iter().for_each(|n| body.push_str(n));
        return Ok(Packet::new(Status::NotInIndex, 0, &p.generation, body).emit(args, budget));
    }

    // Atoms joined to the seeds by resolver-backed calls.
    let mut joined: Vec<Joined> = Vec::new();
    for s in seeds.iter().filter(|s| callable(&s.atom)).take(EXPAND) {
        for (out, how) in [(true, "called by"), (false, "calls")] {
            for nb in atom::neighbours(p, s.atom.id, &["CALLS"], out, usize::MAX, true)? {
                if seeds.iter().any(|x| x.atom.id == nb.id) || nb.file.is_empty() || nb.file.starts_with('<') || crate::pathkind::is_test(&nb.file) {
                    continue;
                }
                if let Some(j) = joined.iter_mut().find(|j| j.id == nb.id) {
                    j.score += 3;
                    continue;
                }
                let named = words(&nb.name).iter().filter(|w| task_words.contains(w)).count() as i64;
                let kernel = side.and_then(|sd| sd.kernel_rank(nb.id)).is_some();
                joined.push(Joined { id: nb.id, name: nb.name, file: nb.file, start: nb.start, score: 3 + 2 * named + if kernel { 2 } else { 0 }, how: format!("{how} {}", s.atom.name) });
            }
        }
    }
    joined.retain(|j| j.score >= 5);
    joined.sort_by(|a, b| b.score.cmp(&a.score).then(a.id.cmp(&b.id)));
    // The best-joined are listed; the rest are counted with the call that lists them (#1185 rule 1).
    let more_joined = joined.len().saturating_sub(JOINED);
    joined.truncate(JOINED);

    // The cheap lines first: they say the most for their size.
    let mut tail = String::new();
    if !joined.is_empty() {
        tail.push_str("joined\n");
        for j in &joined {
            tail.push_str(&format!("  {}  {}:{}  {}  {}\n", j.name, j.file, j.start, rid(j.id), j.how));
        }
        if more_joined > 0 {
            let first = seeds.iter().find(|s| callable(&s.atom)).map(|s| rid(s.atom.id)).unwrap_or_default();
            tail.push_str(&format!("  and {more_joined} more joined less often; all of them: trace from={first} direction=up depth=1, and direction=down\n"));
        }
    }
    let mut tests: Vec<(String, usize)> = Vec::new();
    // Tests and co-change are read from the seeds that are sure when there are any: a test of
    // a mere lead says nothing about the code the task named.
    let any_sure = seeds.iter().any(|s| s.sure);
    for s in seeds.iter().filter(|s| s.sure || !any_sure).take(EXPAND) {
        for nb in atom::neighbours(p, s.atom.id, &["TESTS"], false, usize::MAX, false)? {
            match tests.iter_mut().find(|t| t.0 == nb.file) {
                Some(t) => t.1 += 1,
                None => tests.push((nb.file, 1)),
            }
        }
    }
    tests.sort_by(|a, b| b.1.cmp(&a.1).then(a.0.cmp(&b.0)));
    if !tests.is_empty() {
        tail.push_str(&format!("tests  {}\n", tests.iter().map(|t| t.0.as_str()).collect::<Vec<_>>().join("  ")));
    }
    let seed_files: Vec<&str> = {
        let mut f: Vec<&str> = seeds.iter().filter(|s| s.sure || !any_sure).map(|s| s.atom.file.as_str()).filter(|f| !f.is_empty()).collect();
        f.dedup();
        f
    };
    if let Some(sd) = side {
        let mut partners: Vec<String> = Vec::new();
        for f in &seed_files {
            let Some(fid) = sd.file_id(f) else { continue };
            let total = sd.file_commits(fid);
            for (path, n) in sd.partners(fid, usize::MAX)? {
                if n >= 3 && n * 4 >= total && !seed_files.contains(&path.as_str()) && !partners.iter().any(|x| x.starts_with(&format!("{path}("))) {
                    partners.push(format!("{path}({n} of {total} with {f})"));
                }
            }
        }
        if !partners.is_empty() {
            tail.push_str(&format!("changes-with  {}\n", partners.join("  ")));
        }
        let all = sd.recipes()?;
        // With code named in the task, a recipe is shown only when it is about that code's files.
        if let Some(r) = recipe(&all, &task_words, &seed_files).filter(|r| !any_sure || r.files.iter().any(|f| seed_files.contains(&f.as_str()))) {
            let seen = sd.commit(r.commit_id).map(|(h, s)| format!(", e.g. {h} {}", s.chars().take(70).collect::<String>())).unwrap_or_default();
            tail.push_str(&format!("recipe  {} commits changed these together{seen}\n", r.n));
            for (i, step) in r.steps.iter().enumerate() {
                tail.push_str(&format!("  {}. {step}  e.g. {}\n", i + 1, r.files.get(i).map(String::as_str).unwrap_or("")));
            }
        }
    }
    // Files whose path and symbol names hold parts of the task's uncommon words. Left out when
    // the task names its code: the named code is the answer and these would only be filler.
    let names_code = seeds.iter().any(|s| s.why == "named in the task" && callable(&s.atom));
    if let Some(sd) = side.filter(|_| !names_code) {
        let parts: Vec<String> = task_words.iter().zip(&in_names).filter(|(w, n)| w.len() >= 3 && **n <= COMMON).take(10).map(|(w, _)| format!("{Q}{w}{Q}")).collect();
        if !parts.is_empty() {
            let mut files: Vec<String> = Vec::new();
            for id in sd.file_ids(&parts.join(" OR "), 24)? {
                let Some(a) = atom::by_id(p, id)? else { continue };
                if files.len() < FILES && !seed_files.contains(&a.file.as_str()) && !crate::pathkind::is_test(&a.file) && !files.contains(&a.file) {
                    files.push(a.file);
                }
            }
            if !files.is_empty() {
                tail.push_str(&format!("files-by-name  {}{NL}", files.join("  ")));
            }
        }
    }
    notes.iter().for_each(|n| tail.push_str(n));
    // Working knowledge recorded in earlier sessions: a test command that worked here, and
    // what fails on an unchanged tree.
    if let Some(n) = crate::notes::of_kind(&p.name, "howto", 1)?.first() {
        tail.push_str(&format!("ran-here  {}  (worked {})\n", n.text.chars().take(220).collect::<String>(), crate::notes::day(n.at)));
    }
    let base = crate::notes::of_kind(&p.name, "baseline", 5)?;
    if let Some(first) = base.first() {
        let ids: Vec<String> = base.iter().map(|n| n.text.chars().take(110).collect()).collect();
        tail.push_str(&format!("fails-before-any-change  {}  (seen {})\n", ids.join(" ; "), crate::notes::day(first.at)));
    }

    // For the code the task named: the test written for it by name, and the last commits that
    // changed lines inside it. Both are what a reader goes looking for next.
    for s in seeds.iter().filter(|s| s.sure && callable(&s.atom)).take(2) {
        let stem = s.atom.name.trim_matches('_');
        let owner = s.atom.props["parent_class"].as_str().and_then(|c| c.rsplit('.').next()).unwrap_or("");
        let mut wanted = vec![format!("test_{stem}")];
        if !owner.is_empty() {
            wanted.push(format!("test_{owner}_{stem}"));
        }
        for w in wanted {
            let found: Vec<Atom> = match atom::find(p, &w, None)? {
                Found::One(a) => vec![*a],
                Found::Many(l) if l.len() <= 3 => l,
                _ => Vec::new(),
            };
            for t in found.iter().filter(|t| callable(t) && (t.is_test() || crate::pathkind::is_test(&t.file))) {
                tail.push_str(&format!("test-by-name  {}  {}:{}  {}  (for {})\n", t.name, t.file, t.start, rid(t.id), s.atom.name));
            }
        }
        if let Some((sd, fid)) = side.and_then(|sd| sd.file_id(&s.atom.file).map(|f| (sd, f))) {
            let inside: Vec<String> = sd
                .commits_for(fid, 400)?
                .iter()
                .filter(|c| c.ctx.as_deref().is_some_and(|x| super::history::word_in(x, &s.atom.name)))
                .take(2)
                .map(|c| format!("{} {} {}", crate::notes::day(c.author_time), &c.hash[..c.hash.len().min(8)], c.subject.chars().take(80).collect::<String>()))
                .collect();
            if !inside.is_empty() {
                tail.push_str(&format!("last-changed-inside  {}  {}\n", s.atom.name, inside.join(" | ")));
            }
        }
    }

    // How the task was read: the names taken as code, the uncommon words searched, and the
    // words no seed used (#1182). Focus atoms are the caller's own and need no reading.
    let read = if task.is_empty() {
        None
    } else {
        let searched: Vec<String> = task_words.iter().filter(|w| locate::commonness(p, w) <= COMMON).cloned().collect();
        let mut parts: Vec<String> = Vec::new();
        if !named_as_code.is_empty() {
            parts.push(format!("names={}", named_as_code.join(",")));
        }
        if !searched.is_empty() {
            parts.push(format!("words={}", searched.join(" ")));
        }
        let mut r = crate::understand::Reading::new("context", if parts.is_empty() { "words=none".into() } else { parts.join(" + ") });
        let atoms: Vec<&Atom> = seeds.iter().map(|s| &s.atom).collect();
        r.unused = crate::understand::unused(p, task, &named_as_code, &atoms, usize::MAX)?;
        Some(r)
    };
    // Seeds, then bodies with what is left.
    let heads: usize = seeds.iter().map(|s| card::brief(&s.atom, 1).len() + s.why.len() + 6).sum();
    let mut room = cap.saturating_sub(heads + tail.len() + 60 + read.as_ref().map(crate::understand::Reading::bytes).unwrap_or(0));
    // Bodies go to the seeds that are sure, when any callable one is; otherwise to the first leads.
    let sure_only = seeds.iter().any(|s| s.sure && callable(&s.atom));
    let wants = |s: &Seed| callable(&s.atom) && (s.sure || !sure_only);
    let with_body = seeds.iter().filter(|s| wants(s)).take(BODIES).count().max(1);
    let each = room / with_body;
    let mut body = String::from("read\n");
    let mut stale: Vec<String> = Vec::new();
    let mut bodies = 0;
    for s in &seeds {
        if !s.atom.file.is_empty() && !stale.contains(&s.atom.file) && gate::file_state(p, &s.atom.file)? == FileState::Stale {
            stale.push(s.atom.file.clone());
        }
        let text = if wants(s) && bodies < BODIES && each >= 240 && room >= 240 { card::lean_body(p, side, &s.atom, each.min(room).min(BODY_BYTES))? } else { None };
        match text {
            Some(t) => {
                bodies += 1;
                room = room.saturating_sub(t.len());
                body.push_str(&format!("{}  [{}]\n", card::brief(&s.atom, 0).trim_end(), s.why));
                body.push_str(&t);
                if !t.ends_with('\n') {
                    body.push('\n');
                }
            }
            None => body.push_str(&format!("{}  [{}]\n", card::brief(&s.atom, 1).trim_end(), s.why)),
        }
    }
    body.push_str(&tail);
    let status = if !stale.is_empty() { Status::Stale } else if seeds.iter().all(|s| s.sure) { Status::Exact } else { Status::Candidate };
    let mut pk = Packet::new(status, seeds.len() + joined.len(), &p.generation, body).reading(read.as_ref());
    pk.stale_files = stale;
    pk.next = vec![format!("impact atoms=[{}]", rid(seeds[0].atom.id)), format!("explain atom={}", rid(seeds[0].atom.id))];
    Ok(pk.emit(args, budget))
}
