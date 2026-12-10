//! Cards: one atom rendered at a detail level. 0 is the name and place, 1 adds the
//! signature, 2 adds the one-line role and the exact neighbours, 3 adds the body.
//! Rendered per call from index range reads; nothing here scans.

use crate::atom::{self, rid, Atom, Nb};
use crate::base::adapter::Project;
use crate::fail::Res;
use crate::gate::{self, FileState};
use crate::sidecar::Side;
use std::io::{Read, Seek, SeekFrom};

const SHOWN: usize = 8;

pub fn head(a: &Atom, level: u8) -> String {
    let place = if a.start > 0 && level > 0 { format!("{}:{}-{}", a.file, a.start, a.end) } else if a.start > 0 { format!("{}:{}", a.file, a.start) } else { a.file.clone() };
    let what = if level > 0 { a.signature() } else { a.short() };
    format!("{}  {place}  {what}  {}\n", a.label, rid(a.id))
}

/// The head line for lists: the signature is cut at 100 characters.
pub fn brief(a: &Atom, level: u8) -> String {
    let full = head(a, level);
    let sig = if level > 0 { a.signature() } else { a.short() };
    if sig.chars().count() <= 100 {
        return full;
    }
    let cut: String = sig.chars().take(99).collect();
    full.replacen(&sig, &format!("{cut}…"), 1)
}

/// How many edge rows a card reads per line, at most.
const SAMPLE: usize = 60;

fn names(list: &[&Nb], further: i64, counts: bool) -> String {
    let mut s = String::new();
    for nb in list.iter().take(SHOWN) {
        s.push_str("  ");
        s.push_str(&nb.name);
        if counts && nb.n > 1 {
            s.push_str(&format!("({})", nb.n));
        }
    }
    if further > 0 {
        s.push_str(&format!("  +{further}"));
    }
    s
}

/// A count of edges the base matched by name alone (its `USAGE` edges name a callee and
/// nothing else: a three-line private struct named `runtime` had 3,970 of them). Counted,
/// never listed.
fn soft(p: &Project, a: &Atom, label: &str, edge: &str, out: bool, into: &mut String) -> Res<()> {
    let n = atom::degree(p, a.id, edge, out)?;
    if n > 0 {
        into.push_str(&format!("   {label}?  {n} name-matched, unverified" ) );
        into.push(char::from(10));
    }
    Ok(())
}

/// One neighbour line, or nothing when the atom has no such neighbours.
fn line(p: &Project, a: &Atom, label: &str, edge: &str, out: bool, split: bool, into: &mut String) -> Res<()> {
    line_without(p, a, label, edge, out, split, &[], into).map(|_| ())
}

/// As `line`, leaving out neighbours already listed elsewhere on the card. Returns the ids it saw.
/// `+N` is the number of further neighbours when the whole list was read, and the number of
/// further edges when the atom is a hub and only the first `SAMPLE` edges were read.
#[allow(clippy::too_many_arguments)]
fn line_without(p: &Project, a: &Atom, label: &str, edge: &str, out: bool, split: bool, skip: &[i64], into: &mut String) -> Res<Vec<i64>> {
    let mut nbs = atom::neighbours(p, a.id, &[edge], out, SAMPLE, false)?;
    let ids: Vec<i64> = nbs.iter().map(|n| n.id).collect();
    let read: i64 = nbs.iter().map(|n| n.n).sum();
    let hub = read as usize >= SAMPLE;
    nbs.retain(|n| !skip.contains(&n.id));
    if nbs.is_empty() {
        return Ok(ids);
    }
    nbs.sort_by(|x, y| y.firm.cmp(&x.firm).then(x.name.cmp(&y.name)));
    let firm: Vec<&Nb> = nbs.iter().filter(|n| n.firm || !split).collect();
    let soft: Vec<&Nb> = nbs.iter().filter(|n| !n.firm && split).collect();
    let beyond = if hub { atom::degree(p, a.id, edge, out)? - read } else { 0 };
    let more = |list: &[&Nb]| if hub { 0 } else { list.len().saturating_sub(SHOWN) as i64 };
    if !firm.is_empty() {
        into.push_str(&format!("   {label}{}\n", names(&firm, more(&firm), !hub)));
    }
    if !soft.is_empty() {
        // Name-matched call edges were wrong far more often than right when checked (suite A1),
        // so they are counted, not listed.
        into.push_str(&format!("   {label}?  {} name-matched, unverified (`trace guess=true` lists them)\n", soft.len()));
    }
    if hub {
        into.push_str(&format!("   {label}: {} edges in all, first {read} read\n", beyond + read));
    }
    Ok(ids)
}

/// The neighbour lines for an atom, chosen by what kind of atom it is.
fn neighbours(p: &Project, a: &Atom) -> Res<String> {
    let mut s = String::new();
    match a.label.as_str() {
        "File" => {
            line(p, a, "defines", "DEFINES", true, false, &mut s)?;
            line(p, a, "imports", "IMPORTS", true, false, &mut s)?;
            line(p, a, "imported-by", "IMPORTS", false, false, &mut s)?;
            line(p, a, "tested-by", "TESTS_FILE", false, false, &mut s)?;
            line(p, a, "changes-with", "FILE_CHANGES_WITH", true, false, &mut s)?;
        }
        "Class" | "Struct" | "Interface" | "Enum" | "Type" => {
            line(p, a, "methods", "DEFINES_METHOD", true, false, &mut s)?;
            line(p, a, "implements", "IMPLEMENTS", true, false, &mut s)?;
            line(p, a, "implemented-by", "IMPLEMENTS", false, false, &mut s)?;
            line(p, a, "inherits", "INHERITS", true, false, &mut s)?;
            line(p, a, "inherited-by", "INHERITS", false, false, &mut s)?;
            line(p, a, "called", "CALLS", false, true, &mut s)?;
            soft(p, a, "used", "USAGE", false, &mut s)?;
            line(p, a, "tests", "TESTS", false, false, &mut s)?;
        }
        _ => {
            line(p, a, "uses", "CALLS", true, true, &mut s)?;
            soft(p, a, "reads", "USAGE", true, &mut s)?;
            line(p, a, "writes", "WRITES", true, false, &mut s)?;
            let mut tests = String::new();
            let tested = line_without(p, a, "tests", "TESTS", false, false, &[], &mut tests)?;
            line_without(p, a, "used", "CALLS", false, true, &tested, &mut s)?;
            soft(p, a, "referenced", "USAGE", false, &mut s)?;
            s.push_str(&tests);
            line(p, a, "overrides", "OVERRIDE", true, false, &mut s)?;
            line(p, a, "overridden-by", "OVERRIDE", false, false, &mut s)?;
            line(p, a, "handles", "HANDLES", false, false, &mut s)?;
        }
    }
    Ok(s)
}

/// The atom's bytes from the working tree, by byte span when the sidecar has one, and whether
/// they were cut at `max`. `None` when the file changed since indexing.
fn read(p: &Project, side: Option<&Side>, a: &Atom, max: usize) -> Res<Option<(String, bool)>> {
    if a.file.is_empty() || gate::file_state(p, &a.file)? != FileState::Clean {
        return Ok(None);
    }
    let Some((start, end)) = side.map(|s| s.span(a.id)).transpose()?.flatten() else {
        // No byte span recorded for it: its lines, from the base's start and end lines, as the
        // file holds them (the file is clean, so they are the lines the index read).
        if a.start <= 0 || a.end < a.start {
            return Ok(None);
        }
        let Ok(bytes) = std::fs::read(p.root.join(&a.file)) else { return Ok(None) };
        let text = String::from_utf8_lossy(&bytes);
        let mut out = String::new();
        let mut cut = false;
        for l in text.split_inclusive('\n').skip((a.start - 1) as usize).take((a.end - a.start + 1) as usize) {
            if out.len() + l.len() > max {
                cut = true;
                break;
            }
            out.push_str(l);
        }
        return Ok((!out.is_empty()).then_some((out, cut)));
    };
    let Ok(mut f) = std::fs::File::open(p.root.join(&a.file)) else { return Ok(None) };
    let want = ((end - start).max(0) as usize).min(max);
    let mut buf = vec![0u8; want];
    if f.seek(SeekFrom::Start(start as u64)).is_err() || f.read_exact(&mut buf).is_err() {
        return Ok(None);
    }
    Ok(Some((String::from_utf8_lossy(&buf).to_string(), want < (end - start) as usize)))
}

const CUT: &str = "   … cut for the budget; `open` the receipt for the rest\n";

/// The atom's source. Reads at most `max` bytes and says so when that cut it short.
pub fn body(p: &Project, side: Option<&Side>, a: &Atom, max: usize) -> Res<Option<String>> {
    let Some((text, cut)) = read(p, side, a, max)? else { return Ok(None) };
    // Numbered from the atom's first line, as `locate` and `open` write lines, so they can be cited.
    let mut text: String = text.split_inclusive('\n').enumerate().map(|(i, l)| format!("{} {l}", a.start + i as i64)).collect();
    if cut {
        if let Some(i) = text.rfind('\n') {
            text.truncate(i + 1);
        }
        text.push_str(CUT);
    }
    Ok(Some(text))
}

/// A leading docstring (a triple-quoted block right after the signature) reduced to its first
/// line, with the number of lines left out stated. Everything else is unchanged.
fn without_docstring(text: &str) -> String {
    let lines: Vec<&str> = text.split_inclusive('\n').collect();
    let opens = |l: &str| -> Option<&'static str> {
        let t = l.trim_start().trim_start_matches(['r', 'b', 'u', 'f', 'R', 'B', 'U', 'F']);
        ["\"\"\"", "'''"].into_iter().find(|q| t.starts_with(q))
    };
    for (i, l) in lines.iter().enumerate().skip(1).take(40) {
        let Some(q) = opens(l) else {
            if l.trim().is_empty() || !lines[..i].iter().rev().find(|x| !x.trim().is_empty()).is_some_and(|x| x.trim_end().ends_with(':')) {
                continue;
            }
            return text.to_string(); // a statement came first: there is no docstring
        };
        if !lines[..i].iter().rev().find(|x| !x.trim().is_empty()).is_some_and(|x| x.trim_end().ends_with(':')) || l.matches(q).count() >= 2 {
            return text.to_string();
        }
        let Some(j) = lines.iter().enumerate().skip(i + 1).find(|(_, x)| x.contains(q)).map(|x| x.0) else { return text.to_string() };
        if j - i < 3 {
            return text.to_string();
        }
        let indent: String = l.chars().take_while(|c| c.is_whitespace()).collect();
        let first = l.trim().trim_start_matches(|c: char| c.is_alphabetic()).trim_start_matches(q).trim();
        let first = if first.is_empty() { lines[i + 1].trim() } else { first };
        let mut out: String = lines[..i].concat();
        out.push_str(&format!("{indent}{q}{first} …{q}  # {} more docstring lines left out\n", j - i));
        out.push_str(&lines[j + 1..].concat());
        return out;
    }
    text.to_string()
}

/// The atom's source for reading under a budget: the docstring is reduced to one line so the
/// bytes go to the code, then it is cut at `max` on a line boundary.
pub fn lean_body(p: &Project, side: Option<&Side>, a: &Atom, max: usize) -> Res<Option<String>> {
    let Some((text, cut)) = read(p, side, a, (max * 5).min(20_000))? else { return Ok(None) };
    let mut text = without_docstring(&text);
    if text.len() > max {
        let mut at = max;
        while !text.is_char_boundary(at) {
            at -= 1;
        }
        text.truncate(text[..at].rfind('\n').map(|i| i + 1).unwrap_or(at));
        text.push_str(CUT);
    } else if cut {
        text.push_str(CUT);
    }
    Ok(Some(text))
}

pub fn card(p: &Project, side: Option<&Side>, a: &Atom, level: u8, body_bytes: usize) -> Res<String> {
    let mut s = head(a, level);
    if level >= 2 {
        if let Some(d) = a.doc_line() {
            s.push_str(&format!("   doc  {d}\n"));
        }
        s.push_str(&neighbours(p, a)?);
    }
    if level >= 3 && a.start > 0 {
        match body(p, side, a, body_bytes)? {
            Some(b) => {
                s.push_str(&b);
                if !s.ends_with('\n') {
                    s.push('\n');
                }
            }
            None => s.push_str("   body unavailable (file changed or no span); use `open`\n"),
        }
    }
    Ok(s)
}
