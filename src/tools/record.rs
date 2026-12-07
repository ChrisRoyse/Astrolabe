//! `record`: store an outcome or a decision so later sessions know it.

use super::Ctx;
use crate::atom::{self, Found};
use crate::fail::{Fail, Res};
use crate::gate::Status;
use crate::notes;
use crate::packet::Packet;
use serde_json::Value;

const KINDS: &[&str] = &["test", "build", "review", "bug", "perf", "decision", "note", "howto", "baseline"];

pub fn call(args: &Value) -> Res<String> {
    let text = args["text"].as_str().map(str::trim).filter(|t| !t.is_empty()).ok_or_else(|| Fail::new("bad_args", "`text` is required", "say what happened in one or two sentences"))?;
    if text.len() > 600 {
        return Err(Fail::new("bad_args", format!("`text` is {} bytes; the limit is 600", text.len()), "shorten it"));
    }
    let kind = args["kind"].as_str().unwrap_or("note");
    if !KINDS.contains(&kind) {
        return Err(Fail::new("bad_args", format!("`kind` cannot be `{kind}`"), format!("use one of: {}", KINDS.join(", "))));
    }
    let outcome = args["outcome"].as_str().unwrap_or("");
    let ctx = Ctx::open(args)?;
    let (subject, file, about) = match args["atom"].as_str().filter(|s| !s.trim().is_empty()) {
        None => (String::new(), String::new(), "the project".to_string()),
        Some(r) => match atom::find(&ctx.p, r, None)? {
            Found::One(a) => (a.full(), a.file.clone(), a.short()),
            Found::Many(l) => return Err(Fail::new("ambiguous_atom", format!("`{r}` names {} atoms", l.len()), "pass a receipt or a qualified name")),
            Found::None => return Err(Fail::new("atom_unknown", format!("`{r}` is not in the index"), "use `locate` to find it, or omit `atom` for a project note")),
        },
    };
    let id = notes::add(&ctx.p.name, kind, &subject, &file, outcome, text)?;
    let body = format!("recorded n:{id}  {kind} {outcome}  about {about}\n");
    Ok(Packet::new(Status::Exact, 1, &ctx.p.generation, body).render())
}
