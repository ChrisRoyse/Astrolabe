//! The packet: plain text in a fixed line format. The first line always carries the status,
//! the item count, the token count and the index generation with its freshness.

use crate::gate::Status;

/// Conservative token estimate: one token per three bytes, rounded up.
/// Real tokenizers average more bytes per token on code, so this over-counts.
pub fn tokens(bytes: usize) -> usize {
    bytes.div_ceil(3)
}

/// Largest byte count whose estimate fits in `tok` tokens.
pub fn bytes_for(tok: usize) -> usize {
    tok.saturating_mul(3)
}

/// Bytes kept back for the header and trailer lines when filling a budget.
pub const OVERHEAD: usize = 160;

pub struct Packet {
    pub status: Status,
    pub items: usize,
    pub generation: String,
    pub stale_files: Vec<String>,
    pub body: String,
    /// Tokens the session ledger saved in this answer.
    pub saved: usize,
    /// Follow-up calls worth making; dropped when the budget is tight.
    pub next: Vec<String>,
}

impl Packet {
    pub fn new(status: Status, items: usize, generation: &str, body: String) -> Packet {
        Packet { status, items, generation: generation.to_string(), stale_files: vec![], body, saved: 0, next: vec![] }
    }

    pub fn render(&self) -> String {
        self.render_within(usize::MAX)
    }

    /// Renders the packet; the `next` line is kept only if the whole stays within `budget` tokens.
    pub fn render_within(&self, budget: usize) -> String {
        let fresh = if self.stale_files.is_empty() { "clean".to_string() } else { format!("stale:{}", self.stale_files.len()) };
        let mut tail = String::new();
        for f in &self.stale_files {
            tail.push_str("stale  ");
            tail.push_str(f);
            tail.push('\n');
        }
        let gen = short_gen(&self.generation);
        let saved = if self.saved > 0 { format!(" · saved {}", self.saved) } else { String::new() };
        let head = |tok: usize| format!("status {} · {} items · {tok} tok{saved} · index {gen} ({fresh})\n", self.status.word(), self.items);
        let base = head(9999).len() + self.body.len() + tail.len();
        if !self.next.is_empty() {
            let next = format!("next  {}\n", self.next.iter().take(3).cloned().collect::<Vec<_>>().join(" · "));
            if tokens(base + next.len()) <= budget {
                tail.push_str(&next);
            }
        }
        let tok = tokens(head(9999).len() + self.body.len() + tail.len());
        format!("{}{}{tail}", head(tok), self.body)
    }

    /// The same packet as JSON, for programmatic clients.
    pub fn json(&self) -> String {
        serde_json::json!({
            "status": self.status.word(), "items": self.items, "index": short_gen(&self.generation),
            "stale": self.stale_files, "saved": self.saved, "next": self.next,
            "lines": self.body.lines().collect::<Vec<_>>(),
        })
        .to_string()
    }

    pub fn emit(&self, args: &serde_json::Value, budget: usize) -> String {
        if args["format"].as_str() == Some("json") {
            self.json()
        } else {
            self.render_within(budget)
        }
    }
}

pub fn short_gen(generation: &str) -> String {
    match generation.split_once('.') {
        Some((uid, gen)) => format!("{}.{gen}", &uid[..uid.len().min(7)]),
        None => generation.to_string(),
    }
}
