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

pub struct Packet {
    pub status: Status,
    pub items: usize,
    pub generation: String,
    pub stale_files: Vec<String>,
    pub body: String,
}

impl Packet {
    pub fn render(&self) -> String {
        let fresh = if self.stale_files.is_empty() { "clean".to_string() } else { format!("stale:{}", self.stale_files.len()) };
        let mut tail = String::new();
        for f in &self.stale_files {
            tail.push_str("stale  ");
            tail.push_str(f);
            tail.push('\n');
        }
        let gen = short_gen(&self.generation);
        // The header states its own cost, so size it with a first pass.
        let probe = format!("status {} · {} items · 0000 tok · index {gen} ({fresh})\n", self.status.word(), self.items);
        let tok = tokens(probe.len() + self.body.len() + tail.len());
        format!("status {} · {} items · {tok} tok · index {gen} ({fresh})\n{}{tail}", self.status.word(), self.items, self.body)
    }
}

pub fn short_gen(generation: &str) -> String {
    match generation.split_once('.') {
        Some((uid, gen)) => format!("{}.{gen}", &uid[..uid.len().min(7)]),
        None => generation.to_string(),
    }
}
