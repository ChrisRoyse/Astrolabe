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
    /// How the request was read (#1182): the `as` line, kept whatever the budget.
    pub read_as: String,
    /// Other readings, ready to run; dropped before `next` when the budget is tight.
    pub alts: Vec<String>,
}

impl Packet {
    pub fn new(status: Status, items: usize, generation: &str, body: String) -> Packet {
        Packet { status, items, generation: generation.to_string(), stale_files: vec![], body, saved: 0, next: vec![], read_as: String::new(), alts: vec![] }
    }

    /// Attaches how the request was read. `None` means the input needed no reading.
    /// `ASTROLABE_AS=off` leaves the lines out: the off arm of the #1183 phase 4 comparison.
    pub fn reading(mut self, r: Option<&crate::understand::Reading>) -> Packet {
        static OFF: std::sync::OnceLock<bool> = std::sync::OnceLock::new();
        if *OFF.get_or_init(|| std::env::var("ASTROLABE_AS").is_ok_and(|v| v == "off")) {
            return self;
        }
        if let Some(r) = r {
            self.read_as = r.as_line();
            self.alts = r.alt_lines();
        }
        self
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
        let mut read = self.read_as.clone();
        let mut base = head(9999).len() + read.len() + self.body.len() + tail.len();
        for a in &self.alts {
            if tokens(base + a.len()) <= budget {
                read.push_str(a);
                base += a.len();
            }
        }
        if !self.next.is_empty() {
            let next = format!("next  {}\n", self.next.iter().take(3).cloned().collect::<Vec<_>>().join(" · "));
            if tokens(base + next.len()) <= budget {
                tail.push_str(&next);
            }
        }
        let tok = tokens(head(9999).len() + read.len() + self.body.len() + tail.len());
        format!("{}{read}{}{tail}", head(tok), self.body)
    }

    /// The same packet as JSON, for programmatic clients.
    pub fn json(&self) -> String {
        serde_json::json!({
            "status": self.status.word(), "items": self.items, "index": short_gen(&self.generation),
            "stale": self.stale_files, "saved": self.saved, "next": self.next,
            "as": self.read_as.trim_end().strip_prefix("as  ").unwrap_or(""),
            "alt": self.alts.iter().map(|a| a.trim_end().trim_start_matches("alt  ")).collect::<Vec<_>>(),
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

/// Puts one line into a rendered packet after its status, `as` and `alt` lines, and counts its
/// tokens into the status line. A JSON packet is left as it is.
pub fn insert_line(packet: &str, line: &str) -> String {
    if !packet.starts_with("status ") {
        return packet.to_string();
    }
    let lines: Vec<&str> = packet.split_inclusive('\n').collect();
    let at = 1 + lines.iter().skip(1).take_while(|l| l.starts_with("as  ") || l.starts_with("alt  ")).count();
    let mut out: String = lines[..at].concat();
    out.push_str(line);
    out.push_str(&lines[at..].concat());
    // The status line's own count changes with its digits; settle it in two passes.
    let head_end = out.find('\n').unwrap_or(out.len());
    let head = &out[..head_end];
    let Some(t) = head.split(" · ").find(|x| x.ends_with(" tok")) else { return out };
    let mut tok = tokens(out.len());
    for _ in 0..2 {
        let next = head.replacen(t, &format!("{tok} tok"), 1);
        tok = tokens(out.len() - head.len() + next.len());
    }
    let new_head = head.replacen(t, &format!("{tok} tok"), 1);
    format!("{new_head}{}", &out[head_end..])
}

pub fn short_gen(generation: &str) -> String {
    match generation.split_once('.') {
        Some((uid, gen)) => format!("{}.{gen}", &uid[..uid.len().min(7)]),
        None => generation.to_string(),
    }
}
