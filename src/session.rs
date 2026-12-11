//! The session ledger: which atoms this MCP session already holds, and at what detail, and the
//! readings it was told (#1182). Bounded, in memory, gone when the session ends.

use std::collections::{HashMap, VecDeque};

const CAP: usize = 2000;
/// Most readings remembered, so that `corrects: u:<id>` can name what was read wrong.
const TOLD_CAP: usize = 256;

/// A reading a session was told: the tool, the input as given, and the reading.
#[derive(Clone)]
pub struct Told {
    pub tool: String,
    pub input: String,
    pub plan: String,
}

#[derive(Default)]
pub struct Session {
    sent: HashMap<i64, u8>,
    order: VecDeque<i64>,
    told: HashMap<String, Told>,
    told_order: VecDeque<String>,
    pub tokens_sent: usize,
    pub tokens_saved: usize,
    /// File ranges `open` sent, per project and file: the lines and the file's hash then.
    ranges: HashMap<String, Vec<(u64, u64, String)>>,
    /// The last answer that came in parts, whole, with the call it answered (#1185 W8.2): later
    /// parts are cut from it, so every part comes from the same answer and none is recomputed.
    pub paged: Option<(String, String)>,
}

impl Session {
    /// The detail level at which this atom was already sent, if it was.
    pub fn held(&self, id: i64) -> Option<u8> {
        self.sent.get(&id).copied()
    }

    pub fn mark(&mut self, id: i64, level: u8) {
        if self.sent.insert(id, level.max(self.held(id).unwrap_or(0))).is_none() {
            self.order.push_back(id);
            if self.order.len() > CAP {
                if let Some(old) = self.order.pop_front() {
                    self.sent.remove(&old);
                }
            }
        }
    }

    pub fn tell(&mut self, uid: String, told: Told) {
        if self.told.insert(uid.clone(), told).is_none() {
            self.told_order.push_back(uid);
            if self.told_order.len() > TOLD_CAP {
                if let Some(old) = self.told_order.pop_front() {
                    self.told.remove(&old);
                }
            }
        }
    }

    pub fn told(&self, uid: &str) -> Option<&Told> {
        self.told.get(uid)
    }

    /// The earlier range of this file, unchanged since (same hash), that holds `start..=end`.
    pub fn sent_range(&self, file: &str, sha: &str, start: u64, end: u64) -> Option<(u64, u64)> {
        self.ranges.get(file)?.iter().find(|(a, b, h)| h == sha && *a <= start && end <= *b).map(|(a, b, _)| (*a, *b))
    }

    pub fn mark_range(&mut self, file: &str, sha: &str, start: u64, end: u64) {
        let v = self.ranges.entry(file.to_string()).or_default();
        v.retain(|(_, _, h)| h == sha);
        v.push((start, end, sha.to_string()));
        if v.len() > 64 {
            v.remove(0);
        }
    }
}
