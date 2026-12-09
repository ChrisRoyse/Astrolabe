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
}
