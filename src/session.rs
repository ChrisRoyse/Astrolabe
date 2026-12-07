//! The session ledger: which atoms this MCP session already holds, and at what detail.
//! Bounded, in memory, gone when the session ends.

use std::collections::{HashMap, VecDeque};

const CAP: usize = 2000;

#[derive(Default)]
pub struct Session {
    sent: HashMap<i64, u8>,
    order: VecDeque<i64>,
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
}
