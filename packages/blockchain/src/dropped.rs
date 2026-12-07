//! The log of the evictions a clean-up of the pool made because the tip moved under a
//! transaction (`docs/spec/assets.md` section 13): each with the refusal code its rule gave, kept
//! in memory for the node's own answers and bounded, the oldest forgotten first. A node that
//! restarts starts the log empty.

use std::collections::VecDeque;

/// The evictions the log keeps, at most.
pub const DROPPED_KEPT: usize = 4_096;

/// The transactions the pool took out because the tip moved under them, newest last.
#[derive(Debug, Default)]
pub(crate) struct Dropped {
    rows: VecDeque<([u8; 32], &'static str)>,
}

impl Dropped {
    /// Record `evicted`, each with its code; a transaction already logged takes the new code.
    pub(crate) fn note(&mut self, evicted: impl IntoIterator<Item = ([u8; 32], &'static str)>) {
        for (id, code) in evicted {
            self.forget(&id);
            if self.rows.len() >= DROPPED_KEPT {
                self.rows.pop_front();
            }
            self.rows.push_back((id, code));
        }
    }

    /// Forget `id` (the pool holds it again).
    pub(crate) fn forget(&mut self, id: &[u8; 32]) {
        self.rows.retain(|(held, _)| held != id);
    }

    /// The code `id` was dropped with, when the log holds it.
    pub(crate) fn code_of(&self, id: &[u8; 32]) -> Option<&'static str> {
        self.rows
            .iter()
            .rev()
            .find(|(held, _)| held == id)
            .map(|(_, code)| *code)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_log_answers_the_code_forgets_the_oldest_and_a_readmitted_id() {
        let mut log = Dropped::default();
        log.note([([1; 32], "unlock_not_in_future")]);
        assert_eq!(log.code_of(&[1; 32]), Some("unlock_not_in_future"));
        assert_eq!(log.code_of(&[2; 32]), None);
        // The same id again takes the newer code and one place.
        log.note([([1; 32], "htlc_expired")]);
        assert_eq!(log.code_of(&[1; 32]), Some("htlc_expired"));
        assert_eq!(log.rows.len(), 1);
        log.forget(&[1; 32]);
        assert_eq!(log.code_of(&[1; 32]), None);
        // The oldest go first once the log is full.
        for index in 0..=DROPPED_KEPT {
            let mut id = [0_u8; 32];
            id[..8].copy_from_slice(&(index as u64).to_be_bytes());
            log.note([(id, "nonce_reserved")]);
        }
        assert_eq!(log.rows.len(), DROPPED_KEPT);
        assert_eq!(log.code_of(&[0; 32]), None);
        let mut last = [0_u8; 32];
        last[..8].copy_from_slice(&(DROPPED_KEPT as u64).to_be_bytes());
        assert_eq!(log.code_of(&last), Some("nonce_reserved"));
    }
}
