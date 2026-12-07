//! The undo record of one tally operation and its revert (docs/finality.md section 6.1: a revert
//! restores every changed value, including the entries that pruning removed).

use heartwood_primitives::Address;

use crate::TallyError;
use crate::tally::{OwnBlock, Tally, ValidatorVotes, Votes};

/// The undo record of one [`Tally::apply`] or [`Tally::seat_change`]. Records are reverted in the
/// reverse order of the operations that returned them.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Applied {
    pub(crate) tip_before: u32,
    pub(crate) tip_after: u32,
    pub(crate) finalized: u32,
    pub(crate) expected: u32,
    /// Each height whose counts the operation changed, with its counts before (`None`: absent).
    pub(crate) counts: Vec<(u32, Option<Votes>)>,
    pub(crate) change: Change,
}

/// What an operation changed besides the counts and the scalars.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum Change {
    /// A header: its producer's state before, and the own-block lists of the other validators
    /// that pruning shortened, as they were.
    Header {
        validator: Address,
        before: ValidatorVotes,
        pruned: Vec<(Address, Vec<OwnBlock>)>,
    },
    /// A seat change: the leaving validator's state, and the entering account.
    Seat {
        leaving: Address,
        before: ValidatorVotes,
        entering: Address,
    },
}

impl Tally {
    /// Take back the operation that returned `applied`, which must be the last one not taken back.
    /// Refused, with the tally unchanged, when the record's tip is not the tally's or the accounts
    /// it names are not seated as the operation left them.
    pub fn revert(&mut self, applied: Applied) -> Result<(), TallyError> {
        if applied.tip_after != self.tip {
            return Err(TallyError::RevertOutOfOrder);
        }
        match applied.change {
            Change::Header {
                validator,
                before,
                pruned,
            } => {
                if !self.validators.contains_key(&validator)
                    || pruned.iter().any(|(a, _)| !self.validators.contains_key(a))
                {
                    return Err(TallyError::RevertOutOfOrder);
                }
                for (j, old) in applied.counts {
                    match old {
                        None => {
                            self.counts.remove(&j);
                        }
                        Some(v) => {
                            self.counts.insert(j, v);
                        }
                    }
                }
                for (account, list) in pruned {
                    if let Some(v) = self.validators.get_mut(&account) {
                        v.own_blocks = list;
                    }
                }
                self.validators.insert(validator, before);
            }
            Change::Seat {
                leaving,
                before,
                entering,
            } => {
                if !self.validators.contains_key(&entering)
                    || self.validators.contains_key(&leaving)
                {
                    return Err(TallyError::RevertOutOfOrder);
                }
                self.validators.remove(&entering);
                self.validators.insert(leaving, before);
            }
        }
        self.tip = applied.tip_before;
        self.finalized = applied.finalized;
        self.expected = applied.expected;
        Ok(())
    }
}
