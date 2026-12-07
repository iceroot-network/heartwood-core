//! The penalties of evidence on plain values (docs/finality.md section 9.3; `operations.md`,
//! `EVIDENCE`): the two bounds of a recorded evidence, which rules of the evidence they decide,
//! whether a block is withheld and the split of a withheld reward; and the book the state keeps of
//! them (the pairs recorded, the bounds and the round of the last penalty of each accused, and the
//! consensus keys each validator has replaced).
//!
//! A block changes the book through a [`PenaltyDelta`]: its evidence and its key changes are
//! written there while the block runs, read through to the book ([`PenaltyView`]), and applied
//! when the block is accepted ([`PenaltyBook::apply`]), which answers the before-image that
//! [`PenaltyBook::revert`] puts back. The before-image has the form of the penalty undo of a
//! block's stored rules part (`docs/spec/state.md`): a key history it changed is written as the
//! first round of its current key and the number of its replaced keys before the block, never as
//! a copy of the history, so a revert from memory and one from a stored record are one path.

use std::collections::{BTreeMap, BTreeSet};

use heartwood_primitives::{Address, AnyPublicKey};

use crate::Params;
use crate::set_change::{SetChangeError, jail_end_round};

/// What the state keeps of the last evidence recorded against a validator.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PenaltyRecord {
    /// `jail_end(r)`: the first round at which the validator is eligible again.
    pub jail_end: u32,
    /// `r + R`: the first round whose blocks are no longer withheld.
    pub withheld_until: u32,
    /// The height of the block that recorded the evidence; only blocks above it are withheld.
    pub evidence_height: u32,
    /// `r`: the round of the block that recorded the evidence (rule EVR-10).
    pub last_round: u32,
}

/// `r + R`: the withheld bound of evidence recorded in round `evidence_round`. Refused when it
/// leaves the u32 range.
pub fn withheld_until_round(evidence_round: u32, params: &Params) -> Result<u32, SetChangeError> {
    evidence_round
        .checked_add(params.withheld_rounds)
        .ok_or(SetChangeError::Overflow)
}

/// The record that evidence recorded by the block at `evidence_height` in round `evidence_round`
/// leaves: both bounds, refused when either leaves the u32 range (rule EVR-11).
pub fn penalty(
    evidence_round: u32,
    evidence_height: u32,
    params: &Params,
) -> Result<PenaltyRecord, SetChangeError> {
    Ok(PenaltyRecord {
        jail_end: jail_end_round(evidence_round, params)?,
        withheld_until: withheld_until_round(evidence_round, params)?,
        evidence_height,
        last_round: evidence_round,
    })
}

/// Why the state refuses new evidence against an accused that has a record.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Barred {
    /// The accused is jailed in the round (rule EVR-5).
    Jailed,
    /// The accused is withheld in the round (rule EVR-6).
    Withheld,
}

/// Rules EVR-5 and EVR-6 for evidence carried in round `round` against an accused whose last
/// record is `record`: jailed while the round is below `jail_end`, then withheld while it is
/// below `withheld_until`.
pub fn barred(round: u32, record: &PenaltyRecord) -> Option<Barred> {
    if round < record.jail_end {
        Some(Barred::Jailed)
    } else if round < record.withheld_until {
        Some(Barred::Withheld)
    } else {
        None
    }
}

/// Rule EVR-10: whether an incident whose two headers are in rounds `header_rounds` was penalized
/// already, that is, neither header's round is above the round of the last penalty.
pub fn already_penalized(record: Option<&PenaltyRecord>, header_rounds: (u32, u32)) -> bool {
    record.is_some_and(|r| header_rounds.0 <= r.last_round && header_rounds.1 <= r.last_round)
}

/// Whether the block at `height` in round `round`, produced by the accused of `record`, is
/// withheld: above the evidence height and below the withheld bound.
pub fn block_withheld(record: &PenaltyRecord, height: u32, round: u32) -> bool {
    height > record.evidence_height && round < record.withheld_until
}

/// The split of a withheld block's `reward`: the validator's share, burned, and the donations,
/// paid as from any block. `None` when the donations exceed the reward or their sum leaves the
/// u128 range.
pub fn withheld_split(reward: u128, donations: &[u128]) -> Option<(u128, u128)> {
    let paid = donations
        .iter()
        .try_fold(0u128, |sum, donation| sum.checked_add(*donation))?;
    Some((reward.checked_sub(paid)?, paid))
}

/// A consensus key a validator replaced, with the first and the last round it was in force.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct KeyEntry {
    /// The replaced key.
    pub key: AnyPublicKey,
    /// The first round it was in force.
    pub first: u32,
    /// The last round it was in force.
    pub last: u32,
}

/// The key history of one validator: the first round of its current key and every key it
/// replaced, in the order it replaced them.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct KeyHistory {
    /// The first round in which the current key is in force.
    pub since_round: u32,
    /// The replaced keys, oldest first.
    pub entries: Vec<KeyEntry>,
}

/// Which key was in force in a round.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum KeyAt<'a> {
    /// The key the validator holds now.
    Current,
    /// A key it replaced.
    Replaced(&'a AnyPublicKey),
    /// No key: the round is before the history begins.
    None,
}

impl KeyHistory {
    /// The key in force in round `round`: a replaced key whose rounds include it, else the current
    /// key from `since_round` on.
    pub fn key_at(&self, round: u32) -> KeyAt<'_> {
        if let Some(entry) = (self.entries.iter()).find(|e| e.first <= round && round <= e.last) {
            KeyAt::Replaced(&entry.key)
        } else if round >= self.since_round {
            KeyAt::Current
        } else {
            KeyAt::None
        }
    }

    /// The history after `old` is replaced at the start of round `round`: `old` kept with its
    /// rounds, the new key in force from `round`. Refused at round 0, which no round start opens.
    pub fn replaced(&self, old: AnyPublicKey, round: u32) -> Result<KeyHistory, SetChangeError> {
        let last = round.checked_sub(1).ok_or(SetChangeError::Overflow)?;
        let mut next = self.clone();
        next.entries.push(KeyEntry {
            key: old,
            first: self.since_round,
            last,
        });
        next.since_round = round;
        Ok(next)
    }
}

/// The identity of a recorded pair under its accused: the accused and the two unsigned block ids,
/// A first.
pub type RecordedPair = (Address, [u8; 32], [u8; 32]);

/// The penalties the state keeps: the last record of each accused, every pair recorded, and the key
/// history of the validators.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct PenaltyBook {
    records: BTreeMap<Address, PenaltyRecord>,
    pairs: BTreeSet<RecordedPair>,
    history: BTreeMap<Address, KeyHistory>,
}

/// What one block changes in the book: the records it writes, the pairs it records and the key
/// histories it replaces (the whole history of each account it touches).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct PenaltyDelta {
    records: BTreeMap<Address, PenaltyRecord>,
    pairs: BTreeSet<RecordedPair>,
    history: BTreeMap<Address, KeyHistory>,
}

impl PenaltyDelta {
    /// Whether the block changes nothing.
    pub fn is_empty(&self) -> bool {
        self.records.is_empty() && self.pairs.is_empty() && self.history.is_empty()
    }

    /// The accused of the block's evidence, ascending.
    pub fn accused(&self) -> impl Iterator<Item = &Address> {
        self.records.keys()
    }

    /// Record evidence against `accused` with the pair `(a, b)` and the record `record`.
    pub fn record(&mut self, accused: Address, pair: ([u8; 32], [u8; 32]), record: PenaltyRecord) {
        self.pairs.insert((accused, pair.0, pair.1));
        self.records.insert(accused, record);
    }

    /// Set the key history of `account`.
    pub fn set_history(&mut self, account: Address, history: KeyHistory) {
        self.history.insert(account, history);
    }
}

/// The book as a block sees it while it runs: its own changes first, then the book.
#[derive(Debug, Clone, Copy)]
pub struct PenaltyView<'a> {
    /// The book after the parent.
    pub base: &'a PenaltyBook,
    /// The block's changes so far.
    pub delta: &'a PenaltyDelta,
}

impl PenaltyView<'_> {
    /// The last record of `accused`.
    pub fn record_of(&self, accused: &Address) -> Option<&PenaltyRecord> {
        (self.delta.records.get(accused)).or_else(|| self.base.records.get(accused))
    }

    /// Whether the pair `(a, b)` is recorded under `accused`.
    pub fn pair_recorded(&self, accused: &Address, pair: ([u8; 32], [u8; 32])) -> bool {
        let key = (*accused, pair.0, pair.1);
        self.delta.pairs.contains(&key) || self.base.pairs.contains(&key)
    }

    /// Whether the block already recorded evidence against `accused` (rule EVR-8).
    pub fn accused_in_block(&self, accused: &Address) -> bool {
        self.delta.records.contains_key(accused)
    }

    /// The key history of `account`.
    pub fn history_of(&self, account: &Address) -> Option<&KeyHistory> {
        (self.delta.history.get(account)).or_else(|| self.base.history.get(account))
    }
}

/// The before-image of the book that one block changed: each record it wrote with the record
/// before (`None`: the accused had none), the pairs it recorded, ascending, and each key history it
/// changed with the first round of the current key and the number of replaced keys before the block
/// (`None`: the block registered the validator). A block changes a history at most once per account
/// and only by appending, so the two numbers give the history before it exactly.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct PenaltyUndo {
    pub(crate) records: BTreeMap<Address, Option<PenaltyRecord>>,
    pub(crate) pairs: Vec<RecordedPair>,
    pub(crate) history: BTreeMap<Address, Option<(u32, u32)>>,
}

impl PenaltyUndo {
    /// The records the block wrote, ascending by accused, each with the record before it.
    pub fn records(&self) -> impl Iterator<Item = (&Address, &Option<PenaltyRecord>)> {
        self.records.iter()
    }

    /// The pairs the block recorded, ascending.
    pub fn pairs(&self) -> &[RecordedPair] {
        &self.pairs
    }

    /// The key histories the block changed, ascending by account, each with the first round of
    /// its current key and the number of its replaced keys before the block (`None`: registered).
    pub fn histories(&self) -> impl Iterator<Item = (&Address, &Option<(u32, u32)>)> {
        self.history.iter()
    }
}

impl PenaltyBook {
    /// The last record of `accused`.
    pub fn record_of(&self, accused: &Address) -> Option<&PenaltyRecord> {
        self.records.get(accused)
    }

    /// The records, ascending by accused.
    pub fn records(&self) -> impl Iterator<Item = (&Address, &PenaltyRecord)> {
        self.records.iter()
    }

    /// The pairs recorded under `accused`, ascending.
    pub fn pairs_of(&self, accused: &Address) -> impl Iterator<Item = ([u8; 32], [u8; 32])> + '_ {
        let accused = *accused;
        (self.pairs.range((accused, [0u8; 32], [0u8; 32])..))
            .take_while(move |(of, _, _)| *of == accused)
            .map(|(_, a, b)| (*a, *b))
    }

    /// The key history of `account`.
    pub fn history_of(&self, account: &Address) -> Option<&KeyHistory> {
        self.history.get(account)
    }

    /// The book as a block with the changes `delta` sees it.
    pub fn view<'a>(&'a self, delta: &'a PenaltyDelta) -> PenaltyView<'a> {
        PenaltyView { base: self, delta }
    }

    /// Apply a block's changes; the answer puts the book back as it was.
    pub fn apply(&mut self, delta: PenaltyDelta) -> PenaltyUndo {
        let mut undo = PenaltyUndo::default();
        for (accused, record) in delta.records {
            undo.records
                .insert(accused, self.records.insert(accused, record));
        }
        for pair in delta.pairs {
            if self.pairs.insert(pair) {
                undo.pairs.push(pair);
            }
        }
        for (account, history) in delta.history {
            let before = (self.history.insert(account, history))
                .map(|h| (h.since_round, crate::record::length(h.entries.len())));
            undo.history.insert(account, before);
        }
        undo
    }

    /// Whether `undo` fits the book (`docs/spec/state.md`, the revert of the rules part): every
    /// pair it lists is recorded, every record it lists is held, and every history it lists is
    /// held, with at least the replaced keys it keeps.
    pub fn fits(&self, undo: &PenaltyUndo) -> bool {
        undo.pairs.iter().all(|pair| self.pairs.contains(pair))
            && undo.records.keys().all(|a| self.records.contains_key(a))
            && undo.history.iter().all(|(account, before)| {
                self.history.get(account).is_some_and(|h| {
                    before
                        .is_none_or(|(_, n)| usize::try_from(n).is_ok_and(|n| h.entries.len() >= n))
                })
            })
    }

    /// Put back the book as it was before the block whose changes answered `undo`, in the order of
    /// the specification: the histories, the pairs, the records. Refused, with the book unchanged,
    /// when `undo` does not fit it ([`PenaltyBook::fits`]).
    pub fn revert(&mut self, undo: &PenaltyUndo) -> Result<(), crate::TallyError> {
        if !self.fits(undo) {
            return Err(crate::TallyError::RevertOutOfOrder);
        }
        for (account, before) in &undo.history {
            match before {
                Some((since, n)) => {
                    if let Some(h) = self.history.get_mut(account) {
                        h.since_round = *since;
                        h.entries
                            .truncate(usize::try_from(*n).unwrap_or(usize::MAX));
                    }
                }
                None => {
                    self.history.remove(account);
                }
            }
        }
        for pair in &undo.pairs {
            self.pairs.remove(pair);
        }
        for (accused, before) in &undo.records {
            match before {
                Some(record) => self.records.insert(*accused, *record),
                None => self.records.remove(accused),
            };
        }
        Ok(())
    }

    /// The pairs recorded, ascending by accused, then by the two block ids.
    pub fn pairs(&self) -> impl Iterator<Item = &RecordedPair> {
        self.pairs.iter()
    }

    /// The key histories, ascending by account.
    pub fn histories(&self) -> impl Iterator<Item = (&Address, &KeyHistory)> {
        self.history.iter()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn address(i: u8) -> Address {
        Address::from_bytes([i; 32])
    }

    fn key(i: u8) -> AnyPublicKey {
        let mut bytes = vec![i; 1952];
        if let Some(b) = bytes.get_mut(40) {
            *b = 1;
        }
        AnyPublicKey::from_bytes(heartwood_primitives::SchemeId::MlDsa65, &bytes).unwrap()
    }

    /// The worked example of section 9.3: `C = 24`, `J = 8`, `R = 128`, evidence in round 30.
    #[test]
    fn the_worked_example_and_the_rules_it_decides() {
        let p = Params::iceroot();
        let record = penalty(30, 700, &p).unwrap();
        assert_eq!((record.jail_end, record.withheld_until), (240, 158));
        assert_eq!(barred(30, &record), Some(Barred::Jailed));
        assert_eq!(barred(239, &record), Some(Barred::Jailed));
        assert_eq!(barred(240, &record), None);
        let gate = Params {
            election_check_rounds: 1,
            jail_election_checks: 1,
            withheld_rounds: 3,
            ..p
        };
        let short = penalty(5, 9, &gate).unwrap();
        assert_eq!((short.jail_end, short.withheld_until), (7, 8));
        assert_eq!(barred(7, &short), Some(Barred::Withheld));
        assert_eq!(barred(8, &short), None);
        assert!(already_penalized(Some(&short), (5, 4)));
        assert!(!already_penalized(Some(&short), (6, 4)));
        assert!(!already_penalized(None, (0, 0)));
        assert!(block_withheld(&short, 10, 7));
        assert!(!block_withheld(&short, 9, 7));
        assert!(!block_withheld(&short, 10, 8));
        assert_eq!(withheld_split(10, &[3, 2]), Some((5, 5)));
        assert_eq!(withheld_split(4, &[3, 2]), None);
        assert_eq!(
            penalty(u32::MAX - 2, 1, &gate),
            Err(SetChangeError::Overflow)
        );
    }

    #[test]
    fn a_key_history_answers_the_key_of_each_round() {
        let start = KeyHistory {
            since_round: 4,
            entries: Vec::new(),
        };
        assert_eq!(start.key_at(3), KeyAt::None);
        assert_eq!(start.key_at(4), KeyAt::Current);
        let once = start.replaced(key(1), 9).unwrap();
        let twice = once.replaced(key(2), 12).unwrap();
        assert_eq!(twice.key_at(4), KeyAt::Replaced(&key(1)));
        assert_eq!(twice.key_at(8), KeyAt::Replaced(&key(1)));
        assert_eq!(twice.key_at(9), KeyAt::Replaced(&key(2)));
        assert_eq!(twice.key_at(11), KeyAt::Replaced(&key(2)));
        assert_eq!(twice.key_at(12), KeyAt::Current);
        assert_eq!(twice.key_at(3), KeyAt::None);
        assert_eq!(start.replaced(key(1), 0), Err(SetChangeError::Overflow));
    }

    /// The book after a block's changes, then reverted, is the book before them.
    #[test]
    fn book_apply_then_revert_is_identity() {
        let p = Params::iceroot();
        let mut book = PenaltyBook::default();
        let mut first = PenaltyDelta::default();
        first.record(address(1), ([1; 32], [2; 32]), penalty(30, 70, &p).unwrap());
        first.set_history(address(5), KeyHistory::default());
        book.apply(first);
        let before = book.clone();
        let mut second = PenaltyDelta::default();
        second.record(
            address(1),
            ([3; 32], [4; 32]),
            penalty(300, 900, &p).unwrap(),
        );
        second.record(
            address(2),
            ([1; 32], [2; 32]),
            penalty(300, 900, &p).unwrap(),
        );
        second.set_history(
            address(5),
            KeyHistory::default().replaced(key(5), 9).unwrap(),
        );
        second.set_history(address(6), KeyHistory::default());
        let undo = book.apply(second);
        assert_ne!(book, before);
        assert_eq!(book.pairs_of(&address(1)).count(), 2);
        assert_eq!(undo.history.get(&address(5)), Some(&Some((0, 0))));
        assert_eq!(undo.history.get(&address(6)), Some(&None));
        assert!(book.fits(&undo));
        book.revert(&undo).unwrap();
        assert_eq!(book, before);
        // Once taken back, the same undo no longer fits: its pairs are not recorded.
        assert!(!book.fits(&undo));
        assert_eq!(book.revert(&undo), Err(crate::TallyError::RevertOutOfOrder));
        assert_eq!(book, before);
        let empty = PenaltyBook::default().apply(PenaltyDelta::default());
        assert!(empty.records().next().is_none() && empty.pairs().is_empty());
        assert!(empty.histories().next().is_none());
    }

    /// A view reads the block's changes first and the book for everything else.
    #[test]
    fn delta_reads_through_to_the_base() {
        let p = Params::iceroot();
        let mut book = PenaltyBook::default();
        let mut parent = PenaltyDelta::default();
        parent.record(address(1), ([1; 32], [2; 32]), penalty(30, 70, &p).unwrap());
        book.apply(parent);
        let mut delta = PenaltyDelta::default();
        let view = book.view(&delta);
        assert_eq!(view.record_of(&address(1)).map(|r| r.last_round), Some(30));
        assert!(view.pair_recorded(&address(1), ([1; 32], [2; 32])));
        assert!(!view.pair_recorded(&address(2), ([1; 32], [2; 32])));
        assert!(!view.accused_in_block(&address(1)));
        delta.record(
            address(1),
            ([5; 32], [6; 32]),
            penalty(400, 900, &p).unwrap(),
        );
        let view = book.view(&delta);
        assert_eq!(view.record_of(&address(1)).map(|r| r.last_round), Some(400));
        assert!(view.pair_recorded(&address(1), ([1; 32], [2; 32])));
        assert!(view.pair_recorded(&address(1), ([5; 32], [6; 32])));
        assert!(view.accused_in_block(&address(1)));
        assert_eq!(delta.accused().collect::<Vec<_>>(), [&address(1)]);
        assert!(view.history_of(&address(1)).is_none());
    }
}
