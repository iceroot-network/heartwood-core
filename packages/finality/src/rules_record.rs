//! The rules of enforced finality in the bytes of the consensus state (`docs/spec/state.md`, "The
//! finality-rules section", "The undo record of a block: the rules part" and "The chain record of
//! the tip: the rules part"): the rules record and the payload of the tenth section, the rules part
//! of the tip's chain record and the rules part of a block's undo record, each with its reader's
//! checks, on plain values.
//!
//! ```text
//! rules record     = set-change part ‖ stall part ‖ penalty part ‖ pair part ‖ key-history part
//! set-change part  = u32 sequence ‖ pending
//! pending          = 00 | 01 ‖ u32 election_height ‖ [32] leaving ‖ [32] entering
//! stall part       = u32 last_advance_round ‖ u32 last_advance_height
//! penalty part     = u32 n ‖ n × ([32] accused ‖ u32 jail_end ‖ u32 withheld_until ‖ u32 evidence_height ‖ u32 last_round)
//! pair part        = u32 q ‖ q × ([32] accused ‖ [32] a ‖ [32] b)
//! key-history part = u32 v ‖ v × ([32] account ‖ u32 since_round ‖ u32 k ‖ k × ([32] kid ‖ u32 first ‖ u32 last))
//!
//! chain rules part = u8 form (1) ‖ set-change part ‖ stall part
//! undo rules part  = u8 form (1) ‖ set-change undo ‖ stall undo ‖ penalty undo
//! set-change undo  = 00 | 01 ‖ u32 sequence_before ‖ pending_before
//! stall undo       = 00 | 01 ‖ u32 round_before ‖ u32 height_before
//! penalty undo     = u32 r ‖ r × ([32] accused ‖ (00 | 01 ‖ 4 × u32))
//!                  ‖ u32 q ‖ q × ([32] accused ‖ [32] a ‖ [32] b)
//!                  ‖ u32 g ‖ g × ([32] account ‖ (00 | 01 ‖ u32 since_before ‖ u32 entries_before))
//! ```
//!
//! Integers are little-endian. A key history is written with the key id of each replaced key; the
//! key's bytes are not in the record.
//!
//! A later release may append a part after the last part of each of these records on a chain whose
//! milestone values set that release's key; this release defines none, and its readers refuse
//! bytes after the last part.

use std::collections::{BTreeMap, BTreeSet};

use heartwood_primitives::domain::{DomainTag, tagged_hash};
use heartwood_primitives::{Address, KeyId};

use crate::penalty::{PenaltyBook, PenaltyRecord, PenaltyUndo, RecordedPair, withheld_until_round};
use crate::record::{Cursor, Malformed, PART_FORM, length, put};
use crate::set_change::{Pending, jail_end_round};
use crate::stall::LastAdvance;
use crate::{Params, TallyError};

/// The lowest height a record or a part of the rules names as written by a block: the lift.
const LIFT: u32 = 2;

/// The set change's part of the rules: the set sequence and the change that is pending.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct SetChangePart {
    /// The set sequence: 0 for the genesis set, one more at each effect of a set change.
    pub sequence: u32,
    /// The change recorded by an election check and not yet in effect.
    pub pending: Option<Pending>,
}

/// The key history of one validator as the record holds it: the first round of its current key
/// and each replaced key's id with the first and the last round it was in force, oldest first.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct IdHistory {
    /// The first round of the current key.
    pub since_round: u32,
    /// The replaced keys: key id, first round, last round.
    pub entries: Vec<(KeyId, u32, u32)>,
}

/// The rules record: the state of the rules of enforced finality after a block.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RulesRecord {
    /// The set sequence and the pending change.
    pub set_change: SetChangePart,
    /// The round and the height of the last advance of the finalized height.
    pub stall: LastAdvance,
    /// The last penalty of each validator ever penalized.
    pub penalties: BTreeMap<Address, PenaltyRecord>,
    /// Every recorded pair.
    pub pairs: BTreeSet<RecordedPair>,
    /// The key history of every registered validator.
    pub history: BTreeMap<Address, IdHistory>,
}

/// `00`, or `01` and the value `write` writes.
fn put_opt<T>(out: &mut Vec<u8>, value: Option<T>, write: impl FnOnce(&mut Vec<u8>, T)) {
    out.push(u8::from(value.is_some()));
    if let Some(value) = value {
        write(out, value);
    }
}

fn put_all(out: &mut Vec<u8>, values: &[u32]) {
    values.iter().for_each(|x| put(out, *x));
}

fn put_set_change(out: &mut Vec<u8>, part: SetChangePart) {
    put(out, part.sequence);
    put_opt(out, part.pending, |out, p| {
        put(out, p.election_height);
        out.extend_from_slice(p.leaving.as_bytes());
        out.extend_from_slice(p.entering.as_bytes());
    });
}

fn put_stall(out: &mut Vec<u8>, s: LastAdvance) {
    put_all(out, &[s.round, s.height]);
}

fn put_penalty(out: &mut Vec<u8>, r: PenaltyRecord) {
    put_all(
        out,
        &[
            r.jail_end,
            r.withheld_until,
            r.evidence_height,
            r.last_round,
        ],
    );
}

fn put_pairs<'a>(out: &mut Vec<u8>, n: usize, pairs: impl Iterator<Item = &'a RecordedPair>) {
    put(out, length(n));
    for (accused, a, b) in pairs {
        out.extend_from_slice(accused.as_bytes());
        out.extend_from_slice(a);
        out.extend_from_slice(b);
    }
}

/// `None` for a `00` flag, the value `read` reads after a `01` flag; `what` names the flag.
fn read_opt<'a, T>(
    c: &mut Cursor<'a>,
    what: &'static str,
    read: impl FnOnce(&mut Cursor<'a>) -> Result<T, Malformed>,
) -> Result<Option<T>, Malformed> {
    match c.u8()? {
        0 => Ok(None),
        1 => read(c).map(Some),
        _ => Err(Malformed(what)),
    }
}

/// Refuses `next` unless it is above `last`.
fn after<T: Ord>(last: Option<&T>, next: &T, what: &'static str) -> Result<(), Malformed> {
    match last {
        Some(last) if last >= next => Err(Malformed(what)),
        _ => Ok(()),
    }
}

fn array32(c: &mut Cursor<'_>) -> Result<[u8; 32], Malformed> {
    Ok(*c.address()?.as_bytes())
}

fn read_set_change(c: &mut Cursor<'_>) -> Result<SetChangePart, Malformed> {
    let sequence = c.u32()?;
    let pending = read_opt(c, "a pending flag other than 0 or 1", |c| {
        let (election_height, leaving, entering) = (c.u32()?, c.address()?, c.address()?);
        if election_height < LIFT || leaving == entering {
            return Err(Malformed(
                "a pending change below the lift or of one account",
            ));
        }
        Ok(Pending {
            election_height,
            leaving,
            entering,
        })
    })?;
    Ok(SetChangePart { sequence, pending })
}

fn read_stall(c: &mut Cursor<'_>) -> Result<LastAdvance, Malformed> {
    let (round, height) = (c.u32()?, c.u32()?);
    Ok(LastAdvance { round, height })
}

/// A penalty record with its checks: the bounds of its round under `params` and an evidence height
/// at or above the lift.
fn read_penalty(c: &mut Cursor<'_>, params: &Params) -> Result<PenaltyRecord, Malformed> {
    let (jail_end, withheld_until) = (c.u32()?, c.u32()?);
    let (evidence_height, last_round) = (c.u32()?, c.u32()?);
    if jail_end_round(last_round, params).ok() != Some(jail_end)
        || withheld_until_round(last_round, params).ok() != Some(withheld_until)
        || evidence_height < LIFT
    {
        return Err(Malformed("a penalty not of its round or below the lift"));
    }
    Ok(PenaltyRecord {
        jail_end,
        withheld_until,
        evidence_height,
        last_round,
    })
}

fn read_pairs(c: &mut Cursor<'_>) -> Result<Vec<RecordedPair>, Malformed> {
    let mut pairs: Vec<RecordedPair> = Vec::new();
    for _ in 0..c.u32()? {
        let pair = (c.address()?, array32(c)?, array32(c)?);
        after(
            pairs.last(),
            &pair,
            "pairs are not in strictly ascending order",
        )?;
        if pair.1 == pair.2 {
            return Err(Malformed("a pair of one block id"));
        }
        pairs.push(pair);
    }
    Ok(pairs)
}

/// The checks of a key history: the current key from round 1 on, each replaced key's first round
/// not above its last, and the rounds following on up to the current key.
fn check_history(h: &IdHistory) -> Result<(), Malformed> {
    let start = h.entries.first().map_or(h.since_round, |e| e.1);
    if h.since_round < 1 || start < 1 {
        return Err(Malformed("a key in force before round 1"));
    }
    let mut next = h.entries.iter().map(|e| e.1).skip(1).chain([h.since_round]);
    for (_, first, last) in &h.entries {
        if first > last || last.checked_add(1) != next.next() {
            return Err(Malformed("a key history whose rounds do not follow on"));
        }
    }
    Ok(())
}

impl RulesRecord {
    /// The record of the set change `set_change`, the stall record `stall` and the book `book`: each
    /// replaced key is written with its key id.
    pub fn of(set_change: SetChangePart, stall: LastAdvance, book: &PenaltyBook) -> RulesRecord {
        let id_history = |h: &crate::penalty::KeyHistory| IdHistory {
            since_round: h.since_round,
            entries: (h.entries.iter())
                .map(|e| (e.key.key_id(), e.first, e.last))
                .collect(),
        };
        RulesRecord {
            set_change,
            stall,
            penalties: book.records().map(|(a, r)| (*a, *r)).collect(),
            pairs: book.pairs().copied().collect(),
            history: (book.histories())
                .map(|(a, h)| (*a, id_history(h)))
                .collect(),
        }
    }

    /// The bytes of the record.
    pub fn encode(&self) -> Vec<u8> {
        let mut out = Vec::new();
        put_set_change(&mut out, self.set_change);
        put_stall(&mut out, self.stall);
        put(&mut out, length(self.penalties.len()));
        for (accused, r) in &self.penalties {
            out.extend_from_slice(accused.as_bytes());
            put_penalty(&mut out, *r);
        }
        put_pairs(&mut out, self.pairs.len(), self.pairs.iter());
        put(&mut out, length(self.history.len()));
        for (account, h) in &self.history {
            out.extend_from_slice(account.as_bytes());
            put_all(&mut out, &[h.since_round, length(h.entries.len())]);
            for (kid, first, last) in &h.entries {
                out.extend_from_slice(&kid.0);
                put_all(&mut out, &[*first, *last]);
            }
        }
        out
    }

    /// The payload of the finality-rules section: `TH("heartwood/finality-rules/v1", record)`.
    pub fn payload(&self) -> [u8; 32] {
        tagged_hash(DomainTag::FinalityRules, &[&self.encode()])
    }

    /// The record from its bytes, with the reader's checks of state.md under `params` (`C`, `J`
    /// and `R` of the first milestone entry). The checks across the state are the caller's.
    pub fn decode(bytes: &[u8], params: &Params) -> Result<RulesRecord, Malformed> {
        let mut c = Cursor::new(bytes);
        let (set_change, stall) = (read_set_change(&mut c)?, read_stall(&mut c)?);
        if stall.height < 1 {
            return Err(Malformed("a last advance height below 1"));
        }
        let mut penalties = BTreeMap::new();
        for _ in 0..c.u32()? {
            let accused = c.address()?;
            after(
                penalties.keys().next_back(),
                &accused,
                "accused accounts out of order",
            )?;
            penalties.insert(accused, read_penalty(&mut c, params)?);
        }
        let pairs: BTreeSet<RecordedPair> = read_pairs(&mut c)?.into_iter().collect();
        let accused: BTreeSet<&Address> = pairs.iter().map(|p| &p.0).collect();
        if !accused.into_iter().eq(penalties.keys()) {
            return Err(Malformed(
                "a pair without its record, or a record without a pair",
            ));
        }
        let mut history = BTreeMap::new();
        for _ in 0..c.u32()? {
            let account = c.address()?;
            after(
                history.keys().next_back(),
                &account,
                "history accounts out of order",
            )?;
            let since_round = c.u32()?;
            let mut entries = Vec::new();
            for _ in 0..c.u32()? {
                entries.push((KeyId(array32(&mut c)?), c.u32()?, c.u32()?));
            }
            let h = IdHistory {
                since_round,
                entries,
            };
            check_history(&h)?;
            history.insert(account, h);
        }
        c.end()?;
        Ok(RulesRecord {
            set_change,
            stall,
            penalties,
            pairs,
            history,
        })
    }
}

/// The rules part of the chain record of a tip: `u8 form (1) ‖ set-change part ‖ stall part`, 14 or
/// 82 bytes.
pub fn encode_chain_part(set_change: &SetChangePart, stall: LastAdvance) -> Vec<u8> {
    let mut out = vec![PART_FORM];
    put_set_change(&mut out, *set_change);
    put_stall(&mut out, stall);
    out
}

/// The rules part of the chain record of the tip `tip` from its bytes, with the reader's checks of
/// state.md; every byte must be the part's. The checks against the other records are the caller's.
pub fn decode_chain_part(part: &[u8], tip: u32) -> Result<(SetChangePart, LastAdvance), Malformed> {
    let mut c = Cursor::new(part);
    if c.u8()? != PART_FORM {
        return Err(Malformed("an unknown form of the part"));
    }
    let (set_change, stall) = (read_set_change(&mut c)?, read_stall(&mut c)?);
    if set_change.pending.is_some_and(|p| p.election_height > tip)
        || stall.height < 1
        || stall.height > tip
    {
        return Err(Malformed(
            "an election or last advance height above the tip, or 0",
        ));
    }
    c.end()?;
    Ok((set_change, stall))
}

/// The rules part of a block's undo record: what reverting the block takes back from the rules.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct RulesUndoPart {
    /// The set sequence and the pending change before the block, when the block changed either.
    pub set_change: Option<SetChangePart>,
    /// The stall record before the block, when the block changed it.
    pub stall: Option<LastAdvance>,
    /// The book's before-image.
    pub penalties: PenaltyUndo,
}

/// The block a rules part is taken back from: its height, its round, whether it opened a round and
/// whether it is a recovery block (`docs/finality.md` section 14.2, whose round start may move the
/// set sequence by more than one).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RevertedBlock {
    /// The block's height.
    pub height: u32,
    /// The block's round.
    pub round: u32,
    /// Whether the block opened a round.
    pub opened_round: bool,
    /// Whether the block is a recovery block.
    pub recovery: bool,
}

impl RulesUndoPart {
    /// The bytes of the part.
    pub fn encode(&self, out: &mut Vec<u8>) {
        out.push(PART_FORM);
        put_opt(out, self.set_change, put_set_change);
        put_opt(out, self.stall, put_stall);
        let p = &self.penalties;
        put(out, length(p.records.len()));
        for (accused, before) in &p.records {
            out.extend_from_slice(accused.as_bytes());
            put_opt(out, *before, put_penalty);
        }
        put_pairs(out, p.pairs.len(), p.pairs.iter());
        put(out, length(p.history.len()));
        for (account, before) in &p.history {
            out.extend_from_slice(account.as_bytes());
            put_opt(out, *before, |out, (since, n)| put_all(out, &[since, n]));
        }
    }

    /// The part of the undo record of the block at `height` from its bytes, with the reader's checks
    /// of state.md under `params`; every byte must be the part's.
    pub fn decode(part: &[u8], height: u32, params: &Params) -> Result<RulesUndoPart, Malformed> {
        let mut c = Cursor::new(part);
        if height < LIFT || c.u8()? != PART_FORM {
            return Err(Malformed(
                "an unknown form of the part, or a block below the lift",
            ));
        }
        let set_change = read_opt(
            &mut c,
            "a set-change flag other than 0 or 1",
            read_set_change,
        )?;
        let stall = read_opt(&mut c, "a stall flag other than 0 or 1", read_stall)?;
        if stall.is_some_and(|s| s.height < 1 || s.height >= height) {
            return Err(Malformed(
                "a last advance height before the block not below it",
            ));
        }
        let mut penalties = PenaltyUndo::default();
        for _ in 0..c.u32()? {
            let accused = c.address()?;
            after(
                penalties.records.keys().next_back(),
                &accused,
                "accused accounts out of order",
            )?;
            let before = read_opt(&mut c, "a record flag other than 0 or 1", |c| {
                read_penalty(c, params)
            })?;
            penalties.records.insert(accused, before);
        }
        penalties.pairs = read_pairs(&mut c)?;
        for _ in 0..c.u32()? {
            let account = c.address()?;
            after(
                penalties.history.keys().next_back(),
                &account,
                "history accounts out of order",
            )?;
            let before = read_opt(&mut c, "a history flag other than 0 or 1", |c| {
                Ok((c.u32()?, c.u32()?))
            })?;
            if before.is_some_and(|(since, _)| since < 1) {
                return Err(Malformed("a key in force before round 1"));
            }
            penalties.history.insert(account, before);
        }
        c.end()?;
        Ok(RulesUndoPart {
            set_change,
            stall,
            penalties,
        })
    }

    /// The checks the revert makes before anything changes (state.md, the revert of the rules part),
    /// on the rules after the block (its set sequence `sequence`, its stall record `stall` and its
    /// book `book`). A set-change undo of a recovery block may move the sequence by any step.
    pub fn check_revert(
        &self,
        (sequence, stall, book): (u32, LastAdvance, &PenaltyBook),
        block: &RevertedBlock,
    ) -> Result<(), TallyError> {
        let set_change_fits = self.set_change.is_none_or(|before| {
            let step = sequence.checked_sub(before.sequence);
            block.recovery || (block.opened_round && matches!(step, Some(0 | 1)))
        });
        let own = LastAdvance {
            round: block.round,
            height: block.height,
        };
        let stall_fits = match self.stall {
            Some(before) => stall == own && before.height < block.height,
            None => stall.height < block.height,
        };
        if set_change_fits && stall_fits && book.fits(&self.penalties) {
            Ok(())
        } else {
            Err(TallyError::RevertOutOfOrder)
        }
    }
}

/// The largest rules part of a block that wrote `records` penalty records, recorded `pairs` pairs
/// and changed `histories` key histories: `1 + 74 + 9 + 12 + 49 r + 96 q + 41 g` bytes (state.md).
pub fn undo_part_bound(records: u32, pairs: u32, histories: u32) -> u64 {
    let (r, q, g) = (u64::from(records), u64::from(pairs), u64::from(histories));
    96u64
        .saturating_add(r.saturating_mul(49))
        .saturating_add(q.saturating_mul(96))
        .saturating_add(g.saturating_mul(41))
}

#[cfg(test)]
#[allow(clippy::arithmetic_side_effects, clippy::indexing_slicing)]
mod tests {
    use proptest::prelude::*;

    use super::*;
    use crate::penalty::{KeyHistory, PenaltyDelta, penalty};

    fn cases(default: u32) -> u32 {
        std::env::var("PROPTEST_CASES")
            .ok()
            .and_then(|v| v.parse().ok())
            .unwrap_or(default)
    }

    fn address(i: u32) -> Address {
        let mut bytes = [0u8; 32];
        bytes[28..].copy_from_slice(&i.to_be_bytes());
        Address::from_bytes(bytes)
    }

    fn params() -> Params {
        Params {
            election_check_rounds: 3,
            jail_election_checks: 2,
            withheld_rounds: 5,
            ..Params::iceroot()
        }
    }

    /// A legal plain record: the penalties are those of their round, every record has a pair and
    /// every pair a record, and every history follows on.
    fn record() -> impl Strategy<Value = RulesRecord> {
        let pending = prop::option::of((2u32..1000, 1u32..20, 20u32..40));
        let penalties = prop::collection::btree_map(1u32..30, (1u32..500, 2u32..900), 0..6);
        let pairs = prop::collection::vec((any::<[u8; 32]>(), any::<[u8; 32]>()), 1..4);
        let history = prop::collection::btree_map(
            1u32..60,
            (
                1u32..40,
                prop::collection::vec((any::<[u8; 32]>(), 0u32..9), 0..4),
            ),
            0..8,
        );
        (
            any::<u32>(),
            pending,
            (any::<u32>(), 1u32..u32::MAX),
            penalties,
            pairs,
            history,
        )
            .prop_map(|(sequence, pending, stall, penalties, pairs, history)| {
                let p = params();
                let pending = pending.map(|(e, l, n)| Pending {
                    election_height: e,
                    leaving: address(l),
                    entering: address(n),
                });
                let mut record = RulesRecord {
                    set_change: SetChangePart { sequence, pending },
                    stall: LastAdvance {
                        round: stall.0,
                        height: stall.1,
                    },
                    penalties: BTreeMap::new(),
                    pairs: BTreeSet::new(),
                    history: BTreeMap::new(),
                };
                for (i, (accused, (round, height))) in penalties.into_iter().enumerate() {
                    let a = address(accused);
                    record
                        .penalties
                        .insert(a, penalty(round, height, &p).unwrap());
                    for (x, y) in pairs.iter().skip(i % pairs.len()) {
                        let mut y = *y;
                        y[0] = x[0].wrapping_add(1);
                        record.pairs.insert((a, *x, y));
                    }
                }
                for (account, (first, gaps)) in history {
                    let mut round = first;
                    let mut entries = Vec::new();
                    for (kid, gap) in gaps {
                        entries.push((KeyId(kid), round, round + gap));
                        round += gap + 1;
                    }
                    let h = IdHistory {
                        since_round: round,
                        entries,
                    };
                    record.history.insert(address(account), h);
                }
                record
            })
    }

    proptest! {
        #![proptest_config(ProptestConfig::with_cases(cases(10_000)))]

        /// A legal record, its chain part and the undo part of a block that wrote every one of its
        /// records and pairs read back to themselves.
        #[test]
        fn legal_records_and_parts_read_back(r in record(), tip_above in 0u32..5) {
            let p = params();
            prop_assert_eq!(RulesRecord::decode(&r.encode(), &p), Ok(r.clone()));
            let tip = r.stall.height.max(r.set_change.pending.map_or(1, |p| p.election_height))
                .saturating_add(tip_above);
            let chain = encode_chain_part(&r.set_change, r.stall);
            prop_assert_eq!(decode_chain_part(&chain, tip), Ok((r.set_change, r.stall)));
            let height = r.stall.height.saturating_add(1).max(2);
            let part = RulesUndoPart {
                set_change: Some(r.set_change),
                stall: (r.stall.height < height).then_some(r.stall),
                penalties: PenaltyUndo {
                    records: r.penalties.iter().map(|(a, x)| (*a, Some(*x))).collect(),
                    pairs: r.pairs.iter().copied().collect(),
                    history: (r.history.iter())
                        .map(|(a, h)| (*a, Some((h.since_round, u32::try_from(h.entries.len()).unwrap()))))
                        .collect(),
                },
            };
            let mut bytes = Vec::new();
            part.encode(&mut bytes);
            let n = |len: usize| u32::try_from(len).unwrap();
            let (n, q, g) = (n(r.penalties.len()), n(r.pairs.len()), n(r.history.len()));
            prop_assert!(bytes.len() as u64 <= undo_part_bound(n, q, g));
            prop_assert_eq!(RulesUndoPart::decode(&bytes, height, &p), Ok(part));
        }
    }

    /// The checks the revert makes, on plain values: the stall record the block set, the set change
    /// only of a block that opened a round with a step of 0 or 1 (any step at a recovery block), and
    /// a book that holds what the part lists.
    #[test]
    fn the_revert_checks_the_part_against_the_rules_after_the_block() {
        let p = params();
        let mut book = PenaltyBook::default();
        let mut delta = PenaltyDelta::default();
        delta.record(address(4), ([1; 32], [2; 32]), penalty(6, 9, &p).unwrap());
        delta.set_history(
            address(5),
            KeyHistory {
                since_round: 6,
                entries: Vec::new(),
            },
        );
        let undo = book.apply(delta);
        let block = RevertedBlock {
            height: 9,
            round: 6,
            opened_round: true,
            recovery: false,
        };
        let at = LastAdvance {
            round: 6,
            height: 9,
        };
        let part = RulesUndoPart {
            set_change: Some(SetChangePart {
                sequence: 3,
                pending: None,
            }),
            stall: Some(LastAdvance {
                round: 5,
                height: 7,
            }),
            penalties: undo.clone(),
        };
        assert_eq!(part.check_revert((4, at, &book), &block), Ok(()));
        assert_eq!(part.check_revert((3, at, &book), &block), Ok(()));
        let refused = Err(TallyError::RevertOutOfOrder);
        assert_eq!(part.check_revert((5, at, &book), &block), refused);
        assert_eq!(part.check_revert((2, at, &book), &block), refused);
        let quiet = RevertedBlock {
            opened_round: false,
            ..block
        };
        assert_eq!(part.check_revert((4, at, &book), &quiet), refused);
        let recovery = RevertedBlock {
            recovery: true,
            ..block
        };
        assert_eq!(part.check_revert((9, at, &book), &recovery), Ok(()));
        let older = LastAdvance {
            round: 5,
            height: 7,
        };
        assert_eq!(part.check_revert((4, older, &book), &block), refused);
        let unchanged = RulesUndoPart {
            stall: None,
            ..part.clone()
        };
        assert_eq!(unchanged.check_revert((4, older, &book), &block), Ok(()));
        assert_eq!(unchanged.check_revert((4, at, &book), &block), refused);
        assert_eq!(
            part.check_revert((4, at, &PenaltyBook::default()), &block),
            refused
        );
    }

    /// A key history read from a record follows on: the entries' rounds are contiguous and end
    /// before the current key's first round.
    #[test]
    fn a_key_history_follows_on() {
        let h = |since, entries: Vec<(u32, u32)>| IdHistory {
            since_round: since,
            entries: entries
                .into_iter()
                .map(|(f, l)| (KeyId([7; 32]), f, l))
                .collect(),
        };
        assert_eq!(check_history(&h(1, vec![])), Ok(()));
        assert_eq!(check_history(&h(5, vec![(1, 2), (3, 4)])), Ok(()));
        assert!(check_history(&h(0, vec![])).is_err());
        assert!(check_history(&h(5, vec![(1, 2), (4, 4)])).is_err());
        assert!(check_history(&h(6, vec![(1, 2), (3, 4)])).is_err());
        assert!(check_history(&h(5, vec![(0, 4)])).is_err());
        assert!(check_history(&h(5, vec![(3, 2), (3, 4)])).is_err());
    }
}
