//! The tally part of a block's undo record (docs/spec/state.md, "The undo record of a block: the
//! tally part"): what reverting one block takes back from the tally, merged from the undo records
//! of the block's operations (the seat changes of its round start, then its header), its bytes
//! with the reader's checks, and the revert in five steps.
//!
//! ```text
//! tally part = u8 form (1) ‖ u32 finalized ‖ u32 expected
//!            ‖ u32 s ‖ s × ([32] leaving account ‖ votes) ‖ s × [32] entering account
//!            ‖ u32 c ‖ c × (u32 height ‖ u8 present [‖ u32 prevotes ‖ u32 precommits])
//!            ‖ [32] producer ‖ votes
//!            ‖ u32 p ‖ p × ([32] account ‖ u32 k ‖ k × (u32 height ‖ u32 mhpf))
//! ```
//!
//! A block whose round start applied a recovery record (`docs/finality.md` section 14.2) writes
//! form 2 instead: `u8 form (2) ‖ tally record ‖` the members of form 1 after its form byte. The
//! tally record is the tally after the parent block, before the re-anchor (one record however many
//! records the round start applied), and the members of form 1 describe the header against the
//! tally after the last re-anchor. Its rules: `s` is 0; the tally record is read with the checks
//! of the chain record's tally part at tip `h - 1`; the form-1 `finalized` and `expected` are
//! equal, at or above the record's finalized height and at most `h - 1`; the finalized height
//! before the block is the record's. A reader accepts form 2 only where the caller allows it (a
//! chain that enforces finality); the revert also refuses it at a block that opened no round.
//! Every other record is byte for byte form 1.

use heartwood_primitives::Address;

use crate::record::{
    Cursor, Malformed, PART_FORM, REANCHOR_FORM, put, put_own, put_votes, read_own, read_votes,
};
use crate::tally::{OwnBlock, Tally, ValidatorVotes, Votes};
use crate::undo::{Applied, Change};
use crate::{Params, TallyError};

/// What reverting one block takes back from the tally.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BlockTallyUndo {
    /// Form 2 only: the tally after the parent block, before the re-anchor of a recovery record.
    reanchored_from: Option<Box<Tally>>,
    finalized: u32,
    expected: u32,
    /// The accounts that left at the round start, ascending, with what the tally held for each.
    leaving: Vec<(Address, ValidatorVotes)>,
    /// The accounts that entered at the round start, ascending.
    entering: Vec<Address>,
    /// Each height whose counts the header changed, ascending, with its counts before.
    counts: Vec<(u32, Option<Votes>)>,
    producer: Address,
    before: ValidatorVotes,
    /// The other validators whose own-block list the header's pruning shortened, ascending, with
    /// the list before.
    pruned: Vec<(Address, Vec<OwnBlock>)>,
}

fn not_above<T: Ord>(list: impl Iterator<Item = T>) -> bool {
    !list.is_sorted_by(|a, b| a < b)
}

fn contains(sorted: &[Address], account: &Address) -> bool {
    sorted.binary_search(account).is_ok()
}

impl BlockTallyUndo {
    /// The part of one block from the undo records of its operations, in the order they were made:
    /// zero or more seat changes, then one header. Refused when the records are not of that shape,
    /// when a seat change moved a scalar, or when an account both left and entered.
    pub fn from_ops(ops: &[Applied]) -> Result<BlockTallyUndo, TallyError> {
        let (head, seats) = ops.split_last().ok_or(TallyError::RevertOutOfOrder)?;
        let Change::Header {
            validator,
            before,
            pruned,
        } = &head.change
        else {
            return Err(TallyError::RevertOutOfOrder);
        };
        let mut leaving = Vec::new();
        let mut entering = Vec::new();
        for op in seats {
            if (op.tip_before, op.finalized, op.expected)
                != (head.tip_before, head.finalized, head.expected)
            {
                return Err(TallyError::RevertOutOfOrder);
            }
            match &op.change {
                Change::Seat {
                    leaving: out,
                    before,
                    entering: inn,
                } => {
                    leaving.push((*out, before.clone()));
                    entering.push(*inn);
                }
                Change::Header { .. } => return Err(TallyError::RevertOutOfOrder),
            }
        }
        leaving.sort_by_key(|a| a.0);
        entering.sort();
        if not_above(entering.iter())
            || not_above(leaving.iter().map(|l| l.0))
            || leaving.iter().any(|(a, _)| contains(&entering, a))
        {
            return Err(TallyError::BadSeatChange);
        }
        if head
            .counts
            .iter()
            .any(|(_, v)| v.is_some_and(|v| v.prevotes == 0))
        {
            return Err(TallyError::RevertOutOfOrder);
        }
        Ok(BlockTallyUndo {
            reanchored_from: None,
            finalized: head.finalized,
            expected: head.expected,
            leaving,
            entering,
            counts: head.counts.clone(),
            producer: *validator,
            before: before.clone(),
            pruned: pruned.clone(),
        })
    }

    /// The part of form 2 of the block at `height` whose round start re-anchored the tally
    /// `parent` (the tally after the parent block) for a recovery record: this part, made by
    /// [`BlockTallyUndo::from_ops`] from the block's operations on the re-anchored tally, with
    /// `parent` kept to be restored. Refused when the part holds a seat change, when `parent`'s
    /// tip is not `height - 1`, or when the heights before the header are not those of a re-anchor
    /// that did not lower the finalized height and is an ancestor of the parent.
    pub fn with_reanchor(self, parent: Tally, height: u32) -> Result<BlockTallyUndo, TallyError> {
        if self.reanchored_from.is_some() || !self.leaving.is_empty() {
            return Err(TallyError::BadSeatChange);
        }
        if !reanchor_fits(&self, &parent, height) {
            return Err(TallyError::AnchorOutOfRange);
        }
        Ok(BlockTallyUndo {
            reanchored_from: Some(Box::new(parent)),
            ..self
        })
    }

    /// Whether the part is of form 2: the block's round start applied a recovery record.
    pub fn is_reanchor(&self) -> bool {
        self.reanchored_from.is_some()
    }

    /// Form 2: the tally after the parent block, before the re-anchor.
    pub fn reanchored_from(&self) -> Option<&Tally> {
        self.reanchored_from.as_deref()
    }

    /// The finalized height before the block: the block advanced the finalized height when the
    /// tally's is above it after the block. At a block of form 2 it is the parent's, not the
    /// re-anchored one.
    pub fn finalized(&self) -> u32 {
        (self.reanchored_from.as_deref()).map_or(self.finalized, Tally::finalized_height)
    }

    /// The bytes of the part.
    pub fn encode(&self, out: &mut Vec<u8>) {
        match &self.reanchored_from {
            None => out.push(PART_FORM),
            Some(parent) => {
                out.push(REANCHOR_FORM);
                out.extend_from_slice(&parent.record());
            }
        }
        put(out, self.finalized);
        put(out, self.expected);
        put(out, crate::record::length(self.leaving.len()));
        for (account, v) in &self.leaving {
            out.extend_from_slice(account.as_bytes());
            put_votes(out, v);
        }
        for account in &self.entering {
            out.extend_from_slice(account.as_bytes());
        }
        put(out, crate::record::length(self.counts.len()));
        for (j, v) in &self.counts {
            put(out, *j);
            match v {
                None => out.push(0),
                Some(v) => {
                    out.push(1);
                    put(out, v.prevotes);
                    put(out, v.precommits);
                }
            }
        }
        out.extend_from_slice(self.producer.as_bytes());
        put_votes(out, &self.before);
        put(out, crate::record::length(self.pruned.len()));
        for (account, list) in &self.pruned {
            out.extend_from_slice(account.as_bytes());
            put_own(out, list);
        }
    }

    /// The part's length in bytes: `73 + 84 s + 36 p + 13 c + 8 K`, less 8 for each height with
    /// `present` 0, for `K` own blocks in all; at form 2 the tally record's length more.
    pub fn encoded_len(&self) -> usize {
        let parent = (self.reanchored_from.as_deref()).map_or(0, |parent| parent.record().len());
        self.form_one_len().saturating_add(parent)
    }

    fn form_one_len(&self) -> usize {
        let own = |list: &[OwnBlock]| list.len().saturating_mul(8);
        let votes = |v: &ValidatorVotes| own(&v.own_blocks).saturating_add(20);
        let leaving = (self.leaving.iter()).fold(0usize, |sum, (_, v)| {
            sum.saturating_add(votes(v)).saturating_add(64)
        });
        let counts = (self.counts.iter()).fold(0usize, |sum, (_, v)| {
            sum.saturating_add(if v.is_some() { 13 } else { 5 })
        });
        let pruned = (self.pruned.iter()).fold(0usize, |sum, (_, list)| {
            sum.saturating_add(own(list)).saturating_add(36)
        });
        // form, finalized, expected, s, c, producer and p: 1 + 4 + 4 + 4 + 4 + 32 + 4.
        53usize
            .saturating_add(leaving)
            .saturating_add(counts)
            .saturating_add(votes(&self.before))
            .saturating_add(pruned)
    }

    /// The part of the record of the block at `height` from its bytes, under `params` (`N` seats
    /// and the reach `W` of the block), with the reader's checks of state.md. Every byte must be
    /// the part's.
    pub fn decode(part: &[u8], height: u32, params: &Params) -> Result<BlockTallyUndo, Malformed> {
        let (undo, rest) = BlockTallyUndo::decode_prefix(part, height, params)?;
        Cursor::new(rest).end()?;
        Ok(undo)
    }

    /// [`BlockTallyUndo::decode`] over a tally part followed by other bytes (the rules part of a
    /// chain that enforces finality): the part and the bytes after it. Form 1 only.
    pub fn decode_prefix<'a>(
        part: &'a [u8],
        height: u32,
        params: &Params,
    ) -> Result<(BlockTallyUndo, &'a [u8]), Malformed> {
        BlockTallyUndo::decode_prefix_in(part, height, params, false, false)
    }

    /// [`BlockTallyUndo::decode_prefix`] that also reads form 2 when `reanchor` allows it (a chain
    /// that enforces finality, the only one a recovery record can be applied on), with the
    /// checks of form 2: the block opened a round (`opened_round`: a record is applied at a round
    /// start only), the tally record read as the chain record's at tip `height - 1`, no seat
    /// change, and the heights before the header those of a re-anchor that did not lower the
    /// finalized height and is an ancestor of the parent. Form 1 reads the same whatever the two
    /// facts are.
    pub fn decode_prefix_in<'a>(
        part: &'a [u8],
        height: u32,
        params: &Params,
        reanchor: bool,
        opened_round: bool,
    ) -> Result<(BlockTallyUndo, &'a [u8]), Malformed> {
        if height < 2 {
            return Err(Malformed("a block above the genesis block has the part"));
        }
        let mut c = Cursor::new(part);
        let reanchored_from = match c.u8()? {
            PART_FORM => None,
            REANCHOR_FORM if reanchor => {
                if !opened_round {
                    return Err(Malformed(
                        "a part of form 2 at a block that opened no round",
                    ));
                }
                let (parent, rest) =
                    Tally::from_record_prefix(params, c.rest(), height.saturating_sub(1))?;
                c = Cursor::new(rest);
                Some(parent)
            }
            _ => return Err(Malformed("an unknown form of the part")),
        };
        let (undo, rest) = BlockTallyUndo::decode_members(c, height, params)?;
        let Some(parent) = reanchored_from else {
            return Ok((undo, rest));
        };
        if !undo.leaving.is_empty() {
            return Err(Malformed("a seat change in a part of form 2"));
        }
        if !reanchor_fits(&undo, &parent, height) {
            return Err(Malformed(
                "the heights before the header are not those of a re-anchor of the record",
            ));
        }
        let undo = BlockTallyUndo {
            reanchored_from: Some(Box::new(parent)),
            ..undo
        };
        Ok((undo, rest))
    }

    /// The members of the part after its form byte (and after the tally record of form 2).
    fn decode_members<'a>(
        mut c: Cursor<'a>,
        height: u32,
        params: &Params,
    ) -> Result<(BlockTallyUndo, &'a [u8]), Malformed> {
        let (n_max, w) = (u32::from(params.seats), params.reach);
        let below = height.saturating_sub(1);
        let lo = below.saturating_sub(w).max(1);
        let mut total = 0u32;
        let (finalized, expected) = (c.u32()?, c.u32()?);
        if finalized >= height || expected >= height {
            return Err(Malformed(
                "a finalized or expected height not below the block's",
            ));
        }
        let own_bounds = (finalized, lo, below);
        let s = c.u32()?;
        if s > n_max {
            return Err(Malformed("more seat changes than seats"));
        }
        let mut leaving = Vec::new();
        for _ in 0..s {
            let account = c.address()?;
            leaving.push((account, read_votes(&mut c, w, own_bounds, &mut total)?));
        }
        let mut entering = Vec::new();
        for _ in 0..s {
            entering.push(c.address()?);
        }
        if not_above(leaving.iter().map(|l| l.0)) || not_above(entering.iter()) {
            return Err(Malformed("accounts are not in strictly ascending order"));
        }
        if leaving.iter().any(|(a, _)| contains(&entering, a)) {
            return Err(Malformed("an account both leaves and enters"));
        }
        let nc = c.u32()?;
        if nc > w.saturating_add(2) {
            return Err(Malformed("more than W + 2 heights"));
        }
        let mut counts: Vec<(u32, Option<Votes>)> = Vec::new();
        for _ in 0..nc {
            let j = c.u32()?;
            let v = match c.u8()? {
                0 => None,
                1 => {
                    let (prevotes, precommits) = (c.u32()?, c.u32()?);
                    if prevotes == 0 {
                        return Err(Malformed("a height present with no prevotes"));
                    }
                    Some(Votes {
                        prevotes,
                        precommits,
                    })
                }
                _ => return Err(Malformed("a presence byte other than 0 or 1")),
            };
            if j <= finalized || j < lo || j > height {
                return Err(Malformed("a height outside the block's window"));
            }
            if counts.last().is_some_and(|(last, _)| *last >= j) {
                return Err(Malformed("heights are not in strictly ascending order"));
            }
            counts.push((j, v));
        }
        let producer = c.address()?;
        if leaving.iter().any(|(a, _)| *a == producer) {
            return Err(Malformed("the producer among the leaving accounts"));
        }
        let before = read_votes(&mut c, w, own_bounds, &mut total)?;
        let p = c.u32()?;
        if p > n_max.saturating_sub(s) || p > n_max.saturating_sub(1) {
            return Err(Malformed(
                "more pruned lists than seats that stayed, less the producer",
            ));
        }
        let mut pruned: Vec<(Address, Vec<OwnBlock>)> = Vec::new();
        for _ in 0..p {
            let account = c.address()?;
            if pruned.last().is_some_and(|(last, _)| *last >= account) {
                return Err(Malformed("accounts are not in strictly ascending order"));
            }
            if account == producer
                || leaving.iter().any(|(a, _)| *a == account)
                || contains(&entering, &account)
            {
                return Err(Malformed(
                    "a pruned list of the producer or of an account that left or entered",
                ));
            }
            pruned.push((account, read_own(&mut c, w, own_bounds, &mut total)?));
        }
        if total > w.saturating_add(1) {
            return Err(Malformed("more than W + 1 own blocks in the part"));
        }
        let undo = BlockTallyUndo {
            reanchored_from: None,
            finalized,
            expected,
            leaving,
            entering,
            counts,
            producer,
            before,
            pruned,
        };
        Ok((undo, c.rest()))
    }

    /// Take the block at `height` back from `tally`, the tally after it, in the five steps of
    /// state.md. Refused, with the tally unchanged, when the tally's tip is not `height` or the
    /// accounts the part names are not seated as the block left them. At form 2 the steps of form
    /// 1 leave the re-anchored tally at tip `height - 1`, whose anchor must be the heights the
    /// part restores, and the tally then becomes the parent's tally the part holds.
    pub fn revert(&self, tally: &mut Tally, height: u32) -> Result<(), TallyError> {
        let Some(parent) = &self.reanchored_from else {
            return self.revert_header(tally, height);
        };
        let mut reanchored = tally.clone();
        self.revert_header(&mut reanchored, height)?;
        if reanchored.anchor != self.finalized || reanchored.params != parent.params {
            return Err(TallyError::RevertOutOfOrder);
        }
        tally.clone_from(parent.as_ref());
        Ok(())
    }

    /// The five steps of form 1.
    fn revert_header(&self, tally: &mut Tally, height: u32) -> Result<(), TallyError> {
        let seated = |a: &Address| tally.validators.contains_key(a);
        if tally.tip != height
            || height == 0
            || !seated(&self.producer)
            || !self.pruned.iter().all(|(a, _)| seated(a))
            || !self.entering.iter().all(seated)
            || self.leaving.iter().any(|(a, _)| seated(a))
        {
            return Err(TallyError::RevertOutOfOrder);
        }
        for (j, v) in &self.counts {
            match v {
                None => tally.counts.remove(j),
                Some(v) => tally.counts.insert(*j, *v),
            };
        }
        for (account, list) in &self.pruned {
            if let Some(v) = tally.validators.get_mut(account) {
                v.own_blocks.clone_from(list);
            }
        }
        tally.validators.insert(self.producer, self.before.clone());
        for account in &self.entering {
            tally.validators.remove(account);
        }
        for (account, v) in &self.leaving {
            tally.validators.insert(*account, v.clone());
        }
        tally.tip = height.saturating_sub(1);
        tally.finalized = self.finalized;
        tally.expected = self.expected;
        Ok(())
    }
}

/// The cross-checks of form 2 against the parent's tally `parent` at the block at `height`:
/// `parent`'s tip is `height - 1`, and the form-1 `finalized` and `expected` are equal (the anchor
/// of the last re-anchor), at or above `parent`'s finalized height (the record was not void) and at
/// most `height - 1` (the anchor is an ancestor of the parent).
fn reanchor_fits(undo: &BlockTallyUndo, parent: &Tally, height: u32) -> bool {
    let below = height.checked_sub(1);
    below == Some(parent.tip)
        && undo.finalized == undo.expected
        && undo.finalized >= parent.finalized
        && below.is_some_and(|below| undo.finalized <= below)
}

/// The largest tally part of a block with `seats` seats and the reach `reach`:
/// `107 + 21 W + 84 N` bytes (state.md, the size bound).
pub fn size_bound(seats: u8, reach: u32) -> u64 {
    let (n, w) = (u64::from(seats), u64::from(reach));
    w.saturating_mul(21)
        .saturating_add(n.saturating_mul(84))
        .saturating_add(107)
}

/// The largest tally part of form 2: [`size_bound`] and the largest tally record,
/// [`crate::record::chain_record_bound`] (`163 + 41 W + 136 N` bytes; 13,849 at 53 seats).
pub fn reanchor_size_bound(seats: u8, reach: u32) -> u64 {
    size_bound(seats, reach).saturating_add(crate::record::chain_record_bound(seats, reach))
}
