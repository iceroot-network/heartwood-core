//! The tally in the bytes of the consensus state (docs/spec/state.md): the tally record, the payload
//! of the finality section of the state digest, and the tally part of the tip's chain record with
//! the reader's checks.
//!
//! ```text
//! tally record = u32 anchor ‖ u32 finalized ‖ u32 expected ‖ u32 tip
//!              ‖ u32 c ‖ c × (u32 height ‖ u32 prevotes ‖ u32 precommits)
//!              ‖ u32 n ‖ n × ([32] account ‖ votes)
//! votes        = u32 max_prevoted ‖ u32 max_precommitted ‖ u32 seat_start ‖ u32 last_own
//!              ‖ u32 k ‖ k × (u32 height ‖ u32 mhpf)
//! ```
//!
//! Integers are little-endian; the heights of the window that hold a count ascend, the validators
//! ascend bytewise by account and each validator's own blocks ascend by height. The tally prunes at
//! once, so the record is written from what it holds.

use std::collections::{BTreeMap, BTreeSet};

use heartwood_crypto::errors::UnexpectedEnd;
use heartwood_crypto::utils::bytes::Reader;
use heartwood_primitives::Address;
use heartwood_primitives::domain::{DomainTag, tagged_hash};

use crate::Params;
use crate::tally::{OwnBlock, Tally, ValidatorVotes, Votes};

/// The form of a tally part (of the chain record and of a block's undo record) this crate writes.
pub const PART_FORM: u8 = 1;

/// The form of the tally part of the undo record of a block whose round start applied a recovery
/// record (`docs/finality.md` section 14.2): the tally record before the re-anchor, then the
/// members of form 1 after its form byte.
pub const REANCHOR_FORM: u8 = 2;

/// A stored tally part that a reader refuses (state.md, the reader's checks).
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
#[error("malformed tally part: {0}")]
pub struct Malformed(pub &'static str);

/// A length as the records write it. No list of the tally holds 2^32 entries.
pub(crate) fn length(n: usize) -> u32 {
    u32::try_from(n).unwrap_or(u32::MAX)
}

pub(crate) fn put(out: &mut Vec<u8>, x: u32) {
    out.extend_from_slice(&x.to_le_bytes());
}

pub(crate) fn put_own(out: &mut Vec<u8>, blocks: &[OwnBlock]) {
    put(out, length(blocks.len()));
    for b in blocks {
        put(out, b.height);
        put(out, b.previously_forged);
    }
}

/// `votes`: the field order of the record, not the struct's.
pub(crate) fn put_votes(out: &mut Vec<u8>, v: &ValidatorVotes) {
    for x in [v.max_prevoted, v.max_precommitted, v.seat_start, v.last_own] {
        put(out, x);
    }
    put_own(out, &v.own_blocks);
}

/// A reader over one part: every read that runs out of bytes is the same malformed part.
pub(crate) struct Cursor<'a>(Reader<'a>);

fn cut<T>(read: Result<T, UnexpectedEnd>) -> Result<T, Malformed> {
    read.map_err(|_| Malformed("the part is cut"))
}

impl<'a> Cursor<'a> {
    pub(crate) fn new(bytes: &'a [u8]) -> Cursor<'a> {
        Cursor(Reader::new(bytes))
    }

    pub(crate) fn u8(&mut self) -> Result<u8, Malformed> {
        cut(self.0.u8())
    }

    pub(crate) fn u32(&mut self) -> Result<u32, Malformed> {
        cut(self.0.u32_le())
    }

    pub(crate) fn address(&mut self) -> Result<Address, Malformed> {
        cut(self.0.array()).map(Address::from_bytes)
    }

    /// The bytes not read yet.
    pub(crate) fn rest(&self) -> &'a [u8] {
        self.0.rest()
    }

    pub(crate) fn end(&self) -> Result<(), Malformed> {
        (self.0.is_empty())
            .then_some(())
            .ok_or(Malformed("bytes left over"))
    }
}

/// The checks of an own-block list read from a part: at most `W + 1` entries, strictly ascending by
/// height, each `MHPF` below its height, each height above `finalized` and in `lo..=hi`. Adds the
/// list's length to `total`.
pub(crate) fn read_own(
    c: &mut Cursor<'_>,
    reach: u32,
    (finalized, lo, hi): (u32, u32, u32),
    total: &mut u32,
) -> Result<Vec<OwnBlock>, Malformed> {
    let k = c.u32()?;
    if k > reach.saturating_add(1) {
        return Err(Malformed("an own-block list longer than W + 1"));
    }
    let mut list: Vec<OwnBlock> = Vec::new();
    for _ in 0..k {
        let b = OwnBlock {
            height: c.u32()?,
            previously_forged: c.u32()?,
        };
        if list.last().is_some_and(|last| last.height >= b.height) {
            return Err(Malformed("own blocks are not in strictly ascending order"));
        }
        if b.previously_forged >= b.height {
            return Err(Malformed(
                "an own block whose previous forged height is not below its height",
            ));
        }
        if b.height <= finalized || b.height < lo || b.height > hi {
            return Err(Malformed("an own block outside the tally"));
        }
        list.push(b);
    }
    *total = total.saturating_add(k);
    Ok(list)
}

/// `votes` read from a part, with the checks of its own-block list.
pub(crate) fn read_votes(
    c: &mut Cursor<'_>,
    reach: u32,
    bounds: (u32, u32, u32),
    total: &mut u32,
) -> Result<ValidatorVotes, Malformed> {
    let max_prevoted = c.u32()?;
    let max_precommitted = c.u32()?;
    let seat_start = c.u32()?;
    let last_own = c.u32()?;
    let own_blocks = read_own(c, reach, bounds, total)?;
    Ok(ValidatorVotes {
        seat_start,
        max_prevoted,
        max_precommitted,
        last_own,
        own_blocks,
    })
}

impl Tally {
    /// The tally record of docs/spec/state.md ("The finality section").
    pub fn record(&self) -> Vec<u8> {
        let mut out = Vec::new();
        for x in [self.anchor, self.finalized, self.expected, self.tip] {
            put(&mut out, x);
        }
        let window: Vec<(u32, u32, u32)> = self.window().collect();
        put(&mut out, length(window.len()));
        for (j, pv, pc) in window {
            for x in [j, pv, pc] {
                put(&mut out, x);
            }
        }
        put(&mut out, length(self.validators.len()));
        for (account, v) in &self.validators {
            out.extend_from_slice(account.as_bytes());
            put_votes(&mut out, v);
        }
        out
    }

    /// The payload of the finality section: `TH("heartwood/finality-tally/v1", tally record)`.
    pub fn section_payload(&self) -> [u8; 32] {
        tagged_hash(DomainTag::FinalityTally, &[&self.record()])
    }

    /// The tally part of the tip's chain record: `u8 form (1) ‖ tally record`.
    pub fn chain_part(&self) -> Vec<u8> {
        let mut out = vec![PART_FORM];
        out.extend_from_slice(&self.record());
        out
    }

    /// The tally of a chain record's tally part `part`, whose record's tip is `tip`, under
    /// `params`, with the reader's checks of state.md ("The chain record of the tip: the tally
    /// part"). The digest of the state the record makes is the caller's check.
    pub fn from_chain_part(params: &Params, part: &[u8], tip: u32) -> Result<Tally, Malformed> {
        let (tally, rest) = Tally::from_chain_part_prefix(params, part, tip)?;
        Cursor::new(rest).end()?;
        Ok(tally)
    }

    /// [`Tally::from_chain_part`] over a tally part followed by other bytes (the rules part of a
    /// chain that enforces finality): the tally and the bytes after its part.
    pub fn from_chain_part_prefix<'a>(
        params: &Params,
        part: &'a [u8],
        tip: u32,
    ) -> Result<(Tally, &'a [u8]), Malformed> {
        let mut c = Cursor::new(part);
        if c.u8()? != PART_FORM {
            return Err(Malformed("an unknown form of the part"));
        }
        Tally::from_record_prefix(params, c.rest(), tip)
    }

    /// The tally of a tally record (no form byte) at the start of `bytes`, whose tip is `tip`,
    /// under `params`, with the reader's checks of the chain record's tally part: the tally and the
    /// bytes after the record. The tally part of a block's undo record of form 2 holds such a
    /// record.
    pub(crate) fn from_record_prefix<'a>(
        params: &Params,
        bytes: &'a [u8],
        tip: u32,
    ) -> Result<(Tally, &'a [u8]), Malformed> {
        params
            .check()
            .map_err(|_| Malformed("the threshold is not the threshold of the seats"))?;
        let (n_max, w) = (u32::from(params.seats), params.reach);
        let mut c = Cursor::new(bytes);
        let (anchor, finalized, expected, tip_read) = (c.u32()?, c.u32()?, c.u32()?, c.u32()?);
        if anchor > finalized || finalized > tip_read || tip_read != tip {
            return Err(Malformed("the anchor, the finalized height and the tip"));
        }
        if expected < anchor || expected > tip {
            return Err(Malformed(
                "the expected prevoted height outside the anchor and the tip",
            ));
        }
        let lo = tip.saturating_sub(w).max(1);
        let mut counts = BTreeMap::new();
        for _ in 0..c.u32()? {
            let (j, prevotes, precommits) = (c.u32()?, c.u32()?, c.u32()?);
            if counts.last_key_value().is_some_and(|(last, _)| *last >= j) {
                return Err(Malformed("heights are not in strictly ascending order"));
            }
            if j < lo || j > tip || j <= finalized {
                return Err(Malformed(
                    "a height outside the window or not above finalized",
                ));
            }
            if (prevotes == 0 && precommits == 0) || prevotes > n_max || precommits > n_max {
                return Err(Malformed("a count of a height"));
            }
            counts.insert(
                j,
                Votes {
                    prevotes,
                    precommits,
                },
            );
        }
        let n = c.u32()?;
        if n > n_max {
            return Err(Malformed("more validators than seats"));
        }
        let mut validators: BTreeMap<Address, ValidatorVotes> = BTreeMap::new();
        let mut own_heights: BTreeSet<u32> = BTreeSet::new();
        let mut total = 0u32;
        for _ in 0..n {
            let account = c.address()?;
            if validators
                .last_key_value()
                .is_some_and(|(last, _)| *last >= account)
            {
                return Err(Malformed("accounts are not in strictly ascending order"));
            }
            let v = read_votes(&mut c, w, (finalized, lo, tip), &mut total)?;
            if v.max_prevoted > tip || v.max_precommitted > tip || v.last_own > tip {
                return Err(Malformed("a vote height above the tip"));
            }
            if v.seat_start <= anchor || v.seat_start > tip.saturating_add(1) {
                return Err(Malformed(
                    "a first voting height outside the anchor and the tip",
                ));
            }
            if v.own_blocks.last().is_some_and(|b| b.height > v.last_own) {
                return Err(Malformed(
                    "an own block above the validator's latest own block",
                ));
            }
            for b in &v.own_blocks {
                if !own_heights.insert(b.height) {
                    return Err(Malformed("an own-block height held by two validators"));
                }
            }
            validators.insert(account, v);
        }
        if total > w.saturating_add(1) {
            return Err(Malformed("more than W + 1 own blocks"));
        }
        let tally = Tally {
            params: *params,
            anchor,
            finalized,
            expected,
            tip,
            counts,
            validators,
        };
        Ok((tally, c.rest()))
    }
}

/// The largest chain-record tally record of `seats` seats and the reach `reach`:
/// `56 + 20 W + 52 N` bytes (state.md), the form byte not included.
pub fn chain_record_bound(seats: u8, reach: u32) -> u64 {
    let (n, w) = (u64::from(seats), u64::from(reach));
    w.saturating_mul(20)
        .saturating_add(n.saturating_mul(52))
        .saturating_add(56)
}
