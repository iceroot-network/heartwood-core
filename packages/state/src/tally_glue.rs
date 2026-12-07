//! The implied-vote tally inside the state (`docs/spec/state.md`, "The finality section"; the rules
//! are `heartwood-finality`'s).
//!
//! The tally is state of a chain whose milestone values set `finality.fieldsFrom` to `true`. The
//! loader accepts the key only in the first entry and never turns it off, so such a chain sets it
//! for every block. The tally is anchored on the genesis block (anchor 1) with the first round's
//! seated set, whose size must be the seats `N`; the **lift** is the first block above the genesis
//! block (height 2), and from it every block applies to the tally the seat changes its round start
//! made (the accounts that left the seated set and those that entered, the entering ones voting
//! from the block's height), then its header. A chain without the key holds no tally and writes no
//! byte of it anywhere: its digest, its undo records and its chain record are what they were
//! before the finality release.
//!
//! `N` is `activeValidators`, `T` its threshold and the reach `W` is `3 N - 1` (three rounds of
//! heights including the header's own, 158 at 53 seats: `docs/finality.md` section 2).

use std::collections::BTreeSet;

use heartwood_crypto::Milestones;
use heartwood_crypto::Params;
use heartwood_crypto::blocks::{BlockHeader, BlockId};
use heartwood_finality::Applied;
use heartwood_primitives::Address;

pub use heartwood_finality::{BlockTallyUndo, HeaderVotes, Params as FinalityParams, Tally};

use crate::errors::StateError;
use crate::round_state::{RoundState, active_validators_of};

/// The anchor of the tally on a fresh network: the genesis block.
pub const ANCHOR: u32 = 1;

/// The finality parameters of a chain whose block is judged under `params`: `Some` when the values
/// set `finality.fieldsFrom` to `true`.
pub fn finality_of(params: &Params) -> Result<Option<FinalityParams>, StateError> {
    if !params.lifts_finality_fields() {
        return Ok(None);
    }
    Ok(Some(FinalityParams::scaled(active_validators_of(params)?)))
}

/// The finality parameters of the chain of `milestones`: `Some` when its milestone values set
/// `finality.fieldsFrom` to `true` (in the first entry, the only one the loader accepts it in).
pub fn chain_finality(milestones: &Milestones) -> Result<Option<FinalityParams>, StateError> {
    finality_of(milestones.at(1))
}

/// Whether the block at `height` of a chain with the finality parameters `finality` is at or above
/// the lift: its digest holds the finality section and its undo record the tally part.
pub fn lifted(finality: Option<&FinalityParams>, height: u32) -> bool {
    finality.is_some() && height > ANCHOR
}

/// The tally after the genesis block whose milestone values are `params` and whose first round is
/// `round`: `None` on a chain without the key. The seated set must fill the `N` seats.
pub fn anchor(params: &Params, round: &RoundState) -> Result<Option<Tally>, StateError> {
    let Some(finality) = finality_of(params)? else {
        return Ok(None);
    };
    anchor_with(&finality, round).map(Some)
}

/// [`anchor`] with the chain's finality parameters.
pub fn anchor_with(finality: &FinalityParams, round: &RoundState) -> Result<Tally, StateError> {
    if round.seated().len() != usize::from(finality.seats) {
        return Err(StateError::Invariant(
            "the first round's seated set does not fill the seats the tally counts",
        ));
    }
    Tally::anchored(finality, ANCHOR, round.seated())
        .map_err(|_| StateError::Invariant("the tally cannot be anchored on the first round"))
}

/// Apply the block at `header.height` with id `id` to `tally`: the re-anchors of the recovery
/// records its round start applied (`reanchors`: each anchor height with the accounts seated, in
/// order; `docs/finality.md` section 14.2), then the seat changes that leave the tally's members
/// equal to `round`'s seated set, then the header. Answers the block's tally part: form 2, holding
/// the tally after the parent, when a record re-anchored it. A refusal leaves the tally as it was.
pub(crate) fn apply_block(
    tally: &mut Tally,
    round: &RoundState,
    (header, id): (&BlockHeader, BlockId),
    reanchors: &[(u32, Vec<Address>)],
) -> Result<BlockTallyUndo, StateError> {
    let h = header.height;
    // The block runs on a copy that replaces the tally only when the whole block is taken, so a
    // refusal leaves the tally exactly as it was.
    let mut next = tally.clone();
    for (anchor, members) in reanchors {
        next = (next.reanchored(*anchor, members)).map_err(|_| {
            StateError::Invariant("the tally refused a recovery record's re-anchor")
        })?;
    }
    let seated: BTreeSet<&Address> = round.seated().iter().collect();
    let leaving: Vec<Address> = (next.validators())
        .map(|(account, _)| *account)
        .filter(|account| !seated.contains(account))
        .collect();
    let entering: Vec<Address> = (seated.iter())
        .filter(|account| next.validator(account).is_none())
        .map(|account| **account)
        .collect();
    if leaving.len() != entering.len() {
        return Err(StateError::Invariant(
            "the seated set changed its size: the tally replaces seats one for one",
        ));
    }
    let mut ops: Vec<Applied> = Vec::new();
    let refused = |_| StateError::Invariant("the tally refused the block's header");
    for (out, inn) in leaving.iter().zip(&entering) {
        ops.push(next.seat_change(*out, *inn, h).map_err(refused)?);
    }
    let votes = HeaderVotes {
        height: h,
        producer: Address::from_bytes(header.producer),
        max_height_previously_forged: header.max_height_previously_forged,
        max_height_prevoted: header.max_height_prevoted,
        block_id: id,
    };
    ops.push(next.apply(&votes).map_err(refused)?);
    let mut part = BlockTallyUndo::from_ops(&ops).map_err(refused)?;
    if !reanchors.is_empty() {
        part = (part.with_reanchor(tally.clone(), h)).map_err(|_| {
            StateError::Invariant("the block's tally part does not take a re-anchor back")
        })?;
    }
    *tally = next;
    Ok(part)
}

/// Take the block at `height` back from `tally` through its tally part.
pub(crate) fn revert_block(
    tally: &mut Tally,
    part: &BlockTallyUndo,
    height: u32,
) -> Result<(), StateError> {
    part.revert(tally, height)
        .map_err(|_| StateError::Invariant("the tally part does not take the tip's block back"))
}

/// The tally's members are the round's seated set.
pub(crate) fn check_members(tally: &Tally, round: &RoundState) -> Result<(), StateError> {
    let held: BTreeSet<&Address> = tally.validators().map(|(account, _)| account).collect();
    let seated: BTreeSet<&Address> = round.seated().iter().collect();
    if held == seated {
        Ok(())
    } else {
        Err(StateError::Invariant(
            "the tally's validators are not the round's seated set",
        ))
    }
}
