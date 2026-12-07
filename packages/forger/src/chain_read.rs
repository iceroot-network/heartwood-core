//! What the chain shows of one validator, read from the relay in one pass: the rule that
//! `heartwood forger confirm-record` and a forger started with `--first-start-without-record`
//! share (`docs/finality.md` section 12, "Restart").
//!
//! The pass asks the round, the network state, the validator's latest block (and, when wanted, the
//! block itself) and the finality view, and then the network state again. Every answer must
//! describe the one tip the round names (its height and its id), the relay must report that it is
//! synced, and the tip must not have moved by the last read: otherwise nothing is returned, and the
//! caller waits and asks again.

use std::time::Duration;

use heartwood_crypto::Milestones;
use heartwood_crypto::crypto::slots;
use heartwood_kernel::{RoundScheme, SlotOrigin};
use heartwood_p2p_wire::RouteId;
use heartwood_p2p_wire::internal::{CurrentRound, NetworkState, NetworkStateStatus};
use heartwood_primitives::{Address, hex};
use thiserror::Error;

use crate::errors::RelayError;
use crate::restart::ChainFacts;
use crate::seams::{Deadline, RelayLink};

/// How long each question to the relay may take, for a caller that has no slot to keep to.
pub const ASK_WITHIN: Duration = Duration::from_secs(20);

/// The most height a chain by slot can have at the slot of this host's own clock: a block's slot is
/// strictly above its parent's and the genesis block, at height 1, is in slot 0, so a block at
/// height `h` is in a slot of at least `h - 1` (`docs/finality.md` section 12, "Before every
/// attempt"). The slots are counted with the shortest block time of the milestones, so that a
/// chain whose block time grows is not refused. `None` on a chain that counts its rounds by
/// height: the bound is not stated there.
pub fn height_ceiling(milestones: &Milestones, now_ms: i64, epoch_ms: i64) -> Option<u32> {
    let scheme = RoundScheme::in_force(milestones, 1, SlotOrigin::FRESH_GENESIS);
    let origin = scheme.origin()?;
    let block_time = milestones.all().iter().filter_map(|p| p.block_time).min()?;
    let now = slots::epoch_time(now_ms, epoch_ms);
    let slot = slots::slot_number(now, u64::from(block_time));
    let ceiling = slot
        .saturating_sub(i64::from(origin.slot))
        .saturating_add(1);
    Some(u32::try_from(ceiling.max(0)).unwrap_or(u32::MAX))
}

/// A height the relay states that is above what a chain can have at this host's own slot
/// ([`height_ceiling`]): the relay is wrong or lying, and the forger signs and writes nothing on
/// it.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
#[error(
    "the relay states {what} {value}, which is above {ceiling}, the most a chain can have at this host's own slot"
)]
pub struct AboveClock {
    /// What the relay stated.
    pub what: &'static str,
    /// The height it stated.
    pub value: u32,
    /// The most this host's own clock allows.
    pub ceiling: u32,
}

impl AboveClock {
    /// `value` against `ceiling` (`None`: no bound).
    pub fn check(what: &'static str, value: u32, ceiling: Option<u32>) -> Result<(), AboveClock> {
        match ceiling {
            Some(ceiling) if value > ceiling => Err(AboveClock {
                what,
                value,
                ceiling,
            }),
            _ => Ok(()),
        }
    }
}

/// What a pass read: the facts of the chain and, when it was asked for and the validator has a
/// block, the validator's latest block as the relay serves it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ChainRead {
    /// The validator's latest block, the tip and the expected previously prevoted height.
    pub facts: ChainFacts,
    /// The validator's latest block (its bytes), when asked for and `facts.own_latest` is not 0.
    pub block: Option<Vec<u8>>,
}

/// Why a pass read nothing.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum ReadError {
    /// A call to the relay failed.
    #[error("{0}")]
    Relay(RelayError),
    /// The relay's round names no id for its last block.
    #[error("the relay's round names no id for its last block")]
    NoTipId,
    /// The relay does not report that it is synced.
    #[error("the relay is not synced")]
    NotSynced,
    /// The round and the network state describe different tips.
    #[error("the relay's round and network state describe different tips")]
    DifferentTips,
    /// The finality view is for another tip than the round's.
    #[error("the relay's finality view is for another tip than its round's")]
    ViewForAnotherTip,
    /// The finality fields are lifted for the next block and the relay gives no finality view.
    #[error("the relay gives no finality view, and the finality fields are lifted")]
    NoView,
    /// The tip moved while the pass read it.
    #[error("the relay's tip moved while it was read")]
    TipMoved,
    /// The relay has no block at the height it named as the validator's latest.
    #[error("the relay has no block at height {0}, which it names as the validator's latest")]
    NoBlockAtHeight(u32),
    /// The relay states a tip or a latest block above what this host's own clock allows.
    #[error(transparent)]
    AboveClock(#[from] AboveClock),
}

impl ReadError {
    /// Whether asking again later can succeed without anything else changing: the relay was not in
    /// sync, or its tip was moving.
    pub fn is_waiting(&self) -> bool {
        matches!(
            self,
            ReadError::NotSynced
                | ReadError::DifferentTips
                | ReadError::ViewForAnotherTip
                | ReadError::TipMoved
        )
    }
}

impl From<RelayError> for ReadError {
    fn from(error: RelayError) -> ReadError {
        ReadError::Relay(error)
    }
}

/// [`read_chain_at`] on a chain whose finality fields are not lifted for the next block: a relay
/// that gives no view reads an expected prevoted height of 0.
pub async fn read_chain<L: RelayLink>(
    link: &L,
    validator: &Address,
    with_block: bool,
    ceiling: Option<u32>,
    deadline: impl Fn(RouteId) -> Deadline,
) -> Result<ChainRead, ReadError> {
    read_chain_at(link, validator, with_block, false, ceiling, deadline, None).await
}

/// The facts of the chain about `validator`, read in one pass; with `with_block` the validator's
/// latest block too. Every answer must describe the one tip the round names, the relay must report
/// that it is synced, and the tip must be the same at the end of the pass. `deadline` gives the
/// deadline of each call by its route. `lifted`: the finality fields are lifted for the next
/// block, and a relay that gives no view is not read (`docs/finality.md` section 12: the recorded
/// prevoted height is the current expected one). `ceiling` is [`height_ceiling`]: a tip or a
/// latest block above it is refused ([`ReadError::AboveClock`]) before anything else is asked.
///
/// `reuse` is the round and the network state an attempt of the forger has read already: the pass
/// starts from them and asks neither again, and its last read of the tip is the round
/// ([`tip_unmoved`]), which makes the relay ping no peer, so an attempt reads the network state
/// once. Without it the pass reads both, and reads the network state again at its end.
pub async fn read_chain_at<L: RelayLink>(
    link: &L,
    validator: &Address,
    with_block: bool,
    lifted: bool,
    ceiling: Option<u32>,
    deadline: impl Fn(RouteId) -> Deadline,
    reuse: Option<(&CurrentRound, &NetworkState)>,
) -> Result<ChainRead, ReadError> {
    let round = match reuse {
        Some((round, _)) => round.clone(),
        None => link.get_round().await?,
    };
    let tip = round.last_block.height;
    AboveClock::check("the tip height", tip, ceiling)?;
    let tip_id = tip_id_of(&round).ok_or(ReadError::NoTipId)?;
    let on_tip = |state: &NetworkState| {
        state.node_height == Some(tip)
            && (state.last_block_id.as_deref()).and_then(|id| hex::decode_array::<32>(id).ok())
                == Some(tip_id)
    };
    let state = match reuse {
        Some((_, state)) => state.clone(),
        None => (link.get_network_state(false, deadline(RouteId::GetNetworkState))).await?,
    };
    let synced = matches!(
        state.status,
        NetworkStateStatus::Default | NetworkStateStatus::Test
    );
    if !synced || state.node_height != Some(tip) {
        return Err(ReadError::NotSynced);
    }
    if !on_tip(&state) {
        return Err(ReadError::DifferentTips);
    }
    let own_latest = link
        .get_own_latest(validator, deadline(RouteId::GetOwnLatest))
        .await?;
    AboveClock::check("the validator's latest block height", own_latest, ceiling)?;
    let block = match (with_block, own_latest) {
        (true, height) if height > 0 => Some(
            (link.get_block(height, deadline(RouteId::GetBlocks)).await?)
                .ok_or(ReadError::NoBlockAtHeight(height))?,
        ),
        _ => None,
    };
    // Before the lift a relay that gives no view (it does not serve the route, or has no tally
    // yet) leaves the expected prevoted height at 0, as before the view existed; from the lift it
    // is not read. A view must be of the round's tip.
    let view = match (link)
        .finality_view(&[*validator], deadline(RouteId::GetFinalityView))
        .await
    {
        Ok(view) => Some(view),
        Err(_) if lifted => return Err(ReadError::NoView),
        Err(_) => None,
    };
    if view
        .as_ref()
        .is_some_and(|view| (view.tip_height(), *view.tip_id().as_bytes()) != (tip, tip_id))
    {
        return Err(ReadError::ViewForAnotherTip);
    }
    let unmoved = match reuse {
        Some(_) => tip_unmoved(link, tip, tip_id).await?,
        None => on_tip(&(link.get_network_state(false, deadline(RouteId::GetNetworkState))).await?),
    };
    if !unmoved {
        return Err(ReadError::TipMoved);
    }
    Ok(ChainRead {
        facts: ChainFacts {
            own_latest,
            tip,
            expected_mhp: view.map_or(0, |view| view.expected_max_height_prevoted()),
        },
        block,
    })
}

/// Whether the relay's round still names the tip `tip` with the id `tip_id`: the read that ends a
/// pass over the relay's answers. Unlike the network state, the round costs the relay no ping of
/// its peers.
pub async fn tip_unmoved<L: RelayLink>(
    link: &L,
    tip: u32,
    tip_id: [u8; 32],
) -> Result<bool, RelayError> {
    let round = link.get_round().await?;
    Ok(round.last_block.height == tip && tip_id_of(&round) == Some(tip_id))
}

/// The id of the last block `round` names, when it names one.
pub fn tip_id_of(round: &CurrentRound) -> Option<[u8; 32]> {
    (round.last_block.fields.get("id"))
        .and_then(|id| id.as_str())
        .and_then(|id| hex::decode_array(id).ok())
}

#[cfg(test)]
mod tests;
