//! The round a pending consensus key takes effect from, as the validator routes show it
//! (`docs/spec/api.md` section 4.14, `active_from_round`).
//!
//! On a chain that counts its rounds by height the state stores the round with the key, and the
//! routes show it. On a chain by slot that stored number is computed by the height of the carrying
//! block (`enactment_round`), and a missed slot makes it differ from the round the slots give, so
//! the figure is computed here, when it is read, from the carrying block and the block after it:
//! the key takes effect from the next round (`r + 1`), or from the round after it (`r + 2`) when
//! the carrying block is the last block of its round `r` (`docs/finality.md` section 4: the update
//! of the last block of round `r` takes effect in round `r + 2` whether or not round `r + 1` held a
//! block). The figure is a round number by that rule, as the state stores it; when the round it
//! names holds no block, the key is first used by the first block of the next round that does.
//!
//! The carrying block is the last of its round when its slot is the last slot of the round (any
//! later block lies in a later round), or when the block after it lies in a later round. When the
//! carrying block is the tip and its slot is not the last of its round, a block of the same round
//! may still follow, and the figure is the one for a block that is not the last of its round:
//! `r + 1`. It becomes `r + 2` if the next block opens a later round; the key is then enacted by
//! the first block that opens round `r + 2` or a later round, and until then the routes show
//! `r + 2`.

use heartwood_kernel::{RoundScheme, SlotOrigin};
use heartwood_state::milestone_values::round_of_timestamp;
use heartwood_state::slot_rounds::slot_of;
use heartwood_state::validators::{KeyRecord, ValidatorRecord};

use crate::context::ApiContext;
use crate::errors::ApiError;

/// The round the pending consensus key of `record` takes effect from, when it has one: the round
/// the state stored on a chain by height, the round the slots give on a chain by slot.
pub async fn pending_round(
    context: &ApiContext,
    record: &ValidatorRecord,
) -> Result<Option<u32>, ApiError> {
    match &record.keys.pending_consensus {
        Some((pending, stored)) => active_from_round(context, pending, *stored).await.map(Some),
        None => Ok(None),
    }
}

/// The round of the block at `height`, from its slot.
async fn round_of_block(context: &ApiContext, height: u32) -> Result<u32, ApiError> {
    // A block of the tip's chain that is not there is a view caught between two commits.
    let block = context
        .chain
        .history(height, None)
        .await?
        .ok_or_else(ApiError::unavailable)?
        .0;
    round_of_timestamp(&context.milestones, block.block.timestamp).ok_or_else(ApiError::internal)
}

/// Whether the block at `height`, in the round `round` and with `timestamp`, is the last block of
/// its round, for a chain whose tip is at `tip`; a tip whose slot is not the last of its round is
/// taken as not the last.
async fn is_last_of_round(
    context: &ApiContext,
    height: u32,
    round: u32,
    timestamp: u32,
    tip: u32,
) -> Result<bool, ApiError> {
    // The first instant of the next slot lies in a later round exactly when this slot is the last
    // of its round, and then no later block can be in this round.
    let block_time = context
        .milestones
        .at(1)
        .block_time
        .ok_or_else(ApiError::internal)?;
    let slot = slot_of(timestamp, block_time).map_err(|_| ApiError::internal())?;
    let next_slot_start = slot
        .checked_add(1)
        .and_then(|next| next.checked_mul(u32::from(block_time)));
    if next_slot_start
        .and_then(|start| round_of_timestamp(&context.milestones, start))
        .is_some_and(|later| later > round)
    {
        return Ok(true);
    }
    if height >= tip {
        return Ok(false);
    }
    Ok(round_of_block(context, height.saturating_add(1)).await? > round)
}

/// The round the pending key `pending` takes effect from; `stored` is the round the state stored
/// with it, which is the answer on a chain by height.
async fn active_from_round(
    context: &ApiContext,
    pending: &KeyRecord,
    stored: u32,
) -> Result<u32, ApiError> {
    let tip = context.chain.tip().height;
    let scheme = RoundScheme::in_force(
        &context.milestones,
        tip.saturating_add(1),
        SlotOrigin::FRESH_GENESIS,
    );
    if !matches!(scheme, RoundScheme::BySlot { .. }) {
        return Ok(stored);
    }
    let carrying = context
        .chain
        .history(pending.since, None)
        .await?
        .ok_or_else(ApiError::unavailable)?
        .0;
    let timestamp = carrying.block.timestamp;
    let round =
        round_of_timestamp(&context.milestones, timestamp).ok_or_else(ApiError::internal)?;
    let last = is_last_of_round(context, pending.since, round, timestamp, tip).await?;
    let delay = if last { 2 } else { 1 };
    round.checked_add(delay).ok_or_else(ApiError::internal)
}
