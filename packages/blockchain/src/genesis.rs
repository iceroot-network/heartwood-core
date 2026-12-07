//! The genesis path: the pinned hash, the ceremony id in `previous_block`, and the rules of height
//! 1 with its list of admissible transaction types (`genesis.md`).
//!
//! The block itself is built by `heartwood_crypto::genesis::build`; this module checks a block's
//! bytes against the network's pinned genesis hash and judges it in the order of `genesis.md`
//! ("Which rules of a block apply at height 1"): the bytes decode (the witness is `00 00 00`), the
//! id of the header is the pinned hash, the header matches the table (the ceremony id in
//! `previous_block`), the body checks that are not limits, every transaction in order under the
//! rules of height 1 (the four admissible types and no others, their order, the supply sum, the
//! validator count), and the supply counters balance. No producer, slot, height or signature
//! check applies to the block itself.

use heartwood_crypto::blocks::{Block, BlockId, decode_genesis_block};
use heartwood_database::StoredBlock;
use heartwood_state::State;
use heartwood_state::errors::GenesisError;
use heartwood_state::machine::BlockInput;
use heartwood_transactions::Handlers;
use heartwood_transactions::pool_query::tx_rules;

use crate::commit::stored_block;
use crate::errors::StartError;
use crate::processor::body::{check_body, decode_transactions};
use crate::rules::ChainRules;

/// What a node knows of the genesis block it must hold.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PinnedGenesis {
    /// The genesis hash the network pins (`network.json`, or compiled into a release).
    pub genesis_hash: [u8; 32],
    /// The ceremony id every signature inside the block is bound to.
    pub ceremony_id: [u8; 32],
}

/// The genesis block turned into a state.
#[derive(Debug)]
pub struct Genesis {
    /// The state after the genesis block, with round 1 started.
    pub state: State,
    /// The block's id: the network's genesis hash.
    pub id: BlockId,
    /// The block as the store keeps it.
    pub block: StoredBlock,
}

fn refused(detail: impl Into<String>) -> StartError {
    StartError::Genesis(detail.into())
}

/// Decode `bytes` as a genesis block and check it against the pin: the id of its header is the
/// pinned hash and the header passes the genesis check with the ceremony id. The pin comes before
/// any judgement of the contents.
fn decode_pinned<'a>(
    rules: &impl ChainRules,
    pinned: &PinnedGenesis,
    bytes: &'a [u8],
) -> Result<Block<'a>, StartError> {
    let milestones = rules.milestones();
    let decoded = decode_genesis_block(bytes, |version, height| {
        milestones.at(height).lists_header_version(version)
    })
    .map_err(|error| refused(error.code()))?;
    if *decoded.id.as_bytes() != pinned.genesis_hash {
        return Err(refused(
            "the id of the genesis block's bytes is not the pinned genesis hash",
        ));
    }
    decoded
        .header
        .check_genesis(&pinned.ceremony_id)
        .map_err(|error| refused(error.code()))?;
    Ok(decoded)
}

/// Check only that `bytes` are the pinned block: they decode as a genesis block and the id of
/// their header is the pinned hash. A node runs this at every start; building the state is
/// [`state_from_genesis`].
pub fn check_pin(
    rules: &impl ChainRules,
    pinned: &PinnedGenesis,
    bytes: &[u8],
) -> Result<BlockId, StartError> {
    Ok(decode_pinned(rules, pinned, bytes)?.id)
}

/// Check the genesis block `bytes` against the pinned hash and the ceremony id, apply it with the
/// height-1 rules, and answer the state after it with the block as the store keeps it.
pub fn state_from_genesis(
    rules: &impl ChainRules,
    pinned: &PinnedGenesis,
    bytes: &[u8],
) -> Result<Genesis, StartError> {
    let ctx = rules.genesis_context();
    let decoded = decode_pinned(rules, pinned, bytes)?;
    // Every transaction under the rules of height 1: the first one that does not decode names
    // the refusal, with its position.
    let rules_of_height_one = tx_rules(ctx.params).for_genesis();
    let transactions = decode_transactions(&decoded.transactions, &rules_of_height_one)
        .map_err(|(index, code)| refused(format!("transaction {index}: {code}")))?;
    // The body checks of row 6 that are not limits.
    check_body(&decoded.header, &transactions, None).map_err(|error| refused(error.code()))?;
    let input = BlockInput {
        header: &decoded.header,
        id: decoded.id,
        transactions: &transactions,
    };
    let state = State::from_genesis(&Handlers, &ctx, &input).map_err(|error| match error {
        GenesisError::Refused(refusal) => refused(refusal.code()),
        GenesisError::Transaction { index, error } => refused(format!(
            "transaction {index}: {}",
            error.code().unwrap_or("not judged")
        )),
        GenesisError::State(error) => refused(error.to_string()),
    })?;
    state
        .check()
        .map_err(|error| refused(format!("the state after the genesis block: {error}")))?;
    let block = stored_block(&decoded.header, decoded.id, &decoded.witness, &transactions)?;
    Ok(Genesis {
        state,
        id: decoded.id,
        block,
    })
}
