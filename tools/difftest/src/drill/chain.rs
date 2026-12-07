//! The drill's scripted chain and its state half: the production block processor on a state, block
//! by block (no store, no node thread).
//!
//! The chain: a genesis block of three validators and two funded accounts, then blocks of name
//! registrations, transfers and nothing, each written in the header version the milestones list at
//! its height, signed by the validator whose slot it is. The migration runs in the block of
//! [`MIGRATION_HEIGHT`] and version 2 is listed from [`VERSION_HEIGHT`].
//!
//! The blocks of the other header version (a version 2 block below its height, a version 1 block at
//! and above the height of version 2) are made by the same builder given the other version: legal
//! blocks of that version with a valid signature, from the same state. They are never made by
//! changing the bytes of another block.

use std::sync::Arc;

use heartwood_blockchain::ProcessError;
use heartwood_crypto::blocks::{
    BlockHeader, BlockWitness, BodyEntry, economics_hash, encode_block, header_id, summarise_body,
};
use heartwood_crypto::transactions::Transaction;
use heartwood_crypto::transactions::types::Operation;
use heartwood_primitives::signing::sign;
use heartwood_primitives::{Amount, Name, SigningTag};
use heartwood_state::State;
use heartwood_state::digest::{Csd2, csd2};
use heartwood_state::economics::{EconomicsRules, block_economics};
use heartwood_state::round_state::{RewardRules, reward_for};

use super::common::{LATE, Net, entry};
use super::{
    Evidence, LAST_HEIGHT, MIGRATION_HEIGHT, NAME_AFTER, NAME_BEFORE, SEATS, VERSION_HEIGHT, check,
    milestones,
};

/// The refusal code of a header version that is not listed at the block's height.
pub const UNLISTED: &str = "header_version_unlisted";

/// A legal block of the version that is not the one listed at its height.
#[derive(Clone)]
pub struct OtherVersion {
    /// The height of the block (the state it is built on is at one below).
    pub height: u32,
    /// The header version the builder wrote.
    pub version: u8,
    /// The block's bytes.
    pub bytes: Vec<u8>,
}

/// The scripted chain, built.
pub struct Built {
    /// The network: milestones, keys, genesis block.
    pub net: Arc<Net>,
    /// The blocks of heights 2 to [`LAST_HEIGHT`]: the block of height `h` is `blocks[h - 2]`.
    pub blocks: Vec<Vec<u8>>,
    /// The state after each height: the state at height `h` is `states[h - 1]`.
    pub states: Vec<State>,
    /// The digest (CSD-2) of each state, indexed as `states`.
    pub digests: Vec<Csd2>,
    /// The blocks of the other header version, each from the state below its height.
    pub others: Vec<OtherVersion>,
}

/// The header version the production builder writes at `height`: the newest one the milestones
/// list there.
pub fn version_at(net: &Net, height: u32) -> u8 {
    *net.params(height)
        .header_versions
        .as_ref()
        .and_then(|list| list.last())
        .expect("a listed header version")
}

/// The block of the height after `state`'s tip over `transactions`, in header version `version`,
/// signed by the validator whose slot it is: the builder of `Net::forge` with the version given.
pub fn forge(
    net: &Net,
    state: &State,
    transactions: &[Transaction<Operation>],
    version: u8,
) -> Vec<u8> {
    let tip = *state.tip();
    let height = tip.height + 1;
    let block_time = u64::from(net.block_time());
    let slot = u64::from(tip.timestamp) / block_time + 1;
    let timestamp = u32::try_from(slot * block_time).expect("a timestamp");
    let producer = *state.round().scheduled(slot).expect("a forging order");
    let params = net.params(height);
    let rewards = RewardRules::from_params(params).expect("reward rules");
    let reward = reward_for(state.round(), &producer, &rewards)
        .expect("a reward")
        .units();
    let fees: Vec<Amount> = transactions
        .iter()
        .map(|t| Amount::new(t.unsigned().fee))
        .collect();
    let results = block_economics(
        &EconomicsRules::from_params(params).expect("economics rules"),
        producer,
        Amount::new(reward),
        &fees,
    )
    .expect("economic results");
    let entries: Vec<BodyEntry<'_>> = transactions.iter().map(entry).collect();
    let summary = summarise_body(&entries).expect("a summary");
    let header = BlockHeader {
        version,
        timestamp,
        height,
        previous_block: *tip.id.as_bytes(),
        number_of_transactions: summary.count,
        total_fee: transactions.iter().map(|t| t.unsigned().fee).sum(),
        reward,
        payload_length: summary.payload_length,
        payload_root: summary.payload_root,
        witness_root: summary.witness_root,
        economics_hash: economics_hash(&results.results()).expect("a hash"),
        producer: *producer.as_bytes(),
        max_height_previously_forged: 0,
        max_height_prevoted: 0,
        validator_set_hash: [0; 32],
    };
    let id = header_id(&header).expect("an id");
    let signature = sign(
        &net.validator_of(&producer).consensus,
        &net.chain_scope.message(SigningTag::Block, id.as_bytes()),
    )
    .expect("a signature");
    let bodies: Vec<&[u8]> = transactions.iter().map(Transaction::bytes).collect();
    encode_block(&header, &BlockWitness::Signature(signature), &bodies).expect("a block")
}

/// The transactions of the block of `height`: a name registration at the two scripted heights, a
/// transfer at every fourth height, nothing otherwise.
fn script(net: &Net, state: &State, height: u32) -> Vec<Transaction<Operation>> {
    if height == NAME_BEFORE.1 {
        return vec![net.signed(state, &net.others[0], &|b| {
            b.name_register(NAME_BEFORE.0).expect("a name")
        })];
    }
    if height == NAME_AFTER.1 {
        return vec![net.signed(state, &net.others[1], &|b| {
            b.name_register(NAME_AFTER.0).expect("a name")
        })];
    }
    if height.is_multiple_of(4) {
        let outputs = [(
            net.validators[0].account.address,
            Amount::new(1_000_000 + u128::from(height)),
        )];
        return vec![net.signed(state, &net.others[0], &|b| {
            b.transfer(&outputs).expect("a transfer")
        })];
    }
    Vec::new()
}

fn digest(state: &State) -> Result<Csd2, String> {
    csd2(state).map_err(|error| format!("digest: {error}"))
}

/// Whether a block of the other version is made for the block of `height`.
fn wants_other(height: u32) -> Option<u8> {
    match height {
        2 | 12 => Some(2),
        13 | LAST_HEIGHT => Some(1),
        _ => None,
    }
}

/// Build the chain, each block through the production processor.
pub fn build() -> Result<Built, String> {
    let net = Arc::new(Net::with_milestones(SEATS, 2, milestones(true)));
    let mut state = net.genesis_state();
    let mut states = vec![state.clone()];
    let mut digests = vec![digest(&state)?];
    let mut blocks = Vec::new();
    let mut others = Vec::new();
    for height in 2..=LAST_HEIGHT {
        let transactions = script(&net, &state, height);
        if let Some(version) = wants_other(height) {
            others.push(OtherVersion {
                height,
                version,
                bytes: forge(&net, &state, &transactions, version),
            });
        }
        let bytes = forge(&net, &state, &transactions, version_at(&net, height));
        net.process(&mut state, bytes.clone(), LATE)
            .map_err(|error| {
                format!("height {height}: the processor refuses the block: {error}")
            })?;
        state
            .check()
            .map_err(|error| format!("height {height}: the state is inconsistent: {error}"))?;
        blocks.push(bytes);
        digests.push(digest(&state)?);
        states.push(state.clone());
    }
    // One block above the last: version 1, which is no longer listed.
    let above = LAST_HEIGHT + 1;
    others.push(OtherVersion {
        height: above,
        version: 1,
        bytes: forge(&net, &state, &[], 1),
    });
    Ok(Built {
        net,
        blocks,
        states,
        digests,
        others,
    })
}

/// The `transfer_count` of the record of `text` in `state`, `None` when the name is not registered.
fn count_of(state: &State, text: &str) -> Option<u32> {
    let name = Name::new(text).expect("a name");
    state
        .ledger()
        .names()
        .get(&name)
        .map(|record| record.transfer_count)
}

fn state_at(built: &Built, height: u32) -> &State {
    &built.states[usize::try_from(height - 1).expect("an index")]
}

fn digest_at(built: &Built, height: u32) -> &Csd2 {
    &built.digests[usize::try_from(height - 1).expect("an index")]
}

/// Apply `blocks` (from the block of height `first`) to `state` through the processor and check
/// each digest against the first build.
fn apply_checked(built: &Built, state: &mut State, first: u32, what: &str) -> Result<(), String> {
    for height in first..=LAST_HEIGHT {
        let bytes = built.blocks[usize::try_from(height - 2).expect("an index")].clone();
        built
            .net
            .process(state, bytes, LATE)
            .map_err(|error| format!("{what}: height {height}: {error}"))?;
        let got = digest(state)?;
        check(got == *digest_at(built, height), || {
            format!("{what}: the digest at height {height} differs from the first build")
        })?;
    }
    Ok(())
}

/// The state half of the drill (see the module documentation of [`super`]).
pub fn check_state_half(built: &Built) -> Result<Evidence, String> {
    let mut lines = Vec::new();

    // The versions the builder wrote follow the milestones.
    for height in 2..=LAST_HEIGHT {
        let want = if height < VERSION_HEIGHT { 1 } else { 2 };
        check(version_at(&built.net, height) == want, || {
            format!("the listed version at {height} is not {want}")
        })?;
    }
    lines.push(format!(
        "header versions: 1 listed at heights 2 to {}, 2 listed at heights {VERSION_HEIGHT} to {LAST_HEIGHT}",
        VERSION_HEIGHT - 1
    ));

    // The migration ran once, at its block, on the names that existed then.
    let before = count_of(state_at(built, NAME_BEFORE.1), NAME_BEFORE.0)
        .ok_or("the first name is not registered")?;
    let after = count_of(state_at(built, NAME_AFTER.1), NAME_AFTER.0)
        .ok_or("the second name is not registered")?;
    for height in NAME_BEFORE.1..=LAST_HEIGHT {
        let want = if height < MIGRATION_HEIGHT {
            before
        } else {
            before + 1
        };
        check(
            count_of(state_at(built, height), NAME_BEFORE.0) == Some(want),
            || {
                format!(
                    "the record of {} at height {height} is not at {want}",
                    NAME_BEFORE.0
                )
            },
        )?;
    }
    for height in NAME_AFTER.1..=LAST_HEIGHT {
        check(
            count_of(state_at(built, height), NAME_AFTER.0) == Some(after),
            || format!("the record of {} changed at height {height}", NAME_AFTER.0),
        )?;
    }
    lines.push(format!(
        "migration: {} goes from {before} to {} in the block of height {MIGRATION_HEIGHT} and stays; {} (registered at {}) stays at {after}",
        NAME_BEFORE.0,
        before + 1,
        NAME_AFTER.0,
        NAME_AFTER.1
    ));

    // A replay from genesis gives the same digests at every height.
    let mut replayed = built.net.genesis_state();
    check(digest(&replayed)? == *digest_at(built, 1), || {
        "the genesis digest differs".to_owned()
    })?;
    apply_checked(built, &mut replayed, 2, "replay from genesis")?;
    lines.push(format!(
        "replay from genesis: {} blocks, the digest equals the first build at every height",
        LAST_HEIGHT - 1
    ));

    // A revert across the milestone restores every earlier digest exactly; the blocks apply again
    // to the same digests.
    let floor = MIGRATION_HEIGHT - 1;
    for height in (floor + 1..=LAST_HEIGHT).rev() {
        replayed
            .revert_last_block()
            .map_err(|error| format!("revert of height {height}: {error}"))?;
        replayed
            .check()
            .map_err(|error| format!("after reverting {height}: {error}"))?;
        check(digest(&replayed)? == *digest_at(built, height - 1), || {
            format!(
                "the digest after reverting height {height} is not the one of height {}",
                height - 1
            )
        })?;
    }
    check(count_of(&replayed, NAME_BEFORE.0) == Some(before), || {
        "the record changed by the migration is not back".to_owned()
    })?;
    lines.push(format!(
        "revert across the milestone: {} blocks taken back to height {floor}, the digest equals the first build at each height on the way",
        LAST_HEIGHT - floor
    ));
    apply_checked(
        built,
        &mut replayed,
        floor + 1,
        "apply again after the revert",
    )?;
    lines.push(format!(
        "apply again: blocks {} to {LAST_HEIGHT} reach the same digests",
        floor + 1
    ));

    // The other header version is refused at the height and the state stays as it was.
    for other in &built.others {
        let mut state = state_at(built, other.height - 1).clone();
        let before_digest = digest(&state)?;
        let refused = built.net.process(&mut state, other.bytes.clone(), LATE);
        let code = match &refused {
            Err(error @ ProcessError::Block(_)) => error.code(),
            other_result => {
                return Err(format!(
                    "a version {} block at height {} was not refused as a block fault: {:?}",
                    other.version,
                    other.height,
                    other_result.as_ref().err().map(ToString::to_string)
                ));
            }
        };
        check(code == Some(UNLISTED), || {
            format!(
                "a version {} block at height {} was refused as {code:?}",
                other.version, other.height
            )
        })?;
        check(
            digest(&state)? == before_digest && state.height() == other.height - 1,
            || format!("the refusal at height {} changed the state", other.height),
        )?;
        lines.push(format!(
            "a legal version {} block at height {} is refused ({UNLISTED}) and the state stays at height {}",
            other.version,
            other.height,
            other.height - 1
        ));
    }
    Ok(lines)
}
