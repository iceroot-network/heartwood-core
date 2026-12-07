//! The migration drill: a milestone that activates a one-shot migration of the state and a later
//! header version, rehearsed in this process and over nothing else.
//!
//! No such change has happened on the network yet. When the first one does, the milestone that
//! carries it must work the first time, so the machinery is rehearsed here with a change that exists
//! only for the rehearsal: the test-only milestone key `drill.migration` and the test-only header
//! version 2 (`heartwood-crypto` and `heartwood-state`, feature `migration-drill`). Both are off in
//! every default build and are refused by the release check (`SEAMS`).
//!
//! The drill is a scripted chain of blocks made by the production builders with real signatures,
//! under milestones that (1) activate the migration at the block of height [`MIGRATION_HEIGHT`] and
//! (2) list header version 2 in place of version 1 from height [`VERSION_HEIGHT`]. Two halves:
//!
//! - [`chain`]: the production block processor on a state, block by block. The migration runs once
//!   at its block; a revert across it restores every earlier digest exactly and the blocks apply
//!   again to the same digests; a replay from genesis gives the same digests; a block of the other
//!   header version, made by the same builder, is refused at the height and leaves the state as it
//!   was.
//! - [`node`]: the same chain through the node thread of `heartwood-blockchain` with a store in a
//!   temporary directory: the blocks are queued, committed, removed across the milestone and
//!   queued again; the store is read back and replayed; a node whose milestones list version 1 only
//!   stops at the height of version 2 with the processor's refusal; a node that lists version 2
//!   refuses version 1 above the height.
//!
//! Nothing starts a network or opens a socket: the only files are the stores in the temporary
//! directories. Nothing is altered: no byte, signature or header field is changed to be refused;
//! the blocks of the other version are legal blocks of that version, written by the same builder.

#[allow(missing_docs)]
#[path = "../../../../packages/blockchain/tests/common/mod.rs"]
mod common;

pub mod chain;
pub mod node;

use heartwood_crypto::Milestones;
use heartwood_primitives::{Address, Hrp};

use self::common::{BURN_MINIMUM, SECONDARY, TIERS};

/// The block that runs the migration. It opens a round of [`SEATS`] seats.
pub const MIGRATION_HEIGHT: u32 = 7;
/// The first block of header version 2; it opens a round, and version 1 is not listed from here.
pub const VERSION_HEIGHT: u32 = 13;
/// The last block of the scripted chain.
pub const LAST_HEIGHT: u32 = 19;
/// The seats of a round.
pub const SEATS: u8 = 3;
/// The names registered while the chain is built, and the height of the block each is in.
pub const NAME_BEFORE: (&str, u32) = ("zqc", 3);
/// See [`NAME_BEFORE`]: this one is registered after the migration and the migration leaves it.
pub const NAME_AFTER: (&str, u32) = ("zqd", 8);

/// What a half of the drill found: one line per fact checked, in the order they were checked.
pub type Evidence = Vec<String>;

/// `Ok` when `ok`, else the line that says what failed.
pub(crate) fn check(ok: bool, what: impl FnOnce() -> String) -> Result<(), String> {
    if ok { Ok(()) } else { Err(what()) }
}

/// The milestones of the drill network. The first entry is the one the node tests use. When
/// `drill`, the second starts the migration at [`MIGRATION_HEIGHT`] and the third lists header
/// version 2 instead of version 1 from [`VERSION_HEIGHT`]; without it the network lists version 1
/// throughout and has no migration (a release that knows nothing of the drill).
pub fn milestones(drill: bool) -> Milestones {
    let later = if drill {
        format!(
            r#", {{"height": {MIGRATION_HEIGHT}, "drill.migration": true}},
            {{"height": {VERSION_HEIGHT}, "block.headerVersions": [2]}}"#
        )
    } else {
        String::new()
    };
    let file = format!(
        r#"{{"milestones": [{{"height": 1, "activeValidators": {SEATS}, "blockTime": 8,
        "block.headerVersions": [1], "transaction.formats": [1], "feeBasisPoints": 9000,
        "block.maxTransactions": 150, "block.maxPayload": 4194304,
        "block.maxTransactionBytes": 32768, "validator.revokeDelay": 5,
        "dynamicFees.minFee": "31250000000000", "dynamicFees.witnessAllowance": {{"ml-dsa-65": 3000}},
        "dynamicFees.addonBytes": {{"transfer": 85, "nameRegister": 4000000}}, "names.listVersion": 1,
        "burn.minimumAmount": "{BURN_MINIMUM}",
        "reward.tiers": ["{}", "{}", "{}", "{}", "{}"], "reward.secondary": "{SECONDARY}",
        "voteWeight.supplyThresholdBasisPoints": 500,
        "donations": [{{"address": "{}", "basisPoints": 500}}, {{"address": "{}", "basisPoints": 250}}]}}{later}]}}"#,
        TIERS[0],
        TIERS[1],
        TIERS[2],
        TIERS[3],
        TIERS[4],
        Address::from_bytes([0x60; 32]).to_text(Hrp::Tice),
        Address::from_bytes([0x61; 32]).to_text(Hrp::Tice),
    );
    Milestones::load(&file, Hrp::Tice).expect("the drill milestones")
}

/// Both halves, in order: the lines of evidence of each, or the first thing that failed.
pub fn run_all() -> Result<Evidence, String> {
    let built = chain::build()?;
    let mut lines = chain::check_state_half(&built)?;
    lines.extend(node::check_node_half(&built)?);
    Ok(lines)
}
