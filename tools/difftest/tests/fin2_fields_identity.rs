//! A chain whose milestone file does not set `finality.fieldsFrom` is judged exactly as before the
//! finality fields could be lifted.
//!
//! Each stored chain of `vectors/id` (rounds by height) and the stored chain of `vectors/fin`
//! (rounds by slot from height 1), none of which sets the finality fields key, is replayed through
//! the node's block processor. Every block must be accepted, and a running SHA-256 over the milestone
//! entries' fingerprints, the genesis block's id, and each block's id and state digest (CSD-2,
//! after the block) must equal the value written below, which the processor of the integration
//! line gave before the lift was added. A difference in any id, digest or fingerprint changes the
//! value. The blocks are the stored ones, with the signatures their maker gave them; nothing here
//! makes or changes a byte.

use heartwood_blockchain::{
    BlockProcess, BlockProcessor, IncomingBlock, ProcessContext, state_from_genesis,
};
use heartwood_crypto::Milestones;
use heartwood_difftest::id_vectors;
use heartwood_difftest::subjects::api_v2::fin_dir;
use heartwood_difftest::subjects::api_v2_served::StoredChain;
use heartwood_primitives::{Hrp, hex};
use heartwood_state::digest::csd2;
use sha2::{Digest, Sha256};
use std::path::Path;

/// A clock past every slot of the stored chains.
const LATE: u32 = u32::MAX;

/// The running hash of each stored chain by height, as the processor gave it before the lift was
/// added.
const PINNED: [(&str, &str); 4] = [
    (
        "devnet-53",
        "c9a76d5851f6eac59b1c0031c79beaf3169532da66855be4a259fe009d9c1966",
    ),
    (
        "donations",
        "e185d7a32e4bdd421f8117d11684afaa780c7a30819005fe80a08540eb73a2d8",
    ),
    (
        "gaps",
        "c301f5289fe03ac31efc330fc9bfceb9ad8994eb10b984f2bdf12af5342c3a7e",
    ),
    (
        "tour",
        "b028c4a70ccb4a8409e35e1d1ee87d5a210b4389cd76d0f472c2bc3737d0c52c",
    ),
];

/// The running hash of the stored chain by slot, as the processor gave it before the lift was
/// added.
const PINNED_BY_SLOT: (&str, &str) = (
    "slots",
    "21e9be848b1f3cb06130d3896104bb82837552b05c37a66b78d118460a97de88",
);

/// The running hash of the stored chain `name` in `dir` replayed through the processor, and its
/// block count.
fn replay(dir: &Path, name: &str) -> (String, usize) {
    let chain = StoredChain::read(dir, name).expect("the stored chain");
    assert!(
        !chain.milestone_text.contains("finality.fieldsFrom"),
        "{name}: the stored chain sets no finality fields key"
    );
    let mut hash = Sha256::new();
    let milestones = Milestones::load(&chain.milestone_text, Hrp::Tice).expect("the milestones");
    for entry in milestones.entries() {
        hash.update(entry.fingerprint);
    }
    let genesis = state_from_genesis(&chain.rules, &chain.pinned, &chain.genesis_bytes)
        .unwrap_or_else(|error| panic!("{name}: the genesis block: {error:?}"));
    hash.update(genesis.id.as_bytes());
    let mut state = genesis.state;
    for (at, bytes) in chain.blocks.iter().enumerate() {
        let height = state.height() + 1;
        let processed = BlockProcessor
            .process(
                &mut state,
                &ProcessContext::new(&chain.rules, height, LATE),
                &IncomingBlock {
                    bytes: bytes.clone(),
                },
            )
            .unwrap_or_else(|error| panic!("{name}: block {height} (entry {at}): {error}"));
        hash.update(processed.id.as_bytes());
        hash.update(csd2(&state).expect("a digest").height_digest);
    }
    (hex::encode(&hash.finalize()), chain.blocks.len())
}

#[test]
fn a_chain_without_the_finality_fields_key_is_processed_as_before() {
    let replayed: Vec<(&str, String)> = PINNED
        .iter()
        .map(|(name, _)| {
            let (hash, blocks) = replay(&id_vectors::default_dir(), name);
            assert!(blocks > 0, "{name}: a chain with blocks");
            (*name, hash)
        })
        .collect();
    let pinned: Vec<(&str, String)> = PINNED
        .iter()
        .map(|(name, hash)| (*name, (*hash).to_owned()))
        .collect();
    assert_eq!(replayed, pinned, "the processor's ids or digests moved");
}

#[test]
fn a_chain_by_slot_without_the_finality_fields_key_is_processed_as_before() {
    let (name, pinned) = PINNED_BY_SLOT;
    let chain = StoredChain::read(&fin_dir(), name).expect("the stored chain");
    assert!(
        chain.milestone_text.contains("finality.roundsBySlot"),
        "{name}: the stored chain counts its rounds by slot"
    );
    let (hash, blocks) = replay(&fin_dir(), name);
    assert!(blocks > 0, "{name}: a chain with blocks");
    assert_eq!(hash, pinned, "{name}: the processor's ids or digests moved");
}
