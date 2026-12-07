//! The stored forms of a chain that lifts the finality fields WITHOUT the enforcement key are pinned.
//!
//! The stored chain `tests/fixtures/lifted` (rounds by slot, `finality.fieldsFrom` in the first
//! milestone entry and no `finality.rulesFrom`; 53 seats, validators down, a silent stretch, votes
//! that move the ranking, consensus-key updates; made once by `difftest fin-lockstep write` from
//! `chains/lifted.json`) is replayed through the node's block processor. A running SHA-256 takes the
//! genesis block's id and its state records, then for every block its id, the state digest after it
//! (the height digest and the running chain digest of CSD-2), the stored undo record of the block and
//! every record of the state as a store keeps them (accounts, validators, key index, names, supply,
//! round and the tip's chain record). The value must equal the one written below, which the
//! integration line gave before the finality-rules section joined the state: a chain without the
//! enforcement key keeps every one of these bytes.
//!
//! Every undo record also reads back with the reader of a lifted chain (with and without its block's
//! round), the state imported from the records after every block has the digest of the running
//! state, and the last blocks are taken back through their stored undo records with the digests of
//! the forward run. The blocks are the stored ones, with the signatures their maker gave them;
//! nothing here makes or changes a byte.

use heartwood_blockchain::{
    BlockProcess, BlockProcessor, IncomingBlock, ProcessContext, state_from_genesis,
};
use heartwood_crypto::Milestones;
use heartwood_difftest::subjects::api_v2_served::StoredChain;
use heartwood_primitives::{Hrp, hex};
use heartwood_state::digest::{ChainDigest, csd2};
use heartwood_state::persist::StoreForms;
use heartwood_state::persist::{
    StateRecords, decode_block_undo, decode_block_undo_at, encode_block_undo, export_records,
    import_records,
};
use heartwood_state::tally_glue::chain_finality;
use sha2::{Digest, Sha256};
use std::path::{Path, PathBuf};

/// A clock past every slot of the stored chain.
const LATE: u32 = u32::MAX;

/// The name of the stored chain.
const NAME: &str = "lifted";

/// The running hash of the stored forms of the lifted chain, as the integration line gave it before
/// the finality-rules section joined the state.
const PINNED: &str = "eb454de0c603500a3027066fcac624c00f164907aa2f2ae6811095273b3676a7";

/// How many of the last blocks are taken back through their stored undo records.
const REVERTED: usize = 60;

fn fixture() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/lifted")
}

fn put_records(hash: &mut Sha256, records: &StateRecords) {
    let mut put = |key: &[u8], bytes: &[u8]| {
        hash.update((key.len() as u64).to_le_bytes());
        hash.update(key);
        hash.update((bytes.len() as u64).to_le_bytes());
        hash.update(bytes);
    };
    for (key, bytes) in &records.accounts {
        put(key.as_bytes(), bytes);
    }
    for (key, bytes) in &records.validators {
        put(key.as_bytes(), bytes);
    }
    for (key, bytes) in &records.key_index {
        put(&key.0, bytes);
    }
    for (key, bytes) in &records.names {
        put(key, bytes);
    }
    put(b"supply", &records.supply);
    put(b"round", &records.round);
    put(b"chain", &records.chain);
}

#[test]
fn the_stored_forms_of_a_lifted_chain_without_the_enforcement_key_are_pinned() {
    let chain = StoredChain::read(&fixture(), NAME).expect("the stored chain");
    assert!(
        chain
            .milestone_text
            .contains("\"finality.fieldsFrom\":true"),
        "the stored chain lifts the finality fields"
    );
    assert!(
        !chain.milestone_text.contains("finality.rulesFrom"),
        "the stored chain sets no enforcement key"
    );
    let milestones = Milestones::load(&chain.milestone_text, Hrp::Tice).expect("the milestones");
    let finality = chain_finality(&milestones).expect("the finality parameters");
    assert!(finality.is_some(), "the chain is lifted");
    let mut hash = Sha256::new();
    let genesis = state_from_genesis(&chain.rules, &chain.pinned, &chain.genesis_bytes)
        .unwrap_or_else(|error| panic!("the genesis block: {error:?}"));
    hash.update(genesis.id.as_bytes());
    let mut state = genesis.state;
    let mut running = ChainDigest::new();
    let mut by_height = vec![csd2(&state).expect("a digest").height_digest];
    hash.update(running.update(&state).expect("a digest"));
    put_records(&mut hash, &export_records(&state).expect("the records"));
    let mut undo_records = Vec::new();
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
            .unwrap_or_else(|error| panic!("block {height} (entry {at}): {error}"));
        hash.update(processed.id.as_bytes());
        let digest = csd2(&state).expect("a digest");
        assert!(
            digest.finality.is_some(),
            "block {height}: the lifted digest"
        );
        hash.update(digest.height_digest);
        hash.update(running.update(&state).expect("a digest"));
        by_height.push(digest.height_digest);
        let (newest, undo) = state.newest_undo().expect("the block's undo record");
        assert_eq!(newest, height, "the newest undo record");
        let undo_bytes = encode_block_undo(undo).expect("the undo record's bytes");
        assert_eq!(
            &decode_block_undo(&undo_bytes, height, &StoreForms::tally(finality.as_ref()))
                .expect("the record reads back"),
            undo,
            "the undo record of block {height}"
        );
        // The node's readers read every stored undo record with its block's round; a record of
        // the form the line wrote before the recovery record (form 1) reads the same way.
        assert_eq!(
            &decode_block_undo_at(
                &undo_bytes,
                height,
                &StoreForms::tally(finality.as_ref()),
                state.round().number()
            )
            .expect("the record reads back with its block's round"),
            undo,
            "the undo record of block {height}, read with its block's round"
        );
        hash.update((undo_bytes.len() as u64).to_le_bytes());
        hash.update(&undo_bytes);
        undo_records.push((height, undo_bytes));
        let records = export_records(&state).expect("the records");
        put_records(&mut hash, &records);
        let imported = import_records(&records, &StoreForms::tally(finality.as_ref()))
            .expect("the records import");
        assert_eq!(
            csd2(&imported).expect("a digest").height_digest,
            digest.height_digest,
            "block {height}: the state read back from its records"
        );
    }
    let pinned_now = hex::encode(&hash.finalize());

    // The last blocks taken back through their stored undo records, from a state imported from the
    // tip's records: every digest is the one of the forward run.
    let records = export_records(&state).expect("the records");
    let mut back = import_records(&records, &StoreForms::tally(finality.as_ref()))
        .expect("the records import");
    let from = undo_records.len() - REVERTED;
    for (height, bytes) in &undo_records[from..] {
        let undo = decode_block_undo(bytes, *height, &StoreForms::tally(finality.as_ref()))
            .expect("a stored record");
        back.push_undo(*height, undo)
            .expect("the record is put back");
    }
    let mut height_digests = vec![csd2(&back).expect("a digest").height_digest];
    for _ in 0..REVERTED {
        let reverted = back
            .revert_last_block()
            .expect("a stored record takes the block back");
        assert_eq!(reverted.height, back.height() + 1);
        height_digests.push(csd2(&back).expect("a digest").height_digest);
    }
    let top = by_height.len() - 1;
    for (i, digest) in height_digests.iter().enumerate() {
        assert_eq!(
            digest,
            &by_height[top - i],
            "the digest after taking back {i} blocks"
        );
    }

    assert!(chain.blocks.len() > 100, "a chain of three rounds");
    assert_eq!(
        pinned_now, PINNED,
        "the stored forms of the lifted chain moved"
    );
}
