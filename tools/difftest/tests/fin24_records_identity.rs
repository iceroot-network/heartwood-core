//! The stored forms of a chain without the finality fields key are written exactly as before the
//! tally joined the state.
//!
//! Each stored chain of `vectors/id` (rounds by height) and the stored chain of `vectors/fin`
//! (rounds by slot from height 1), none of which sets `finality.fieldsFrom`, is replayed through the
//! node's block processor. After every block a running SHA-256 takes the stored undo record of the
//! block and every record of the state as a store keeps them (accounts, validators, key index,
//! names, supply, round and the tip's chain record), and the value must equal the one written
//! below, which the integration line gave before the tally joined the state. Every undo record is
//! also read back with the reader of a chain without the key and must give the same record. The
//! blocks are the stored ones, with the signatures their maker gave them; nothing here makes or
//! changes a byte.

use heartwood_blockchain::{
    BlockProcess, BlockProcessor, IncomingBlock, ProcessContext, state_from_genesis,
};
use heartwood_difftest::id_vectors;
use heartwood_difftest::subjects::api_v2::fin_dir;
use heartwood_difftest::subjects::api_v2_served::StoredChain;
use heartwood_primitives::hex;
use heartwood_state::persist::StoreForms;
use heartwood_state::persist::{
    StateRecords, decode_block_undo, encode_block_undo, export_records, import_records,
};
use sha2::{Digest, Sha256};
use std::path::Path;

/// A clock past every slot of the stored chains.
const LATE: u32 = u32::MAX;

/// The running hash of the undo records and state records of each stored chain, as the integration
/// line gave it before the tally joined the state.
const PINNED: [(&str, &str); 5] = [
    (
        "devnet-53",
        "24bdb83c815659e6a87ca4d0e87067514596b5d8838fe42a0e208dfd0ded52be",
    ),
    (
        "donations",
        "d48e68be7cc203450d84798a6161030231f929d5cf2025cdbc8b5dd306520321",
    ),
    (
        "gaps",
        "2bbb6412f3cedb186de7e39913aaf50041e36bda4d1dd485889b3353e5fc9bf3",
    ),
    (
        "tour",
        "ee4e1500cec439686269f5fe5af28ff46c1edabcebf445cd090295652e5530a3",
    ),
    (
        "slots",
        "c9d309582497e8affb787ef50f74f97365ed9cc7158d1ed7c5496e351dd9d083",
    ),
];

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

/// The running hash of the stored chain `name` in `dir`, and its block count.
fn replay(dir: &Path, name: &str) -> (String, usize) {
    let chain = StoredChain::read(dir, name).expect("the stored chain");
    assert!(
        !chain.milestone_text.contains("finality.fieldsFrom"),
        "{name}: the stored chain sets no finality fields key"
    );
    let mut hash = Sha256::new();
    let genesis = state_from_genesis(&chain.rules, &chain.pinned, &chain.genesis_bytes)
        .unwrap_or_else(|error| panic!("{name}: the genesis block: {error:?}"));
    let mut state = genesis.state;
    put_records(&mut hash, &export_records(&state).expect("the records"));
    for (at, bytes) in chain.blocks.iter().enumerate() {
        let height = state.height() + 1;
        BlockProcessor
            .process(
                &mut state,
                &ProcessContext::new(&chain.rules, height, LATE),
                &IncomingBlock {
                    bytes: bytes.clone(),
                },
            )
            .unwrap_or_else(|error| panic!("{name}: block {height} (entry {at}): {error}"));
        let (newest, undo) = state.newest_undo().expect("the block's undo record");
        assert_eq!(newest, height, "{name}: the newest undo record");
        let undo_bytes = encode_block_undo(undo).expect("the undo record's bytes");
        assert_eq!(
            &decode_block_undo(&undo_bytes, height, &StoreForms::tally(None))
                .expect("the record reads back"),
            undo,
            "{name}: the undo record of block {height}"
        );
        hash.update((undo_bytes.len() as u64).to_le_bytes());
        hash.update(&undo_bytes);
        put_records(&mut hash, &export_records(&state).expect("the records"));
    }
    let records = export_records(&state).expect("the records");
    assert_eq!(
        import_records(&records, &StoreForms::tally(None)).expect("the records import"),
        state,
        "{name}: the state read back from its records"
    );
    (hex::encode(&hash.finalize()), chain.blocks.len())
}

#[test]
fn the_stored_forms_of_a_chain_without_the_key_are_written_as_before() {
    let replayed: Vec<(&str, String)> = PINNED
        .iter()
        .map(|(name, _)| {
            let dir = if *name == "slots" {
                fin_dir()
            } else {
                id_vectors::default_dir()
            };
            let (hash, blocks) = replay(&dir, name);
            assert!(blocks > 0, "{name}: a chain with blocks");
            (*name, hash)
        })
        .collect();
    let pinned: Vec<(&str, String)> = PINNED
        .iter()
        .map(|(name, hash)| (*name, (*hash).to_owned()))
        .collect();
    assert_eq!(replayed, pinned, "the stored forms moved");
}
