//! The stored forms of a chain without the finality fields key are written exactly as before the
//! tally joined the state.
//!
//! Each stored chain of `vectors/id` (rounds by height) and the stored chain of `vectors/fin`
//! (rounds by slot from height 1), none of which sets `finality.fieldsFrom`, is replayed through the
//! node's block processor. Two running SHA-256 values are compared with the ones written below:
//!
//! - **The state records**: after the genesis block and after every block, every record of the state
//!   as a store keeps them (accounts, validators, key index, names, supply, round and the tip's
//!   chain record). The values are those of the code before the tally joined the state.
//! - **The undo records**: the stored undo record of every block. From 0.2.3 on, the record of a
//!   block holds one log of its transactions with the oldest image of each record, where earlier
//!   releases wrote one log for each transaction. Its form is unchanged and the earlier reader
//!   reads it. The values of `gaps` and `slots`, which have no block of two or more transactions,
//!   are those of before; the values of the other three chains are of 0.2.3.
//!
//! Every undo record is also read back with the reader of a chain without the key and must give the
//! same record. The blocks are the stored ones, with the signatures their maker gave them; nothing
//! here makes or changes a byte.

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

/// The hashes of one stored chain.
#[derive(Debug, PartialEq, Eq)]
struct Hashes {
    name: &'static str,
    /// Of the state records after the genesis block and after every block.
    state: String,
    /// Of the undo records of every block.
    undo: String,
}

/// The name of each stored chain, the hash of its state records and the hash of its undo records.
const PINNED: [(&str, &str, &str); 5] = [
    (
        "devnet-53",
        "435f397ebd3bea9d1114c37e5d7d0af4b19b22112b3014cf6ad87b9a6ea0a150",
        "cd5da9555efa13412414db5d9fa5ea4f6c899af46b93e4187f826a0036ce702f",
    ),
    (
        "donations",
        "74afe3f8cdf80801b451f1309ca8736315d3c9cb15f06519c90537c9dacf903a",
        "2939583de0015a2b46cb5929c77b26181413f930565a8b503de6b238f9d7dc0e",
    ),
    (
        "gaps",
        "e81538081c4b91965c4009d8dcf080f3c0e3cf0d5eb8665a14fc6027804dbeb4",
        "ba6b5ac86a431e2448a42377c2200a29b96a2c0eb990fce9d326d558e22e588e",
    ),
    (
        "tour",
        "f2d3aa94d7b80ad56c67115dfe7a276ded1ce53b13b260b1a758c6a2e09cc839",
        "706e52e269516d7db776a83cd98ecee808a9a40cbf4560a40400afef5d8adea2",
    ),
    (
        "slots",
        "5f618cbc816a95122232585269e15bfc0dc28c457d2ae7c2d97ed441f80aa2c0",
        "d16caf054ac21c26b846b0a26323d061227b7a8a61d15f94d05ff7ff8986e8a6",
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

/// The running hashes of the stored chain `name` in `dir`, and its block count.
fn replay(dir: &Path, name: &'static str) -> (Hashes, usize) {
    let chain = StoredChain::read(dir, name).expect("the stored chain");
    assert!(
        !chain.milestone_text.contains("finality.fieldsFrom"),
        "{name}: the stored chain sets no finality fields key"
    );
    let mut state_hash = Sha256::new();
    let mut undo_hash = Sha256::new();
    let genesis = state_from_genesis(&chain.rules, &chain.pinned, &chain.genesis_bytes)
        .unwrap_or_else(|error| panic!("{name}: the genesis block: {error:?}"));
    let mut state = genesis.state;
    put_records(
        &mut state_hash,
        &export_records(&state).expect("the records"),
    );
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
        undo_hash.update((undo_bytes.len() as u64).to_le_bytes());
        undo_hash.update(&undo_bytes);
        put_records(
            &mut state_hash,
            &export_records(&state).expect("the records"),
        );
    }
    let records = export_records(&state).expect("the records");
    assert_eq!(
        import_records(&records, &StoreForms::tally(None)).expect("the records import"),
        state,
        "{name}: the state read back from its records"
    );
    let hashes = Hashes {
        name,
        state: hex::encode(&state_hash.finalize()),
        undo: hex::encode(&undo_hash.finalize()),
    };
    (hashes, chain.blocks.len())
}

#[test]
fn the_stored_forms_of_a_chain_without_the_key_are_written_as_before() {
    let replayed: Vec<Hashes> = PINNED
        .iter()
        .map(|(name, _, _)| {
            let dir = if *name == "slots" {
                fin_dir()
            } else {
                id_vectors::default_dir()
            };
            let (hashes, blocks) = replay(&dir, name);
            assert!(blocks > 0, "{name}: a chain with blocks");
            hashes
        })
        .collect();
    let pinned: Vec<Hashes> = PINNED
        .iter()
        .map(|(name, state, undo)| Hashes {
            name,
            state: (*state).to_owned(),
            undo: (*undo).to_owned(),
        })
        .collect();
    assert_eq!(replayed, pinned, "the stored forms moved");
}
